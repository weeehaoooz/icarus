package tests

// Phase 2 WP3: users and clients have an immutable public UUID used as the token
// sub; existing rows are backfilled once; lookups from tokens use it; internal
// role-member and resolve routes speak public IDs.

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"testing"

	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/handler"
	"icarus-auth-ms/internal/repository"
)

var uuidV4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func publicIDs(t *testing.T, db *sql.DB, table, key string) map[string]string {
	t.Helper()
	rows, err := db.Query(`SELECT ` + key + `, COALESCE(public_id, '') FROM ` + table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, id string
		if err := rows.Scan(&k, &id); err != nil {
			t.Fatal(err)
		}
		out[k] = id
	}
	return out
}

func TestP2WP3_MigrationBackfillsPublicIDsOnce(t *testing.T) {
	// Simulate a pre-WP3 database: rows without public_id, 000006 not applied.
	path := filepath.Join(t.TempDir(), "upgrade.db")
	db, err := repository.InitDB("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`DROP INDEX idx_users_public_id`, `ALTER TABLE users DROP COLUMN public_id`,
		`DROP INDEX idx_clients_public_id`, `ALTER TABLE clients DROP COLUMN public_id`,
		`DELETE FROM schema_migrations WHERE version LIKE '000006_%'`,
		`INSERT INTO users (username, password_hash) VALUES ('old-alice', 'x'), ('old-bob', 'x')`,
		`INSERT INTO clients (client_id, public_key) VALUES ('old-svc', 'pem')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	db.Close()

	db, err = repository.InitDB("sqlite", path)
	if err != nil {
		t.Fatalf("upgrade InitDB: %v", err)
	}
	users, clients := publicIDs(t, db, "users", "username"), publicIDs(t, db, "clients", "client_id")
	seen := map[string]bool{}
	for name, id := range map[string]string{"old-alice": users["old-alice"], "old-bob": users["old-bob"], "old-svc": clients["old-svc"]} {
		if !uuidV4.MatchString(id) {
			t.Errorf("%s: backfilled public_id %q is not a v4 UUID", name, id)
		}
		if seen[id] {
			t.Errorf("%s: duplicate public_id %q", name, id)
		}
		seen[id] = true
	}
	db.Close()

	// Running again changes nothing.
	db, err = repository.InitDB("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if again := publicIDs(t, db, "users", "username"); again["old-alice"] != users["old-alice"] || again["old-bob"] != users["old-bob"] {
		t.Errorf("public ids changed on second start: %v -> %v", users, again)
	}
	// The unique index is back: a duplicate is refused.
	if _, err := db.Exec(`UPDATE users SET public_id = ? WHERE username = 'old-bob'`, users["old-alice"]); err == nil {
		t.Errorf("duplicate public_id accepted: unique index missing")
	}
}

func TestP2WP3_SubIsStableUUIDAcrossRename(t *testing.T) {
	e := newWP1Env(t)
	id, err := e.repo.CreateUser("erin", "erin@example.com", "Erin", "User", "x")
	if err != nil {
		t.Fatal(err)
	}
	before, _ := e.repo.GetUserByID(id)
	if !uuidV4.MatchString(before.PublicID) {
		t.Fatalf("new user public_id %q is not a v4 UUID", before.PublicID)
	}
	tok := userToken(t, e.repo, e.tokens, "erin", crypto.Grants{})
	if err := e.repo.UpdateUser(id, "erin-renamed", "erin@example.com", "Erin", "User", ""); err != nil {
		t.Fatal(err)
	}
	after, _ := e.repo.GetUserByID(id)
	if after.PublicID != before.PublicID {
		t.Fatalf("public_id changed on rename: %s -> %s", before.PublicID, after.PublicID)
	}
	// The token issued before the rename still identifies the same user.
	res := e.do(t, "GET", "/api/v1/me", tok, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/me with pre-rename token: want 200, got %d", res.StatusCode)
	}
	var me map[string]interface{}
	_ = json.NewDecoder(res.Body).Decode(&me)
	if me["username"] != "erin-renamed" {
		t.Errorf("/me after rename: want username erin-renamed, got %v", me["username"])
	}
	// A token whose sub is the username (old format) no longer resolves.
	old := principalToken(t, e.tokens, "erin-renamed", "erin-renamed", crypto.PrincipalUser, crypto.Grants{})
	if res := e.do(t, "GET", "/api/v1/me", old, nil); res.StatusCode == http.StatusOK {
		t.Errorf("token with a username sub accepted")
	}
}

func TestP2WP3_InternalRoutesSpeakPublicIDs(t *testing.T) {
	e := newWP1Env(t)
	_ = e.repo.CreateTenant("tenant-1", "t1", "Tenant 1", "active")
	_ = e.repo.SyncModule("module-1", "Module 1", "http://localhost", nil, nil, nil, "")
	_ = e.repo.CreateRole("module-1", "", "approver", "Approver", "Custom")
	fid, _ := e.repo.CreateUser("frank", "f@example.com", "Frank", "U", "x")
	if err := e.repo.AssignUserTenantModuleRole(fid, "tenant-1", "module-1", "module-1:approver"); err != nil {
		t.Fatal(err)
	}
	frank, _ := e.repo.GetUserByID(fid)

	mux := http.NewServeMux()
	handler.NewHandlerServer(e.repo, e.tokens).RegisterInternalRoutes(mux)
	its := httptest.NewServer(mux)
	defer its.Close()
	svc := principalToken(t, e.tokens, repository.NewPublicID(), "svc-workflow-ms", crypto.PrincipalClient, crypto.Grants{Roles: []string{handler.InternalRole}})
	call := func(method, path string, body interface{}) *http.Response {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, its.URL+path, &buf)
		req.Header.Set("Authorization", "Bearer "+svc)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	var members []string
	_ = json.NewDecoder(call("GET", "/api/v1/internal/roles/approver/members", nil).Body).Decode(&members)
	if len(members) != 1 || members[0] != frank.PublicID {
		t.Errorf("role members: want [%s], got %v", frank.PublicID, members)
	}

	res := call("POST", "/api/v1/internal/users/resolve", map[string][]string{"ids": {frank.PublicID, "unknown-id"}, "usernames": {"admin", "nobody"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("resolve: want 200, got %d", res.StatusCode)
	}
	var out struct {
		Users []repository.ResolvedUser `json:"users"`
	}
	_ = json.NewDecoder(res.Body).Decode(&out)
	got := map[string]string{}
	for _, u := range out.Users {
		got[u.Username] = u.ID
	}
	admin, _ := e.repo.GetUserByUsername("admin")
	if len(got) != 2 || got["frank"] != frank.PublicID || got["admin"] != admin.PublicID {
		t.Errorf("resolve: want frank and admin only, got %v", out.Users)
	}

	// A user token can't call it.
	req, _ := http.NewRequest("POST", its.URL+"/api/v1/internal/users/resolve", bytes.NewBufferString(`{"usernames":["admin"]}`))
	req.Header.Set("Authorization", "Bearer "+e.adminToken)
	if r2, _ := http.DefaultClient.Do(req); r2 == nil || r2.StatusCode != http.StatusForbidden {
		t.Errorf("resolve with a user token: want 403")
	}
}
