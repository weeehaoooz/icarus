package tests

// Security WP1 regression tests (findings F1–F3 in the Icarus security hardening plan).
// They drive the server over HTTP only, so they can also be run against the code
// before the fix to show that each exploit worked there.

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/handler"
	"icarus-auth-ms/internal/repository"
	"icarus-common/authz"

	"github.com/golang-jwt/jwt/v5"
)

type wp1Env struct {
	ts         *httptest.Server
	repo       *repository.SQLRepository
	tokens     *crypto.TokenManager
	adminToken string
}

func newWP1Env(t *testing.T) *wp1Env {
	t.Helper()
	dir := t.TempDir()
	privKey, pubKey, err := crypto.LoadOrGenerateKeys(dir)
	if err != nil {
		t.Fatalf("LoadOrGenerateKeys: %v", err)
	}
	db, err := repository.InitDB("sqlite", filepath.Join(dir, "wp1.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	repo := repository.NewSQLRepository(db, "sqlite")
	if err := seedTestAdmin(repo); err != nil {
		t.Fatalf("SeedDefaultRBAC: %v", err)
	}
	tokens := crypto.NewTokenManager(privKey, pubKey, "icarus-auth-ms")
	mux := http.NewServeMux()
	srv := handler.NewHandlerServer(repo, tokens)
	srv.AllowSelfRegistration = true // WP1 tests drive /register
	srv.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	env := &wp1Env{ts: ts, repo: repo, tokens: tokens}
	env.adminToken = getAdminToken(t, ts)
	return env
}

func (e *wp1Env) do(t *testing.T, method, path, token string, body interface{}) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	t.Cleanup(func() { res.Body.Close() })
	return res
}

func newClientKey(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// clientToken runs the client-assertion flow and returns the issued access token,
// or "" with the HTTP status when it is refused.
func (e *wp1Env) clientToken(t *testing.T, clientID string, key *rsa.PrivateKey) (string, int) {
	t.Helper()
	assertion, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer:    clientID,
		Subject:   clientID,
		Audience:  jwt.ClaimStrings{"icarus-auth-ms"},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}).SignedString(key)
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}
	res := e.do(t, "POST", "/api/v1/client/token", "", map[string]string{"client_assertion": assertion})
	if res.StatusCode != http.StatusOK {
		return "", res.StatusCode
	}
	var out map[string]string
	_ = json.NewDecoder(res.Body).Decode(&out)
	return out["access_token"], res.StatusCode
}

// F1 + F2: the full takeover chain. An unauthenticated caller registers a client
// called "admin" with their own key, gets a client token with sub=admin, and uses
// it as the admin user.
func TestWP1_AdminTakeoverChainIsClosed(t *testing.T) {
	e := newWP1Env(t)
	key, pub := newClientKey(t)

	res := e.do(t, "POST", "/api/v1/client/register", "", map[string]string{"client_id": "admin", "public_key": pub})
	if res.StatusCode == http.StatusCreated {
		t.Errorf("public client registration accepted client_id=admin (status 201)")
	}

	tok, _ := e.clientToken(t, "admin", key)
	if tok == "" {
		return // could not obtain a client token as "admin": chain is broken at step 1
	}
	if res := e.do(t, "GET", "/api/v1/me", tok, nil); res.StatusCode == http.StatusOK {
		t.Errorf("client token with sub=admin was accepted as user admin on /me")
	}
	if res := e.do(t, "POST", "/api/v1/token/scope", tok, map[string]string{"tenant_id": "system-tenant", "module_code": "icarus-auth-ms"}); res.StatusCode == http.StatusOK {
		t.Errorf("client token with sub=admin was exchanged for a scoped user token")
	}
}

// F1: there is no unauthenticated client registration route at all.
func TestWP1_NoPublicClientRegistration(t *testing.T) {
	e := newWP1Env(t)
	_, pub := newClientKey(t)
	res := e.do(t, "POST", "/api/v1/client/register", "", map[string]string{"client_id": "fresh-client", "public_key": pub})
	if res.StatusCode == http.StatusCreated {
		t.Fatalf("POST /client/register created a client without authentication")
	}
	if _, err := e.repo.GetClientByID("fresh-client"); err == nil {
		t.Fatalf("client was stored despite no authentication")
	}
}

// F1: an existing client's key can't be replaced by re-registering it, neither
// through the public route nor through admin create. Rotation is the admin PUT.
func TestWP1_ClientKeyCannotBeOverwritten(t *testing.T) {
	e := newWP1Env(t)
	ownerKey, ownerPub := newClientKey(t)
	attackerKey, attackerPub := newClientKey(t)

	if res := e.do(t, "POST", "/api/v1/admin/clients", e.adminToken, map[string]interface{}{"client_id": "sav", "public_key": ownerPub}); res.StatusCode != http.StatusCreated {
		t.Fatalf("admin create client: status %d", res.StatusCode)
	}

	e.do(t, "POST", "/api/v1/client/register", "", map[string]string{"client_id": "sav", "public_key": attackerPub})
	if res := e.do(t, "POST", "/api/v1/admin/clients", e.adminToken, map[string]interface{}{"client_id": "sav", "public_key": attackerPub}); res.StatusCode != http.StatusConflict {
		t.Errorf("admin create of an existing client_id: want 409, got %d", res.StatusCode)
	}

	if tok, _ := e.clientToken(t, "sav", attackerKey); tok != "" {
		t.Errorf("attacker key can mint tokens for client sav: key was overwritten")
	}
	if tok, _ := e.clientToken(t, "sav", ownerKey); tok == "" {
		t.Errorf("owner key no longer works for client sav")
	}

	// Admin rotation still works.
	newKey, newPub := newClientKey(t)
	if res := e.do(t, "PUT", "/api/v1/admin/clients/sav", e.adminToken, map[string]interface{}{"public_key": newPub}); res.StatusCode != http.StatusOK {
		t.Fatalf("admin key rotation: status %d", res.StatusCode)
	}
	if tok, _ := e.clientToken(t, "sav", newKey); tok == "" {
		t.Errorf("rotated key does not work")
	}
	if tok, _ := e.clientToken(t, "sav", ownerKey); tok != "" {
		t.Errorf("old key still works after rotation")
	}
}

// F2: users and clients share the token sub namespace, so a name may exist as one
// or the other, never both.
func TestWP1_UserAndClientNamesCannotCollide(t *testing.T) {
	e := newWP1Env(t)
	_, pub := newClientKey(t)

	if res := e.do(t, "POST", "/api/v1/admin/clients", e.adminToken, map[string]interface{}{"client_id": "admin", "public_key": pub}); res.StatusCode != http.StatusConflict {
		t.Errorf("client named like existing user admin: want 409, got %d", res.StatusCode)
	}

	if res := e.do(t, "POST", "/api/v1/admin/clients", e.adminToken, map[string]interface{}{"client_id": "svc-reports", "public_key": pub}); res.StatusCode != http.StatusCreated {
		t.Fatalf("create client svc-reports: status %d", res.StatusCode)
	}
	if res := e.do(t, "POST", "/api/v1/register", "", map[string]string{"username": "svc-reports", "password": "a-long-password-1"}); res.StatusCode != http.StatusConflict {
		t.Errorf("self-registration with an existing client_id: want 409, got %d", res.StatusCode)
	}
	if res := e.do(t, "POST", "/api/v1/admin/users", e.adminToken, map[string]interface{}{"username": "svc-reports", "password": "a-long-password-1"}); res.StatusCode != http.StatusConflict {
		t.Errorf("admin user create with an existing client_id: want 409, got %d", res.StatusCode)
	}
}

// F2: client tokens never pass the user or admin gates, even when the client holds
// the admin role or its client_id matches a user.
func TestWP1_ClientTokensAreNotUserTokens(t *testing.T) {
	e := newWP1Env(t)

	// Since Phase 2 WP3 sub is a UUID: the client token even carries the admin
	// user's own sub and name, and must still be refused.
	adminUser, err := e.repo.GetUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	impersonating := principalToken(t, e.tokens, adminUser.PublicID, "admin", crypto.PrincipalClient, crypto.Grants{Roles: []string{authz.PlatformAdminRole}})
	for _, path := range []string{"/api/v1/me", "/api/v1/users", "/api/v1/admin/users", "/api/v1/admin/clients"} {
		if res := e.do(t, "GET", path, impersonating, nil); res.StatusCode == http.StatusOK {
			t.Errorf("client token (sub=admin, roles=[admin]) accepted on %s", path)
		}
	}
	if res := e.do(t, "POST", "/api/v1/token/scope", impersonating, map[string]string{"tenant_id": "system-tenant", "module_code": "icarus-auth-ms"}); res.StatusCode == http.StatusOK {
		t.Errorf("client token exchanged for a scoped user token")
	}

	// A user token for a user that doesn't exist fails closed.
	ghost := principalToken(t, e.tokens, repository.NewPublicID(), "ghost", crypto.PrincipalUser, crypto.Grants{Roles: []string{authz.PlatformAdminRole}})
	if res := e.do(t, "GET", "/api/v1/admin/users", ghost, nil); res.StatusCode == http.StatusOK {
		t.Errorf("token for a non-existent user with roles=[admin] accepted on admin route")
	}
	if res := e.do(t, "GET", "/api/v1/me", ghost, nil); res.StatusCode == http.StatusOK {
		t.Errorf("token for a non-existent user accepted on /me")
	}
}

// F3: /token/scope only mints a tenant-scoped token for a tenant and module the user
// holds a role in.
func TestWP1_TokenScopeRequiresMembership(t *testing.T) {
	e := newWP1Env(t)
	_ = e.repo.CreateTenant("tenant-1", "t1", "Tenant 1", "active")
	_ = e.repo.CreateTenant("tenant-2", "t2", "Tenant 2", "active")
	_ = e.repo.SyncModule("module-1", "Module 1", "http://localhost", nil, nil, nil, "")
	_ = e.repo.CreateRole("module-1", "", "editor", "Editor role", "Custom")
	daveID, err := e.repo.CreateUser("dave", "dave@example.com", "Dave", "User", "x")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := e.repo.AssignUserTenantModuleRole(daveID, "tenant-1", "module-1", "module-1:editor"); err != nil {
		t.Fatalf("AssignUserTenantModuleRole: %v", err)
	}
	dave := userToken(t, e.repo, e.tokens, "dave", crypto.Grants{})

	res := e.do(t, "POST", "/api/v1/token/scope", dave, map[string]string{"tenant_id": "tenant-1", "module_code": "module-1"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("member scope request: want 200, got %d", res.StatusCode)
	}
	var out map[string]string
	_ = json.NewDecoder(res.Body).Decode(&out)
	claims, err := e.tokens.VerifyToken(out["access_token"])
	if err != nil || claims.TenantID != "tenant-1" || claims.Type != "user" {
		t.Fatalf("scoped token: err=%v claims=%+v", err, claims)
	}

	for _, tc := range []struct{ tenant, module string }{
		{"tenant-2", "module-1"}, // real tenant, no assignment
		{"no-such-tenant", "module-1"},
		{"tenant-1", "no-such-module"},
	} {
		res := e.do(t, "POST", "/api/v1/token/scope", dave, map[string]string{"tenant_id": tc.tenant, "module_code": tc.module})
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("scope %s/%s without membership: want 403, got %d", tc.tenant, tc.module, res.StatusCode)
		}
	}
}
