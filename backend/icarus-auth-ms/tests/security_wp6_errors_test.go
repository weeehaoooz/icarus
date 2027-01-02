package tests

// Security WP6 (F12): internal errors never reach the client, and every
// response carries a server-generated X-Request-ID.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/handler"
	"icarus-auth-ms/internal/repository"
)

func TestWP6_GenericErrorsWithRequestID(t *testing.T) {
	dir := t.TempDir()
	privKey, pubKey, err := crypto.LoadOrGenerateKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := repository.InitDB("sqlite", filepath.Join(dir, "e.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	repo := repository.NewSQLRepository(db, "sqlite")
	if err := seedTestAdmin(repo); err != nil {
		t.Fatal(err)
	}
	srv := handler.NewHandlerServer(repo, crypto.NewTokenManager(privKey, pubKey, "icarus-auth-ms"))
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	ts := httptest.NewServer(srv.LoggerMiddleware(mux))
	t.Cleanup(ts.Close)
	admin := getAdminToken(t, ts)

	// Break the roles listing only; the admin gate still loads the user.
	if _, err := db.Exec(`ALTER TABLE roles RENAME TO roles_gone`); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/admin/roles", nil)
	req.Header.Set("Authorization", "Bearer "+admin)
	req.Header.Set("X-Request-ID", "client-chosen")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)

	if res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("want 500, got %d (%s)", res.StatusCode, raw)
	}
	id := res.Header.Get("X-Request-ID")
	if len(id) != 32 || id == "client-chosen" {
		t.Errorf("want a fresh 32-hex X-Request-ID, got %q", id)
	}
	if strings.Contains(string(raw), "no such table") || strings.Contains(string(raw), "roles") && strings.Contains(string(raw), "SQL") {
		t.Errorf("response leaks the internal error: %s", raw)
	}
	var out map[string]string
	_ = json.Unmarshal(raw, &out)
	if out["error"] != "failed to list roles" || out["request_id"] != id {
		t.Errorf("want generic error with request_id %q, got %v", id, out)
	}

	// Success responses carry the header too.
	res2, err := http.Get(ts.URL + "/health")
	if err == nil {
		defer res2.Body.Close()
		if len(res2.Header.Get("X-Request-ID")) != 32 {
			t.Errorf("health: want X-Request-ID, got %q", res2.Header.Get("X-Request-ID"))
		}
	}
}
