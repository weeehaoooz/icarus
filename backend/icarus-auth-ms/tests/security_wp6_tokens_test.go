package tests

// Security WP6 (F12): refresh tokens are stored as SHA-256 hashes, never in plaintext.

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/handler"
	"icarus-auth-ms/internal/repository"
)

func newWP6TokenEnv(t *testing.T) (*httptest.Server, *sql.DB) {
	t.Helper()
	dir := t.TempDir()
	privKey, pubKey, err := crypto.LoadOrGenerateKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := repository.InitDB("sqlite", filepath.Join(dir, "wp6.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	repo := repository.NewSQLRepository(db, "sqlite")
	if err := seedTestAdmin(repo); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	handler.NewHandlerServer(repo, crypto.NewTokenManager(privKey, pubKey, "icarus-auth-ms")).RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts, db
}

func wp6Post(t *testing.T, ts *httptest.Server, path string, body map[string]interface{}) (int, map[string]interface{}) {
	t.Helper()
	b, _ := json.Marshal(body)
	res, err := http.Post(ts.URL+path, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]interface{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func wp6Count(t *testing.T, db *sql.DB, token string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM refresh_tokens WHERE token = ?`, token).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestWP6_RefreshTokensAreStoredHashed(t *testing.T) {
	ts, db := newWP6TokenEnv(t)
	code, out := wp6Post(t, ts, "/api/v1/login", map[string]interface{}{"username": "admin", "password": "admin123"})
	if code != http.StatusOK {
		t.Fatalf("login: %d %v", code, out)
	}
	raw, _ := out["refresh_token"].(string)
	if raw == "" {
		t.Fatal("no refresh token")
	}
	if n := wp6Count(t, db, raw); n != 0 {
		t.Errorf("plaintext refresh token found in DB (%d rows)", n)
	}
	if n := wp6Count(t, db, repository.HashRefreshToken(raw)); n != 1 {
		t.Errorf("want 1 row with the hashed token, got %d", n)
	}

	// Refresh with the plaintext works and rotates: the old one is gone, the new one is hashed too.
	code, out = wp6Post(t, ts, "/api/v1/refresh", map[string]interface{}{"refresh_token": raw})
	if code != http.StatusOK {
		t.Fatalf("refresh: %d %v", code, out)
	}
	next, _ := out["refresh_token"].(string)
	if next == "" || next == raw {
		t.Fatalf("refresh did not rotate the token")
	}
	// RFC 9700: rotated refresh token is kept marked used_at IS NOT NULL (hashed) so reuse revokes the family.
	var usedAt string
	if err := db.QueryRow(`SELECT COALESCE(used_at, '') FROM refresh_tokens WHERE token = ?`, repository.HashRefreshToken(raw)).Scan(&usedAt); err != nil || usedAt == "" {
		t.Errorf("old refresh token should be marked used_at after rotation (err=%v, used_at=%q)", err, usedAt)
	}
	if wp6Count(t, db, next) != 0 || wp6Count(t, db, repository.HashRefreshToken(next)) != 1 {
		t.Errorf("rotated token not stored hashed")
	}
	// The stored hash itself is not a usable refresh token.
	if code, _ := wp6Post(t, ts, "/api/v1/refresh", map[string]interface{}{"refresh_token": repository.HashRefreshToken(next)}); code == http.StatusOK {
		t.Errorf("refresh with the DB hash: want failure, got 200")
	}
	// Reusing the rotated token fails and revokes the entire family (including next).
	if code, _ := wp6Post(t, ts, "/api/v1/refresh", map[string]interface{}{"refresh_token": raw}); code == http.StatusOK {
		t.Errorf("reusing a rotated refresh token: want failure, got 200")
	}
	if n := wp6Count(t, db, repository.HashRefreshToken(next)); n != 0 {
		t.Errorf("expected reuse of rotated token to revoke family, but %d row(s) remain", n)
	}

	// Logout revokes by plaintext on a fresh session.
	code, out = wp6Post(t, ts, "/api/v1/login", map[string]interface{}{"username": "admin", "password": "admin123"})
	if code != http.StatusOK {
		t.Fatalf("second login: %d %v", code, out)
	}
	fresh, _ := out["refresh_token"].(string)
	if code, out := wp6Post(t, ts, "/api/v1/logout", map[string]interface{}{"refresh_token": fresh}); code != http.StatusOK {
		t.Fatalf("logout: %d %v", code, out)
	}
	if n := wp6Count(t, db, repository.HashRefreshToken(fresh)); n != 0 {
		t.Errorf("logout left the refresh token stored")
	}
}

func TestWP6_LegacyRawRefreshTokenNoLongerWorks(t *testing.T) {
	ts, db := newWP6TokenEnv(t)
	var adminID int64
	if err := db.QueryRow(`SELECT id FROM users WHERE username = 'admin'`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	legacy := "legacy-raw-refresh-token-0123456789abcdef"
	if _, err := db.Exec(`INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)`,
		legacy, adminID, time.Now().Add(time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if code, _ := wp6Post(t, ts, "/api/v1/refresh", map[string]interface{}{"refresh_token": legacy}); code == http.StatusOK {
		t.Errorf("legacy plaintext row: want refresh to fail, got 200")
	}
}

func TestWP6_MigrationDropsExistingRefreshTokens(t *testing.T) {
	// Simulate an upgrade: a raw token row from before WP6, with 000005 not yet applied.
	path := filepath.Join(t.TempDir(), "upgrade.db")
	db, err := repository.InitDB("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	repo := repository.NewSQLRepository(db, "sqlite")
	if err := seedTestAdmin(repo); err != nil {
		t.Fatal(err)
	}
	var adminID int64
	_ = db.QueryRow(`SELECT id FROM users WHERE username = 'admin'`).Scan(&adminID)
	if _, err := db.Exec(`INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES ('raw-old', ?, ?)`,
		adminID, time.Now().Add(time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM schema_migrations WHERE version LIKE '000005_hash_refresh_tokens%'`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	db, err = repository.InitDB("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM refresh_tokens`).Scan(&n)
	if n != 0 {
		t.Errorf("after migration 000005: want 0 refresh tokens, got %d", n)
	}
}
