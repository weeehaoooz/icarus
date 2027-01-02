package tests

// Phase 2 WP2: auth-ms publishes every ring key in its JWKS (with kid and
// Cache-Control) and the shared verifier selects keys by kid across rotation.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	common "icarus-common/crypto"

	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/handler"
	"icarus-auth-ms/internal/repository"
)

var wp2Alice = crypto.Principal{ID: "7c9e6679-7425-40de-944b-e07fc1f90ae7", Name: "alice", Type: crypto.PrincipalUser}

// newRingServer serves auth-ms routes signing with ring.
func newRingServer(t *testing.T, ring *crypto.KeyRing) (*httptest.Server, *crypto.TokenManager) {
	t.Helper()
	db, err := repository.InitDB("sqlite", filepath.Join(t.TempDir(), "wp2.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	tm := crypto.NewTokenManagerWithRing(ring, "icarus-auth-ms")
	common.SetIssuer("icarus-auth-ms") // the shared verifier requires the same iss (WP3)
	mux := http.NewServeMux()
	handler.NewHandlerServer(repository.NewSQLRepository(db, "sqlite"), tm).RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts, tm
}

func TestPhase2WP2_JWKSPublishesRingWithCacheControl(t *testing.T) {
	dir := t.TempDir()
	kidA, _, err := crypto.GenerateRingKey(dir, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := crypto.GenerateRingKey(dir, 2048); err != nil {
		t.Fatal(err)
	}
	ring, _, err := crypto.LoadKeyRing(dir, kidA, false)
	if err != nil {
		t.Fatal(err)
	}
	ts, _ := newRingServer(t, ring)

	for _, path := range []string{"/certs", "/api/v1/certs"} {
		res, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		var set common.JWKS
		_ = json.NewDecoder(res.Body).Decode(&set)
		res.Body.Close()
		if got := res.Header.Get("Cache-Control"); got != handler.JWKSCacheControl {
			t.Errorf("%s Cache-Control: got %q", path, got)
		}
		if len(set.Keys) != 2 {
			t.Fatalf("%s: want both ring keys published, got %d", path, len(set.Keys))
		}
		for _, k := range set.Keys {
			pub, ok := ring.Public(k.Kid)
			got, err := k.RSAPublicKey()
			if !ok || err != nil || got.N.Cmp(pub.N) != 0 || k.Alg != "RS256" || k.Use != "sig" {
				t.Errorf("%s: bad JWK %+v", path, k)
			}
			if k.Kid == "auth-ms-key-default" {
				t.Error("fixed legacy kid must be gone")
			}
		}
	}
}

func TestPhase2WP2_SharedVerifierAcrossRotation(t *testing.T) {
	dir := t.TempDir()
	oldKid, _, _ := crypto.GenerateRingKey(dir, 2048)
	ring, _, _ := crypto.LoadKeyRing(dir, "", false)
	ts, tm := newRingServer(t, ring)

	// A verifier configured with the legacy PEM URL still works (JWKS is used).
	v := common.NewTokenVerifier(ts.URL + "/certs?format=pem")
	oldTok, err := tm.Issue(wp2Alice, crypto.Grants{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyToken(oldTok); err != nil {
		t.Fatalf("token from active key: want accepted, got %v", err)
	}

	// Rotate: publish a new key, then activate it (a fresh server = restart).
	newKid, _, _ := crypto.GenerateRingKey(dir, 2048)
	ring2, _, err := crypto.LoadKeyRing(dir, newKid, false)
	if err != nil {
		t.Fatal(err)
	}
	ts2, tm2 := newRingServer(t, ring2)
	v2 := common.NewTokenVerifier(ts2.URL + "/api/v1/certs")
	newTok, _ := tm2.Issue(wp2Alice, crypto.Grants{})
	for name, tok := range map[string]string{"old (" + oldKid + ")": oldTok, "new (" + newKid + ")": newTok} {
		if _, err := v2.VerifyToken(tok); err != nil {
			t.Errorf("%s token during overlap: want accepted, got %v", name, err)
		}
	}
}
