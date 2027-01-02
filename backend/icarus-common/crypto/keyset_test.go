package crypto

// Phase 2 WP2: verifiers fetch auth-ms's JWKS and select keys by kid.

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// testJWKS is an in-package fake auth-ms JWKS endpoint (cryptotest can't be
// imported here: import cycle).
type testJWKS struct {
	t       *testing.T
	mu      sync.Mutex
	keys    map[string]*rsa.PrivateKey
	hits    int
	fail    bool
	srv     *httptest.Server
	onlyAPI bool // 404 on /certs, serve only /api/v1/certs
}

func newTestJWKS(t *testing.T) *testJWKS {
	j := &testJWKS{t: t, keys: map[string]*rsa.PrivateKey{}}
	j.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		j.mu.Lock()
		defer j.mu.Unlock()
		j.hits++
		if j.fail || (j.onlyAPI && !strings.HasPrefix(r.URL.Path, "/api/v1/certs")) || r.URL.Query().Get("format") != "" {
			http.Error(w, "nope", http.StatusNotFound)
			return
		}
		var set JWKS
		for kid, k := range j.keys {
			set.Keys = append(set.Keys, RSAPublicJWK(&k.PublicKey, kid))
		}
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(j.srv.Close)
	return j
}

func (j *testJWKS) add(kid string) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		j.t.Fatal(err)
	}
	j.mu.Lock()
	j.keys[kid] = k
	j.mu.Unlock()
	return k
}

func (j *testJWKS) count() int { j.mu.Lock(); defer j.mu.Unlock(); return j.hits }

// signTok signs a valid user token with key, stamping kid (omitted if "").
func signTok(t *testing.T, key *rsa.PrivateKey, kid string) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, CustomClaims{
		Type: "user",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: "alice", Issuer: testIssuer, Audience: jwt.ClaimStrings{Audience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	})
	tok.Header["typ"] = AccessTokenType
	if kid != "" {
		tok.Header["kid"] = kid
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestWP2_SelectsKeyByKid(t *testing.T) {
	j := newTestJWKS(t)
	a, b := j.add("2026-a"), j.add("2026-b")
	v := NewTokenVerifier(j.srv.URL + "/api/v1/certs")
	for kid, k := range map[string]*rsa.PrivateKey{"2026-a": a, "2026-b": b} {
		if _, err := v.VerifyToken(signTok(t, k, kid)); err != nil {
			t.Errorf("kid %s: want accepted, got %v", kid, err)
		}
	}
	// Right kid, wrong key: signature check must fail.
	if _, err := v.VerifyToken(signTok(t, a, "2026-b")); err == nil {
		t.Error("token signed by key a but labelled b: want rejected")
	}
	if n := j.count(); n != 1 {
		t.Errorf("want 1 JWKS fetch for two cached kids, got %d", n)
	}
}

func TestWP2_MissingKidRejected(t *testing.T) {
	j := newTestJWKS(t)
	k := j.add("only")
	v := NewTokenVerifier(j.srv.URL + "/api/v1/certs")
	if _, err := v.VerifyToken(signTok(t, k, "")); err == nil || !strings.Contains(err.Error(), "kid") {
		t.Errorf("token without kid: want kid error, got %v", err)
	}
}

func TestWP2_UnknownKidRefetchIsThrottledThenPicksUpRotation(t *testing.T) {
	j := newTestJWKS(t)
	j.add("old")
	v := NewTokenVerifier(j.srv.URL + "/api/v1/certs")
	v.MinRefetch = 200 * time.Millisecond
	junk := j.add("junk-signer")
	j.mu.Lock()
	delete(j.keys, "junk-signer") // signer key not published
	j.mu.Unlock()

	// First unknown kid: initial fetch (1). Burst of junk kids inside the
	// throttle window must not refetch.
	for i := 0; i < 20; i++ {
		if _, err := v.VerifyToken(signTok(t, junk, "junk")); err == nil {
			t.Fatal("unpublished kid: want rejected")
		}
	}
	if n := j.count(); n != 1 {
		t.Fatalf("burst of unknown kids: want 1 fetch, got %d", n)
	}

	// Rotate in a new key; after the throttle window one refetch finds it.
	newKey := j.add("new")
	time.Sleep(250 * time.Millisecond)
	if _, err := v.VerifyToken(signTok(t, newKey, "new")); err != nil {
		t.Fatalf("rotated-in key: want accepted after refetch, got %v", err)
	}
	if n := j.count(); n != 2 {
		t.Errorf("want exactly one refetch for the new kid, got %d fetches", n)
	}
}

func TestWP2_FailedRefreshKeepsCachedKeys(t *testing.T) {
	j := newTestJWKS(t)
	k := j.add("k1")
	v := NewTokenVerifier(j.srv.URL + "/api/v1/certs")
	v.TTL = time.Millisecond
	if _, err := v.VerifyToken(signTok(t, k, "k1")); err != nil {
		t.Fatal(err)
	}
	j.mu.Lock()
	j.fail = true
	j.mu.Unlock()
	time.Sleep(5 * time.Millisecond)
	if _, err := v.VerifyToken(signTok(t, k, "k1")); err != nil {
		t.Errorf("auth-ms down after TTL: cached key should still verify, got %v", err)
	}
}

func TestWP2_LegacyPEMURLAndPathFallback(t *testing.T) {
	j := newTestJWKS(t)
	j.onlyAPI = true
	k := j.add("k1")
	// An old AUTH_MS_CERTS_URL (".../certs?format=pem") still works: the query
	// is dropped and /certs falls back to /api/v1/certs.
	v := NewTokenVerifier(j.srv.URL + "/certs?format=pem")
	if _, err := v.VerifyToken(signTok(t, k, "k1")); err != nil {
		t.Errorf("legacy certs URL: want accepted, got %v", err)
	}
}

func TestWP2_ThumbprintRFC7638(t *testing.T) {
	// RFC 7638 section 3.1 example key and thumbprint.
	j := JWK{Kty: "RSA", E: "AQAB", N: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}
	pub, err := j.RSAPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := Thumbprint(pub), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"; got != want {
		t.Errorf("thumbprint: got %s, want %s", got, want)
	}
}
