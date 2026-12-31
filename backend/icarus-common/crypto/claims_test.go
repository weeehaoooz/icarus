package crypto

// Phase 2 WP3: tokens must carry iss=ICARUS_ISSUER, aud=icarus, a valid exp,
// and an nbf that has passed; principal_type replaces the old "type" claim.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testIssuer = "https://id.example.test"

func TestMain(m *testing.M) {
	SetIssuer(testIssuer)
	os.Exit(m.Run())
}

func newTestVerifier(t *testing.T) (*TokenVerifier, *rsa.PrivateKey) {
	t.Helper()
	SetIssuer(testIssuer)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(pubPEM) }))
	t.Cleanup(srv.Close)
	return NewTokenVerifier(srv.URL + "/certs?format=pem"), key
}

func goodClaims() CustomClaims {
	now := time.Now()
	return CustomClaims{
		Type:              PrincipalUser,
		PreferredUsername: "alice",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "7c9e6679-7425-40de-944b-e07fc1f90ae7",
			Issuer:    testIssuer,
			Audience:  jwt.ClaimStrings{Audience},
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
			NotBefore: jwt.NewNumericDate(now),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        "jti-1",
		},
	}
}

func signClaims(t *testing.T, key *rsa.PrivateKey, c CustomClaims) string {
	t.Helper()
	tok, err := jwt.NewWithClaims(jwt.SigningMethodRS256, c).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestP2WP3_ValidationRejectsWrongIssuerAudienceAndTiming(t *testing.T) {
	v, key := newTestVerifier(t)
	got, err := v.VerifyToken(signClaims(t, key, goodClaims()))
	if err != nil {
		t.Fatalf("good token rejected: %v", err)
	}
	if got.Type != PrincipalUser || got.Name() != "alice" {
		t.Errorf("claims not decoded: %+v", got)
	}

	cases := map[string]func(c *CustomClaims){
		"wrong iss":          func(c *CustomClaims) { c.Issuer = "icarus-auth-ms" },
		"no iss":             func(c *CustomClaims) { c.Issuer = "" },
		"wrong aud":          func(c *CustomClaims) { c.Audience = jwt.ClaimStrings{"nomos"} },
		"no aud":             func(c *CustomClaims) { c.Audience = nil },
		"nbf in future":      func(c *CustomClaims) { c.NotBefore = jwt.NewNumericDate(time.Now().Add(10 * time.Minute)) },
		"expired":            func(c *CustomClaims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-10 * time.Minute)) },
		"no exp":             func(c *CustomClaims) { c.ExpiresAt = nil },
		"iat in future":      func(c *CustomClaims) { c.IssuedAt = jwt.NewNumericDate(time.Now().Add(10 * time.Minute)) },
		"trailing-slash iss": func(c *CustomClaims) { c.Issuer = testIssuer + "/" },
	}
	for name, mutate := range cases {
		c := goodClaims()
		mutate(&c)
		if _, err := v.VerifyToken(signClaims(t, key, c)); err == nil {
			t.Errorf("%s: want rejected", name)
		}
	}
	// aud may hold several values as long as icarus is one of them.
	c := goodClaims()
	c.Audience = jwt.ClaimStrings{"nomos", Audience}
	if _, err := v.VerifyToken(signClaims(t, key, c)); err != nil {
		t.Errorf("multi-aud containing icarus: want accepted, got %v", err)
	}
}

func TestP2WP3_UnconfiguredIssuerRejectsEverything(t *testing.T) {
	v, key := newTestVerifier(t)
	SetIssuer("")
	defer SetIssuer(testIssuer)
	if _, err := v.VerifyToken(signClaims(t, key, goodClaims())); err == nil {
		t.Error("no issuer configured: want every token rejected")
	}
}

func TestP2WP3_IssuerFromEnv(t *testing.T) {
	t.Setenv("ICARUS_ENV", "")
	t.Setenv("ICARUS_ISSUER", "")
	if _, err := IssuerFromEnv(); err != ErrIssuerNotConfigured {
		t.Errorf("unset outside dev: want ErrIssuerNotConfigured, got %v", err)
	}
	t.Setenv("ICARUS_ENV", "dev")
	if iss, err := IssuerFromEnv(); err != nil || iss != DevIssuer {
		t.Errorf("unset in dev: want %q, got %q, %v", DevIssuer, iss, err)
	}
	t.Setenv("ICARUS_ISSUER", "https://id.example.test/")
	if iss, _ := IssuerFromEnv(); iss != "https://id.example.test" {
		t.Errorf("trailing slash should be trimmed, got %q", iss)
	}
}

func TestP2WP3_WireNamesUsePrincipalType(t *testing.T) {
	b, _ := json.Marshal(goodClaims())
	s := string(b)
	if !strings.Contains(s, `"principal_type":"user"`) || strings.Contains(s, `"type":`) {
		t.Errorf("want principal_type and no legacy type claim, got %s", s)
	}
	if !strings.Contains(s, `"aud":["icarus"]`) && !strings.Contains(s, `"aud":"icarus"`) {
		t.Errorf("want aud icarus, got %s", s)
	}
}
