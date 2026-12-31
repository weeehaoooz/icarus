package handler

// Security WP2: internal routes need a service token; module registration needs a
// platform admin or the module's own client; role names are validated (F4, F5, F6).

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"icarus-common/crypto"
	"icarus-common/securitylog"

	"github.com/golang-jwt/jwt/v5"
)

func wp2Server(t *testing.T) (*HandlerServer, func(typ string, roles ...string) string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	certs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(pubPEM) }))
	t.Cleanup(certs.Close)
	s := &HandlerServer{Verifier: crypto.NewTokenVerifier(certs.URL), SecLogger: securitylog.NewLogger("test")}
	sign := func(typ string, roles ...string) string {
		tok, err := jwt.NewWithClaims(jwt.SigningMethodRS256, crypto.CustomClaims{
			Type:             typ,
			Roles:            roles,
			RegisteredClaims: jwt.RegisteredClaims{Subject: "x", Issuer: testIssuer, Audience: jwt.ClaimStrings{crypto.Audience}, ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute))},
		}).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	return s, sign
}

func TestWP2_InternalRoutesRequireServiceToken(t *testing.T) {
	s, sign := wp2Server(t)
	mux := http.NewServeMux()
	s.RegisterInternalRoutes(mux)
	reached := false
	// Swap in a stub handler behind the same middleware to observe pass-through.
	mux.HandleFunc("GET /probe", s.ServiceRequired(func(w http.ResponseWriter, r *http.Request) { reached = true }))

	for _, tc := range []struct {
		name, token string
		want        int
		pass        bool
	}{
		{"no token", "", http.StatusUnauthorized, false},
		{"admin user", sign("user", "admin"), http.StatusForbidden, false},
		{"client without role", sign("client", "reader"), http.StatusForbidden, false},
		{"service client", sign("client", InternalRole), http.StatusOK, true},
	} {
		reached = false
		req := httptest.NewRequest("GET", "/probe", nil)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != tc.want || reached != tc.pass {
			t.Errorf("%s: want %d (reached=%v), got %d (reached=%v)", tc.name, tc.want, tc.pass, rec.Code, reached)
		}
	}
}

func TestWP2_PublicMuxHasNoInternalOrGatewayRoutes(t *testing.T) {
	s, _ := wp2Server(t)
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	for _, path := range []string{"/api/v1/internal/roles", "/api/v1/internal/roles/admin/members", "/api/v1/gateway/site/anything"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("public %s: want 404, got %d", path, rec.Code)
		}
	}
}

func TestWP2_ModuleRegistrationNeedsAuth(t *testing.T) {
	s, sign := wp2Server(t)
	body := `{"code":"sav","name":"SAV","base_url":"http://sav"}`
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"anonymous", "", http.StatusUnauthorized},
		{"plain user", sign("user", "viewer"), http.StatusForbidden},
		{"client bound to another module", sign("client", ModuleRegistrarRole("other")), http.StatusForbidden},
		{"service client (not a registrar)", sign("client", InternalRole), http.StatusForbidden},
	} {
		req := httptest.NewRequest("POST", "/api/v1/governance/modules/register", bytes.NewBufferString(body))
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		rec := httptest.NewRecorder()
		s.OnboardModuleHandler(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s: want %d, got %d", tc.name, tc.want, rec.Code)
		}
	}
	// Allowed principals (the handler then persists, which needs a repository).
	if !canRegisterModule(&crypto.CustomClaims{Type: "client", Roles: []string{ModuleRegistrarRole("sav")}}, "sav") {
		t.Errorf("client bound to sav cannot register sav")
	}
	if !canRegisterModule(&crypto.CustomClaims{Type: "user", Roles: []string{"admin"}}, "sav") {
		t.Errorf("platform admin cannot register a module")
	}
}

func TestWP2_RoleNameValidation(t *testing.T) {
	for _, ok := range []string{"admin", "module-1:editor", "sav.viewer_2"} {
		if !ValidRoleName(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "../../tenants/sync", "a/b", "a?b", "a b", "a%2Fb"} {
		if ValidRoleName(bad) {
			t.Errorf("%q should be rejected", bad)
		}
	}
}
