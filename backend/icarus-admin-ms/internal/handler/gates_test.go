package handler

// Security WP3 (F7): platform routes need a platform admin (unscoped user token with
// "admin"); a module owner keeps only its own modules; a tenant- or module-scoped
// role named "admin" counts for nothing.

import (
	"bytes"
	"context"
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

func wp3Server(t *testing.T) (*HandlerServer, func(crypto.CustomClaims) string) {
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
	sign := func(c crypto.CustomClaims) string {
		c.Subject = "someone"
		c.Issuer, c.Audience = testIssuer, jwt.ClaimStrings{crypto.Audience}
		c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Minute))
		tok, err := jwt.NewWithClaims(jwt.SigningMethodRS256, c).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	return s, sign
}

var (
	platformAdmin = crypto.CustomClaims{Type: "user", Roles: []string{"admin"}}
	tenantAdmin   = crypto.CustomClaims{Type: "user", Roles: []string{"admin"}, TenantID: "tenant-1", ModuleCode: "module-1"}
	moduleOwner   = crypto.CustomClaims{Type: "user", Roles: []string{"viewer"}, OwnedModules: []string{"mod-a"}}
)

// platformRoutes are refused to everyone but a platform admin.
var platformRoutes = []struct{ method, path string }{
	{"GET", "/api/v1/tenants"},
	{"POST", "/api/v1/tenants"},
	{"PUT", "/api/v1/tenants/t1"},
	{"DELETE", "/api/v1/tenants/t1"},
	{"POST", "/api/v1/modules"},
	{"POST", "/api/v1/applications"},
	{"PUT", "/api/v1/applications/app1"},
	{"DELETE", "/api/v1/applications/app1"},
}

// otherModuleRoutes target a module that moduleOwner does not own.
var otherModuleRoutes = []struct{ method, path string }{
	{"PUT", "/api/v1/modules/mod-b"},
	{"DELETE", "/api/v1/modules/mod-b"},
	{"GET", "/api/v1/modules/mod-b/manifest"},
	{"GET", "/api/v1/modules/mod-b/applications"},
	{"POST", "/api/v1/modules/mod-b/applications"},
	{"DELETE", "/api/v1/modules/mod-b/applications/app1"},
}

func TestWP3_RouteGates(t *testing.T) {
	s, sign := wp3Server(t)
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	call := func(method, path, token string) int {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(`{}`))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}

	owner, scoped := sign(moduleOwner), sign(tenantAdmin)
	for _, rt := range platformRoutes {
		if got := call(rt.method, rt.path, owner); got != http.StatusForbidden {
			t.Errorf("module owner %s %s: want 403, got %d", rt.method, rt.path, got)
		}
		if got := call(rt.method, rt.path, scoped); got != http.StatusForbidden {
			t.Errorf("tenant-scoped admin %s %s: want 403, got %d", rt.method, rt.path, got)
		}
	}
	for _, rt := range otherModuleRoutes {
		if got := call(rt.method, rt.path, owner); got != http.StatusForbidden {
			t.Errorf("owner of mod-a %s %s: want 403, got %d", rt.method, rt.path, got)
		}
		if got := call(rt.method, rt.path, scoped); got != http.StatusForbidden {
			t.Errorf("tenant-scoped admin %s %s: want 403, got %d", rt.method, rt.path, got)
		}
	}
}

func TestWP3_GatesAdmitTheRightPrincipals(t *testing.T) {
	s, sign := wp3Server(t)
	ok := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }
	run := func(wrap func(http.HandlerFunc) http.HandlerFunc, c crypto.CustomClaims) int {
		req := httptest.NewRequest("GET", "/x", nil)
		req.Header.Set("Authorization", "Bearer "+sign(c))
		rec := httptest.NewRecorder()
		wrap(ok)(rec, req)
		return rec.Code
	}
	for _, tc := range []struct {
		name   string
		claims crypto.CustomClaims
		plat   int
		module int
	}{
		{"platform admin", platformAdmin, http.StatusOK, http.StatusOK},
		{"module owner", moduleOwner, http.StatusForbidden, http.StatusOK},
		{"tenant-scoped admin", tenantAdmin, http.StatusForbidden, http.StatusForbidden},
		{"plain user", crypto.CustomClaims{Type: "user", Roles: []string{"viewer"}}, http.StatusForbidden, http.StatusForbidden},
	} {
		if got := run(s.PlatformAdminRequired, tc.claims); got != tc.plat {
			t.Errorf("PlatformAdminRequired, %s: want %d, got %d", tc.name, tc.plat, got)
		}
		if got := run(s.ModuleAccessRequired, tc.claims); got != tc.module {
			t.Errorf("ModuleAccessRequired, %s: want %d, got %d", tc.name, tc.module, got)
		}
	}
}

func TestWP3_PerModuleOwnership(t *testing.T) {
	withClaims := func(c crypto.CustomClaims) *http.Request {
		req := httptest.NewRequest("GET", "/x", nil)
		return req.WithContext(contextWithClaims(req, &c))
	}
	s := &HandlerServer{}
	for _, tc := range []struct {
		name   string
		claims crypto.CustomClaims
		module string
		want   bool
	}{
		{"platform admin, any module", platformAdmin, "mod-b", true},
		{"owner, own module", moduleOwner, "mod-a", true},
		{"owner, other module", moduleOwner, "mod-b", false},
		{"tenant-scoped admin", tenantAdmin, "mod-a", false},
	} {
		if got, _ := s.isModuleOwner(withClaims(tc.claims), tc.module); got != tc.want {
			t.Errorf("isModuleOwner, %s: want %v, got %v", tc.name, tc.want, got)
		}
		if got := s.canViewModule(withClaims(tc.claims), tc.module); got != tc.want {
			t.Errorf("canViewModule, %s: want %v, got %v", tc.name, tc.want, got)
		}
	}
	if canRegisterModule(&tenantAdmin, "sav") {
		t.Errorf("tenant-scoped admin can register a module")
	}
}

func contextWithClaims(r *http.Request, c *crypto.CustomClaims) context.Context {
	return context.WithValue(r.Context(), claimsContextKey, c)
}
