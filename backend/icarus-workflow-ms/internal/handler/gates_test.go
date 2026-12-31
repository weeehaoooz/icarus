package handler

// Security WP3 (F7): every admin route in workflow-ms needs a platform admin
// (unscoped user token with "admin"). Owning a module, or holding a tenant- or
// module-scoped role named "admin", does not pass, and does not make an approver.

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
	"icarus-workflow-ms/internal/models"

	"github.com/golang-jwt/jwt/v5"
)

var (
	wp3PlatformAdmin = crypto.CustomClaims{Type: "user", Roles: []string{"admin"}}
	wp3TenantAdmin   = crypto.CustomClaims{Type: "user", Roles: []string{"admin"}, TenantID: "tenant-1", ModuleCode: "module-1"}
	wp3ModuleOwner   = crypto.CustomClaims{Type: "user", Roles: []string{"viewer"}, OwnedModules: []string{"mod-a"}}
)

func TestWP3_AdminRoutesNeedPlatformAdmin(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	certs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(pubPEM) }))
	defer certs.Close()
	s := &HandlerServer{Verifier: crypto.NewTokenVerifier(certs.URL + "/certs?format=pem"), SecLogger: securitylog.NewLogger("test")}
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

	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	for _, rt := range []struct{ method, path string }{
		{"GET", "/api/v1/workflow/definitions"},
		{"POST", "/api/v1/workflow/definitions"},
		{"GET", "/api/v1/workflow/definitions/templates"},
		{"GET", "/api/v1/workflow/definitions/history/key1"},
		{"PUT", "/api/v1/workflow/definitions/roles/role1/map"},
		{"PUT", "/api/v1/workflow/definitions/a/b"},
		{"DELETE", "/api/v1/workflow/definitions/a/b/c"},
		{"GET", "/api/v1/admin/carts"},
		{"POST", "/api/v1/admin/housekeeping/archive"},
		{"POST", "/api/v1/admin/housekeeping/delete"},
	} {
		for name, c := range map[string]crypto.CustomClaims{"module owner": wp3ModuleOwner, "tenant-scoped admin": wp3TenantAdmin} {
			req := httptest.NewRequest(rt.method, rt.path, bytes.NewBufferString(`{}`))
			req.Header.Set("Authorization", "Bearer "+sign(c))
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s %s %s: want 403, got %d", name, rt.method, rt.path, rec.Code)
			}
		}
	}

	ok := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }
	req := httptest.NewRequest("GET", "/x", nil)
	req.Header.Set("Authorization", "Bearer "+sign(wp3PlatformAdmin))
	rec := httptest.NewRecorder()
	s.PlatformAdminRequired(ok)(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("platform admin: want 200, got %d", rec.Code)
	}
}

func TestWP3_ScopedAdminIsNotAnApprover(t *testing.T) {
	s := &HandlerServer{}
	role, other := "approvers", "someone-else"
	step := &models.ExecutionNode{AssignedToRole: &role, AssignedToUserID: &other}
	if !s.isAuthorizedApprover(&wp3PlatformAdmin, step, "requester") {
		t.Errorf("platform admin should be an authorized approver")
	}
	if s.isAuthorizedApprover(&wp3TenantAdmin, step, "requester") {
		t.Errorf("tenant-scoped admin role must not make an approver")
	}
	if s.isAuthorizedApprover(&wp3ModuleOwner, step, "requester") {
		t.Errorf("module owner without the assigned role must not be an approver")
	}
}
