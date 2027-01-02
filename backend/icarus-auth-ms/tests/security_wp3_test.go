package tests

// Security WP3 regression tests (finding F7): the admin gate must only accept a
// platform admin, i.e. an unscoped user token holding "admin". A role that is
// merely *named* "admin" in some tenant or module scope must not pass.

import (
	"encoding/json"
	"icarus-auth-ms/internal/crypto"
	"net/http"
	"slices"
	"testing"
)

func TestWP3_TenantScopedAdminRoleIsNotPlatformAdmin(t *testing.T) {
	e := newWP1Env(t)
	_ = e.repo.CreateTenant("tenant-1", "t1", "Tenant 1", "active")
	_ = e.repo.SyncModule("module-1", "Module 1", "http://localhost", nil, nil, nil, "")
	// A module-level role that happens to be called "admin".
	if err := e.repo.CreateRole("module-1", "", "admin", "Tenant admin", "Custom"); err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	malloryID, err := e.repo.CreateUser("mallory", "mallory@example.com", "Mallory", "User", "x")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := e.repo.AssignUserTenantModuleRole(malloryID, "tenant-1", "module-1", "module-1:admin"); err != nil {
		t.Fatalf("AssignUserTenantModuleRole: %v", err)
	}
	mallory := userToken(t, e.repo, e.tokens, "mallory", crypto.Grants{})

	res := e.do(t, "POST", "/api/v1/token/scope", mallory, map[string]string{"tenant_id": "tenant-1", "module_code": "module-1"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("scope request: want 200, got %d", res.StatusCode)
	}
	var out map[string]string
	_ = json.NewDecoder(res.Body).Decode(&out)
	scoped := out["access_token"]
	claims, err := e.tokens.VerifyToken(scoped)
	if err != nil || !slices.Contains(claims.Roles, "module-1:admin") || claims.TenantID == "" {
		t.Fatalf("precondition: scoped token should carry the tenant's admin role: err=%v claims=%+v", err, claims)
	}

	for _, path := range []string{"/api/v1/admin/users", "/api/v1/admin/clients", "/api/v1/admin/roles"} {
		if res := e.do(t, "GET", path, scoped, nil); res.StatusCode != http.StatusForbidden {
			t.Errorf("GET %s with tenant-scoped admin role: want 403, got %d", path, res.StatusCode)
		}
		if res := e.do(t, "GET", path, e.adminToken, nil); res.StatusCode != http.StatusOK {
			t.Errorf("GET %s with platform admin: want 200, got %d", path, res.StatusCode)
		}
	}

	// A hand-made scoped token for the real admin is not a platform token either.
	adminScoped := userToken(t, e.repo, e.tokens, "admin", crypto.Grants{TenantID: "tenant-1", ModuleCode: "module-1", Roles: []string{"icarus-auth-ms:admin"}})
	if res := e.do(t, "GET", "/api/v1/admin/users", adminScoped, nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("tenant-scoped token for admin: want 403, got %d", res.StatusCode)
	}
}
