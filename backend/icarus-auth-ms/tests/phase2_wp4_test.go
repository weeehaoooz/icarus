package tests

// Phase 2 WP4: tenant chosen at login (membership-checked, kept on refresh),
// several roles per (user, tenant, module), and role IDs as the token role format.

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"

	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/repository"
	"icarus-common/authz"

	"golang.org/x/crypto/bcrypt"
)

type wp4Env struct {
	*wp1Env
	bobID int64
}

// newP2WP4Env: tenants tenant-1 (code t1) and tenant-2; modules module-1 and
// module-2; bob holds module-1:editor AND module-1:viewer, plus module-2:auditor,
// all in tenant-1, and nothing in tenant-2 or the system scope.
func newP2WP4Env(t *testing.T) *wp4Env {
	t.Helper()
	e := newWP1Env(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(e.repo.CreateTenant("tenant-1", "t1", "Tenant 1", "active"))
	must(e.repo.CreateTenant("tenant-2", "t2", "Tenant 2", "active"))
	must(e.repo.SyncModule("module-1", "Module 1", "http://localhost", nil, nil, nil, ""))
	must(e.repo.SyncModule("module-2", "Module 2", "http://localhost", nil, nil, nil, ""))
	for _, r := range [][2]string{{"module-1", "editor"}, {"module-1", "viewer"}, {"module-2", "auditor"}} {
		must(e.repo.CreateRole(r[0], "", r[1], r[1], "Custom"))
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("bob-password-1"), bcrypt.MinCost)
	bobID, err := e.repo.CreateUser("bob", "bob@example.com", "Bob", "B", string(hash))
	must(err)
	must(e.repo.AssignUserTenantModuleRole(bobID, "tenant-1", "module-1", "module-1:editor"))
	must(e.repo.AssignUserTenantModuleRole(bobID, "tenant-1", "module-1", "viewer")) // by name, within the module
	must(e.repo.AssignUserTenantModuleRole(bobID, "tenant-1", "module-2", "module-2:auditor"))
	return &wp4Env{wp1Env: e, bobID: bobID}
}

func (e *wp4Env) loginBody(t *testing.T, body map[string]string) (int, map[string]interface{}) {
	t.Helper()
	res := e.do(t, "POST", "/api/v1/login", "", body)
	var out map[string]interface{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (e *wp4Env) claimsOf(t *testing.T, out map[string]interface{}) *crypto.CustomClaims {
	t.Helper()
	tok, _ := out["access_token"].(string)
	c, err := e.tokens.VerifyToken(tok)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return c
}

func TestP2WP4_TenantScopedLogin(t *testing.T) {
	e := newP2WP4Env(t)
	bob := map[string]string{"username": "bob", "password": "bob-password-1"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{"username": bob["username"], "password": bob["password"]}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}

	// Tenant by code, all modules: every tenant-1 role, as role IDs; tenant_id is canonical.
	code, out := e.loginBody(t, with("tenant_id", "t1"))
	if code != http.StatusOK {
		t.Fatalf("member login: want 200, got %d %v", code, out)
	}
	c := e.claimsOf(t, out)
	if c.TenantID != "tenant-1" || c.ModuleCode != "" {
		t.Errorf("scope: want tenant-1 and no module, got %q %q", c.TenantID, c.ModuleCode)
	}
	for _, want := range []string{"module-1:editor", "module-1:viewer", "module-2:auditor"} {
		if !slices.Contains(c.Roles, want) {
			t.Errorf("tenant login roles %v: missing %s", c.Roles, want)
		}
	}

	// Narrowed to one module: both roles in it (several roles per module), nothing else.
	_, out = e.loginBody(t, with("tenant_id", "tenant-1", "module_code", "module-1"))
	c = e.claimsOf(t, out)
	slices.Sort(c.Roles)
	if c.ModuleCode != "module-1" || !slices.Equal(c.Roles, []string{"module-1:editor", "module-1:viewer"}) {
		t.Errorf("module login: want module-1 with editor+viewer, got %q %v", c.ModuleCode, c.Roles)
	}

	// Not a member, unknown tenant, module without tenant.
	for name, tc := range map[string]struct {
		body map[string]string
		want int
	}{
		"non-member tenant":           {with("tenant_id", "tenant-2"), http.StatusForbidden},
		"unknown tenant":              {with("tenant_id", "nope"), http.StatusForbidden},
		"member tenant, other module": {with("tenant_id", "tenant-1", "module_code", "icarus-auth-ms"), http.StatusForbidden},
		"module without tenant":       {with("module_code", "module-1"), http.StatusBadRequest},
	} {
		if code, out := e.loginBody(t, tc.body); code != tc.want {
			t.Errorf("%s: want %d, got %d %v", name, tc.want, code, out)
		}
	}

	// No scope: the system scope, as before (bob holds nothing there).
	_, out = e.loginBody(t, bob)
	if c := e.claimsOf(t, out); c.TenantID != "" || len(c.Roles) != 0 {
		t.Errorf("unscoped login: want no tenant and no roles, got %q %v", c.TenantID, c.Roles)
	}
}

func TestP2WP4_RefreshKeepsScopeAndRechecksMembership(t *testing.T) {
	e := newP2WP4Env(t)
	_, out := e.loginBody(t, map[string]string{"username": "bob", "password": "bob-password-1", "tenant_id": "t1", "module_code": "module-1"})
	refresh := func(tok string) (int, map[string]interface{}) {
		res := e.do(t, "POST", "/api/v1/refresh", "", map[string]string{"refresh_token": tok})
		var o map[string]interface{}
		_ = json.NewDecoder(res.Body).Decode(&o)
		return res.StatusCode, o
	}
	code, out := refresh(out["refresh_token"].(string))
	if code != http.StatusOK {
		t.Fatalf("refresh: want 200, got %d %v", code, out)
	}
	if c := e.claimsOf(t, out); c.TenantID != "tenant-1" || c.ModuleCode != "module-1" || len(c.Roles) != 2 {
		t.Errorf("refreshed token lost its scope: %q %q %v", c.TenantID, c.ModuleCode, c.Roles)
	}

	// Removed from the module: the session can't refresh back into it.
	if err := e.repo.RevokeUserTenantModuleRole(e.bobID, "tenant-1", "module-1"); err != nil {
		t.Fatal(err)
	}
	if code, out := refresh(out["refresh_token"].(string)); code != http.StatusForbidden {
		t.Errorf("refresh after losing membership: want 403, got %d %v", code, out)
	}
}

func TestP2WP4_ScopedTokensAreNeverPlatformAdmin(t *testing.T) {
	e := newP2WP4Env(t)
	admin, err := e.repo.GetUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.repo.AssignUserTenantModuleRole(admin.ID, "tenant-1", "module-1", "module-1:editor"); err != nil {
		t.Fatal(err)
	}

	// Unscoped: carries the auth-ms admin role ID and passes the admin gate.
	_, out := e.loginBody(t, map[string]string{"username": "admin", "password": "admin123"})
	c := e.claimsOf(t, out)
	if !slices.Contains(c.Roles, authz.PlatformAdminRole) || !authz.IsPlatformAdmin(c) {
		t.Fatalf("platform login: want %s and platform admin, got %v", authz.PlatformAdminRole, c.Roles)
	}
	if res := e.do(t, "GET", "/api/v1/admin/users", out["access_token"].(string), nil); res.StatusCode != http.StatusOK {
		t.Errorf("platform admin on admin route: want 200, got %d", res.StatusCode)
	}

	// Scoped login for the same person: a tenant token, never a platform token.
	code, out := e.loginBody(t, map[string]string{"username": "admin", "password": "admin123", "tenant_id": "tenant-1"})
	if code != http.StatusOK {
		t.Fatalf("admin tenant login: want 200, got %d", code)
	}
	if c := e.claimsOf(t, out); authz.IsPlatformAdmin(c) {
		t.Errorf("tenant-scoped token counted as platform admin: %+v", c)
	}
	if res := e.do(t, "GET", "/api/v1/admin/users", out["access_token"].(string), nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("tenant-scoped admin on admin route: want 403, got %d", res.StatusCode)
	}

	// A user who must change their password gets no scoped token.
	if err := e.repo.SetUserPassword(e.bobID, mustHash(t, "bob-password-1"), true); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.loginBody(t, map[string]string{"username": "bob", "password": "bob-password-1", "tenant_id": "t1"}); code != http.StatusForbidden {
		t.Errorf("scoped login with must_change_password: want 403, got %d", code)
	}
}

func TestP2WP4_RoleReferences(t *testing.T) {
	e := newP2WP4Env(t)
	// Two global roles with one name: a name reference is ambiguous, an ID is not.
	if err := e.repo.CreateRole("module-2", "", "editor", "editor", "Custom"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.repo.ResolveRoleRef("editor"); !errors.Is(err, repository.ErrAmbiguousRole) {
		t.Errorf("ambiguous name: want ErrAmbiguousRole, got %v", err)
	}
	if id, err := e.repo.ResolveRoleRef("viewer"); err != nil || id != "module-1:viewer" {
		t.Errorf("unique name: want module-1:viewer, got %q %v", id, err)
	}
	if id, err := e.repo.ResolveRoleRef("module-2:editor"); err != nil || id != "module-2:editor" {
		t.Errorf("role id: want module-2:editor, got %q %v", id, err)
	}
	got, err := e.repo.ResolveRoleRefs([]string{"editor", "viewer", "module-2:editor", "nope"})
	if err != nil || len(got) != 2 {
		t.Errorf("ResolveRoleRefs: want 2 resolved (ambiguous and unknown left out), got %v %v", got, err)
	}

	// AssignUserRoles refuses the ambiguous name and keeps several roles per module.
	if err := e.repo.AssignUserRoles(e.bobID, []string{"editor"}); !errors.Is(err, repository.ErrAmbiguousRole) {
		t.Errorf("AssignUserRoles ambiguous: want ErrAmbiguousRole, got %v", err)
	}
	if err := e.repo.AssignUserRoles(e.bobID, []string{"module-1:editor", "module-1:viewer"}); err != nil {
		t.Fatal(err)
	}
	roles, _, err := e.repo.GetResolvedUserRolesAndPermissions(e.bobID, "system-tenant", "module-1")
	slices.Sort(roles)
	if err != nil || !slices.Equal(roles, []string{"module-1:editor", "module-1:viewer"}) {
		t.Errorf("two system roles in one module: got %v %v", roles, err)
	}

	// Members are listed by role ID (the workflow approver lookup).
	bob, _ := e.repo.GetUserByID(e.bobID)
	members, err := e.repo.ListRoleMembers("module-1:viewer")
	if err != nil || !slices.Contains(members, bob.PublicID) {
		t.Errorf("ListRoleMembers by id: want bob, got %v %v", members, err)
	}
	if members, _ := e.repo.ListRoleMembers("editor"); len(members) != 0 {
		t.Errorf("ListRoleMembers by ambiguous name: want none, got %v", members)
	}
}

func mustHash(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}
