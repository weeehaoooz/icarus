// Package authz holds the claim checks shared by every Icarus service.
package authz

import "icarus-common/crypto"

// Token roles are role IDs, namespaced "<module>:<name>" (Phase 2 WP4), so a role
// called "admin" in another module or tenant can never collide with these.
const (
	// PlatformAdminRole is the auth-ms admin role (repository.PlatformAdminRoleID).
	PlatformAdminRole = "icarus-auth-ms:admin"
	// InternalRole is the role service clients hold to call internal routes.
	InternalRole = "icarus-auth-ms:icarus:internal"
)

// ModuleRegistrarRole is the role a client needs to (re-)register module code.
func ModuleRegistrarRole(code string) string { return "icarus-auth-ms:icarus:module:" + code }

// IsPlatformAdmin reports whether the token belongs to a platform admin
// (Security WP3, F7): a type=user token with PlatformAdminRole and no
// tenant_id/module_code. Login resolves roles only in the system scope, while
// /token/scope tokens carry that tenant's roles, so a tenant- or module-scoped
// role named "admin" must never count.
func IsPlatformAdmin(c *crypto.CustomClaims) bool {
	if c == nil || c.Type != "user" || c.TenantID != "" || c.ModuleCode != "" {
		return false
	}
	return HasRole(c, PlatformAdminRole)
}

// HasRole reports whether the token carries role (exact match).
func HasRole(c *crypto.CustomClaims, role string) bool {
	if c == nil {
		return false
	}
	for _, r := range c.Roles {
		if r == role {
			return true
		}
	}
	return false
}
