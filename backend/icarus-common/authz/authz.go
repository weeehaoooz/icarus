// Package authz holds the claim checks shared by every Icarus service.
package authz

import "icarus-common/crypto"

// IsPlatformAdmin reports whether the token belongs to a platform admin
// (Security WP3, F7): a type=user token with the "admin" role and no
// tenant_id/module_code. Login resolves roles only in the system scope, while
// /token/scope tokens carry that tenant's roles, so a tenant- or module-scoped
// role named "admin" must never count.
func IsPlatformAdmin(c *crypto.CustomClaims) bool {
	if c == nil || c.Type != "user" || c.TenantID != "" || c.ModuleCode != "" {
		return false
	}
	return HasRole(c, "admin")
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
