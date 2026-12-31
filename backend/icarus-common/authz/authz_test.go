package authz

import (
	"testing"

	"icarus-common/crypto"
)

func TestIsPlatformAdmin(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    *crypto.CustomClaims
		want bool
	}{
		{"nil", nil, false},
		{"platform admin", &crypto.CustomClaims{Type: "user", Roles: []string{"viewer", "icarus-auth-ms:admin"}}, true},
		{"client with admin role", &crypto.CustomClaims{Type: "client", Roles: []string{"icarus-auth-ms:admin"}}, false},
		{"tenant-scoped admin", &crypto.CustomClaims{Type: "user", Roles: []string{"icarus-auth-ms:admin"}, TenantID: "t1"}, false},
		{"module-scoped admin", &crypto.CustomClaims{Type: "user", Roles: []string{"icarus-auth-ms:admin"}, ModuleCode: "m1"}, false},
		{"bare admin role name (pre-WP4 format)", &crypto.CustomClaims{Type: "user", Roles: []string{"admin"}}, false},
		{"admin role of another module", &crypto.CustomClaims{Type: "user", Roles: []string{"module-1:admin"}}, false},
		{"module owner", &crypto.CustomClaims{Type: "user", Roles: []string{"viewer"}, OwnedModules: []string{"m1"}}, false},
	} {
		if got := IsPlatformAdmin(tc.c); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}
