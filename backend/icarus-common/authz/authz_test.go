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
		{"platform admin", &crypto.CustomClaims{Type: "user", Roles: []string{"viewer", "admin"}}, true},
		{"client with admin role", &crypto.CustomClaims{Type: "client", Roles: []string{"admin"}}, false},
		{"tenant-scoped admin", &crypto.CustomClaims{Type: "user", Roles: []string{"admin"}, TenantID: "t1"}, false},
		{"module-scoped admin", &crypto.CustomClaims{Type: "user", Roles: []string{"admin"}, ModuleCode: "m1"}, false},
		{"module owner", &crypto.CustomClaims{Type: "user", Roles: []string{"viewer"}, OwnedModules: []string{"m1"}}, false},
	} {
		if got := IsPlatformAdmin(tc.c); got != tc.want {
			t.Errorf("%s: want %v, got %v", tc.name, tc.want, got)
		}
	}
}
