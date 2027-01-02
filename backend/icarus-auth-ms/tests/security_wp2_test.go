package tests

// Security WP2 (F4): service-to-service routes live on a separate internal listener
// and require a service token (client with the icarus:internal role).

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/repository"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"icarus-auth-ms/internal/handler"
	"icarus-auth-ms/internal/svcclients"
)

var internalProbes = []struct{ method, path string }{
	{"POST", "/api/v1/internal/tenants/sync"},
	{"DELETE", "/api/v1/internal/tenants/sync/t1"},
	{"POST", "/api/v1/internal/modules/sync"},
	{"DELETE", "/api/v1/internal/modules/sync/m1"},
	{"GET", "/api/v1/internal/modules/m1/roles-and-templates"},
	{"POST", "/api/v1/internal/applications/sync"},
	{"DELETE", "/api/v1/internal/applications/sync/a1"},
	{"POST", "/api/v1/internal/modules/m1/applications/sync"},
	{"DELETE", "/api/v1/internal/modules/m1/applications/sync/a1"},
	{"GET", "/api/v1/internal/roles/admin/members"},
}

// The public listener no longer serves any internal route.
func TestWP2_InternalRoutesNotOnPublicListener(t *testing.T) {
	e := newWP1Env(t)
	for _, p := range internalProbes {
		if res := e.do(t, p.method, p.path, "", map[string]string{}); res.StatusCode != http.StatusNotFound {
			t.Errorf("public %s %s: want 404, got %d", p.method, p.path, res.StatusCode)
		}
	}
}

func internalServer(t *testing.T, e *wp1Env) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	handler.NewHandlerServer(e.repo, e.tokens).RegisterInternalRoutes(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

// Internal routes need a client token holding icarus:internal: not a user token
// (even the admin's), not a client without the role.
func TestWP2_InternalRoutesRequireServiceToken(t *testing.T) {
	e := newWP1Env(t)
	its := internalServer(t, e)
	internal := &wp1Env{ts: its, repo: e.repo, tokens: e.tokens}

	plainClient := principalToken(t, e.tokens, repository.NewPublicID(), "svc-plain", crypto.PrincipalClient, crypto.Grants{Roles: []string{"reader"}})
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"no token", "", http.StatusUnauthorized},
		{"admin user token", e.adminToken, http.StatusForbidden},
		{"client without role", plainClient, http.StatusForbidden},
		{"garbage", "not-a-jwt", http.StatusUnauthorized},
	} {
		for _, p := range internalProbes {
			if res := internal.do(t, p.method, p.path, tc.token, map[string]string{}); res.StatusCode != tc.want {
				t.Errorf("%s on internal %s %s: want %d, got %d", tc.name, p.method, p.path, tc.want, res.StatusCode)
			}
		}
	}
}

// End to end: bootstrap a service client from a key file, obtain a token through
// the internal listener's /client/token, and call an internal route with it.
func TestWP2_BootstrappedServiceClientCanCallInternalRoutes(t *testing.T) {
	e := newWP1Env(t)
	its := internalServer(t, e)
	internal := &wp1Env{ts: its, repo: e.repo, tokens: e.tokens}

	dir := t.TempDir()
	ids, err := svcclients.Bootstrap(e.repo, dir, []string{"svc-admin-ms"})
	if err != nil || len(ids) != 1 || ids[0] != "svc-admin-ms" {
		t.Fatalf("Bootstrap: ids=%v err=%v", ids, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "svc-admin-ms.pem"))
	key, err := svcclients.ParsePrivateKey(raw)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}

	tok, status := internal.clientToken(t, "svc-admin-ms", key)
	if tok == "" {
		t.Fatalf("service client token via internal listener: status %d", status)
	}
	res := internal.do(t, "GET", "/api/v1/internal/roles/admin/members", tok, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("service token on internal route: want 200, got %d", res.StatusCode)
	}
	// The service token is still not a user token on the public listener.
	if res := e.do(t, "GET", "/api/v1/me", tok, nil); res.StatusCode == http.StatusOK {
		t.Errorf("service token accepted as a user on public /me")
	}
}

// Bootstrap is idempotent, keeps existing roles, follows a rotated key file and
// rejects key files whose name isn't a svc-* client id.
func TestWP2_BootstrapIdempotentAndRotates(t *testing.T) {
	e := newWP1Env(t)
	dir := t.TempDir()
	if _, err := svcclients.Bootstrap(e.repo, dir, []string{"svc-workflow-ms"}); err != nil {
		t.Fatal(err)
	}
	_ = e.repo.AssignClientRoles("svc-workflow-ms", []string{svcclients.Role, "auditor"})
	if _, err := svcclients.Bootstrap(e.repo, dir, nil); err != nil {
		t.Fatalf("second bootstrap: %v", err)
	}
	roles, _ := e.repo.GetClientRoles("svc-workflow-ms")
	if len(roles) != 2 {
		t.Errorf("roles after re-bootstrap: %v (want icarus:internal + auditor)", roles)
	}

	// Rotate: replace the key file, bootstrap again, the stored key follows.
	before, _ := e.repo.GetClientPublicKey("svc-workflow-ms")
	_ = os.Remove(filepath.Join(dir, "svc-workflow-ms.pem"))
	if _, err := svcclients.Bootstrap(e.repo, dir, []string{"svc-workflow-ms"}); err != nil {
		t.Fatal(err)
	}
	after, _ := e.repo.GetClientPublicKey("svc-workflow-ms")
	if before == after {
		t.Errorf("stored key did not follow the rotated key file")
	}
	if block, _ := pem.Decode([]byte(after)); block == nil {
		t.Errorf("stored key is not PEM")
	} else if _, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		t.Errorf("stored key is not a PKIX public key: %v", err)
	}

	// A key file named like a user can't become a service client.
	bad := t.TempDir()
	_ = os.WriteFile(filepath.Join(bad, "admin.pem"), []byte("x"), 0o600)
	if _, err := svcclients.Bootstrap(e.repo, bad, nil); err == nil {
		t.Errorf("bootstrap accepted key file admin.pem")
	}
}

// start.sh creates dev keys with `openssl genpkey` (PKCS#8); Helm's genPrivateKey
// writes PKCS#1. Both must register.
func TestWP2_BootstrapAcceptsPKCS8Keys(t *testing.T) {
	e := newWP1Env(t)
	dir := t.TempDir()
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	_ = os.WriteFile(filepath.Join(dir, "svc-admin-ms.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	ids, err := svcclients.Bootstrap(e.repo, dir, nil)
	if err != nil || len(ids) != 1 {
		t.Fatalf("PKCS#8 key: ids=%v err=%v", ids, err)
	}
}
