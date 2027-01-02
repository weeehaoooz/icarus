package tests

// Phase 5 integration tests:
//   - WP1: internal role grant endpoint for workflow fulfilment
//   - WP3: Passkeys / WebAuthn registration, listing, deletion, and login begin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/handler"
	"icarus-common/authz"
)

func TestPhase5_InternalGrantUserRole(t *testing.T) {
	_, repo, tm, _, _ := newWP6Server(t)
	if err := seedTestAdmin(repo); err != nil {
		t.Fatal(err)
	}
	userID, err := repo.CreateUser("bob", "bob@example.com", "Bob", "Builder", "hash")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := repo.GetUserByID(userID)
	if err != nil {
		t.Fatal(err)
	}
	// Ensure a target tenant, module, and role exist.
	const roleID = "icarus-auth-ms:viewer"
	if err := repo.EnsureGlobalRole(roleID, "icarus-auth-ms", "viewer", "Read-only viewer role"); err != nil {
		t.Fatal(err)
	}

	internalMux := http.NewServeMux()
	handler.NewHandlerServer(repo, tm).RegisterInternalRoutes(internalMux)
	intSrv := httptest.NewServer(internalMux)
	defer intSrv.Close()

	svcTok := principalToken(t, tm, "11111111-1111-1111-1111-111111111111", "svc-workflow-ms", crypto.PrincipalClient, crypto.Grants{
		Roles: []string{authz.InternalRole},
	})
	userTok := userToken(t, repo, tm, "bob", crypto.Grants{})

	grantReq := func(authToken, publicID, body string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, intSrv.URL+"/api/v1/internal/users/"+publicID+"/roles/grant", bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if authToken != "" {
			req.Header.Set("Authorization", "Bearer "+authToken)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}

	// Missing token -> 401; user token -> 403.
	if st := grantReq("", bob.PublicID, `{"role_id":"`+roleID+`"}`); st != http.StatusUnauthorized {
		t.Fatalf("missing token: got %d, want 401", st)
	}
	if st := grantReq(userTok, bob.PublicID, `{"role_id":"`+roleID+`"}`); st != http.StatusForbidden {
		t.Fatalf("user token: got %d, want 403", st)
	}
	// Unknown role -> 404.
	if st := grantReq(svcTok, bob.PublicID, `{"role_id":"icarus-auth-ms:does-not-exist"}`); st != http.StatusNotFound {
		t.Fatalf("unknown role: got %d, want 404", st)
	}
	// Valid service grant -> 200 and role appears in bob's system roles.
	if st := grantReq(svcTok, bob.PublicID, `{"role_id":"`+roleID+`"}`); st != http.StatusOK {
		t.Fatalf("valid grant: got %d, want 200", st)
	}
	roles, err := repo.GetUserRolesDetailed(bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range roles {
		if r.ID == roleID {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected role %q in user roles, got %+v", roleID, roles)
	}
}

func TestPhase5_PasskeysRegistrationAndLoginBegin(t *testing.T) {
	ts, repo, tm, _, _ := newWP6Server(t)
	if err := seedTestAdmin(repo); err != nil {
		t.Fatal(err)
	}
	bearer := userToken(t, repo, tm, "admin", crypto.Grants{Roles: []string{authz.PlatformAdminRole}})

	doReq := func(method, path, token string, body interface{}) (*http.Response, map[string]interface{}) {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, &buf)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]interface{}
		_ = json.NewDecoder(res.Body).Decode(&out)
		res.Body.Close()
		return res, out
	}

	// 1. Begin registration returns session_id + WebAuthn challenge options.
	res, beginOut := doReq(http.MethodPost, "/api/v1/me/mfa/passkeys/register/begin", bearer, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("register begin: got %d %v", res.StatusCode, beginOut)
	}
	sessionID, _ := beginOut["session_id"].(string)
	opts, _ := beginOut["options"].(map[string]interface{})
	pk, _ := opts["publicKey"].(map[string]interface{})
	rp, _ := pk["rp"].(map[string]interface{})
	if sessionID == "" || rp["id"] != "localhost" || pk["challenge"] == "" {
		t.Fatalf("unexpected WebAuthn registration options: %+v", beginOut)
	}

	// 2. Finish registration with invalid attestation fails and consumes the single-use session.
	res, _ = doReq(http.MethodPost, "/api/v1/me/mfa/passkeys/register/finish", bearer, map[string]interface{}{
		"session_id": sessionID,
		"name":       "My YubiKey",
		"credential": map[string]string{"id": "bad"},
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid attestation: got %d, want 400", res.StatusCode)
	}
	// Reusing the consumed session fails.
	res, _ = doReq(http.MethodPost, "/api/v1/me/mfa/passkeys/register/finish", bearer, map[string]interface{}{
		"session_id": sessionID,
		"credential": map[string]string{"id": "bad"},
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("reused session: got %d, want 400", res.StatusCode)
	}

	// 3. List passkeys returns empty array initially.
	listReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/me/mfa/passkeys", nil)
	listReq.Header.Set("Authorization", "Bearer "+bearer)
	listRes, err := http.DefaultClient.Do(listReq)
	if err != nil {
		t.Fatal(err)
	}
	defer listRes.Body.Close()
	if listRes.StatusCode != http.StatusOK {
		t.Fatalf("list passkeys: got %d, want 200", listRes.StatusCode)
	}

	// 4. Delete non-existent passkey returns 404.
	res, _ = doReq(http.MethodDelete, "/api/v1/me/mfa/passkeys/nonexistent", bearer, nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("delete missing passkey: got %d, want 404", res.StatusCode)
	}

	// 5. Login begin with no registered passkeys returns 401.
	res, _ = doReq(http.MethodPost, "/api/v1/login/passkey/begin", "", map[string]string{"username": "admin"})
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("login begin with no passkeys: got %d, want 401", res.StatusCode)
	}

	// 6. Seed a credential row directly and verify login begin returns a challenge.
	admin, err := repo.GetUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateWebAuthnCredential(admin.ID, "cred-seed-1", "Test Key", `{"id":"Y3JlZC0x"}`, 0); err != nil {
		t.Fatal(err)
	}
	res, loginBeginOut := doReq(http.MethodPost, "/api/v1/login/passkey/begin", "", map[string]string{"username": "admin"})
	if res.StatusCode != http.StatusOK || loginBeginOut["session_id"] == "" {
		t.Fatalf("login begin with seeded passkey: got %d %v", res.StatusCode, loginBeginOut)
	}
}
