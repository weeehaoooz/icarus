package tests

// Phase 3 SSO OP core foundation: persisted OIDC client metadata, hashed
// server-side IdP sessions, and atomic single-use authorization codes with PKCE.

import (
	"testing"
	"time"

	"icarus-auth-ms/internal/models"
)

func TestPhase3_OIDCClientMetadataAndSessions(t *testing.T) {
	_, repo, _, _, _ := newWP6Server(t)

	// 1. Update and read back OIDC client metadata.
	err := repo.UpdateClientOIDCConfig("svc-wp6-test", models.Client{
		RedirectURIs:           []string{"https://app.example.com/auth/callback"},
		PostLogoutRedirectURIs: []string{"https://app.example.com/"},
		BackchannelLogoutURI:   "https://app.example.com/auth/backchannel-logout",
		AllowedAudiences:       []string{"icarus", "nomos"},
		GrantTypes:             []string{"authorization_code", "refresh_token", "client_credentials"},
		ClientType:             "confidential",
		FirstParty:             true,
	})
	if err != nil {
		t.Fatalf("UpdateClientOIDCConfig: %v", err)
	}
	c, err := repo.GetClientByID("svc-wp6-test")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RedirectURIs) != 1 || c.RedirectURIs[0] != "https://app.example.com/auth/callback" {
		t.Errorf("redirect_uris: got %v", c.RedirectURIs)
	}
	if c.BackchannelLogoutURI != "https://app.example.com/auth/backchannel-logout" {
		t.Errorf("backchannel_logout_uri: got %q", c.BackchannelLogoutURI)
	}
	if len(c.AllowedAudiences) != 2 || c.AllowedAudiences[1] != "nomos" {
		t.Errorf("allowed_audiences: got %v", c.AllowedAudiences)
	}
	if !c.FirstParty || c.ClientType != "confidential" {
		t.Errorf("unexpected client flags: first_party=%v type=%q", c.FirstParty, c.ClientType)
	}

	// 2. Server-side IdP session stored hashed.
	if err := seedTestAdmin(repo); err != nil {
		t.Fatal(err)
	}
	u, err := repo.GetUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rawSess := "idp-session-raw-secret-token"
	if err := repo.CreateIdPSession(rawSess, models.IdPSession{
		UserID:        u.ID,
		TenantID:      "t1",
		ACR:           "pwd",
		AMR:           []string{"pwd"},
		AuthTime:      now,
		IdleExpiresAt: now.Add(8 * time.Hour),
		ExpiresAt:     now.Add(7 * 24 * time.Hour),
	}); err != nil {
		t.Fatalf("CreateIdPSession: %v", err)
	}
	sess, err := repo.GetIdPSession(rawSess)
	if err != nil {
		t.Fatalf("GetIdPSession: %v", err)
	}
	if sess.ID == rawSess {
		t.Error("IdP session ID must be stored hashed, not raw")
	}
	if sess.UserID != u.ID || sess.TenantID != "t1" || sess.ACR != "pwd" {
		t.Errorf("unexpected session: %+v", sess)
	}
	if err := repo.DeleteIdPSession(rawSess); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetIdPSession(rawSess); err == nil {
		t.Error("deleted session should not be returned")
	}

	// 3. Pending /authorize request + single-use authorization code.
	authReq := models.OIDCAuthRequest{
		ID:                  "authreq-1",
		ClientID:            "svc-wp6-test",
		RedirectURI:         "https://app.example.com/auth/callback",
		ResponseType:        "code",
		Scopes:              []string{"openid", "profile"},
		State:               "state-xyz",
		Nonce:               "nonce-abc",
		CodeChallenge:       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod: "S256",
		ACR:                 "pwd",
		AMR:                 []string{"pwd"},
		ExpiresAt:           now.Add(10 * time.Minute),
	}
	if err := repo.CreateOIDCAuthRequest(authReq); err != nil {
		t.Fatalf("CreateOIDCAuthRequest: %v", err)
	}
	rawCode := "authcode-single-use-12345"
	if err := repo.SaveOIDCAuthCode(authReq.ID, u.ID, "t1", "", rawCode, now, now.Add(time.Minute)); err != nil {
		t.Fatalf("SaveOIDCAuthCode: %v", err)
	}
	consumed, err := repo.ConsumeOIDCAuthCode(rawCode)
	if err != nil {
		t.Fatalf("ConsumeOIDCAuthCode: %v", err)
	}
	if consumed.ID != authReq.ID || !consumed.Done || consumed.UserID != u.ID {
		t.Errorf("unexpected consumed auth request: %+v", consumed)
	}
	if _, err := repo.ConsumeOIDCAuthCode(rawCode); err == nil {
		t.Error("reusing an authorization code must fail")
	}
}
