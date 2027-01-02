package tests

// Phase 3 lifecycle tests: admin OIDC metadata CRUD, RP-initiated logout
// (/end_session), OIDC Back-Channel Logout (logout+jwt), and RFC 7009 /revoke.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"icarus-auth-ms/internal/models"
)

func TestPhase3_EndSessionBackchannelLogoutAndRevoke(t *testing.T) {
	ts, repo, tm, _, issuer := newWP6Server(t)
	if err := seedTestAdmin(repo); err != nil {
		t.Fatal(err)
	}

	var (
		mu             sync.Mutex
		receivedLogout string
	)
	rpLogoutSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		receivedLogout = r.PostForm.Get("logout_token")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer rpLogoutSrv.Close()

	const (
		callback   = "https://rp.example.com/auth/callback"
		postLogout = "https://rp.example.com/signed-out"
	)
	if err := repo.UpdateClientOIDCConfig("svc-wp6-test", models.Client{
		RedirectURIs:           []string{callback},
		PostLogoutRedirectURIs: []string{postLogout},
		BackchannelLogoutURI:   rpLogoutSrv.URL + "/backchannel-logout",
		AllowedAudiences:       []string{"icarus"},
		GrantTypes:             []string{"authorization_code", "refresh_token", "client_credentials"},
		ClientType:             "confidential",
		FirstParty:             true,
	}); err != nil {
		t.Fatal(err)
	}

	httpClient := noRedirectClient()
	// 1. Start /authorize and complete login to establish an IdP session cookie.
	authURL := ts.URL + "/authorize?" + url.Values{
		"client_id":             {"svc-wp6-test"},
		"redirect_uri":          {callback},
		"response_type":         {"code"},
		"code_challenge":        {s256("verifier-logout-test-1234567890")},
		"code_challenge_method": {"S256"},
		"scope":                 {"openid offline_access"},
	}.Encode()
	res, err := httpClient.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	loginLoc, _ := url.Parse(res.Header.Get("Location"))
	authReqID := loginLoc.Query().Get("auth_request_id")

	completeBody, _ := json.Marshal(map[string]string{
		"auth_request_id": authReqID,
		"username":        "admin",
		"password":        "admin123",
	})
	res, err = http.Post(ts.URL+"/oauth/authorize/complete", "application/json", bytes.NewReader(completeBody))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	var idpCookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == "icarus_idp_session" {
			idpCookie = c
		}
	}
	if idpCookie == nil {
		t.Fatal("expected IdP session cookie")
	}

	// 2. Also grab a refresh token via /api/v1/login so we can verify /end_session revokes it.
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "admin123"})
	loginRes, err := http.Post(ts.URL+"/api/v1/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatal(err)
	}
	var loginOut struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(loginRes.Body).Decode(&loginOut)
	loginRes.Body.Close()

	// 3. Unregistered post_logout_redirect_uri rejected with 400.
	badLogout, _ := http.NewRequest(http.MethodGet, ts.URL+"/end_session?"+url.Values{
		"client_id":                {"svc-wp6-test"},
		"post_logout_redirect_uri": {"https://evil.example.com/logout"},
	}.Encode(), nil)
	badRes, err := httpClient.Do(badLogout)
	if err != nil {
		t.Fatal(err)
	}
	badRes.Body.Close()
	if badRes.StatusCode != http.StatusBadRequest {
		t.Fatalf("unregistered post_logout_redirect_uri: got %d, want 400", badRes.StatusCode)
	}

	// 4. Valid /end_session clears cookie, revokes refresh tokens, dispatches logout+jwt, and redirects.
	logoutReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/end_session?"+url.Values{
		"client_id":                {"svc-wp6-test"},
		"post_logout_redirect_uri": {postLogout},
		"state":                    {"bye-1"},
	}.Encode(), nil)
	logoutReq.AddCookie(idpCookie)
	logoutRes, err := httpClient.Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	logoutRes.Body.Close()
	if logoutRes.StatusCode != http.StatusFound || !strings.HasPrefix(logoutRes.Header.Get("Location"), postLogout) {
		t.Fatalf("end_session redirect: status=%d location=%q", logoutRes.StatusCode, logoutRes.Header.Get("Location"))
	}

	mu.Lock()
	rawLogoutToken := receivedLogout
	mu.Unlock()
	if rawLogoutToken == "" {
		t.Fatal("expected back-channel logout_token to be delivered")
	}
	parsed, err := jwt.Parse(rawLogoutToken, func(_ *jwt.Token) (interface{}, error) {
		return tm.PublicKey, nil
	})
	if err != nil || !parsed.Valid {
		t.Fatalf("invalid back-channel logout_token: %v", err)
	}
	if parsed.Header["typ"] != "logout+jwt" {
		t.Errorf("logout_token typ: got %v, want logout+jwt", parsed.Header["typ"])
	}
	mc := parsed.Claims.(jwt.MapClaims)
	if mc["iss"] != issuer || mc["aud"] != "svc-wp6-test" || mc["sid"] == "" {
		t.Errorf("unexpected logout_token claims: %+v", mc)
	}

	// Refresh token issued before logout must now be rejected.
	refreshBody, _ := json.Marshal(map[string]string{"refresh_token": loginOut.RefreshToken})
	rfRes, _ := http.Post(ts.URL+"/api/v1/refresh", "application/json", bytes.NewReader(refreshBody))
	rfRes.Body.Close()
	if rfRes.StatusCode != http.StatusUnauthorized {
		t.Errorf("refresh after end_session: got %d, want 401", rfRes.StatusCode)
	}

	// 5. RFC 7009 /revoke revokes a new refresh token family and returns 200 {} even for unknown tokens.
	loginRes2, _ := http.Post(ts.URL+"/api/v1/login", "application/json", bytes.NewReader(loginBody))
	var loginOut2 struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(loginRes2.Body).Decode(&loginOut2)
	loginRes2.Body.Close()

	revRes, err := http.Post(ts.URL+"/revoke", "application/x-www-form-urlencoded", strings.NewReader(url.Values{"token": {loginOut2.RefreshToken}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	revRes.Body.Close()
	if revRes.StatusCode != http.StatusOK {
		t.Fatalf("revoke: got %d, want 200", revRes.StatusCode)
	}
	rfBody2, _ := json.Marshal(map[string]string{"refresh_token": loginOut2.RefreshToken})
	rfRes2, _ := http.Post(ts.URL+"/api/v1/refresh", "application/json", bytes.NewReader(rfBody2))
	rfRes2.Body.Close()
	if rfRes2.StatusCode != http.StatusUnauthorized {
		t.Errorf("refresh after revoke: got %d, want 401", rfRes2.StatusCode)
	}
	unkRes, _ := http.Post(ts.URL+"/revoke", "application/x-www-form-urlencoded", strings.NewReader(url.Values{"token": {"does-not-exist"}}.Encode()))
	unkRes.Body.Close()
	if unkRes.StatusCode != http.StatusOK {
		t.Errorf("revoke unknown token: got %d, want 200", unkRes.StatusCode)
	}
}
