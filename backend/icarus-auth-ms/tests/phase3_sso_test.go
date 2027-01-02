package tests

// Phase 3 SSO end-to-end tests: GET /authorize (exact redirect_uri, PKCE S256,
// prompt=none, SSO cookie), POST /oauth/authorize/complete, authorization_code
// exchange in POST /oauth/token (access_token + id_token + refresh_token),
// ID-token/access-token confusion defense, and GET /userinfo.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"icarus-auth-ms/internal/models"
	common "icarus-common/crypto"
)

func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func noRedirectClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func TestPhase3_AuthorizationCodePKCEAndSSO(t *testing.T) {
	ts, repo, tm, clientKey, issuer := newWP6Server(t)
	if err := seedTestAdmin(repo); err != nil {
		t.Fatal(err)
	}
	const callback = "https://rp.example.com/auth/callback"
	if err := repo.UpdateClientOIDCConfig("svc-wp6-test", models.Client{
		RedirectURIs:     []string{callback},
		AllowedAudiences: []string{"icarus"},
		GrantTypes:       []string{"authorization_code", "refresh_token", "client_credentials"},
		ClientType:       "confidential",
		FirstParty:       true,
	}); err != nil {
		t.Fatal(err)
	}

	httpClient := noRedirectClient()
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := s256(verifier)

	// 1. Exact redirect_uri mismatch rejected with 400.
	badRedir := ts.URL + "/authorize?" + url.Values{
		"client_id":             {"svc-wp6-test"},
		"redirect_uri":          {"https://evil.example.com/cb"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"scope":                 {"openid"},
	}.Encode()
	res, err := httpClient.Get(badRedir)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad redirect_uri: got %d, want 400", res.StatusCode)
	}

	// 2. PKCE downgrade (plain) redirects with invalid_request + RFC 9207 iss.
	plainPKCE := ts.URL + "/authorize?" + url.Values{
		"client_id":             {"svc-wp6-test"},
		"redirect_uri":          {callback},
		"response_type":         {"code"},
		"state":                 {"st-plain"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"plain"},
		"scope":                 {"openid"},
	}.Encode()
	res, err = httpClient.Get(plainPKCE)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	loc, _ := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusFound || loc.Query().Get("error") != "invalid_request" || loc.Query().Get("iss") != issuer {
		t.Fatalf("plain PKCE: status=%d location=%q", res.StatusCode, res.Header.Get("Location"))
	}

	// 3. prompt=none without session redirects with login_required.
	promptNone := ts.URL + "/authorize?" + url.Values{
		"client_id":             {"svc-wp6-test"},
		"redirect_uri":          {callback},
		"response_type":         {"code"},
		"state":                 {"st-none"},
		"prompt":                {"none"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"scope":                 {"openid"},
	}.Encode()
	res, err = httpClient.Get(promptNone)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	loc, _ = url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusFound || loc.Query().Get("error") != "login_required" {
		t.Fatalf("prompt=none: status=%d location=%q", res.StatusCode, res.Header.Get("Location"))
	}

	// 4. Unauthenticated /authorize redirects to /login?auth_request_id=...
	authURL := ts.URL + "/authorize?" + url.Values{
		"client_id":             {"svc-wp6-test"},
		"redirect_uri":          {callback},
		"response_type":         {"code"},
		"state":                 {"st-1"},
		"nonce":                 {"nonce-1"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"scope":                 {"openid profile email offline_access"},
	}.Encode()
	res, err = httpClient.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("authorize redirect: got %d, want 302", res.StatusCode)
	}
	loginLoc, _ := url.Parse(res.Header.Get("Location"))
	authReqID := loginLoc.Query().Get("auth_request_id")
	if loginLoc.Path != "/login" || authReqID == "" {
		t.Fatalf("expected /login?auth_request_id=..., got %q", res.Header.Get("Location"))
	}

	// 5. Complete login -> sets HttpOnly SameSite=Lax IdP session cookie and returns callback URL.
	completeBody, _ := json.Marshal(map[string]string{
		"auth_request_id": authReqID,
		"username":        "admin",
		"password":        "admin123",
	})
	res, err = http.Post(ts.URL+"/oauth/authorize/complete", "application/json", bytes.NewReader(completeBody))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("authorize complete: got %d, want 200", res.StatusCode)
	}
	var idpCookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == "icarus_idp_session" {
			idpCookie = c
		}
	}
	if idpCookie == nil || !idpCookie.HttpOnly || idpCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("missing or insecure IdP session cookie: %+v", idpCookie)
	}
	var completeOut struct {
		RedirectURI string `json:"redirect_uri"`
	}
	if err := json.NewDecoder(res.Body).Decode(&completeOut); err != nil {
		t.Fatal(err)
	}
	cbURL, _ := url.Parse(completeOut.RedirectURI)
	code := cbURL.Query().Get("code")
	if code == "" || cbURL.Query().Get("state") != "st-1" || cbURL.Query().Get("iss") != issuer {
		t.Fatalf("bad callback redirect: %q", completeOut.RedirectURI)
	}

	// 6. Exchange code with wrong PKCE verifier fails.
	assertion1 := signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{issuer}, "jti-p3-1", time.Now().Add(time.Minute))
	badVerRes := postOAuthToken(t, ts.URL, url.Values{
		"grant_type":            {"authorization_code"},
		"code":                  {code},
		"redirect_uri":          {callback},
		"code_verifier":         {"wrong-verifier-value"},
		"client_assertion_type": {wp6AssertionType},
		"client_assertion":      {assertion1},
	})
	badVerRes.Body.Close()
	if badVerRes.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong verifier: got %d, want 400", badVerRes.StatusCode)
	}

	// 7. Second /authorize WITH IdP session cookie succeeds silently (SSO!).
	req2, _ := http.NewRequest(http.MethodGet, authURL, nil)
	req2.AddCookie(idpCookie)
	res2, err := httpClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	res2.Body.Close()
	if res2.StatusCode != http.StatusFound {
		t.Fatalf("SSO authorize: got %d, want 302", res2.StatusCode)
	}
	cbURL2, _ := url.Parse(res2.Header.Get("Location"))
	code2 := cbURL2.Query().Get("code")
	if code2 == "" || cbURL2.Query().Get("iss") != issuer {
		t.Fatalf("SSO redirect missing code/iss: %q", res2.Header.Get("Location"))
	}

	// 8. Exchange code2 with valid PKCE verifier + private_key_jwt succeeds.
	assertion2 := signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{issuer}, "jti-p3-2", time.Now().Add(time.Minute))
	tokRes := postOAuthToken(t, ts.URL, url.Values{
		"grant_type":            {"authorization_code"},
		"code":                  {code2},
		"redirect_uri":          {callback},
		"code_verifier":         {verifier},
		"client_assertion_type": {wp6AssertionType},
		"client_assertion":      {assertion2},
	})
	defer tokRes.Body.Close()
	if tokRes.StatusCode != http.StatusOK {
		t.Fatalf("code exchange: got %d, want 200", tokRes.StatusCode)
	}
	var tokOut struct {
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
	}
	if err := json.NewDecoder(tokRes.Body).Decode(&tokOut); err != nil {
		t.Fatal(err)
	}
	if tokOut.AccessToken == "" || tokOut.IDToken == "" || tokOut.RefreshToken == "" || tokOut.TokenType != "Bearer" {
		t.Fatalf("incomplete token response: %+v", tokOut)
	}

	// 9. Access token verifies with typ=at+jwt; ID token MUST be rejected as an access token.
	claims, err := tm.VerifyToken(tokOut.AccessToken)
	if err != nil {
		t.Fatalf("access token failed VerifyToken: %v", err)
	}
	if claims.Type != common.PrincipalUser || claims.PreferredUsername != "admin" {
		t.Errorf("unexpected access token claims: %+v", claims)
	}
	if _, err := tm.VerifyToken(tokOut.IDToken); err == nil {
		t.Error("ID token MUST be rejected by VerifyToken (access token confusion defense)")
	}
	idParsed, _, err := jwt.NewParser().ParseUnverified(tokOut.IDToken, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	idClaims := idParsed.Claims.(jwt.MapClaims)
	if idClaims["nonce"] != "nonce-1" || idClaims["aud"] != "svc-wp6-test" || idClaims["at_hash"] == "" {
		t.Errorf("unexpected id_token claims: %+v", idClaims)
	}

	// 10. GET /userinfo returns user profile for valid access token and rejects ID token.
	uiReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+tokOut.AccessToken)
	uiRes, err := http.DefaultClient.Do(uiReq)
	if err != nil {
		t.Fatal(err)
	}
	defer uiRes.Body.Close()
	if uiRes.StatusCode != http.StatusOK {
		t.Fatalf("userinfo: got %d, want 200", uiRes.StatusCode)
	}
	var ui map[string]interface{}
	if err := json.NewDecoder(uiRes.Body).Decode(&ui); err != nil {
		t.Fatal(err)
	}
	if ui["preferred_username"] != "admin" || !strings.Contains(ui["sub"].(string), "-") {
		t.Errorf("unexpected userinfo: %+v", ui)
	}

	uiBadReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/userinfo", nil)
	uiBadReq.Header.Set("Authorization", "Bearer "+tokOut.IDToken)
	uiBadRes, err := http.DefaultClient.Do(uiBadReq)
	if err != nil {
		t.Fatal(err)
	}
	uiBadRes.Body.Close()
	if uiBadRes.StatusCode != http.StatusUnauthorized {
		t.Errorf("userinfo with id_token: got %d, want 401", uiBadRes.StatusCode)
	}
}
