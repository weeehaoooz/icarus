package tests

// Phase 4 integration tests:
//   - WP1: RFC 7662 Token Introspection (/oauth/introspect) + jti denylist on /revoke
//   - WP2: RFC 8693 Token Exchange (act claim, audience targeting, scope narrowing)
//   - WP3: TOTP MFA enrollment, verification, replay protection, acr/amr in ID token,
//          single-use recovery codes, and disablement

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/mfa"
	"icarus-auth-ms/internal/models"
	"icarus-common/authz"
	common "icarus-common/crypto"
)

const (
	p4TokenExchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"
	p4AccessTokenType    = "urn:ietf:params:oauth:token-type:access_token"
)

func postForm(t *testing.T, target string, form url.Values) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestPhase4_IntrospectionAndJTIDenylist(t *testing.T) {
	ts, repo, tm, clientKey, issuer := newWP6Server(t)
	if err := seedTestAdmin(repo); err != nil {
		t.Fatal(err)
	}
	adminToken := userToken(t, repo, tm, "admin", crypto.Grants{Roles: []string{authz.PlatformAdminRole}})

	// 1. Unauthenticated introspection fails with 401.
	res := postForm(t, ts.URL+"/oauth/introspect", url.Values{"token": {adminToken}})
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated introspect: got %d, want 401", res.StatusCode)
	}

	// 2. Authenticated introspection returns active=true with claims.
	a1 := signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{issuer}, "jti-p4-int-1", time.Now().Add(time.Minute))
	res = postForm(t, ts.URL+"/oauth/introspect", url.Values{
		"token":                 {adminToken},
		"client_assertion_type": {wp6AssertionType},
		"client_assertion":      {a1},
	})
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("introspect active: got %d, want 200", res.StatusCode)
	}
	var activeOut map[string]interface{}
	if err := json.NewDecoder(res.Body).Decode(&activeOut); err != nil {
		t.Fatal(err)
	}
	if activeOut["active"] != true || activeOut["preferred_username"] != "admin" || activeOut["principal_type"] != "user" {
		t.Fatalf("unexpected introspection response: %+v", activeOut)
	}

	// 3. Revoking the access token puts its jti on the denylist.
	revRes := postForm(t, ts.URL+"/revoke", url.Values{"token": {adminToken}})
	revRes.Body.Close()
	if revRes.StatusCode != http.StatusOK {
		t.Fatalf("revoke access token: got %d, want 200", revRes.StatusCode)
	}

	// 4. Introspecting the revoked access token now returns active=false.
	a2 := signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{issuer}, "jti-p4-int-2", time.Now().Add(time.Minute))
	res2 := postForm(t, ts.URL+"/oauth/introspect", url.Values{
		"token":                 {adminToken},
		"client_assertion_type": {wp6AssertionType},
		"client_assertion":      {a2},
	})
	defer res2.Body.Close()
	var revokedOut map[string]interface{}
	if err := json.NewDecoder(res2.Body).Decode(&revokedOut); err != nil {
		t.Fatal(err)
	}
	if revokedOut["active"] != false {
		t.Fatalf("expected revoked token active=false, got %+v", revokedOut)
	}
}

func TestPhase4_RFC8693TokenExchange(t *testing.T) {
	ts, repo, tm, clientKey, issuer := newWP6Server(t)
	if err := seedTestAdmin(repo); err != nil {
		t.Fatal(err)
	}
	client, err := repo.GetClientByID("svc-wp6-test")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateClientOIDCConfig("svc-wp6-test", models.Client{
		AllowedAudiences: []string{"icarus", "nomos"},
		GrantTypes:       []string{"client_credentials", p4TokenExchangeGrant},
		ClientType:       "confidential",
		FirstParty:       true,
	}); err != nil {
		t.Fatal(err)
	}

	adminUser, err := repo.GetUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	subjToken := userToken(t, repo, tm, "admin", crypto.Grants{Roles: []string{authz.PlatformAdminRole, "nomos:operator"}})

	// 1. Valid exchange with narrowed scope and target audience "nomos".
	a1 := signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{issuer}, "jti-p4-ex-1", time.Now().Add(time.Minute))
	res := postOAuthToken(t, ts.URL, url.Values{
		"grant_type":            {p4TokenExchangeGrant},
		"subject_token":         {subjToken},
		"subject_token_type":    {p4AccessTokenType},
		"audience":              {"nomos"},
		"scope":                 {"nomos:operator"},
		"client_assertion_type": {wp6AssertionType},
		"client_assertion":      {a1},
	})
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("token exchange: got %d, want 200", res.StatusCode)
	}
	var exOut struct {
		AccessToken     string `json:"access_token"`
		IssuedTokenType string `json:"issued_token_type"`
		TokenType       string `json:"token_type"`
		ExpiresIn       int    `json:"expires_in"`
		Scope           string `json:"scope"`
	}
	if err := json.NewDecoder(res.Body).Decode(&exOut); err != nil {
		t.Fatal(err)
	}
	if exOut.IssuedTokenType != p4AccessTokenType || exOut.ExpiresIn != 120 || exOut.Scope != "nomos:operator" {
		t.Fatalf("unexpected exchange response: %+v", exOut)
	}

	var parsedClaims common.CustomClaims
	tok, err := jwt.ParseWithClaims(exOut.AccessToken, &parsedClaims, func(_ *jwt.Token) (interface{}, error) {
		return tm.PublicKey, nil
	})
	if err != nil || !tok.Valid {
		t.Fatalf("invalid exchanged token: %v", err)
	}
	if tok.Header["typ"] != common.AccessTokenType {
		t.Errorf("exchanged typ: got %v, want %q", tok.Header["typ"], common.AccessTokenType)
	}
	if parsedClaims.Subject != adminUser.PublicID || len(parsedClaims.Audience) != 1 || parsedClaims.Audience[0] != "nomos" {
		t.Errorf("unexpected subject/aud: sub=%q aud=%v", parsedClaims.Subject, parsedClaims.Audience)
	}
	if parsedClaims.Act == nil || parsedClaims.Act.Subject != client.PublicID || parsedClaims.Act.PreferredUsername != "svc-wp6-test" {
		t.Errorf("unexpected act claim: %+v", parsedClaims.Act)
	}
	if len(parsedClaims.Roles) != 1 || parsedClaims.Roles[0] != "nomos:operator" {
		t.Errorf("expected narrowed roles [nomos:operator], got %v", parsedClaims.Roles)
	}

	// 2. Scope widening is rejected.
	a2 := signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{issuer}, "jti-p4-ex-2", time.Now().Add(time.Minute))
	widenRes := postOAuthToken(t, ts.URL, url.Values{
		"grant_type":            {p4TokenExchangeGrant},
		"subject_token":         {subjToken},
		"subject_token_type":    {p4AccessTokenType},
		"audience":              {"nomos"},
		"scope":                 {"nomos:superadmin"},
		"client_assertion_type": {wp6AssertionType},
		"client_assertion":      {a2},
	})
	widenRes.Body.Close()
	if widenRes.StatusCode != http.StatusBadRequest {
		t.Errorf("scope widening: got %d, want 400", widenRes.StatusCode)
	}

	// 3. Disallowed audience is rejected.
	a3 := signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{issuer}, "jti-p4-ex-3", time.Now().Add(time.Minute))
	audRes := postOAuthToken(t, ts.URL, url.Values{
		"grant_type":            {p4TokenExchangeGrant},
		"subject_token":         {subjToken},
		"subject_token_type":    {p4AccessTokenType},
		"audience":              {"evil-service"},
		"client_assertion_type": {wp6AssertionType},
		"client_assertion":      {a3},
	})
	audRes.Body.Close()
	if audRes.StatusCode != http.StatusBadRequest {
		t.Errorf("disallowed audience: got %d, want 400", audRes.StatusCode)
	}

	// 4. Revoked subject token is rejected.
	postForm(t, ts.URL+"/revoke", url.Values{"token": {subjToken}}).Body.Close()
	a4 := signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{issuer}, "jti-p4-ex-4", time.Now().Add(time.Minute))
	revExRes := postOAuthToken(t, ts.URL, url.Values{
		"grant_type":            {p4TokenExchangeGrant},
		"subject_token":         {subjToken},
		"subject_token_type":    {p4AccessTokenType},
		"audience":              {"nomos"},
		"client_assertion_type": {wp6AssertionType},
		"client_assertion":      {a4},
	})
	revExRes.Body.Close()
	if revExRes.StatusCode != http.StatusBadRequest {
		t.Errorf("revoked subject token: got %d, want 400", revExRes.StatusCode)
	}
}

func TestPhase4_TOTPMFAEndToEnd(t *testing.T) {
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

	bearer := userToken(t, repo, tm, "admin", crypto.Grants{Roles: []string{authz.PlatformAdminRole}})
	doJSON := func(method, path, token string, body interface{}) (*http.Response, map[string]interface{}) {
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

	// 1. Enroll TOTP.
	res, enrollOut := doJSON(http.MethodPost, "/api/v1/me/mfa/totp/enroll", bearer, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("enroll: got %d %v", res.StatusCode, enrollOut)
	}
	secret, _ := enrollOut["secret"].(string)
	if secret == "" || !strings.HasPrefix(enrollOut["otpauth_uri"].(string), "otpauth://totp/") {
		t.Fatalf("bad enroll output: %+v", enrollOut)
	}

	// 2. Verify enrollment with a code from the previous time step (so current step stays fresh).
	prevCode, err := mfa.GenerateCode(secret, time.Now().UTC().Add(-30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	res, verifyOut := doJSON(http.MethodPost, "/api/v1/me/mfa/totp/verify", bearer, map[string]string{"code": prevCode})
	if res.StatusCode != http.StatusOK || verifyOut["enabled"] != true {
		t.Fatalf("verify: got %d %v", res.StatusCode, verifyOut)
	}
	recCodesAny, _ := verifyOut["recovery_codes"].([]interface{})
	if len(recCodesAny) != mfa.DefaultRecoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d", mfa.DefaultRecoveryCodeCount, len(recCodesAny))
	}
	recoveryCode := recCodesAny[0].(string)

	// 3. Password-only login now returns 403 mfa_required.
	res, mfaReqOut := doJSON(http.MethodPost, "/api/v1/login", "", map[string]string{
		"username": "admin",
		"password": "admin123",
	})
	if res.StatusCode != http.StatusForbidden || mfaReqOut["error"] != "mfa_required" {
		t.Fatalf("login without MFA: got %d %v", res.StatusCode, mfaReqOut)
	}

	// 4. Login with current TOTP code succeeds.
	curCode, err := mfa.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	res, loginOut := doJSON(http.MethodPost, "/api/v1/login", "", map[string]string{
		"username":  "admin",
		"password":  "admin123",
		"totp_code": curCode,
	})
	if res.StatusCode != http.StatusOK || loginOut["access_token"] == "" {
		t.Fatalf("login with TOTP: got %d %v", res.StatusCode, loginOut)
	}

	// 5. Replaying the exact same TOTP code fails.
	res, _ = doJSON(http.MethodPost, "/api/v1/login", "", map[string]string{
		"username":  "admin",
		"password":  "admin123",
		"totp_code": curCode,
	})
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP code: got %d, want 401", res.StatusCode)
	}

	// 6. OIDC /oauth/authorize/complete with a recovery code succeeds and emits acr=mfa, amr=["pwd","otp"].
	httpClient := noRedirectClient()
	verifier := "totp-pkce-verifier-0123456789abcdefghijk"
	authURL := ts.URL + "/authorize?" + url.Values{
		"client_id":             {"svc-wp6-test"},
		"redirect_uri":          {callback},
		"response_type":         {"code"},
		"code_challenge":        {s256(verifier)},
		"code_challenge_method": {"S256"},
		"scope":                 {"openid"},
	}.Encode()
	aRes, err := httpClient.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	aRes.Body.Close()
	loginLoc, _ := url.Parse(aRes.Header.Get("Location"))
	authReqID := loginLoc.Query().Get("auth_request_id")

	res, compOut := doJSON(http.MethodPost, "/oauth/authorize/complete", "", map[string]string{
		"auth_request_id": authReqID,
		"username":        "admin",
		"password":        "admin123",
		"recovery_code":   recoveryCode,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("authorize complete with recovery code: got %d %v", res.StatusCode, compOut)
	}
	cbURL, _ := url.Parse(compOut["redirect_uri"].(string))
	code := cbURL.Query().Get("code")

	assertion := signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{issuer}, "jti-p4-mfa-1", time.Now().Add(time.Minute))
	tokRes := postOAuthToken(t, ts.URL, url.Values{
		"grant_type":            {"authorization_code"},
		"code":                  {code},
		"redirect_uri":          {callback},
		"code_verifier":         {verifier},
		"client_assertion_type": {wp6AssertionType},
		"client_assertion":      {assertion},
	})
	defer tokRes.Body.Close()
	var tokOut struct {
		IDToken string `json:"id_token"`
	}
	_ = json.NewDecoder(tokRes.Body).Decode(&tokOut)
	idParsed, _, err := jwt.NewParser().ParseUnverified(tokOut.IDToken, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	idClaims := idParsed.Claims.(jwt.MapClaims)
	amrAny, _ := idClaims["amr"].([]interface{})
	if idClaims["acr"] != "mfa" || len(amrAny) != 2 || amrAny[0] != "pwd" || amrAny[1] != "otp" {
		t.Fatalf("expected acr=mfa amr=[pwd otp], got acr=%v amr=%v", idClaims["acr"], idClaims["amr"])
	}

	// 7. Reusing the same recovery code fails.
	res, _ = doJSON(http.MethodPost, "/api/v1/login", "", map[string]string{
		"username":      "admin",
		"password":      "admin123",
		"recovery_code": recoveryCode,
	})
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused recovery code: got %d, want 401", res.StatusCode)
	}

	// 8. Disable TOTP using a second recovery code, then password-only login works again.
	recoveryCode2 := recCodesAny[1].(string)
	res, disOut := doJSON(http.MethodDelete, "/api/v1/me/mfa/totp", bearer, map[string]string{"recovery_code": recoveryCode2})
	if res.StatusCode != http.StatusOK || disOut["enabled"] != false {
		t.Fatalf("disable TOTP: got %d %v", res.StatusCode, disOut)
	}
	res, _ = doJSON(http.MethodPost, "/api/v1/login", "", map[string]string{
		"username": "admin",
		"password": "admin123",
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("login after disabling TOTP: got %d, want 200", res.StatusCode)
	}
}
