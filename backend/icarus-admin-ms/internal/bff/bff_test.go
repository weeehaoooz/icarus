package bff

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	commoncrypto "icarus-common/crypto"
)

func noRedirect() *http.Client {
	return &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func TestBFF_LoginCallbackSessionBackchannelLogout(t *testing.T) {
	opKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	bffKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var gotAssertion string
	var gotVerifier string
	var opURL string

	opSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/oauth/token":
			_ = r.ParseForm()
			gotAssertion = r.PostForm.Get("client_assertion")
			gotVerifier = r.PostForm.Get("code_verifier")

			now := time.Now().UTC()
			accessTok := jwt.NewWithClaims(jwt.SigningMethodRS256, commoncrypto.CustomClaims{
				Type:              commoncrypto.PrincipalUser,
				PreferredUsername: "alice",
				Email:             "alice@example.com",
				Roles:             []string{"icarus-auth-ms:admin"},
				TenantID:          "t1",
				RegisteredClaims: jwt.RegisteredClaims{
					Subject:   "user-uuid-alice",
					Issuer:    opURL,
					Audience:  jwt.ClaimStrings{"icarus"},
					ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
				},
			})
			accessTok.Header["typ"] = commoncrypto.AccessTokenType
			accessStr, _ := accessTok.SignedString(opKey)

			idTok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
				"iss": opURL,
				"sub": "user-uuid-alice",
				"aud": "icarus-console",
				"sid": "sess-123",
				"iat": now.Unix(),
				"exp": now.Add(5 * time.Minute).Unix(),
			})
			idTok.Header["typ"] = "JWT"
			idStr, _ := idTok.SignedString(opKey)

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"access_token":  accessStr,
				"refresh_token": "refresh-secret-value",
				"id_token":      idStr,
				"token_type":    "Bearer",
				"expires_in":    300,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer opSrv.Close()
	opURL = opSrv.URL

	rp, err := New(Config{
		ClientID:      "icarus-console",
		IssuerURL:     opURL,
		CallbackURL:   "https://console.example.com/auth/callback",
		PostLogoutURL: "https://console.example.com/",
		PrivateKey:    bffKey,
		PublicKey:     &opKey.PublicKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	rp.RegisterRoutes(mux)
	bffSrv := httptest.NewServer(mux)
	defer bffSrv.Close()

	hc := noRedirect()

	// 1. /auth/login redirects to /authorize with PKCE S256 and sets HttpOnly state cookie.
	res, err := hc.Get(bffSrv.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("login status: got %d, want 302", res.StatusCode)
	}
	loc, _ := url.Parse(res.Header.Get("Location"))
	state := loc.Query().Get("state")
	if loc.Path != "/authorize" || loc.Query().Get("code_challenge_method") != "S256" || state == "" {
		t.Fatalf("unexpected authorize redirect: %q", res.Header.Get("Location"))
	}
	var stateCookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == stateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil || !stateCookie.HttpOnly {
		t.Fatalf("expected HttpOnly state cookie, got %+v", stateCookie)
	}

	// 2. /auth/callback with wrong iss is rejected.
	badIssReq, _ := http.NewRequest(http.MethodGet, bffSrv.URL+"/auth/callback?"+url.Values{
		"code":  {"code-1"},
		"state": {state},
		"iss":   {"https://evil.example.com"},
	}.Encode(), nil)
	badIssReq.AddCookie(stateCookie)
	badIssRes, _ := hc.Do(badIssReq)
	badIssRes.Body.Close()
	if badIssRes.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad iss callback: got %d, want 400", badIssRes.StatusCode)
	}

	// 3. Valid callback exchanges code using private_key_jwt + PKCE verifier and sets HttpOnly session cookie.
	cbReq, _ := http.NewRequest(http.MethodGet, bffSrv.URL+"/auth/callback?"+url.Values{
		"code":  {"code-1"},
		"state": {state},
		"iss":   {opURL},
	}.Encode(), nil)
	cbReq.AddCookie(stateCookie)
	cbRes, err := hc.Do(cbReq)
	if err != nil {
		t.Fatal(err)
	}
	cbRes.Body.Close()
	if cbRes.StatusCode != http.StatusFound || cbRes.Header.Get("Location") != "/dashboard" {
		t.Fatalf("callback redirect: status=%d location=%q", cbRes.StatusCode, cbRes.Header.Get("Location"))
	}
	if gotAssertion == "" || gotVerifier == "" {
		t.Fatalf("expected private_key_jwt assertion and PKCE verifier in token exchange")
	}
	var sessCookie *http.Cookie
	for _, c := range cbRes.Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly {
		t.Fatalf("expected HttpOnly session cookie, got %+v", sessCookie)
	}

	// 4. /auth/session returns safe user info and NEVER leaks tokens.
	sessReq, _ := http.NewRequest(http.MethodGet, bffSrv.URL+"/auth/session", nil)
	sessReq.AddCookie(sessCookie)
	sessRes, err := hc.Do(sessReq)
	if err != nil {
		t.Fatal(err)
	}
	defer sessRes.Body.Close()
	if sessRes.StatusCode != http.StatusOK {
		t.Fatalf("session status: got %d, want 200", sessRes.StatusCode)
	}
	var sessBody map[string]interface{}
	_ = json.NewDecoder(sessRes.Body).Decode(&sessBody)
	rawJSON, _ := json.Marshal(sessBody)
	if strings.Contains(string(rawJSON), "refresh-secret-value") || strings.Contains(string(rawJSON), "access_token") || strings.Contains(string(rawJSON), "id_token") {
		t.Fatalf("BFF leaked raw tokens to browser: %s", string(rawJSON))
	}

	// 5. Back-channel logout+jwt kills the server-side session.
	logoutTok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":    opURL,
		"aud":    "icarus-console",
		"sub":    "user-uuid-alice",
		"sid":    "sess-123",
		"iat":    time.Now().UTC().Unix(),
		"jti":    "logout-jti-1",
		"events": map[string]interface{}{backchannelLogoutEvent: map[string]interface{}{}},
	})
	logoutTok.Header["typ"] = "logout+jwt"
	logoutStr, _ := logoutTok.SignedString(opKey)

	bcRes, err := http.Post(bffSrv.URL+"/auth/backchannel-logout", "application/x-www-form-urlencoded", strings.NewReader(url.Values{"logout_token": {logoutStr}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	bcRes.Body.Close()
	if bcRes.StatusCode != http.StatusOK {
		t.Fatalf("backchannel logout: got %d, want 200", bcRes.StatusCode)
	}

	sessReq2, _ := http.NewRequest(http.MethodGet, bffSrv.URL+"/auth/session", nil)
	sessReq2.AddCookie(sessCookie)
	sessRes2, _ := hc.Do(sessReq2)
	sessRes2.Body.Close()
	if sessRes2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session after back-channel logout: got %d, want 401", sessRes2.StatusCode)
	}

	// 6. POST /auth/logout clears cookie and returns end_session_url.
	loReq, _ := http.NewRequest(http.MethodPost, bffSrv.URL+"/auth/logout", nil)
	loRes, err := hc.Do(loReq)
	if err != nil {
		t.Fatal(err)
	}
	defer loRes.Body.Close()
	var loOut map[string]string
	_ = json.NewDecoder(loRes.Body).Decode(&loOut)
	if !strings.HasPrefix(loOut["end_session_url"], opURL+"/end_session?") {
		t.Fatalf("unexpected end_session_url: %+v", loOut)
	}
}
