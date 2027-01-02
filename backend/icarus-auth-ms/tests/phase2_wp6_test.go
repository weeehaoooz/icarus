package tests

// Phase 2 WP6: OIDC Discovery (/.well-known/openid-configuration) backed by
// zitadel/oidc v3/pkg/op and standard OAuth 2.0 POST /oauth/token for
// client_credentials with RFC 7523 private_key_jwt, aud checks, jti replay
// protection, and scope filtering.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/handler"
	"icarus-auth-ms/internal/oidcprovider"
	"icarus-auth-ms/internal/repository"
	"icarus-common/authz"
	common "icarus-common/crypto"
)

const wp6AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

func newWP6Server(t *testing.T) (*httptest.Server, *repository.SQLRepository, *crypto.TokenManager, *rsa.PrivateKey, string) {
	t.Helper()
	db, err := repository.InitDB("sqlite", filepath.Join(t.TempDir(), "wp6.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	repo := repository.NewSQLRepository(db, "sqlite")

	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ring := crypto.SingleKeyRing(serverKey)
	const issuer = "http://127.0.0.1:18080"
	common.SetIssuer(issuer)
	tm := crypto.NewTokenManagerWithRing(ring, issuer)

	// Verify zitadel/oidc v3 provider builds cleanly on the same ring & repo.
	if _, err := oidcprovider.BuildProvider(issuer, ring, repo); err != nil {
		t.Fatalf("BuildProvider failed: %v", err)
	}

	// Register a test client with one internal role.
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&clientKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	if err := repo.CreateClient("svc-wp6-test", pubPEM); err != nil {
		t.Fatal(err)
	}
	if err := repo.EnsureGlobalRole(authz.InternalRole, "icarus-auth-ms", "icarus:internal", "Service-to-service access to internal routes"); err != nil {
		t.Fatal(err)
	}
	if err := repo.AssignClientRoles("svc-wp6-test", []string{authz.InternalRole}); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	srv := handler.NewHandlerServer(repo, tm)
	srv.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	return ts, repo, tm, clientKey, issuer
}

func signAssertion(t *testing.T, key *rsa.PrivateKey, iss, sub string, aud jwt.ClaimStrings, jti string, exp time.Time) string {
	t.Helper()
	claims := jwt.RegisteredClaims{
		Issuer:    iss,
		Subject:   sub,
		Audience:  aud,
		ID:        jti,
		IssuedAt:  jwt.NewNumericDate(time.Now()),
		ExpiresAt: jwt.NewNumericDate(exp),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func postOAuthToken(t *testing.T, baseURL string, form url.Values) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, baseURL+"/oauth/token", strings.NewReader(form.Encode()))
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

func TestPhase2WP6_Discovery(t *testing.T) {
	ts, _, _, _, issuer := newWP6Server(t)

	res, err := http.Get(ts.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("discovery status: got %d, want 200", res.StatusCode)
	}
	if got := res.Header.Get("Cache-Control"); got != handler.JWKSCacheControl {
		t.Errorf("discovery Cache-Control: got %q, want %q", got, handler.JWKSCacheControl)
	}

	var doc oidc.DiscoveryConfiguration
	if err := json.NewDecoder(res.Body).Decode(&doc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	if doc.Issuer != issuer {
		t.Errorf("issuer: got %q, want %q", doc.Issuer, issuer)
	}
	if doc.TokenEndpoint != issuer+"/oauth/token" {
		t.Errorf("token_endpoint: got %q, want %q", doc.TokenEndpoint, issuer+"/oauth/token")
	}
	if doc.JwksURI != issuer+"/certs" {
		t.Errorf("jwks_uri: got %q, want %q", doc.JwksURI, issuer+"/certs")
	}
	if doc.AuthorizationEndpoint != issuer+"/authorize" {
		t.Errorf("authorization_endpoint: got %q, want %q", doc.AuthorizationEndpoint, issuer+"/authorize")
	}
	if doc.UserinfoEndpoint != issuer+"/userinfo" {
		t.Errorf("userinfo_endpoint: got %q, want %q", doc.UserinfoEndpoint, issuer+"/userinfo")
	}
	if !doc.AuthorizationResponseIssParameterSupported {
		t.Error("expected authorization_response_iss_parameter_supported=true")
	}
	if len(doc.CodeChallengeMethodsSupported) != 1 || doc.CodeChallengeMethodsSupported[0] != oidc.CodeChallengeMethodS256 {
		t.Errorf("code_challenge_methods_supported: got %v", doc.CodeChallengeMethodsSupported)
	}
	if len(doc.GrantTypesSupported) < 2 {
		t.Errorf("grant_types_supported: got %v", doc.GrantTypesSupported)
	}
	if len(doc.TokenEndpointAuthMethodsSupported) < 1 || doc.TokenEndpointAuthMethodsSupported[0] != oidc.AuthMethodPrivateKeyJWT {
		t.Errorf("token_endpoint_auth_methods_supported: got %v", doc.TokenEndpointAuthMethodsSupported)
	}
}

func TestPhase2WP6_ClientCredentialsPrivateKeyJWTAndReplay(t *testing.T) {
	ts, _, tm, clientKey, issuer := newWP6Server(t)

	// 1. Valid assertion with aud = <issuer>/oauth/token succeeds.
	assertion := signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{issuer + "/oauth/token"}, "jti-wp6-1", time.Now().Add(time.Minute))
	res := postOAuthToken(t, ts.URL, url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {wp6AssertionType},
		"client_assertion":      {assertion},
		"scope":                 {authz.InternalRole},
	})
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("token status: got %d, want 200", res.StatusCode)
	}
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control: got %q, want no-store", got)
	}

	var body struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
		Scope       string `json:"scope"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if body.TokenType != "Bearer" || body.ExpiresIn != 300 || body.Scope != authz.InternalRole {
		t.Errorf("unexpected token response: %+v", body)
	}

	claims, err := tm.VerifyToken(body.AccessToken)
	if err != nil {
		t.Fatalf("VerifyToken failed: %v", err)
	}
	if claims.Type != crypto.PrincipalClient || claims.PreferredUsername != "svc-wp6-test" {
		t.Errorf("unexpected claims: %+v", claims)
	}

	// Verify the shared JWKS verifier also accepts the issued token.
	verifier := common.NewTokenVerifier(ts.URL + "/certs")
	if _, err := verifier.VerifyToken(body.AccessToken); err != nil {
		t.Fatalf("shared JWKS verifier failed: %v", err)
	}

	// 2. Replaying the exact same jti must be rejected (401).
	replayRes := postOAuthToken(t, ts.URL, url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {wp6AssertionType},
		"client_assertion":      {assertion},
	})
	replayRes.Body.Close()
	if replayRes.StatusCode != http.StatusUnauthorized {
		t.Errorf("replayed jti: got %d, want 401", replayRes.StatusCode)
	}

	// 3. Assertion with aud = issuer and a fresh jti succeeds.
	assertion2 := signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{issuer}, "jti-wp6-2", time.Now().Add(time.Minute))
	res2 := postOAuthToken(t, ts.URL, url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {wp6AssertionType},
		"client_assertion":      {assertion2},
	})
	res2.Body.Close()
	if res2.StatusCode != http.StatusOK {
		t.Errorf("valid assertion with aud=issuer: got %d, want 200", res2.StatusCode)
	}
}

func TestPhase2WP6_RejectsInvalidAssertionsAndScopes(t *testing.T) {
	ts, _, _, clientKey, issuer := newWP6Server(t)

	cases := []struct {
		name       string
		form       url.Values
		wantStatus int
	}{
		{
			name: "unsupported grant_type",
			form: url.Values{
				"grant_type": {"password"},
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "missing client_assertion_type",
			form: url.Values{
				"grant_type":       {"client_credentials"},
				"client_assertion": {"abc"},
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "wrong audience",
			form: url.Values{
				"grant_type":            {"client_credentials"},
				"client_assertion_type": {wp6AssertionType},
				"client_assertion":      {signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{"https://other.example"}, "jti-bad-aud", time.Now().Add(time.Minute))},
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "missing jti",
			form: url.Values{
				"grant_type":            {"client_credentials"},
				"client_assertion_type": {wp6AssertionType},
				"client_assertion":      {signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{issuer}, "", time.Now().Add(time.Minute))},
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "mismatched iss and sub",
			form: url.Values{
				"grant_type":            {"client_credentials"},
				"client_assertion_type": {wp6AssertionType},
				"client_assertion":      {signAssertion(t, clientKey, "svc-wp6-test", "someone-else", jwt.ClaimStrings{issuer}, "jti-mismatch", time.Now().Add(time.Minute))},
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "ungranted scope",
			form: url.Values{
				"grant_type":            {"client_credentials"},
				"client_assertion_type": {wp6AssertionType},
				"client_assertion":      {signAssertion(t, clientKey, "svc-wp6-test", "svc-wp6-test", jwt.ClaimStrings{issuer}, "jti-bad-scope", time.Now().Add(time.Minute))},
				"scope":                 {authz.PlatformAdminRole},
			},
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := postOAuthToken(t, ts.URL, tc.form)
			res.Body.Close()
			if res.StatusCode != tc.wantStatus {
				t.Errorf("%s: got %d, want %d", tc.name, res.StatusCode, tc.wantStatus)
			}
		})
	}
}
