// Package bff implements the Backend-for-Frontend (BFF) OIDC relying party
// for the Icarus Console (Phase 3 SSO). Browsers hold only an HttpOnly
// SameSite=Lax session cookie; access, refresh, and ID tokens stay server-side.
package bff

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	commoncrypto "icarus-common/crypto"
)

const (
	sessionCookieName      = "icarus_console_session"
	stateCookieName        = "icarus_bff_state"
	pendingAuthTTL         = 10 * time.Minute
	sessionTTL             = 8 * time.Hour
	jwtBearerAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	backchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"
)

// Config configures the Console BFF relying party.
type Config struct {
	ClientID        string
	IssuerURL       string
	PublicIssuerURL string // browser-facing OP base URL; defaults to IssuerURL
	TokenURL        string // back-channel token endpoint; defaults to IssuerURL + "/oauth/token"
	CallbackURL     string
	PostLogoutURL   string
	PrivateKey      *rsa.PrivateKey
	PublicKey       *rsa.PublicKey // OP public key for back-channel logout+jwt (used if Verifier/JWKS not set)
	HTTPClient      *http.Client
	JWKSURL         string // defaults to IssuerURL + "/certs"
}

type pendingAuth struct {
	codeVerifier string
	nonce        string
	expiresAt    time.Time
}

// Session holds tokens strictly server-side; never serialized to browser JS.
type Session struct {
	Subject           string
	PreferredUsername string
	Email             string
	Roles             []string
	TenantID          string
	SID               string
	AccessToken       string
	RefreshToken      string
	IDToken           string
	ExpiresAt         time.Time
}

// BFF handles /auth/{login,callback,session,logout,backchannel-logout}.
type BFF struct {
	cfg        Config
	httpClient *http.Client

	mu       sync.RWMutex
	pending  map[string]pendingAuth
	sessions map[string]Session
}

// New constructs a BFF relying party.
func New(cfg Config) (*BFF, error) {
	cfg.IssuerURL = strings.TrimRight(cfg.IssuerURL, "/")
	if cfg.PublicIssuerURL == "" {
		cfg.PublicIssuerURL = cfg.IssuerURL
	} else {
		cfg.PublicIssuerURL = strings.TrimRight(cfg.PublicIssuerURL, "/")
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = cfg.IssuerURL + "/oauth/token"
	}
	if cfg.JWKSURL == "" {
		cfg.JWKSURL = cfg.IssuerURL + "/certs"
	}
	if cfg.ClientID == "" || cfg.IssuerURL == "" || cfg.CallbackURL == "" {
		return nil, errors.New("bff requires ClientID, IssuerURL, and CallbackURL")
	}
	if cfg.PrivateKey == nil {
		return nil, errors.New("bff requires PrivateKey for private_key_jwt")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	return &BFF{
		cfg:        cfg,
		httpClient: hc,
		pending:    map[string]pendingAuth{},
		sessions:   map[string]Session{},
	}, nil
}

// LoadPrivateKeyPEM reads a PKCS#1 or PKCS#8 RSA private key from disk.
func LoadPrivateKeyPEM(path string) (*rsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("invalid PEM key file")
	}
	if pk, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return pk, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("key is not RSA")
	}
	return rsaKey, nil
}

// RegisterRoutes mounts all BFF endpoints on mux.
func (b *BFF) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/login", b.LoginHandler)
	mux.HandleFunc("GET /auth/callback", b.CallbackHandler)
	mux.HandleFunc("GET /auth/session", b.SessionHandler)
	mux.HandleFunc("POST /auth/logout", b.LogoutHandler)
	mux.HandleFunc("POST /auth/backchannel-logout", b.BackchannelLogoutHandler)
}

func randomB64URL(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func hashKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func s256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (b *BFF) isSecure() bool {
	return strings.HasPrefix(b.cfg.CallbackURL, "https://")
}

// LoginHandler initiates Authorization Code + PKCE S256 login.
func (b *BFF) LoginHandler(w http.ResponseWriter, r *http.Request) {
	state, err := randomB64URL(24)
	if err != nil {
		http.Error(w, "failed to create state", http.StatusInternalServerError)
		return
	}
	nonce, err := randomB64URL(24)
	if err != nil {
		http.Error(w, "failed to create nonce", http.StatusInternalServerError)
		return
	}
	verifier, err := randomB64URL(32)
	if err != nil {
		http.Error(w, "failed to create PKCE verifier", http.StatusInternalServerError)
		return
	}

	b.mu.Lock()
	b.pending[state] = pendingAuth{
		codeVerifier: verifier,
		nonce:        nonce,
		expiresAt:    time.Now().UTC().Add(pendingAuthTTL),
	}
	b.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieName,
		Value:    state,
		Path:     "/auth/callback",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   b.isSecure(),
		MaxAge:   int(pendingAuthTTL.Seconds()),
	})

	q := url.Values{
		"client_id":             {b.cfg.ClientID},
		"redirect_uri":          {b.cfg.CallbackURL},
		"response_type":         {"code"},
		"scope":                 {"openid profile email offline_access"},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {s256Challenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, b.cfg.PublicIssuerURL+"/authorize?"+q.Encode(), http.StatusFound)
}

// CallbackHandler completes Authorization Code + PKCE exchange server-side.
func (b *BFF) CallbackHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if errCode := q.Get("error"); errCode != "" {
		http.Error(w, "login error: "+errCode, http.StatusUnauthorized)
		return
	}
	code := strings.TrimSpace(q.Get("code"))
	state := strings.TrimSpace(q.Get("state"))
	iss := strings.TrimRight(strings.TrimSpace(q.Get("iss")), "/")
	if code == "" || state == "" {
		http.Error(w, "missing code or state", http.StatusBadRequest)
		return
	}
	// RFC 9207 mix-up protection.
	if iss != "" && iss != b.cfg.IssuerURL && iss != b.cfg.PublicIssuerURL {
		http.Error(w, "issuer mismatch", http.StatusBadRequest)
		return
	}

	stateCookie, err := r.Cookie(stateCookieName)
	if err != nil || stateCookie.Value != state {
		http.Error(w, "invalid state cookie", http.StatusBadRequest)
		return
	}

	b.mu.Lock()
	pa, ok := b.pending[state]
	delete(b.pending, state)
	b.mu.Unlock()
	if !ok || time.Now().UTC().After(pa.expiresAt) {
		http.Error(w, "invalid or expired auth state", http.StatusBadRequest)
		return
	}

	// Build RFC 7523 private_key_jwt client assertion.
	assertion, err := b.signClientAssertion()
	if err != nil {
		http.Error(w, "failed to sign client assertion", http.StatusInternalServerError)
		return
	}
	form := url.Values{
		"grant_type":            {"authorization_code"},
		"code":                  {code},
		"redirect_uri":          {b.cfg.CallbackURL},
		"code_verifier":         {pa.codeVerifier},
		"client_assertion_type": {jwtBearerAssertionType},
		"client_assertion":      {assertion},
	}
	tokResp, err := b.httpClient.Post(b.cfg.TokenURL, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		http.Error(w, "token exchange failed", http.StatusBadGateway)
		return
	}
	defer tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(tokResp.Body, 2048))
		http.Error(w, "token exchange rejected: "+strings.TrimSpace(string(body)), http.StatusUnauthorized)
		return
	}

	var tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
	}
	if err := json.NewDecoder(tokResp.Body).Decode(&tokens); err != nil || tokens.AccessToken == "" {
		http.Error(w, "invalid token response", http.StatusBadGateway)
		return
	}

	sess := Session{
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
		IDToken:      tokens.IDToken,
		ExpiresAt:    time.Now().UTC().Add(sessionTTL),
	}
	// Extract display claims (tokens were fetched directly over back-channel TLS).
	var accessClaims commoncrypto.CustomClaims
	if _, _, err := jwt.NewParser().ParseUnverified(tokens.AccessToken, &accessClaims); err == nil {
		sess.Subject = accessClaims.Subject
		sess.PreferredUsername = accessClaims.PreferredUsername
		sess.Email = accessClaims.Email
		sess.Roles = accessClaims.Roles
		sess.TenantID = accessClaims.TenantID
	}
	if tokens.IDToken != "" {
		var idClaims jwt.MapClaims
		if _, _, err := jwt.NewParser().ParseUnverified(tokens.IDToken, &idClaims); err == nil {
			if sid, ok := idClaims["sid"].(string); ok {
				sess.SID = sid
			}
			if sess.Subject == "" {
				sess.Subject, _ = idClaims["sub"].(string)
			}
			if sess.PreferredUsername == "" {
				sess.PreferredUsername, _ = idClaims["preferred_username"].(string)
			}
			if sess.Email == "" {
				sess.Email, _ = idClaims["email"].(string)
			}
		}
	}

	rawSessID, err := randomB64URL(32)
	if err != nil {
		http.Error(w, "failed to create session", http.StatusInternalServerError)
		return
	}
	b.mu.Lock()
	b.sessions[hashKey(rawSessID)] = sess
	b.mu.Unlock()

	// Clear state cookie & set HttpOnly session cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     stateCookieName,
		Value:    "",
		Path:     "/auth/callback",
		HttpOnly: true,
		MaxAge:   -1,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawSessID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   b.isSecure(),
		MaxAge:   int(sessionTTL.Seconds()),
	})
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

func (b *BFF) signClientAssertion() (string, error) {
	jti, err := randomB64URL(16)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	claims := jwt.RegisteredClaims{
		Issuer:    b.cfg.ClientID,
		Subject:   b.cfg.ClientID,
		Audience:  jwt.ClaimStrings{b.cfg.IssuerURL},
		ID:        jti,
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return tok.SignedString(b.cfg.PrivateKey)
}

// SessionHandler returns safe session metadata WITHOUT exposing raw tokens to JS.
func (b *BFF) SessionHandler(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"authenticated": false})
		return
	}
	key := hashKey(c.Value)
	b.mu.RLock()
	sess, ok := b.sessions[key]
	b.mu.RUnlock()
	if !ok || time.Now().UTC().After(sess.ExpiresAt) {
		b.mu.Lock()
		delete(b.sessions, key)
		b.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"authenticated": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"authenticated": true,
		"user": map[string]interface{}{
			"sub":                sess.Subject,
			"preferred_username": sess.PreferredUsername,
			"email":              sess.Email,
			"roles":              sess.Roles,
			"tenant_id":          sess.TenantID,
		},
	})
}

// LogoutHandler clears the BFF session and returns the OP end_session URL.
func (b *BFF) LogoutHandler(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		b.mu.Lock()
		delete(b.sessions, hashKey(c.Value))
		b.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   b.isSecure(),
		MaxAge:   -1,
	})
	q := url.Values{"client_id": {b.cfg.ClientID}}
	if b.cfg.PostLogoutURL != "" {
		q.Set("post_logout_redirect_uri", b.cfg.PostLogoutURL)
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":          "logged_out",
		"end_session_url": b.cfg.PublicIssuerURL + "/end_session?" + q.Encode(),
	})
}

// BackchannelLogoutHandler verifies an OIDC Back-Channel Logout token
// (typ: logout+jwt) and revokes matching server-side BFF sessions.
func (b *BFF) BackchannelLogoutHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	raw := strings.TrimSpace(r.PostForm.Get("logout_token"))
	if raw == "" {
		http.Error(w, "logout_token is required", http.StatusBadRequest)
		return
	}

	tok, err := jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected alg: %v", t.Header["alg"])
		}
		if t.Header["typ"] != "logout+jwt" {
			return nil, errors.New("invalid logout token typ")
		}
		if b.cfg.PublicKey != nil {
			return b.cfg.PublicKey, nil
		}
		return b.fetchOPPublicKey(t.Header["kid"])
	}, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil || !tok.Valid {
		http.Error(w, "invalid logout_token", http.StatusBadRequest)
		return
	}
	mc, ok := tok.Claims.(jwt.MapClaims)
	if !ok {
		http.Error(w, "invalid logout claims", http.StatusBadRequest)
		return
	}
	iss, _ := mc["iss"].(string)
	aud, _ := mc["aud"].(string)
	events, _ := mc["events"].(map[string]interface{})
	if strings.TrimRight(iss, "/") != b.cfg.IssuerURL || aud != b.cfg.ClientID || events == nil {
		http.Error(w, "logout_token claim mismatch", http.StatusBadRequest)
		return
	}
	if _, hasEvt := events[backchannelLogoutEvent]; !hasEvt {
		http.Error(w, "missing backchannel-logout event", http.StatusBadRequest)
		return
	}

	sub, _ := mc["sub"].(string)
	sid, _ := mc["sid"].(string)
	b.mu.Lock()
	for k, sess := range b.sessions {
		if (sid != "" && sess.SID == sid) || (sub != "" && sess.Subject == sub) {
			delete(b.sessions, k)
		}
	}
	b.mu.Unlock()

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, map[string]interface{}{})
}

func (b *BFF) fetchOPPublicKey(kidAny interface{}) (*rsa.PublicKey, error) {
	kid, _ := kidAny.(string)
	resp, err := b.httpClient.Get(b.cfg.JWKSURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var set commoncrypto.JWKS
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, err
	}
	for _, k := range set.Keys {
		if kid == "" || k.Kid == kid {
			return k.RSAPublicKey()
		}
	}
	return nil, errors.New("matching signing key not found in JWKS")
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
