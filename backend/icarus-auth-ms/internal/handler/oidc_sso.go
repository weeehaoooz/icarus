package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/models"
	"icarus-auth-ms/internal/oidcprovider"
	commoncrypto "icarus-common/crypto"
	"icarus-common/securitylog"
)

const (
	idpSessionCookieName = "icarus_idp_session"
	idpSessionIdleTTL    = 8 * time.Hour
	idpSessionAbsTTL     = 7 * 24 * time.Hour
	authRequestTTL       = 10 * time.Minute
	authCodeTTL          = 60 * time.Second
)

func randomOpaque(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func computeS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func computeAtHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

func (s *HandlerServer) setIdPSessionCookie(w http.ResponseWriter, rawSessionID string) {
	http.SetCookie(w, &http.Cookie{
		Name:     idpSessionCookieName,
		Value:    rawSessionID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   strings.HasPrefix(s.TokenMgr.Issuer, "https://"),
		MaxAge:   int(idpSessionAbsTTL.Seconds()),
	})
}

func (s *HandlerServer) activeIdPSession(r *http.Request) (*models.IdPSession, *models.User) {
	c, err := r.Cookie(idpSessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return nil, nil
	}
	sess, err := s.Repo.GetIdPSession(c.Value)
	if err != nil {
		return nil, nil
	}
	now := time.Now().UTC()
	if now.After(sess.ExpiresAt) || now.After(sess.IdleExpiresAt) {
		_ = s.Repo.DeleteIdPSession(c.Value)
		return nil, nil
	}
	u, err := s.Repo.GetUserByID(sess.UserID)
	if err != nil || !u.IsActive {
		_ = s.Repo.DeleteIdPSession(c.Value)
		return nil, nil
	}
	return sess, u
}

func redirectWithParams(w http.ResponseWriter, r *http.Request, baseURI string, params url.Values) {
	u, err := url.Parse(baseURI)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	q := u.Query()
	for k, vs := range params {
		for _, v := range vs {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// AuthorizeHandler implements GET /authorize (OIDC Authorization Code + PKCE S256).
// Enforces exact redirect_uri matching, S256 PKCE without downgrade, and RFC 9207 iss.
func (s *HandlerServer) AuthorizeHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	responseType := strings.TrimSpace(q.Get("response_type"))
	state := q.Get("state")
	nonce := q.Get("nonce")
	prompt := strings.TrimSpace(q.Get("prompt"))
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))
	tenantID := strings.TrimSpace(q.Get("tenant_id"))
	moduleCode := strings.TrimSpace(q.Get("module_code"))
	rawScope := strings.TrimSpace(q.Get("scope"))

	if clientID == "" || redirectURI == "" {
		s.respondWithError(w, http.StatusBadRequest, "client_id and redirect_uri are required")
		return
	}
	client, err := s.Repo.GetClientByID(clientID)
	if err != nil {
		s.respondWithError(w, http.StatusBadRequest, "unknown client_id")
		return
	}
	// Exact redirect_uri match only (RFC 9700 §4.1.3).
	if !slices.Contains(client.RedirectURIs, redirectURI) {
		s.respondWithError(w, http.StatusBadRequest, "redirect_uri is not registered for this client")
		return
	}
	issuer := strings.TrimRight(s.TokenMgr.Issuer, "/")
	oauthErr := func(code, desc string) {
		params := url.Values{"error": {code}, "error_description": {desc}, "iss": {issuer}}
		if state != "" {
			params.Set("state", state)
		}
		redirectWithParams(w, r, redirectURI, params)
	}

	if !slices.Contains(client.GrantTypes, "authorization_code") {
		oauthErr("unauthorized_client", "client is not allowed to use authorization_code grant")
		return
	}
	if responseType != "code" {
		oauthErr("unsupported_response_type", "only response_type=code is supported")
		return
	}
	// PKCE S256 required for every client (RFC 9700 §4.8).
	if codeChallenge == "" || codeChallengeMethod != "S256" {
		oauthErr("invalid_request", "PKCE code_challenge with code_challenge_method=S256 is required")
		return
	}
	var scopes []string
	if rawScope == "" {
		scopes = []string{"openid"}
	} else {
		scopes = strings.Fields(rawScope)
	}
	if !slices.Contains(scopes, "openid") {
		oauthErr("invalid_scope", "scope must include openid")
		return
	}

	now := time.Now().UTC()
	authReqID, err := randomOpaque(24)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to create auth request", err)
		return
	}
	authReq := models.OIDCAuthRequest{
		ID:                  authReqID,
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		ResponseType:        "code",
		Scopes:              scopes,
		State:               state,
		Nonce:               nonce,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: "S256",
		TenantID:            tenantID,
		ModuleCode:          moduleCode,
		ACR:                 "pwd",
		AMR:                 []string{"pwd"},
		ExpiresAt:           now.Add(authRequestTTL),
	}
	if err := s.Repo.CreateOIDCAuthRequest(authReq); err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to persist auth request", err)
		return
	}

	// Check existing IdP session cookie for SSO.
	if sess, user := s.activeIdPSession(r); sess != nil && user != nil && prompt != "login" {
		reqTenant := tenantID
		reqModule := moduleCode
		if reqTenant == "" {
			reqTenant = sess.TenantID
			reqModule = sess.ModuleCode
		}
		if _, status, msg := s.grantsFor(r, user, loginScope{TenantID: reqTenant, ModuleCode: reqModule}); status != 0 {
			if prompt == "none" {
				oauthErr("access_denied", msg)
				return
			}
			// Let the login page re-pick tenant/account.
			http.Redirect(w, r, "/login?auth_request_id="+url.QueryEscape(authReqID), http.StatusFound)
			return
		}
		rawCode, err := randomOpaque(32)
		if err != nil {
			s.serverError(w, r, http.StatusInternalServerError, "failed to generate code", err)
			return
		}
		if err := s.Repo.SaveOIDCAuthCodeWithAMR(authReqID, user.ID, reqTenant, reqModule, rawCode, sess.ACR, sess.AMR, sess.AuthTime, now.Add(authCodeTTL)); err != nil {
			s.serverError(w, r, http.StatusInternalServerError, "failed to save code", err)
			return
		}
		params := url.Values{"code": {rawCode}, "iss": {issuer}}
		if state != "" {
			params.Set("state", state)
		}
		redirectWithParams(w, r, redirectURI, params)
		return
	}

	if prompt == "none" {
		oauthErr("login_required", "user is not authenticated")
		return
	}
	http.Redirect(w, r, "/login?auth_request_id="+url.QueryEscape(authReqID), http.StatusFound)
}

// AuthorizeCompleteHandler handles POST /oauth/authorize/complete from the hosted
// login page. Authenticates the user, rotates the IdP session cookie (fixing
// session fixation), records a single-use 60s auth code, and returns redirect_uri.
func (s *HandlerServer) AuthorizeCompleteHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AuthRequestID string `json:"auth_request_id"`
		Username      string `json:"username"`
		Password      string `json:"password"`
		TenantID      string `json:"tenant_id"`
		ModuleCode    string `json:"module_code"`
		TOTPCode      string `json:"totp_code"`
		RecoveryCode  string `json:"recovery_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		s.respondWithError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.TrimSpace(req.AuthRequestID) == "" || strings.TrimSpace(req.Username) == "" || req.Password == "" {
		s.respondWithError(w, http.StatusBadRequest, "auth_request_id, username, and password are required")
		return
	}

	authReq, err := s.Repo.GetOIDCAuthRequest(req.AuthRequestID)
	if err != nil || authReq.Done || time.Now().UTC().After(authReq.ExpiresAt) {
		s.respondWithError(w, http.StatusBadRequest, "invalid or expired auth_request_id")
		return
	}

	user, err := s.Repo.GetUserByUsername(strings.TrimSpace(req.Username))
	if err != nil || !user.IsActive {
		s.respondWithError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		s.respondWithError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	// Enforce TOTP MFA if enabled and record acr/amr (Phase 4 WP3).
	acr := "pwd"
	amr := []string{"pwd"}
	mfaUsed, mfaAMR, mfaStatus, mfaMsg := s.verifySecondFactor(r, user.ID, user.Username, req.TOTPCode, req.RecoveryCode)
	if mfaStatus != 0 {
		if mfaMsg == "mfa_required" {
			s.respondWithJSON(w, http.StatusForbidden, map[string]interface{}{
				"error":       "mfa_required",
				"mfa_methods": []string{"totp"},
			})
			return
		}
		s.respondWithError(w, mfaStatus, mfaMsg)
		return
	}
	if mfaUsed {
		acr = "mfa"
		amr = mfaAMR
	}

	tenantID := authReq.TenantID
	moduleCode := authReq.ModuleCode
	if strings.TrimSpace(req.TenantID) != "" {
		tenantID = strings.TrimSpace(req.TenantID)
		moduleCode = strings.TrimSpace(req.ModuleCode)
	}
	if _, status, msg := s.grantsFor(r, user, loginScope{TenantID: tenantID, ModuleCode: moduleCode}); status != 0 {
		s.respondWithError(w, status, msg)
		return
	}

	// Rotate any prior IdP session cookie to prevent session fixation.
	if oldCookie, err := r.Cookie(idpSessionCookieName); err == nil && oldCookie.Value != "" {
		_ = s.Repo.DeleteIdPSession(oldCookie.Value)
	}
	now := time.Now().UTC()
	rawSessID, err := randomOpaque(32)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to create session", err)
		return
	}
	if err := s.Repo.CreateIdPSession(rawSessID, models.IdPSession{
		UserID:        user.ID,
		TenantID:      tenantID,
		ModuleCode:    moduleCode,
		ACR:           acr,
		AMR:           amr,
		AuthTime:      now,
		IdleExpiresAt: now.Add(idpSessionIdleTTL),
		ExpiresAt:     now.Add(idpSessionAbsTTL),
	}); err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to store session", err)
		return
	}

	rawCode, err := randomOpaque(32)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to generate code", err)
		return
	}
	if err := s.Repo.SaveOIDCAuthCodeWithAMR(authReq.ID, user.ID, tenantID, moduleCode, rawCode, acr, amr, now, now.Add(authCodeTTL)); err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to save code", err)
		return
	}

	s.setIdPSessionCookie(w, rawSessID)

	issuer := strings.TrimRight(s.TokenMgr.Issuer, "/")
	u, _ := url.Parse(authReq.RedirectURI)
	params := u.Query()
	params.Set("code", rawCode)
	params.Set("iss", issuer)
	if authReq.State != "" {
		params.Set("state", authReq.State)
	}
	u.RawQuery = params.Encode()

	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType:      securitylog.DomainAuth,
		Action:         "OIDC_AUTHORIZE_COMPLETE",
		Severity:       securitylog.SeverityInfo,
		Actor:          user.Username,
		ActorIP:        securitylog.GetClientIP(r),
		UserAgent:      r.UserAgent(),
		TargetResource: fmt.Sprintf("client:%s", authReq.ClientID),
		Status:         securitylog.StatusSuccess,
	})

	s.respondWithJSON(w, http.StatusOK, map[string]string{
		"redirect_uri": u.String(),
	})
}

// exchangeAuthorizationCode handles grant_type=authorization_code in POST /oauth/token.
func (s *HandlerServer) exchangeAuthorizationCode(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PostForm.Get("code"))
	redirectURI := strings.TrimSpace(r.PostForm.Get("redirect_uri"))
	codeVerifier := strings.TrimSpace(r.PostForm.Get("code_verifier"))
	formClientID := strings.TrimSpace(r.PostForm.Get("client_id"))

	if code == "" || redirectURI == "" || codeVerifier == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code, redirect_uri, and code_verifier are required")
		return
	}

	// Authenticate client: confidential clients MUST present a valid private_key_jwt.
	var clientID string
	assertionType := strings.TrimSpace(r.PostForm.Get("client_assertion_type"))
	assertion := strings.TrimSpace(r.PostForm.Get("client_assertion"))
	if assertion != "" || assertionType != "" {
		if assertionType != jwtBearerAssertionType {
			writeOAuthError(w, http.StatusBadRequest, "invalid_client", "client_assertion_type must be "+jwtBearerAssertionType)
			return
		}
		var err error
		clientID, err = s.verifyStandardClientAssertion(r, assertion, formClientID)
		if err != nil {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client assertion")
			return
		}
	} else {
		if formClientID == "" {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client authentication is required")
			return
		}
		c, err := s.Repo.GetClientByID(formClientID)
		if err != nil || c.ClientType != "public" {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "confidential clients must authenticate with private_key_jwt")
			return
		}
		clientID = c.ClientID
	}

	// Atomically consume the single-use authorization code.
	authReq, err := s.Repo.ConsumeOIDCAuthCode(code)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid, expired, or already used")
		return
	}
	if authReq.ClientID != clientID || authReq.RedirectURI != redirectURI {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id or redirect_uri does not match authorization request")
		return
	}
	// Verify PKCE S256 challenge in constant time.
	computed := computeS256Challenge(codeVerifier)
	if subtle.ConstantTimeCompare([]byte(computed), []byte(authReq.CodeChallenge)) != 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE code_verifier mismatch")
		return
	}

	user, err := s.Repo.GetUserByID(authReq.UserID)
	if err != nil || !user.IsActive {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "user is inactive or missing")
		return
	}

	grants, status, msg := s.grantsFor(r, user, loginScope{TenantID: authReq.TenantID, ModuleCode: authReq.ModuleCode})
	if status != 0 {
		writeOAuthError(w, http.StatusForbidden, "access_denied", msg)
		return
	}

	accessToken, err := s.TokenMgr.Issue(s.userPrincipal(user), grants)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to issue access token", err)
		return
	}

	idToken, err := s.issueIDToken(user, clientID, authReq, accessToken)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to issue id_token", err)
		return
	}

	resp := map[string]interface{}{
		"access_token": accessToken,
		"id_token":     idToken,
		"token_type":   "Bearer",
		"expires_in":   int(crypto.AccessTokenTTL.Seconds()),
		"scope":        strings.Join(authReq.Scopes, " "),
	}
	if slices.Contains(authReq.Scopes, "offline_access") {
		rawRefresh, err := randomOpaque(32)
		if err != nil {
			s.serverError(w, r, http.StatusInternalServerError, "failed to generate refresh token", err)
			return
		}
		if err := s.Repo.StoreScopedRefreshToken(rawRefresh, user.ID, time.Now().Add(24*time.Hour), authReq.TenantID, authReq.ModuleCode); err != nil {
			s.serverError(w, r, http.StatusInternalServerError, "failed to store refresh token", err)
			return
		}
		resp["refresh_token"] = rawRefresh
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	s.respondWithJSON(w, http.StatusOK, resp)
}

func (s *HandlerServer) issueIDToken(user *models.User, clientID string, authReq *models.OIDCAuthRequest, accessToken string) (string, error) {
	now := time.Now().UTC()
	authTime := now
	if authReq.AuthTime != nil {
		authTime = authReq.AuthTime.UTC()
	}
	claims := jwt.MapClaims{
		"iss":                strings.TrimRight(s.TokenMgr.Issuer, "/"),
		"sub":                user.PublicID,
		"aud":                clientID,
		"iat":                now.Unix(),
		"exp":                now.Add(crypto.AccessTokenTTL).Unix(),
		"auth_time":          authTime.Unix(),
		"acr":                authReq.ACR,
		"amr":                authReq.AMR,
		"at_hash":            computeAtHash(accessToken),
		"preferred_username": user.Username,
		"email":              user.Email,
		"given_name":         user.FirstName,
		"family_name":        user.LastName,
	}
	if authReq.Nonce != "" {
		claims["nonce"] = authReq.Nonce
	}
	if authReq.TenantID != "" {
		claims["tenant_id"] = authReq.TenantID
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	// Explicit JWT header (distinct from typ: at+jwt on access tokens).
	tok.Header["typ"] = "JWT"
	tok.Header["kid"] = s.TokenMgr.KeyID
	return tok.SignedString(s.TokenMgr.PrivateKey)
}

// UserInfoHandler implements GET /userinfo (OIDC Core §5.3).
func (s *HandlerServer) UserInfoHandler(w http.ResponseWriter, r *http.Request) {
	parts := strings.SplitN(r.Header.Get("Authorization"), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		s.respondWithError(w, http.StatusUnauthorized, "bearer access token required")
		return
	}
	claims, err := s.TokenMgr.VerifyToken(parts[1])
	if err != nil || claims.Type != commoncrypto.PrincipalUser {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		s.respondWithError(w, http.StatusUnauthorized, "invalid user access token")
		return
	}
	user, err := s.Repo.GetUserByPublicID(claims.Subject)
	if err != nil || !user.IsActive {
		s.respondWithError(w, http.StatusUnauthorized, "user not found or inactive")
		return
	}
	_ = oidcprovider.DiscoveryPath // keep package doc reference coherent
	s.respondWithJSON(w, http.StatusOK, map[string]interface{}{
		"sub":                user.PublicID,
		"preferred_username": user.Username,
		"email":              user.Email,
		"given_name":         user.FirstName,
		"family_name":        user.LastName,
		"groups":             claims.Groups,
	})
}

