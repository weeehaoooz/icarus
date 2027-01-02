package handler

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"icarus-auth-ms/internal/models"
	"icarus-common/securitylog"
)

const webauthnSessionTTL = 5 * time.Minute

type webauthnUserAdapter struct {
	user  *models.User
	creds []webauthn.Credential
}

func (u webauthnUserAdapter) WebAuthnID() []byte {
	return []byte(u.user.PublicID)
}

func (u webauthnUserAdapter) WebAuthnName() string {
	return u.user.Username
}

func (u webauthnUserAdapter) WebAuthnDisplayName() string {
	full := strings.TrimSpace(u.user.FirstName + " " + u.user.LastName)
	if full != "" {
		return full
	}
	return u.user.Username
}

func (u webauthnUserAdapter) WebAuthnCredentials() []webauthn.Credential {
	return u.creds
}

func (s *HandlerServer) newWebAuthn() (*webauthn.WebAuthn, error) {
	issuer := strings.TrimRight(s.TokenMgr.Issuer, "/")
	rpID := "localhost"
	if u, err := url.Parse(issuer); err == nil && u.Hostname() != "" && net.ParseIP(u.Hostname()) == nil {
		rpID = u.Hostname()
	}
	origins := []string{issuer}
	if issuer == "" {
		origins = []string{"http://localhost:8080"}
	}
	return webauthn.New(&webauthn.Config{
		RPDisplayName: "Icarus",
		RPID:          rpID,
		RPOrigins:     origins,
	})
}

func (s *HandlerServer) loadWebAuthnUser(user *models.User) (webauthnUserAdapter, error) {
	rows, err := s.Repo.ListWebAuthnCredentials(user.ID)
	if err != nil {
		return webauthnUserAdapter{}, err
	}
	creds := make([]webauthn.Credential, 0, len(rows))
	for _, row := range rows {
		var c webauthn.Credential
		if err := json.Unmarshal([]byte(row.CredentialJSON), &c); err == nil {
			creds = append(creds, c)
		}
	}
	return webauthnUserAdapter{user: user, creds: creds}, nil
}

// PasskeyRegisterBeginHandler handles POST /api/v1/me/mfa/passkeys/register/begin.
func (s *HandlerServer) PasskeyRegisterBeginHandler(w http.ResponseWriter, r *http.Request) {
	user, err := s.Repo.GetUserByUsername(r.Header.Get("X-Username"))
	if err != nil || !user.IsActive {
		s.respondWithError(w, http.StatusUnauthorized, "user not found")
		return
	}
	wa, err := s.newWebAuthn()
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "webauthn unavailable", err)
		return
	}
	wu, err := s.loadWebAuthnUser(user)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to load passkeys", err)
		return
	}
	options, sessionData, err := wa.BeginRegistration(wu)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to start passkey registration", err)
		return
	}
	sessJSON, err := json.Marshal(sessionData)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to serialize session", err)
		return
	}
	sessionID, err := randomOpaque(24)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to create session id", err)
		return
	}
	if err := s.Repo.SaveWebAuthnSession(sessionID, user.ID, "register", string(sessJSON), time.Now().Add(webauthnSessionTTL)); err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to store session", err)
		return
	}
	s.respondWithJSON(w, http.StatusOK, map[string]interface{}{
		"session_id": sessionID,
		"options":    options,
	})
}

// PasskeyRegisterFinishHandler handles POST /api/v1/me/mfa/passkeys/register/finish.
func (s *HandlerServer) PasskeyRegisterFinishHandler(w http.ResponseWriter, r *http.Request) {
	user, err := s.Repo.GetUserByUsername(r.Header.Get("X-Username"))
	if err != nil || !user.IsActive {
		s.respondWithError(w, http.StatusUnauthorized, "user not found")
		return
	}
	var req struct {
		SessionID  string          `json:"session_id"`
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req); err != nil {
		s.respondWithError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	sessUserID, sessJSON, err := s.Repo.ConsumeWebAuthnSession(strings.TrimSpace(req.SessionID), "register")
	if err != nil || sessUserID != user.ID {
		s.respondWithError(w, http.StatusBadRequest, "invalid or expired registration session")
		return
	}
	var sessData webauthn.SessionData
	if err := json.Unmarshal([]byte(sessJSON), &sessData); err != nil {
		s.respondWithError(w, http.StatusBadRequest, "corrupt registration session")
		return
	}
	parsedResp, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil {
		s.respondWithError(w, http.StatusBadRequest, "invalid credential creation response")
		return
	}
	wa, err := s.newWebAuthn()
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "webauthn unavailable", err)
		return
	}
	wu, err := s.loadWebAuthnUser(user)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to load passkeys", err)
		return
	}
	cred, err := wa.CreateCredential(wu, sessData, parsedResp)
	if err != nil {
		s.respondWithError(w, http.StatusBadRequest, "passkey verification failed")
		return
	}
	credID := base64.RawURLEncoding.EncodeToString(cred.ID)
	credJSON, err := json.Marshal(cred)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to serialize credential", err)
		return
	}
	if err := s.Repo.CreateWebAuthnCredential(user.ID, credID, strings.TrimSpace(req.Name), string(credJSON), cred.Authenticator.SignCount); err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to store passkey", err)
		return
	}
	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType:      securitylog.DomainAuth,
		Action:         "MFA_PASSKEY_REGISTERED",
		Severity:       securitylog.SeverityInfo,
		Actor:          user.Username,
		Subject:        user.PublicID,
		ActorIP:        securitylog.GetClientIP(r),
		UserAgent:      r.UserAgent(),
		TargetResource: "passkey:" + credID,
		Status:         securitylog.StatusSuccess,
	})
	s.respondWithJSON(w, http.StatusCreated, map[string]string{
		"id":   credID,
		"name": req.Name,
	})
}

// PasskeyListHandler handles GET /api/v1/me/mfa/passkeys.
func (s *HandlerServer) PasskeyListHandler(w http.ResponseWriter, r *http.Request) {
	user, err := s.Repo.GetUserByUsername(r.Header.Get("X-Username"))
	if err != nil || !user.IsActive {
		s.respondWithError(w, http.StatusUnauthorized, "user not found")
		return
	}
	creds, err := s.Repo.ListWebAuthnCredentials(user.ID)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to list passkeys", err)
		return
	}
	if creds == nil {
		creds = []models.WebAuthnCredential{}
	}
	s.respondWithJSON(w, http.StatusOK, creds)
}

// PasskeyDeleteHandler handles DELETE /api/v1/me/mfa/passkeys/{id}.
func (s *HandlerServer) PasskeyDeleteHandler(w http.ResponseWriter, r *http.Request) {
	user, err := s.Repo.GetUserByUsername(r.Header.Get("X-Username"))
	if err != nil || !user.IsActive {
		s.respondWithError(w, http.StatusUnauthorized, "user not found")
		return
	}
	credID := strings.TrimSpace(r.PathValue("id"))
	if credID == "" {
		s.respondWithError(w, http.StatusBadRequest, "missing passkey id")
		return
	}
	if err := s.Repo.DeleteWebAuthnCredential(user.ID, credID); err != nil {
		s.respondWithError(w, http.StatusNotFound, "passkey not found")
		return
	}
	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType:      securitylog.DomainAuth,
		Action:         "MFA_PASSKEY_DELETED",
		Severity:       securitylog.SeverityInfo,
		Actor:          user.Username,
		Subject:        user.PublicID,
		ActorIP:        securitylog.GetClientIP(r),
		UserAgent:      r.UserAgent(),
		TargetResource: "passkey:" + credID,
		Status:         securitylog.StatusSuccess,
	})
	s.respondWithJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// PasskeyLoginBeginHandler handles POST /api/v1/login/passkey/begin.
func (s *HandlerServer) PasskeyLoginBeginHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil || strings.TrimSpace(req.Username) == "" {
		s.respondWithError(w, http.StatusBadRequest, "username is required")
		return
	}
	user, err := s.Repo.GetUserByUsername(strings.TrimSpace(req.Username))
	if err != nil || !user.IsActive {
		s.respondWithError(w, http.StatusUnauthorized, "invalid username or no passkeys registered")
		return
	}
	wu, err := s.loadWebAuthnUser(user)
	if err != nil || len(wu.creds) == 0 {
		s.respondWithError(w, http.StatusUnauthorized, "invalid username or no passkeys registered")
		return
	}
	wa, err := s.newWebAuthn()
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "webauthn unavailable", err)
		return
	}
	options, sessionData, err := wa.BeginLogin(wu)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to start passkey login", err)
		return
	}
	sessJSON, err := json.Marshal(sessionData)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to serialize session", err)
		return
	}
	sessionID, err := randomOpaque(24)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to create session id", err)
		return
	}
	if err := s.Repo.SaveWebAuthnSession(sessionID, user.ID, "login", string(sessJSON), time.Now().Add(webauthnSessionTTL)); err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to store session", err)
		return
	}
	s.respondWithJSON(w, http.StatusOK, map[string]interface{}{
		"session_id": sessionID,
		"options":    options,
	})
}

// PasskeyLoginFinishHandler handles POST /api/v1/login/passkey/finish.
func (s *HandlerServer) PasskeyLoginFinishHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID  string          `json:"session_id"`
		TenantID   string          `json:"tenant_id,omitempty"`
		ModuleCode string          `json:"module_code,omitempty"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req); err != nil {
		s.respondWithError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	userID, sessJSON, err := s.Repo.ConsumeWebAuthnSession(strings.TrimSpace(req.SessionID), "login")
	if err != nil {
		s.respondWithError(w, http.StatusUnauthorized, "invalid or expired login session")
		return
	}
	user, err := s.Repo.GetUserByID(userID)
	if err != nil || !user.IsActive {
		s.respondWithError(w, http.StatusUnauthorized, "user not found or inactive")
		return
	}
	var sessData webauthn.SessionData
	if err := json.Unmarshal([]byte(sessJSON), &sessData); err != nil {
		s.respondWithError(w, http.StatusUnauthorized, "corrupt login session")
		return
	}
	parsedResp, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		s.respondWithError(w, http.StatusBadRequest, "invalid credential assertion response")
		return
	}
	wa, err := s.newWebAuthn()
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "webauthn unavailable", err)
		return
	}
	wu, err := s.loadWebAuthnUser(user)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to load passkeys", err)
		return
	}
	cred, err := wa.ValidateLogin(wu, sessData, parsedResp)
	if err != nil || cred.Authenticator.CloneWarning {
		s.respondWithError(w, http.StatusUnauthorized, "passkey authentication failed")
		return
	}
	credID := base64.RawURLEncoding.EncodeToString(cred.ID)
	credJSON, _ := json.Marshal(cred)
	_ = s.Repo.UpdateWebAuthnCredentialSignCount(credID, cred.Authenticator.SignCount, string(credJSON))

	scope := loginScope{TenantID: req.TenantID, ModuleCode: req.ModuleCode}
	grants, status, msg := s.grantsFor(r, user, scope)
	if status != 0 {
		s.respondWithError(w, status, msg)
		return
	}
	accessToken, err := s.TokenMgr.Issue(s.userPrincipal(user), grants)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to issue access token", err)
		return
	}
	refreshToken, err := generateSecureToken(32)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to generate refresh token", err)
		return
	}
	if err := s.Repo.StoreScopedRefreshToken(refreshToken, user.ID, time.Now().Add(24*time.Hour), grants.TenantID, scope.ModuleCode); err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to store refresh token", err)
		return
	}

	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType:      securitylog.DomainAuth,
		Action:         "LOGIN_PASSKEY_SUCCESS",
		Severity:       securitylog.SeverityInfo,
		Actor:          user.Username,
		Subject:        user.PublicID,
		TenantID:       grants.TenantID,
		ActorIP:        securitylog.GetClientIP(r),
		UserAgent:      r.UserAgent(),
		TargetResource: fmt.Sprintf("passkey:%s", credID),
		Status:         securitylog.StatusSuccess,
	})
	s.respondWithJSON(w, http.StatusOK, tokenResponse(accessToken, refreshToken, user))
}
