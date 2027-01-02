package handler

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"icarus-common/securitylog"
)

const backchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// clearIdPSessionCookie expires the IdP session cookie in the browser.
func (s *HandlerServer) clearIdPSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     idpSessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   strings.HasPrefix(s.TokenMgr.Issuer, "https://"),
		MaxAge:   -1,
	})
}

// EndSessionHandler implements RP-Initiated Logout (GET/POST /end_session) and
// triggers OIDC Back-Channel Logout notifications to registered RPs.
func (s *HandlerServer) EndSessionHandler(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	postLogoutURI := strings.TrimSpace(r.Form.Get("post_logout_redirect_uri"))
	clientID := strings.TrimSpace(r.Form.Get("client_id"))
	state := r.Form.Get("state")

	// Exact match check for post_logout_redirect_uri if supplied.
	if postLogoutURI != "" {
		if clientID == "" {
			s.respondWithError(w, http.StatusBadRequest, "client_id is required when post_logout_redirect_uri is specified")
			return
		}
		client, err := s.Repo.GetClientByID(clientID)
		if err != nil || !slices.Contains(client.PostLogoutRedirectURIs, postLogoutURI) {
			s.respondWithError(w, http.StatusBadRequest, "post_logout_redirect_uri is not registered for this client")
			return
		}
	}

	var loggedOutUserID int64
	var loggedOutSub string
	var sessionID string
	if c, err := r.Cookie(idpSessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		if sess, err := s.Repo.GetIdPSession(c.Value); err == nil {
			loggedOutUserID = sess.UserID
			sessionID = sess.ID
			if u, err := s.Repo.GetUserByID(sess.UserID); err == nil {
				loggedOutSub = u.PublicID
			}
			_ = s.Repo.DeleteUserRefreshTokens(sess.UserID)
		}
		_ = s.Repo.DeleteIdPSession(c.Value)
	}
	s.clearIdPSessionCookie(w)

	if loggedOutUserID != 0 && loggedOutSub != "" {
		s.dispatchBackchannelLogout(loggedOutSub, sessionID)
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType:      securitylog.DomainAuth,
			Action:         "OIDC_END_SESSION",
			Severity:       securitylog.SeverityInfo,
			Actor:          loggedOutSub,
			ActorIP:        securitylog.GetClientIP(r),
			UserAgent:      r.UserAgent(),
			TargetResource: fmt.Sprintf("user:%d", loggedOutUserID),
			Status:         securitylog.StatusSuccess,
		})
	}

	if postLogoutURI != "" {
		params := url.Values{}
		if state != "" {
			params.Set("state", state)
		}
		redirectWithParams(w, r, postLogoutURI, params)
		return
	}
	s.respondWithJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

// dispatchBackchannelLogout sends signed logout+jwt tokens (OIDC Back-Channel
// Logout 1.0) to every client with a registered backchannel_logout_uri.
func (s *HandlerServer) dispatchBackchannelLogout(sub, sid string) {
	clients, err := s.Repo.ListClients()
	if err != nil {
		return
	}
	httpClient := &http.Client{Timeout: 3 * time.Second}
	issuer := strings.TrimRight(s.TokenMgr.Issuer, "/")
	now := time.Now().UTC()

	for _, c := range clients {
		if strings.TrimSpace(c.BackchannelLogoutURI) == "" {
			continue
		}
		jti, err := randomOpaque(16)
		if err != nil {
			continue
		}
		claims := jwt.MapClaims{
			"iss":    issuer,
			"sub":    sub,
			"aud":    c.ClientID,
			"iat":    now.Unix(),
			"jti":    jti,
			"sid":    sid,
			"events": map[string]interface{}{backchannelLogoutEvent: map[string]interface{}{}},
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["typ"] = "logout+jwt"
		tok.Header["kid"] = s.TokenMgr.KeyID
		signed, err := tok.SignedString(s.TokenMgr.PrivateKey)
		if err != nil {
			continue
		}
		form := url.Values{"logout_token": {signed}}
		resp, err := httpClient.Post(c.BackchannelLogoutURI, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
		if err == nil {
			resp.Body.Close()
		}
	}
}

// RevokeHandler implements RFC 7009 token revocation (POST /revoke).
// Revokes the refresh token (and its entire rotation family). Always returns
// 200 OK per RFC 7009 §2.2 so callers cannot probe token existence.
func (s *HandlerServer) RevokeHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	rawToken := strings.TrimSpace(r.PostForm.Get("token"))
	if rawToken != "" {
		if stored, err := s.Repo.GetRefreshToken(rawToken); err == nil {
			if stored.FamilyID != "" {
				_ = s.Repo.DeleteRefreshTokenFamily(stored.FamilyID)
			} else {
				_ = s.Repo.DeleteRefreshToken(rawToken)
			}
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType:      securitylog.DomainAuth,
				Action:         "TOKEN_REVOKED",
				Severity:       securitylog.SeverityInfo,
				ActorIP:        securitylog.GetClientIP(r),
				UserAgent:      r.UserAgent(),
				TargetResource: fmt.Sprintf("user:%d", stored.UserID),
				Status:         securitylog.StatusSuccess,
				Details:        map[string]interface{}{"family_id": stored.FamilyID, "token_type": "refresh_token"},
			})
		} else if claims, err := s.TokenMgr.VerifyToken(rawToken); err == nil && claims.ID != "" && claims.ExpiresAt != nil {
			// Phase 4 WP1: revoke access token by recording its jti in the denylist.
			_ = s.Repo.RevokeAccessJTI(claims.ID, claims.ExpiresAt.Time)
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType:      securitylog.DomainAuth,
				Action:         "TOKEN_REVOKED",
				Severity:       securitylog.SeverityInfo,
				Actor:          claims.Subject,
				ActorIP:        securitylog.GetClientIP(r),
				UserAgent:      r.UserAgent(),
				TargetResource: fmt.Sprintf("jti:%s", claims.ID),
				Status:         securitylog.StatusSuccess,
				Details:        map[string]interface{}{"token_type": "access_token"},
			})
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	s.respondWithJSON(w, http.StatusOK, map[string]interface{}{})
}
