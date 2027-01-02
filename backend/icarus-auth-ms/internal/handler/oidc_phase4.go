package handler

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"icarus-auth-ms/internal/crypto"
	commoncrypto "icarus-common/crypto"
	"icarus-common/securitylog"
)

const (
	tokenExchangeGrantType   = "urn:ietf:params:oauth:grant-type:token-exchange"
	accessTokenTypeIndicator = "urn:ietf:params:oauth:token-type:access_token"
)

// IntrospectHandler implements RFC 7662 OAuth 2.0 Token Introspection
// (POST /oauth/introspect). Requires confidential client authentication via
// private_key_jwt and checks both JWT validity and the jti denylist.
func (s *HandlerServer) IntrospectHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}

	assertionType := strings.TrimSpace(r.PostForm.Get("client_assertion_type"))
	assertion := strings.TrimSpace(r.PostForm.Get("client_assertion"))
	if assertionType != jwtBearerAssertionType || assertion == "" {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "private_key_jwt client authentication is required")
		return
	}
	formClientID := strings.TrimSpace(r.PostForm.Get("client_id"))
	if _, err := s.verifyStandardClientAssertion(r, assertion, formClientID); err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client assertion")
		return
	}

	rawToken := strings.TrimSpace(r.PostForm.Get("token"))
	if rawToken == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	claims, err := s.TokenMgr.VerifyToken(rawToken)
	if err != nil {
		s.respondWithJSON(w, http.StatusOK, map[string]interface{}{"active": false})
		return
	}
	if revoked, err := s.Repo.IsAccessJTIRevoked(claims.ID); err != nil || revoked {
		s.respondWithJSON(w, http.StatusOK, map[string]interface{}{"active": false})
		return
	}

	resp := map[string]interface{}{
		"active":             true,
		"sub":                claims.Subject,
		"iss":                claims.Issuer,
		"aud":                claims.Audience,
		"jti":                claims.ID,
		"token_type":         "Bearer",
		"principal_type":     claims.Type,
		"preferred_username": claims.PreferredUsername,
		"tenant_id":          claims.TenantID,
		"module_code":        claims.ModuleCode,
		"roles":              claims.Roles,
		"permissions":        claims.Permissions,
	}
	if claims.ExpiresAt != nil {
		resp["exp"] = claims.ExpiresAt.Unix()
	}
	if claims.IssuedAt != nil {
		resp["iat"] = claims.IssuedAt.Unix()
	}
	if claims.NotBefore != nil {
		resp["nbf"] = claims.NotBefore.Unix()
	}
	if claims.Act != nil {
		resp["act"] = claims.Act
	}
	s.respondWithJSON(w, http.StatusOK, resp)
}

// exchangeToken implements RFC 8693 OAuth 2.0 Token Exchange in POST /oauth/token.
// Issues a short-lived (2m) token for the target audience with an `act` claim
// identifying the acting client, strictly narrowing (never widening) scopes.
func (s *HandlerServer) exchangeToken(w http.ResponseWriter, r *http.Request) {
	assertionType := strings.TrimSpace(r.PostForm.Get("client_assertion_type"))
	assertion := strings.TrimSpace(r.PostForm.Get("client_assertion"))
	if assertionType != jwtBearerAssertionType || assertion == "" {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "private_key_jwt client authentication is required")
		return
	}
	formClientID := strings.TrimSpace(r.PostForm.Get("client_id"))
	clientID, err := s.verifyStandardClientAssertion(r, assertion, formClientID)
	if err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client assertion")
		return
	}

	client, err := s.Repo.GetClientByID(clientID)
	if err != nil || client.PublicID == "" {
		s.serverError(w, r, http.StatusInternalServerError, "failed to load client", err)
		return
	}
	if !slices.Contains(client.GrantTypes, tokenExchangeGrantType) {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "client is not allowed to use token-exchange grant")
		return
	}

	subjectToken := strings.TrimSpace(r.PostForm.Get("subject_token"))
	subjectTokenType := strings.TrimSpace(r.PostForm.Get("subject_token_type"))
	if subjectToken == "" || subjectTokenType != accessTokenTypeIndicator {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "subject_token and subject_token_type=urn:ietf:params:oauth:token-type:access_token are required")
		return
	}

	subjectClaims, err := s.TokenMgr.VerifyToken(subjectToken)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid subject_token")
		return
	}
	if revoked, err := s.Repo.IsAccessJTIRevoked(subjectClaims.ID); err != nil || revoked {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "subject_token has been revoked")
		return
	}

	// Target audience check against client's allowed_audiences.
	audience := strings.TrimSpace(r.PostForm.Get("audience"))
	if audience == "" {
		audience = commoncrypto.Audience
	} else if !slices.Contains(client.AllowedAudiences, audience) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "requested audience is not allowed for this client")
		return
	}

	// Scope narrowing: exchanged token may never carry scopes absent from subject_token.
	rawScope := strings.TrimSpace(r.PostForm.Get("scope"))
	var issuedRoles, issuedPerms, selectedScopes []string
	if rawScope == "" {
		issuedRoles = subjectClaims.Roles
		issuedPerms = subjectClaims.Permissions
		selectedScopes = mergeUniqueStrings(issuedRoles, issuedPerms)
	} else {
		for _, sc := range strings.Fields(rawScope) {
			inRoles := slices.Contains(subjectClaims.Roles, sc)
			inPerms := slices.Contains(subjectClaims.Permissions, sc)
			if !inRoles && !inPerms {
				writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "cannot widen scope beyond subject_token")
				return
			}
			selectedScopes = append(selectedScopes, sc)
			if inRoles {
				issuedRoles = append(issuedRoles, sc)
			}
			if inPerms {
				issuedPerms = append(issuedPerms, sc)
			}
		}
	}

	act := &commoncrypto.ActorClaim{
		Subject:           client.PublicID,
		PreferredUsername: client.ClientID,
	}
	exchanged, err := s.TokenMgr.IssueExchanged(
		crypto.Principal{
			ID:     subjectClaims.Subject,
			Name:   subjectClaims.PreferredUsername,
			Type:   subjectClaims.Type,
			Email:  subjectClaims.Email,
			Groups: subjectClaims.Groups,
		},
		crypto.Grants{
			TenantID:    subjectClaims.TenantID,
			ModuleCode:  subjectClaims.ModuleCode,
			Roles:       issuedRoles,
			Permissions: issuedPerms,
		},
		audience,
		act,
	)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to issue exchanged token", err)
		return
	}

	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType:      securitylog.DomainAuth,
		Action:         "OAUTH_TOKEN_EXCHANGE",
		Severity:       securitylog.SeverityInfo,
		Actor:          clientID,
		ActorIP:        securitylog.GetClientIP(r),
		UserAgent:      r.UserAgent(),
		TargetResource: fmt.Sprintf("sub:%s aud:%s", subjectClaims.Subject, audience),
		Status:         securitylog.StatusSuccess,
		Details:        map[string]interface{}{"scope": strings.Join(selectedScopes, " "), "audience": audience},
	})

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	s.respondWithJSON(w, http.StatusOK, map[string]interface{}{
		"access_token":      exchanged,
		"issued_token_type": accessTokenTypeIndicator,
		"token_type":        "Bearer",
		"expires_in":        int(crypto.ExchangedTokenTTL.Seconds()),
		"scope":             strings.Join(selectedScopes, " "),
	})
}
