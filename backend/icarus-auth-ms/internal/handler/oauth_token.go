package handler

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/zitadel/oidc/v3/pkg/op"

	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/oidcprovider"
	commoncrypto "icarus-common/crypto"
	"icarus-common/securitylog"
)

const (
	jwtBearerAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	maxOAuthFormBytes      = 64 << 10 // 64 KiB
)

// DiscoveryHandler serves GET /.well-known/openid-configuration using
// zitadel/oidc/v3/pkg/op's Discover helper.
func (s *HandlerServer) DiscoveryHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", JWKSCacheControl)
	op.Discover(w, oidcprovider.DiscoveryConfig(s.TokenMgr.Issuer))
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	// Encode via json-safe formatting using op-compatible shape.
	body := fmt.Sprintf(`{"error":%q,"error_description":%q}`, code, desc)
	_, _ = w.Write([]byte(body))
}

// OAuthTokenHandler implements the standard OAuth 2.0 token endpoint
// (POST /oauth/token) for client_credentials with RFC 7523 private_key_jwt.
//
// Legacy POST /api/v1/client/token remains available until callers migrate.
func (s *HandlerServer) OAuthTokenHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}

	grantType := r.PostForm.Get("grant_type")
	if grantType == "authorization_code" {
		s.exchangeAuthorizationCode(w, r)
		return
	}
	if grantType == tokenExchangeGrantType {
		s.exchangeToken(w, r)
		return
	}
	if grantType != "client_credentials" {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "supported grants: authorization_code, client_credentials, token-exchange")
		return
	}

	assertionType := r.PostForm.Get("client_assertion_type")
	if assertionType != jwtBearerAssertionType {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client", "client_assertion_type must be "+jwtBearerAssertionType)
		return
	}

	assertion := strings.TrimSpace(r.PostForm.Get("client_assertion"))
	if assertion == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client", "client_assertion is required")
		return
	}

	formClientID := strings.TrimSpace(r.PostForm.Get("client_id"))
	clientID, err := s.verifyStandardClientAssertion(r, assertion, formClientID)
	if err != nil {
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType: securitylog.DomainAuth,
			Action:    "OAUTH_TOKEN_ISSUANCE",
			Severity:  securitylog.SeverityWarn,
			Actor:     formClientID,
			ActorIP:   securitylog.GetClientIP(r),
			UserAgent: r.UserAgent(),
			Status:    securitylog.StatusFailure,
			Details:   map[string]interface{}{"reason": err.Error()},
		})
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client assertion")
		return
	}

	client, err := s.Repo.GetClientByID(clientID)
	if err != nil || client.PublicID == "" {
		s.serverError(w, r, http.StatusInternalServerError, "failed to load client", err)
		return
	}

	roles, err := s.Repo.GetClientRoleIDs(clientID)
	if err != nil {
		roles = []string{}
	}
	permissions, err := s.Repo.GetClientPermissions(clientID)
	if err != nil {
		permissions = []string{}
	}

	// Scope filtering: if the caller requests specific scopes, every requested
	// scope must be granted to the client (role ID or permission). If omitted,
	// grant all of the client's assigned roles/permissions.
	grantedScopes := mergeUniqueStrings(roles, permissions)
	rawScope := strings.TrimSpace(r.PostForm.Get("scope"))
	var selectedScopes []string
	var issuedRoles, issuedPerms []string
	if rawScope == "" {
		selectedScopes = grantedScopes
		issuedRoles = roles
		issuedPerms = permissions
	} else {
		requested := strings.Fields(rawScope)
		for _, sc := range requested {
			inRoles := slices.Contains(roles, sc)
			inPerms := slices.Contains(permissions, sc)
			if !inRoles && !inPerms {
				writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "requested scope is not granted to this client")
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

	accessToken, err := s.TokenMgr.Issue(
		crypto.Principal{ID: client.PublicID, Name: client.ClientID, Type: crypto.PrincipalClient},
		crypto.Grants{Roles: issuedRoles, Permissions: issuedPerms},
	)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to generate access token", err)
		return
	}

	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType:      securitylog.DomainAuth,
		Action:         "OAUTH_TOKEN_ISSUANCE",
		Severity:       securitylog.SeverityInfo,
		Actor:          clientID,
		ActorIP:        securitylog.GetClientIP(r),
		UserAgent:      r.UserAgent(),
		TargetResource: fmt.Sprintf("client:%s", clientID),
		Status:         securitylog.StatusSuccess,
		Details:        map[string]interface{}{"grant_type": "client_credentials", "scope": strings.Join(selectedScopes, " ")},
	})

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	s.respondWithJSON(w, http.StatusOK, map[string]interface{}{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   int(crypto.AccessTokenTTL.Seconds()),
		"scope":        strings.Join(selectedScopes, " "),
	})
}

// verifyStandardClientAssertion verifies an RFC 7523 private_key_jwt assertion:
//   - RS256 only
//   - iss == sub == client_id (and matches form client_id if supplied)
//   - aud contains the issuer or <issuer>/oauth/token
//   - exp required (not expired with leeway), iat checked
//   - jti required and atomically claimed in the replay store
func (s *HandlerServer) verifyStandardClientAssertion(r *http.Request, assertion, formClientID string) (string, error) {
	var unverified jwt.RegisteredClaims
	if _, _, err := jwt.NewParser().ParseUnverified(assertion, &unverified); err != nil {
		return "", fmt.Errorf("malformed client assertion: %w", err)
	}
	if unverified.Issuer == "" || unverified.Subject == "" {
		return "", errors.New("assertion must contain both iss and sub")
	}
	if unverified.Issuer != unverified.Subject {
		return "", errors.New("assertion iss and sub must match")
	}
	clientID := unverified.Issuer
	if formClientID != "" && formClientID != clientID {
		return "", errors.New("client_id does not match assertion iss/sub")
	}

	pubKeyPEM, err := s.Repo.GetClientPublicKey(clientID)
	if err != nil {
		return "", fmt.Errorf("unknown client: %w", err)
	}
	clientPubKey, err := parseRSAPublicKeyPEM(pubKeyPEM)
	if err != nil {
		return "", err
	}

	var claims jwt.RegisteredClaims
	tok, err := jwt.ParseWithClaims(assertion, &claims, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return clientPubKey, nil
	},
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(commoncrypto.Leeway),
	)
	if err != nil || !tok.Valid {
		return "", fmt.Errorf("invalid assertion signature or claims: %w", err)
	}

	// RFC 7523: aud MUST identify the authorization server (issuer or token endpoint).
	issuer := strings.TrimRight(s.TokenMgr.Issuer, "/")
	tokenURL := issuer + oidcprovider.TokenEndpointPath
	if !slices.Contains(claims.Audience, issuer) && !slices.Contains(claims.Audience, tokenURL) {
		return "", fmt.Errorf("assertion aud must contain %q or %q", issuer, tokenURL)
	}

	// jti replay protection (required for RFC 7523 private_key_jwt).
	if strings.TrimSpace(claims.ID) == "" {
		return "", errors.New("assertion jti is required")
	}
	if claims.ExpiresAt == nil {
		return "", errors.New("assertion exp is required")
	}
	claimed, err := s.Repo.ClaimClientAssertionJTI(claims.ID, clientID, claims.ExpiresAt.Time)
	if err != nil {
		return "", fmt.Errorf("jti replay check failed: %w", err)
	}
	if !claimed {
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType:      securitylog.DomainAuth,
			Action:         "CLIENT_ASSERTION_REPLAY",
			Severity:       securitylog.SeverityWarn,
			Actor:          clientID,
			ActorIP:        securitylog.GetClientIP(r),
			UserAgent:      r.UserAgent(),
			TargetResource: fmt.Sprintf("jti:%s", claims.ID),
			Status:         securitylog.StatusFailure,
		})
		return "", errors.New("client assertion jti has already been used")
	}

	return clientID, nil
}

func parseRSAPublicKeyPEM(pubKeyPEM string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pubKeyPEM))
	if block == nil {
		return nil, errors.New("failed to decode client public key PEM")
	}
	if pk, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return pk, nil
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse client public key: %w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("client public key is not RSA")
	}
	return rsaPub, nil
}

func mergeUniqueStrings(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	seen := make(map[string]struct{}, len(a)+len(b))
	for _, s := range a {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range b {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}
