package handler

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"icarus-auth-ms/internal/crypto"
	commoncrypto "icarus-common/crypto"
	"icarus-common/securitylog"
	"net/http"
	"strings"
)

type ClientTokenRequest struct {
	ClientAssertion string `json:"client_assertion"` // JWT signed by client private key
}

// Note: Admin client management handlers (List, Create, Get, Update, Delete) are located in admin_rbac.go

// validatePublicKeyPEM checks that the value is a PEM-encoded RSA public key.
func validatePublicKeyPEM(publicKey string) bool {
	block, _ := pem.Decode([]byte(publicKey))
	if block == nil || !strings.Contains(block.Type, "PUBLIC KEY") {
		return false
	}
	if _, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return true
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return false
	}
	_, ok := pub.(*rsa.PublicKey)
	return ok
}

// ClientTokenHandler validates client assertions and issues client access tokens.
func (s *HandlerServer) ClientTokenHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondWithError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req ClientTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.respondWithError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.ClientAssertion == "" {
		s.respondWithError(w, http.StatusBadRequest, "client_assertion is required")
		return
	}

	clientID, err := s.TokenMgr.VerifyClientAssertion(req.ClientAssertion, s.Repo)
	if err != nil {
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType: securitylog.DomainAuth,
			Action:    "CLIENT_TOKEN_ISSUANCE",
			Severity:  securitylog.SeverityWarn,
			ActorIP:   securitylog.GetClientIP(r),
			UserAgent: r.UserAgent(),
			Status:    securitylog.StatusFailure,
			Details:   map[string]interface{}{"reason": "invalid client assertion: " + err.Error()},
		})
		s.serverError(w, r, http.StatusUnauthorized, "invalid client assertion", err)
		return
	}

	roles, err := s.Repo.GetClientRoleIDs(clientID) // role IDs in tokens (Phase 2 WP4)
	if err != nil {
		roles = []string{}
	}
	permissions, err := s.Repo.GetClientPermissions(clientID)
	if err != nil {
		permissions = []string{}
	}
	client, err := s.Repo.GetClientByID(clientID)
	if err != nil || client.PublicID == "" {
		s.serverError(w, r, http.StatusInternalServerError, "failed to generate client token", err)
		return
	}
	accessToken, err := s.TokenMgr.Issue(crypto.Principal{ID: client.PublicID, Name: client.ClientID, Type: crypto.PrincipalClient}, crypto.Grants{Roles: roles, Permissions: permissions})
	if err != nil {
		s.respondWithError(w, http.StatusInternalServerError, "failed to generate client token")
		return
	}

	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType:      securitylog.DomainAuth,
		Action:         "CLIENT_TOKEN_ISSUANCE",
		Severity:       securitylog.SeverityInfo,
		Actor:          clientID,
		ActorIP:        securitylog.GetClientIP(r),
		UserAgent:      r.UserAgent(),
		TargetResource: fmt.Sprintf("client:%s", clientID),
		Status:         securitylog.StatusSuccess,
	})

	s.respondWithJSON(w, http.StatusOK, map[string]string{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   "300",
	})
}

// JWKSCacheControl lets caches keep the JWKS for 5 minutes. Rotation publishes
// a new key at least this long (plus the verifiers' own 10-minute cache)
// before it signs anything, and verifiers refetch early on an unknown kid.
const JWKSCacheControl = "public, max-age=300"

// CertsHandler serves the JWKS: every key in the signing ring, each with its
// kid (Phase 2 WP2).
//
// Deprecated form: ?format=pem returns only the active key as a PEM, for
// pre-WP2 verifiers; it can't express rotation, so use the JWKS.
func (s *HandlerServer) CertsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondWithError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Cache-Control", JWKSCacheControl)

	if r.URL.Query().Get("format") == "pem" {
		pubBytes, err := x509.MarshalPKIXPublicKey(s.TokenMgr.PublicKey)
		if err != nil {
			s.respondWithError(w, http.StatusInternalServerError, "failed to export public key")
			return
		}
		pubPem := pem.EncodeToMemory(&pem.Block{
			Type:  "PUBLIC KEY",
			Bytes: pubBytes,
		})
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(pubPem)
		return
	}

	jwks := commoncrypto.JWKS{Keys: []commoncrypto.JWK{}}
	for _, k := range s.TokenMgr.Ring.Keys {
		jwks.Keys = append(jwks.Keys, commoncrypto.RSAPublicJWK(&k.Private.PublicKey, k.Kid))
	}
	s.respondWithJSON(w, http.StatusOK, jwks)
}

// VerifyTokenHandler verifies an authorization token.
func (s *HandlerServer) VerifyTokenHandler(w http.ResponseWriter, r *http.Request) {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		s.respondWithError(w, http.StatusBadRequest, "missing authorization header")
		return
	}

	parts := strings.Split(authHeader, " ")
	if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
		s.respondWithError(w, http.StatusBadRequest, "invalid authorization format")
		return
	}

	tokenStr := parts[1]
	claims, err := s.TokenMgr.VerifyToken(tokenStr)
	if err != nil {
		s.serverError(w, r, http.StatusUnauthorized, "invalid token", err)
		return
	}

	s.respondWithJSON(w, http.StatusOK, claims)
}
