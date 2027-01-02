// Package oidcprovider adapts Icarus's KeyRing, TokenManager, and SQLRepository
// to github.com/zitadel/oidc/v3/pkg/op (Phase 2 WP6).
//
// In P2-WP6 this exposes OpenID Connect Discovery (/.well-known/openid-configuration)
// and backs the standard OAuth 2.0 /oauth/token endpoint for client_credentials
// with private_key_jwt. Authorization-code SSO endpoints arrive in Phase 3.
package oidcprovider

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/repository"
	"icarus-common/authz"
)

// TokenEndpointPath is the standard OAuth 2.0 token endpoint path.
const TokenEndpointPath = "/oauth/token"

// JWKSPath is the public JWKS endpoint path (reused from CertsHandler).
const JWKSPath = "/certs"

// DiscoveryPath is the OIDC Discovery 1.0 document path.
const DiscoveryPath = "/.well-known/openid-configuration"

// DefaultSupportedScopes lists the scopes advertised in discovery.
var DefaultSupportedScopes = []string{
	oidc.ScopeOpenID,
	oidc.ScopeProfile,
	oidc.ScopeEmail,
	authz.InternalRole,
}

// DiscoveryConfig returns the accurate OpenID Provider metadata document for
// Icarus's current Phase 3 OP core capabilities.
func DiscoveryConfig(issuer string) *oidc.DiscoveryConfiguration {
	iss := strings.TrimRight(issuer, "/")
	return &oidc.DiscoveryConfiguration{
		Issuer:                                     iss,
		AuthorizationEndpoint:                      iss + "/authorize",
		TokenEndpoint:                              iss + TokenEndpointPath,
		IntrospectionEndpoint:                      iss + "/oauth/introspect",
		UserinfoEndpoint:                           iss + "/userinfo",
		EndSessionEndpoint:                         iss + "/end_session",
		RevocationEndpoint:                         iss + "/revoke",
		JwksURI:                                    iss + JWKSPath,
		BackChannelLogoutSupported:                 true,
		BackChannelLogoutSessionSupported:          true,
		ScopesSupported:                            append(DefaultSupportedScopes, oidc.ScopeOfflineAccess),
		ResponseTypesSupported:                     []string{"code"},
		CodeChallengeMethodsSupported:              []oidc.CodeChallengeMethod{oidc.CodeChallengeMethodS256},
		GrantTypesSupported:                        []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeClientCredentials, oidc.GrantTypeRefreshToken, oidc.GrantTypeTokenExchange},
		AuthorizationResponseIssParameterSupported: true,
		SubjectTypesSupported:                      []string{"public"},
		IDTokenSigningAlgValuesSupported:           []string{string(jose.RS256)},
		TokenEndpointAuthMethodsSupported:          []oidc.AuthMethod{oidc.AuthMethodPrivateKeyJWT, oidc.AuthMethodNone},
		TokenEndpointAuthSigningAlgValuesSupported: []string{string(jose.RS256)},
		IntrospectionEndpointAuthMethodsSupported:  []oidc.AuthMethod{oidc.AuthMethodPrivateKeyJWT},
		ClaimsSupported: []string{
			"sub", "iss", "aud", "exp", "nbf", "iat", "jti",
			"nonce", "auth_time", "acr", "amr", "at_hash",
			"preferred_username", "principal_type", "email", "given_name", "family_name", "groups",
			"tenant_id", "module_code", "roles", "permissions", "owned_modules",
		},
		RequestURIParameterSupported: false,
	}
}

// BuildProvider constructs a zitadel/oidc v3 OpenID Provider wired to Icarus's
// signing KeyRing and repository. Used for Discovery and as the foundation for
// Phase 3 interactive SSO routes.
func BuildProvider(issuer string, ring *crypto.KeyRing, repo *repository.SQLRepository) (*op.Provider, error) {
	var cryptoKey [32]byte
	if _, err := rand.Read(cryptoKey[:]); err != nil {
		return nil, fmt.Errorf("failed to generate op crypto key: %w", err)
	}
	cfg := &op.Config{
		CryptoKey:               cryptoKey,
		AuthMethodPrivateKeyJWT: true,
		CodeMethodS256:          true,
		SupportedScopes:         DefaultSupportedScopes,
	}
	opts := []op.Option{}
	if strings.HasPrefix(issuer, "http://") {
		opts = append(opts, op.WithAllowInsecure())
	}
	storage := &Storage{
		Ring: ring,
		Repo: repo,
	}
	return op.NewProvider(
		cfg,
		storage,
		op.StaticIssuer(strings.TrimRight(issuer, "/")),
		opts...,
	)
}

// signingKey adapts crypto.SigningKey to op.SigningKey.
type signingKey struct {
	k crypto.SigningKey
}

func (s signingKey) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.RS256 }
func (s signingKey) Key() any                                    { return s.k.Private }
func (s signingKey) ID() string                                  { return s.k.Kid }

// publicKey adapts crypto.SigningKey to op.Key (for JWKS publication).
type publicKey struct {
	k crypto.SigningKey
}

func (p publicKey) ID() string                              { return p.k.Kid }
func (p publicKey) Algorithm() jose.SignatureAlgorithm      { return jose.RS256 }
func (p publicKey) Use() string                             { return "sig" }
func (p publicKey) Key() any                                { return &p.k.Private.PublicKey }

// clientAdapter adapts an Icarus client to op.Client.
type clientAdapter struct {
	id string
}

func (c clientAdapter) GetID() string                         { return c.id }
func (c clientAdapter) RedirectURIs() []string                { return nil }
func (c clientAdapter) PostLogoutRedirectURIs() []string      { return nil }
func (c clientAdapter) ApplicationType() op.ApplicationType   { return op.ApplicationTypeWeb }
func (c clientAdapter) AuthMethod() oidc.AuthMethod           { return oidc.AuthMethodPrivateKeyJWT }
func (c clientAdapter) ResponseTypes() []oidc.ResponseType    { return nil }
func (c clientAdapter) GrantTypes() []oidc.GrantType {
	return []oidc.GrantType{oidc.GrantTypeClientCredentials}
}
func (c clientAdapter) LoginURL(string) string                { return "" }
func (c clientAdapter) AccessTokenType() op.AccessTokenType   { return op.AccessTokenTypeJWT }
func (c clientAdapter) IDTokenLifetime() time.Duration        { return crypto.AccessTokenTTL }
func (c clientAdapter) DevMode() bool                         { return false }
func (c clientAdapter) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}
func (c clientAdapter) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}
func (c clientAdapter) IsScopeAllowed(string) bool          { return true }
func (c clientAdapter) IDTokenUserinfoClaimsAssertion() bool { return false }
func (c clientAdapter) ClockSkew() time.Duration            { return 30 * time.Second }

var errNotImplementedPhase3 = errors.New("not implemented until Phase 3 SSO")

// Storage implements op.Storage and op.ClientCredentialsStorage backed by
// Icarus's SQLRepository and KeyRing.
type Storage struct {
	Ring *crypto.KeyRing
	Repo *repository.SQLRepository
}

var (
	_ op.Storage                  = (*Storage)(nil)
	_ op.ClientCredentialsStorage = (*Storage)(nil)
)

func (s *Storage) Health(context.Context) error { return nil }

func (s *Storage) SigningKey(context.Context) (op.SigningKey, error) {
	if s.Ring == nil || s.Ring.Active.Private == nil {
		return nil, errors.New("no active signing key configured")
	}
	return signingKey{k: s.Ring.Active}, nil
}

func (s *Storage) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}

func (s *Storage) KeySet(context.Context) ([]op.Key, error) {
	if s.Ring == nil {
		return nil, errors.New("no signing key ring configured")
	}
	keys := make([]op.Key, 0, len(s.Ring.Keys))
	for _, k := range s.Ring.Keys {
		keys = append(keys, publicKey{k: k})
	}
	return keys, nil
}

func (s *Storage) GetClientByClientID(_ context.Context, clientID string) (op.Client, error) {
	c, err := s.Repo.GetClientByID(clientID)
	if err != nil {
		return nil, err
	}
	return clientAdapter{id: c.ClientID}, nil
}

func (s *Storage) AuthorizeClientIDSecret(context.Context, string, string) error {
	return oidc.ErrInvalidClient().WithDescription("client_secret authentication is not supported; use private_key_jwt")
}

func (s *Storage) GetKeyByIDAndClientID(_ context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	return nil, errors.New("use VerifyClientAssertion for PEM-backed clients")
}

func (s *Storage) ClientCredentials(context.Context, string, string) (op.Client, error) {
	return nil, oidc.ErrInvalidClient().WithDescription("client_secret authentication is not supported; use private_key_jwt")
}

func (s *Storage) ClientCredentialsTokenRequest(_ context.Context, clientID string, scopes []string) (op.TokenRequest, error) {
	return &clientCredentialsRequest{subject: clientID, scopes: scopes}, nil
}

func (s *Storage) CreateAuthRequest(context.Context, *oidc.AuthRequest, string) (op.AuthRequest, error) {
	return nil, errNotImplementedPhase3
}

func (s *Storage) AuthRequestByID(context.Context, string) (op.AuthRequest, error) {
	return nil, errNotImplementedPhase3
}

func (s *Storage) AuthRequestByCode(context.Context, string) (op.AuthRequest, error) {
	return nil, errNotImplementedPhase3
}

func (s *Storage) SaveAuthCode(context.Context, string, string) error {
	return errNotImplementedPhase3
}

func (s *Storage) DeleteAuthRequest(context.Context, string) error {
	return errNotImplementedPhase3
}

func (s *Storage) CreateAccessToken(context.Context, op.TokenRequest) (string, time.Time, error) {
	return "", time.Time{}, errNotImplementedPhase3
}

func (s *Storage) CreateAccessAndRefreshTokens(context.Context, op.TokenRequest, string) (string, string, time.Time, error) {
	return "", "", time.Time{}, errNotImplementedPhase3
}

func (s *Storage) TokenRequestByRefreshToken(context.Context, string) (op.RefreshTokenRequest, error) {
	return nil, errNotImplementedPhase3
}

func (s *Storage) TerminateSession(context.Context, string, string) error {
	return errNotImplementedPhase3
}

func (s *Storage) RevokeToken(context.Context, string, string, string) *oidc.Error {
	return oidc.ErrUnsupportedGrantType()
}

func (s *Storage) GetRefreshTokenInfo(context.Context, string, string) (string, string, error) {
	return "", "", op.ErrInvalidRefreshToken
}

func (s *Storage) SetUserinfoFromScopes(context.Context, *oidc.UserInfo, string, string, []string) error {
	return nil
}

func (s *Storage) SetUserinfoFromToken(context.Context, *oidc.UserInfo, string, string, string) error {
	return errNotImplementedPhase3
}

func (s *Storage) SetIntrospectionFromToken(context.Context, *oidc.IntrospectionResponse, string, string, string) error {
	return errNotImplementedPhase3
}

func (s *Storage) GetPrivateClaimsFromScopes(context.Context, string, string, []string) (map[string]any, error) {
	return nil, nil
}

func (s *Storage) ValidateJWTProfileScopes(_ context.Context, _ string, scopes []string) ([]string, error) {
	return scopes, nil
}

type clientCredentialsRequest struct {
	subject string
	scopes  []string
}

func (r *clientCredentialsRequest) GetSubject() string    { return r.subject }
func (r *clientCredentialsRequest) GetAudience() []string { return nil }
func (r *clientCredentialsRequest) GetScopes() []string   { return r.scopes }
