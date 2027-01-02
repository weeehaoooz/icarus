package crypto

import (
	"errors"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// AccessTokenType is the RFC 9068 explicit JWT typ header for access tokens.
const AccessTokenType = "at+jwt"

// ErrInvalidTokenType is returned when an access token lacks typ: at+jwt.
var ErrInvalidTokenType = errors.New("invalid or missing token typ header: expected at+jwt")

// ValidateAccessTokenType checks that a JWT header carries typ: at+jwt
// (RFC 8725 §3.11 / RFC 9068 §2.1) so ID tokens, client assertions, and plain
// JWTs cannot be confused with access tokens.
func ValidateAccessTokenType(token *jwt.Token) error {
	typ, _ := token.Header["typ"].(string)
	if !strings.EqualFold(strings.TrimSpace(typ), AccessTokenType) {
		return ErrInvalidTokenType
	}
	return nil
}

// Principal types carried in the principal_type claim.
const (
	PrincipalUser   = "user"
	PrincipalClient = "client"
)

// ActorClaim identifies the acting party (RFC 8693 `act` claim) in an
// exchanged delegation token: sub is the acting client's immutable public UUID.
type ActorClaim struct {
	Subject           string `json:"sub"`
	PreferredUsername string `json:"preferred_username,omitempty"`
}

// CustomClaims is the Icarus access-token claim set (Phase 2 WP3).
//
//   - sub: the principal's immutable public UUID (users.public_id / clients.public_id),
//     never the username or client_id, which can change or collide.
//   - preferred_username: the username or client_id, for display only.
//   - principal_type: "user" or "client". The Go field keeps the name Type so
//     middleware reads claims.Type; the old "type" JSON claim is gone.
//   - aud is always ["icarus"] for console/service tokens (or the target audience
//     for RFC 8693 exchanged tokens); iss is ICARUS_ISSUER; jti, nbf, iat and exp are set.
type CustomClaims struct {
	Type              string      `json:"principal_type"` // PrincipalUser or PrincipalClient
	PreferredUsername string      `json:"preferred_username,omitempty"`
	Email             string      `json:"email,omitempty"`
	Groups            []string    `json:"groups,omitempty"`
	TenantID          string      `json:"tenant_id,omitempty"`
	ModuleCode        string      `json:"module_code,omitempty"`
	Roles             []string    `json:"roles,omitempty"`
	Permissions       []string    `json:"permissions,omitempty"`
	OwnedModules      []string    `json:"owned_modules,omitempty"`
	Act               *ActorClaim `json:"act,omitempty"`
	jwt.RegisteredClaims
}

// Name returns preferred_username, falling back to sub: use it wherever a
// human-readable actor is logged or shown.
func (c *CustomClaims) Name() string {
	if c == nil {
		return ""
	}
	if c.PreferredUsername != "" {
		return c.PreferredUsername
	}
	return c.Subject
}
