package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	common "icarus-common/crypto"
)

// CustomClaims is the shared Icarus token claims type (icarus-common/crypto),
// so auth-ms signs exactly what admin-ms and workflow-ms verify.
type CustomClaims = common.CustomClaims

// Principal types (principal_type claim), re-exported for auth-ms callers.
const (
	PrincipalUser   = common.PrincipalUser
	PrincipalClient = common.PrincipalClient
)

type TokenManager struct {
	// PrivateKey/PublicKey/KeyID are the ring's active key (Phase 2 WP2).
	PrivateKey *rsa.PrivateKey
	PublicKey  *rsa.PublicKey
	KeyID      string
	Ring       *KeyRing
	Issuer     string
}

type ClientPublicKeyProvider interface {
	GetClientPublicKey(clientID string) (string, error)
}

// NewTokenManager signs with a single key (kid = its RFC 7638 thumbprint).
// pubKey is ignored: the public key is always derived from privKey.
func NewTokenManager(privKey *rsa.PrivateKey, pubKey *rsa.PublicKey, issuer string) *TokenManager {
	return NewTokenManagerWithRing(SingleKeyRing(privKey), issuer)
}

// NewTokenManagerWithRing signs with ring.Active and verifies against every key in the ring.
func NewTokenManagerWithRing(ring *KeyRing, issuer string) *TokenManager {
	return &TokenManager{
		PrivateKey: ring.Active.Private,
		PublicKey:  &ring.Active.Private.PublicKey,
		KeyID:      ring.Active.Kid,
		Ring:       ring,
		Issuer:     issuer,
	}
}

// sign signs claims with the active key and stamps its kid and RFC 9068 typ in the header.
func (m *TokenManager) sign(claims jwt.Claims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["typ"] = common.AccessTokenType
	token.Header["kid"] = m.KeyID
	return token.SignedString(m.PrivateKey)
}

// AccessTokenTTL is the lifetime of every access token.
const AccessTokenTTL = 5 * time.Minute

// ExchangedTokenTTL is the shorter lifetime of RFC 8693 delegated tokens.
const ExchangedTokenTTL = 2 * time.Minute

// Principal is who a token is issued to (Phase 2 WP3). ID is the immutable public
// UUID and becomes sub; Name (username or client_id) becomes preferred_username.
type Principal struct {
	ID     string
	Name   string
	Type   string // common.PrincipalUser or common.PrincipalClient
	Email  string
	Groups []string
}

// Grants are the authorization claims resolved for a token.
type Grants struct {
	TenantID     string
	ModuleCode   string
	Roles        []string
	Permissions  []string
	OwnedModules []string
}

// Issue signs a 5-minute access token: sub=p.ID, iss=m.Issuer, aud=icarus, a fresh
// jti, and nbf/iat=now. Every token auth-ms issues goes through here.
func (m *TokenManager) Issue(p Principal, g Grants) (string, error) {
	return m.issueWith(p, g, common.Audience, nil, AccessTokenTTL)
}

// IssueExchanged signs a short-lived RFC 8693 delegated access token targeted at
// audience (defaults to common.Audience) and stamped with the acting party claim.
func (m *TokenManager) IssueExchanged(p Principal, g Grants, audience string, act *common.ActorClaim) (string, error) {
	if audience == "" {
		audience = common.Audience
	}
	return m.issueWith(p, g, audience, act, ExchangedTokenTTL)
}

func (m *TokenManager) issueWith(p Principal, g Grants, audience string, act *common.ActorClaim, ttl time.Duration) (string, error) {
	if p.ID == "" || p.Name == "" {
		return "", errors.New("token principal must have an id and a name")
	}
	if p.Type != common.PrincipalUser && p.Type != common.PrincipalClient {
		return "", fmt.Errorf("unknown principal type %q", p.Type)
	}
	jti, err := newJTI()
	if err != nil {
		return "", err
	}
	now := time.Now()
	claims := CustomClaims{
		Type:              p.Type,
		PreferredUsername: p.Name,
		Email:             p.Email,
		Groups:            p.Groups,
		TenantID:          g.TenantID,
		ModuleCode:        g.ModuleCode,
		Roles:             g.Roles,
		Permissions:       g.Permissions,
		OwnedModules:      g.OwnedModules,
		Act:               act,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   p.ID,
			Issuer:    m.Issuer,
			Audience:  jwt.ClaimStrings{audience},
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			NotBefore: jwt.NewNumericDate(now),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        jti,
		},
	}
	return m.sign(claims)
}

func newJTI() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (m *TokenManager) validationOptions() []jwt.ParserOption {
	return []jwt.ParserOption{
		jwt.WithIssuer(m.Issuer),
		jwt.WithAudience(common.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(common.Leeway),
		jwt.WithValidMethods([]string{"RS256"}),
	}
}

// VerifyToken verifies an access token auth-ms issued.
func (m *TokenManager) VerifyToken(tokenStr string) (*CustomClaims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &CustomClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		if err := common.ValidateAccessTokenType(token); err != nil {
			return nil, err
		}
		// Phase 2 WP2: select the ring key by kid; tokens without one are rejected.
		kid, _ := token.Header["kid"].(string)
		if kid == "" {
			return nil, common.ErrMissingKid
		}
		pub, ok := m.Ring.Public(kid)
		if !ok {
			return nil, fmt.Errorf("unknown signing key id %q", kid)
		}
		return pub, nil
	}, m.validationOptions()...) // iss, aud=icarus, exp/nbf/iat (Phase 2 WP3)
	if err != nil {
		return nil, err
	}

	if claims, ok := token.Claims.(*CustomClaims); ok && token.Valid {
		return claims, nil
	}
	return nil, errors.New("invalid token claims")
}

// VerifyClientAssertion parses and verifies a client assertion JWT.
func (m *TokenManager) VerifyClientAssertion(assertion string, provider ClientPublicKeyProvider) (string, error) {
	var claims jwt.RegisteredClaims
	_, _, err := jwt.NewParser().ParseUnverified(assertion, &claims)
	if err != nil {
		return "", fmt.Errorf("failed to parse unverified assertion: %w", err)
	}

	clientID := claims.Issuer
	if clientID == "" {
		clientID = claims.Subject
	}
	if clientID == "" {
		return "", errors.New("assertion must contain issuer or subject identifying the client")
	}

	// Fetch client public key PEM
	pubKeyPEM, err := provider.GetClientPublicKey(clientID)
	if err != nil {
		return "", fmt.Errorf("failed to retrieve client public key: %w", err)
	}

	// Decode PEM
	block, _ := pem.Decode([]byte(pubKeyPEM))
	if block == nil {
		return "", errors.New("failed to decode client public key PEM")
	}

	// Parse RSA public key
	clientPubKey, err := x509.ParsePKCS1PublicKey(block.Bytes)
	if err != nil {
		pub, errPKIX := x509.ParsePKIXPublicKey(block.Bytes)
		if errPKIX != nil {
			return "", fmt.Errorf("failed to parse client public key: %w", errPKIX)
		}
		var ok bool
		clientPubKey, ok = pub.(*rsa.PublicKey)
		if !ok {
			return "", errors.New("client public key is not an RSA public key")
		}
	}

	// Verify JWT assertion signature and claims
	var verifiedClaims jwt.RegisteredClaims
	token, err := jwt.ParseWithClaims(assertion, &verifiedClaims, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected client signing method: %v", token.Header["alg"])
		}
		return clientPubKey, nil
	})
	if err != nil {
		return "", fmt.Errorf("failed to verify client assertion signature: %w", err)
	}

	if !token.Valid {
		return "", errors.New("client assertion token is invalid")
	}

	now := time.Now()
	if verifiedClaims.ExpiresAt == nil || verifiedClaims.ExpiresAt.Before(now) {
		return "", errors.New("client assertion token has expired")
	}

	return clientID, nil
}
