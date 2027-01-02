package crypto

import (
	"crypto/rsa"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TokenVerifier verifies auth-ms access tokens against its JWKS, selecting the
// key by kid (see keyset.go for the cache and refetch policy).
type TokenVerifier struct {
	mu          sync.Mutex
	certsURL    string
	keys        map[string]*rsa.PublicKey
	fetchedAt   time.Time
	lastAttempt time.Time
	lastErr     error

	// Optional overrides (zero = defaults).
	TTL        time.Duration // JWKS cache lifetime (DefaultJWKSTTL)
	MinRefetch time.Duration // min gap between refetches for unknown kids (DefaultUnknownKidRefetch)
	HTTPClient *http.Client
}

func NewTokenVerifier(certsURL string) *TokenVerifier {
	return &TokenVerifier{
		certsURL: certsURL,
	}
}

func (v *TokenVerifier) VerifyToken(tokenStr string) (*CustomClaims, error) {
	// kid-selected JWKS key (Phase 2 WP2) + iss, aud, exp/nbf (Phase 2 WP3) + typ: at+jwt (RFC 9068).
	token, err := jwt.ParseWithClaims(tokenStr, &CustomClaims{}, func(token *jwt.Token) (interface{}, error) {
		if err := ValidateAccessTokenType(token); err != nil {
			return nil, err
		}
		return v.keyFunc(token)
	}, ValidationOptions()...)
	if err != nil {
		return nil, err
	}

	if claims, ok := token.Claims.(*CustomClaims); ok && token.Valid {
		return claims, nil
	}
	return nil, errors.New("invalid token")
}
