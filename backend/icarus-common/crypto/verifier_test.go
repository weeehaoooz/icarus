package crypto

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// The PEM format is no longer read by verifiers (Phase 2 WP2); key selection,
// legacy URLs and fallbacks are covered in keyset_test.go.
func TestTokenVerifier_JWKSClaims(t *testing.T) {
	j := newTestJWKS(t)
	key := j.add("default")
	verifier := NewTokenVerifier(j.srv.URL + "/api/v1/certs")

	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, CustomClaims{
		Type:  "user",
		Roles: []string{"admin"},
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "admin",
			Issuer:    testIssuer,
			Audience:  jwt.ClaimStrings{Audience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	})
	tok.Header["typ"] = AccessTokenType
	tok.Header["kid"] = "default"
	tokenStr, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}
	parsed, err := verifier.VerifyToken(tokenStr)
	if err != nil {
		t.Fatalf("failed to verify token with JWKS: %v", err)
	}
	if parsed.Subject != "admin" || parsed.Type != "user" || len(parsed.Roles) != 1 {
		t.Errorf("unexpected claims: %+v", parsed)
	}
}
