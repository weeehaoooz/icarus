package crypto

// Security WP6 (F12): auth-ms only accepts tokens carrying its own iss.

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestWP6_VerifyTokenChecksIssuer(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := NewTokenManager(key, &key.PublicKey, "icarus-auth-ms")

	good, err := m.GenerateUserToken("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.VerifyToken(good); err != nil {
		t.Errorf("own token: want accepted, got %v", err)
	}
	for _, iss := range []string{"", "someone-else"} {
		tok, err := jwt.NewWithClaims(jwt.SigningMethodRS256, CustomClaims{
			Type: "user",
			RegisteredClaims: jwt.RegisteredClaims{
				Subject: "alice", Issuer: iss,
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			},
		}).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.VerifyToken(tok); err == nil {
			t.Errorf("iss %q: want rejected", iss)
		}
	}
}
