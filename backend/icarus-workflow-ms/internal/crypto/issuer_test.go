package crypto

// Security WP6 (F12): only tokens with iss "icarus-auth-ms" are accepted.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestWP6_VerifyTokenChecksIssuer(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(pubPEM) }))
	defer srv.Close()
	v := NewTokenVerifier(srv.URL + "/certs?format=pem")

	sign := func(iss string) string {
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
		return tok
	}
	if _, err := v.VerifyToken(sign(ExpectedIssuer)); err != nil {
		t.Errorf("iss %q: want accepted, got %v", ExpectedIssuer, err)
	}
	for _, iss := range []string{"", "someone-else", "svc-admin-ms"} {
		if _, err := v.VerifyToken(sign(iss)); err == nil {
			t.Errorf("iss %q: want rejected", iss)
		}
	}
}
