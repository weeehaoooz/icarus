package handler

// Security WP1 (F2): only user tokens pass the user/admin middleware. A client token
// carries a client_id in sub and must never be treated as that username.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"icarus-common/crypto"
	"icarus-common/securitylog"

	"github.com/golang-jwt/jwt/v5"
)

func TestMiddlewareRejectsClientTokens(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	certs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(pubPEM) }))
	defer certs.Close()

	s := &HandlerServer{Verifier: crypto.NewTokenVerifier(certs.URL + "/certs?format=pem"), SecLogger: securitylog.NewLogger("test")}
	sign := func(typ string) string {
		tok, err := jwt.NewWithClaims(jwt.SigningMethodRS256, crypto.CustomClaims{
			Type:  typ,
			Roles: []string{"admin"},
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:   "admin",
				Issuer:    testIssuer,
				Audience:  jwt.ClaimStrings{crypto.Audience},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			},
		}).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	ok := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }

	for _, mw := range []struct {
		name string
		wrap func(http.HandlerFunc) http.HandlerFunc
	}{
		{"ModuleAccessRequired", s.ModuleAccessRequired},
		{"PlatformAdminRequired", s.PlatformAdminRequired},
	} {
		for _, tc := range []struct {
			typ  string
			want int
		}{{"user", http.StatusOK}, {"client", http.StatusUnauthorized}, {"", http.StatusUnauthorized}} {
			req := httptest.NewRequest("GET", "/x", nil)
			req.Header.Set("Authorization", "Bearer "+sign(tc.typ))
			rec := httptest.NewRecorder()
			mw.wrap(ok)(rec, req)
			if rec.Code != tc.want {
				t.Errorf("%s with type=%q token (roles=[admin]): want %d, got %d", mw.name, tc.typ, tc.want, rec.Code)
			}
		}
	}
}
