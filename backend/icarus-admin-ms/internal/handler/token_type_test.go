package handler

// Security WP1 (F2): only user tokens pass the user/admin middleware. A client token
// carries a client_id in sub and must never be treated as that username.

import (
	"icarus-common/crypto/cryptotest"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"icarus-common/crypto"
	"icarus-common/securitylog"

	"github.com/golang-jwt/jwt/v5"
)

func TestMiddlewareRejectsClientTokens(t *testing.T) {
	ks := cryptotest.NewKeyServer(t)

	s := &HandlerServer{Verifier: crypto.NewTokenVerifier(ks.URL), SecLogger: securitylog.NewLogger("test")}
	sign := func(typ string) string {
		tok, err := ks.Sign(jwt.NewWithClaims(jwt.SigningMethodRS256, crypto.CustomClaims{
			Type:  typ,
			Roles: []string{"icarus-auth-ms:admin"},
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:   "admin",
				Issuer:    testIssuer,
				Audience:  jwt.ClaimStrings{crypto.Audience},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			},
		}))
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
