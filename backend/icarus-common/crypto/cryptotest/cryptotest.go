// Package cryptotest is a test helper: a fake auth-ms JWKS endpoint plus a
// signer that stamps the matching kid, for tests that need tokens a
// TokenVerifier accepts.
package cryptotest

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"icarus-common/crypto"
)

// KeyServer serves a JWKS at URL (any path) and signs tokens with Key/Kid.
type KeyServer struct {
	URL string
	Key *rsa.PrivateKey
	Kid string

	mu    sync.Mutex
	keys  map[string]*rsa.PublicKey
	Hits  int // JWKS fetches served
	close func()
}

// NewKeyServer starts a JWKS server with one fresh 2048-bit key; it is closed
// when the test ends.
func NewKeyServer(t testing.TB) *KeyServer {
	t.Helper()
	ks := &KeyServer{keys: map[string]*rsa.PublicKey{}}
	ks.Key, ks.Kid = ks.AddKey(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ks.mu.Lock()
		defer ks.mu.Unlock()
		ks.Hits++
		set := crypto.JWKS{}
		for kid, pub := range ks.keys {
			set.Keys = append(set.Keys, crypto.RSAPublicJWK(pub, kid))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	ks.URL, ks.close = srv.URL+"/api/v1/certs", srv.Close
	t.Cleanup(srv.Close)
	return ks
}

// AddKey generates and publishes another key, returning it and its kid.
func (ks *KeyServer) AddKey(t testing.TB) (*rsa.PrivateKey, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	kid := crypto.Thumbprint(&k.PublicKey)
	ks.mu.Lock()
	ks.keys[kid] = &k.PublicKey
	ks.mu.Unlock()
	return k, kid
}

// RemoveKey stops publishing kid.
func (ks *KeyServer) RemoveKey(kid string) {
	ks.mu.Lock()
	delete(ks.keys, kid)
	ks.mu.Unlock()
}

// Sign stamps the server's kid on token and signs it with the server's key.
func (ks *KeyServer) Sign(token *jwt.Token) (string, error) {
	return SignWith(token, ks.Key, ks.Kid)
}

// SignWith stamps typ=at+jwt and kid on token and signs it with key.
func SignWith(token *jwt.Token, key *rsa.PrivateKey, kid string) (string, error) {
	token.Header["typ"] = crypto.AccessTokenType
	token.Header["kid"] = kid
	return token.SignedString(key)
}
