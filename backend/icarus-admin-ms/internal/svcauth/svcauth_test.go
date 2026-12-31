package svcauth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// Fetches a token with a valid assertion, caches it, and sends it as a bearer.
func TestClientFetchesCachesAndSendsToken(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	var tokenCalls int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/client/token", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&tokenCalls, 1)
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		claims := jwt.RegisteredClaims{}
		if _, err := jwt.ParseWithClaims(body["client_assertion"], &claims, func(*jwt.Token) (interface{}, error) { return &key.PublicKey, nil }); err != nil || claims.Subject != "svc-test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok-1", "expires_in": "300"})
	})
	var seen []string
	mux.HandleFunc("GET /target", func(w http.ResponseWriter, r *http.Request) { seen = append(seen, r.Header.Get("Authorization")) })
	ts := httptest.NewServer(mux)
	defer ts.Close()

	c := New(ts.URL, "svc-test", key)
	for i := 0; i < 3; i++ {
		resp, err := c.Get(ts.URL + "/target")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if tokenCalls != 1 {
		t.Errorf("token fetched %d times, want 1 (cached)", tokenCalls)
	}
	for _, h := range seen {
		if h != "Bearer tok-1" {
			t.Errorf("Authorization = %q", h)
		}
	}
}

// An unconfigured client fails closed instead of sending unauthenticated calls.
func TestNilClientFailsClosed(t *testing.T) {
	var c *Client
	if _, err := c.Get("http://127.0.0.1:1/x"); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("nil client Get: err = %v, want ErrNotConfigured", err)
	}
}
