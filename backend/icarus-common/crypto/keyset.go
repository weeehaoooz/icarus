package crypto

// Key selection for TokenVerifier (Phase 2 WP2): keys come from auth-ms's JWKS
// and are selected by the token's `kid` header.
//
//   - The JWKS is cached for DefaultJWKSTTL, then refetched on next use (a
//     failed refetch keeps the cached keys).
//   - A token whose kid isn't cached triggers at most one refetch per
//     DefaultUnknownKidRefetch, so a rotated-in key is picked up quickly but
//     junk kids can't force a fetch per request.
//   - Tokens without a kid are rejected.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"crypto/rsa"

	"github.com/golang-jwt/jwt/v5"
)

const (
	DefaultJWKSTTL           = 10 * time.Minute
	DefaultUnknownKidRefetch = 30 * time.Second
)

// ErrMissingKid is returned for a token with no kid header.
var ErrMissingKid = errors.New("token has no kid header")

// jwksURL turns a configured certs URL into the JWKS URL: the legacy
// "?format=pem" query (single active key only) is dropped.
func jwksURL(certsURL string) string {
	u, err := url.Parse(certsURL)
	if err != nil {
		return certsURL
	}
	q := u.Query()
	q.Del("format")
	u.RawQuery = q.Encode()
	return u.String()
}

// keyFunc selects the verification key for a token by its kid.
func (v *TokenVerifier) keyFunc(token *jwt.Token) (interface{}, error) {
	if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
		return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
	}
	kid, _ := token.Header["kid"].(string)
	if kid == "" {
		return nil, ErrMissingKid
	}
	return v.keyForKid(kid)
}

func (v *TokenVerifier) keyForKid(kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := time.Now()
	if v.keys == nil || now.Sub(v.fetchedAt) >= v.ttl() {
		v.refreshLocked(now)
	}
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	if now.Sub(v.lastAttempt) >= v.minRefetch() {
		v.refreshLocked(now)
		if k, ok := v.keys[kid]; ok {
			return k, nil
		}
	}
	if v.keys == nil && v.lastErr != nil {
		return nil, v.lastErr
	}
	return nil, fmt.Errorf("unknown signing key id %q", kid)
}

func (v *TokenVerifier) ttl() time.Duration {
	if v.TTL > 0 {
		return v.TTL
	}
	return DefaultJWKSTTL
}

func (v *TokenVerifier) minRefetch() time.Duration {
	if v.MinRefetch > 0 {
		return v.MinRefetch
	}
	return DefaultUnknownKidRefetch
}

// refreshLocked fetches the JWKS; on failure the cached keys are kept.
func (v *TokenVerifier) refreshLocked(now time.Time) {
	v.lastAttempt = now
	keys, err := v.fetchJWKS()
	if err != nil {
		v.lastErr = err
		return
	}
	v.keys, v.fetchedAt, v.lastErr = keys, now, nil
}

func (v *TokenVerifier) fetchJWKS() (map[string]*rsa.PublicKey, error) {
	primary := jwksURL(v.certsURL)
	urls := []string{primary}
	// Accept either mount of the endpoint (auth-ms serves both).
	if strings.Contains(primary, "/api/v1/certs") {
		urls = append(urls, strings.Replace(primary, "/api/v1/certs", "/certs", 1))
	} else if strings.Contains(primary, "/certs") {
		urls = append(urls, strings.Replace(primary, "/certs", "/api/v1/certs", 1))
	}

	client := v.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	var lastErr error
	for _, target := range urls {
		keys, err := fetchJWKSFrom(client, target)
		if err == nil {
			return keys, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func fetchJWKSFrom(client *http.Client, target string) (map[string]*rsa.PublicKey, error) {
	resp, err := client.Get(target)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS from %s: %w", target, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read JWKS from %s: %w", target, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch JWKS from %s: HTTP %d", target, resp.StatusCode)
	}
	var set JWKS
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("parse JWKS from %s: %w", target, err)
	}
	keys := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kid == "" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		pub, err := k.RSAPublicKey()
		if err != nil {
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("JWKS from %s has no usable RS256 signing keys", target)
	}
	return keys, nil
}
