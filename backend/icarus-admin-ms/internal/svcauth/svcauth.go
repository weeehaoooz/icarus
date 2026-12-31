// Package svcauth authenticates this service to auth-ms's internal routes (Security
// WP2, F4). It runs the client-assertion flow with the service's own RSA key, caches
// the short-lived client token and adds it to outgoing internal requests.
//
// NOTE: this package is copied across icarus-admin-ms and icarus-workflow-ms; change
// both copies together.
package svcauth

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ErrNotConfigured is returned when no service identity is configured. Internal
// calls then fail closed instead of going out unauthenticated.
var ErrNotConfigured = errors.New("service auth not configured (ICARUS_SERVICE_CLIENT_ID / ICARUS_SERVICE_KEY_FILE)")

type Client struct {
	authURL  string
	clientID string
	key      *rsa.PrivateKey
	http     *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// New builds a client that fetches tokens from authURL (auth-ms internal listener).
func New(authURL, clientID string, key *rsa.PrivateKey) *Client {
	return &Client{authURL: authURL, clientID: clientID, key: key, http: &http.Client{Timeout: 10 * time.Second}}
}

// FromEnv reads ICARUS_SERVICE_CLIENT_ID and ICARUS_SERVICE_KEY_FILE. It returns
// (nil, nil) when neither is set; a nil *Client fails every call with ErrNotConfigured.
func FromEnv(authURL string) (*Client, error) {
	id, file := os.Getenv("ICARUS_SERVICE_CLIENT_ID"), os.Getenv("ICARUS_SERVICE_KEY_FILE")
	if id == "" && file == "" {
		return nil, nil
	}
	if id == "" || file == "" {
		return nil, errors.New("set both ICARUS_SERVICE_CLIENT_ID and ICARUS_SERVICE_KEY_FILE")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read service key: %w", err)
	}
	key, err := parsePrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("service key %s: %w", file, err)
	}
	return New(authURL, id, key), nil
}

// Do sends req with a service token. A 401 drops the cached token so the next call
// fetches a fresh one.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if c == nil {
		return nil, ErrNotConfigured
	}
	tok, err := c.Token()
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.http.Do(req)
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		c.mu.Lock()
		c.token = ""
		c.mu.Unlock()
	}
	return resp, err
}

func (c *Client) Get(url string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

func (c *Client) Post(url, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodPost, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	return c.Do(req)
}

// Token returns a cached client token, fetching a new one shortly before expiry.
func (c *Client) Token() (string, error) {
	if c == nil {
		return "", ErrNotConfigured
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expiry) {
		return c.token, nil
	}
	jti := make([]byte, 16)
	_, _ = rand.Read(jti)
	now := time.Now()
	assertion, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer:    c.clientID,
		Subject:   c.clientID,
		Audience:  jwt.ClaimStrings{"icarus-auth-ms"},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
		ID:        hex.EncodeToString(jti),
	}).SignedString(c.key)
	if err != nil {
		return "", err
	}
	body, _ := json.Marshal(map[string]string{"client_assertion": assertion})
	resp, err := c.http.Post(c.authURL+"/api/v1/client/token", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("fetch service token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch service token: auth-ms returned %d", resp.StatusCode)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   string `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.AccessToken == "" {
		return "", errors.New("fetch service token: bad response")
	}
	ttl := 300
	if n, err := strconv.Atoi(out.ExpiresIn); err == nil && n > 0 {
		ttl = n
	}
	c.token = out.AccessToken
	c.expiry = now.Add(time.Duration(ttl)*time.Second - 30*time.Second)
	return c.token, nil
}

func parsePrivateKey(raw []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("not PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("not an RSA private key")
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA private key")
	}
	return rk, nil
}
