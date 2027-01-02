package crypto

// Phase 2 WP3: every token auth-ms issues carries sub=<public UUID>, iss, aud=icarus,
// jti, nbf/iat/exp, preferred_username and principal_type; VerifyToken checks iss,
// aud, exp and nbf.

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	common "icarus-common/crypto"
)

const testIssuer = "https://id.example.test"

func newTestManager(t *testing.T) (*TokenManager, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return NewTokenManager(key, &key.PublicKey, testIssuer), key
}

func TestP2WP3_IssuedClaims(t *testing.T) {
	m, _ := newTestManager(t)
	p := Principal{ID: "7c9e6679-7425-40de-944b-e07fc1f90ae7", Name: "alice", Type: PrincipalUser, Email: "alice@example.com", Groups: []string{"eng"}}
	tok, err := m.Issue(p, Grants{Roles: []string{"admin"}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := m.VerifyToken(tok)
	if err != nil {
		t.Fatalf("own token rejected: %v", err)
	}
	if c.Subject != p.ID || c.PreferredUsername != "alice" || c.Type != PrincipalUser || c.Email != p.Email || len(c.Groups) != 1 {
		t.Errorf("identity claims wrong: %+v", c)
	}
	if c.Issuer != testIssuer || len(c.Audience) != 1 || c.Audience[0] != common.Audience {
		t.Errorf("iss/aud wrong: iss=%q aud=%v", c.Issuer, c.Audience)
	}
	if c.ID == "" || c.NotBefore == nil || c.IssuedAt == nil || c.ExpiresAt == nil {
		t.Errorf("jti/nbf/iat/exp missing: %+v", c.RegisteredClaims)
	}
	if ttl := c.ExpiresAt.Sub(c.IssuedAt.Time); ttl != AccessTokenTTL {
		t.Errorf("ttl = %v, want %v", ttl, AccessTokenTTL)
	}
	tok2, _ := m.Issue(p, Grants{})
	c2, _ := m.VerifyToken(tok2)
	if c2 == nil || c2.ID == c.ID {
		t.Errorf("jti must be unique per token")
	}

	for _, bad := range []Principal{
		{ID: "", Name: "alice", Type: PrincipalUser},
		{ID: p.ID, Name: "", Type: PrincipalUser},
		{ID: p.ID, Name: "alice", Type: "service"},
	} {
		if _, err := m.Issue(bad, Grants{}); err == nil {
			t.Errorf("Issue(%+v): want error", bad)
		}
	}
}

func TestP2WP3_VerifyTokenRejectsForeignOrUntimelyTokens(t *testing.T) {
	m, key := newTestManager(t)
	base := func() CustomClaims {
		now := time.Now()
		return CustomClaims{Type: PrincipalUser, PreferredUsername: "alice", RegisteredClaims: jwt.RegisteredClaims{
			Subject: "7c9e6679-7425-40de-944b-e07fc1f90ae7", Issuer: testIssuer, Audience: jwt.ClaimStrings{common.Audience},
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), NotBefore: jwt.NewNumericDate(now), IssuedAt: jwt.NewNumericDate(now),
		}}
	}
	sign := func(c CustomClaims) string {
		jt := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
		jt.Header["typ"] = common.AccessTokenType
		jt.Header["kid"] = m.KeyID // right key and kid (WP2), so only the claim under test can fail
		s, err := jt.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if _, err := m.VerifyToken(sign(base())); err != nil {
		t.Fatalf("good token rejected: %v", err)
	}
	for name, mutate := range map[string]func(*CustomClaims){
		"old iss icarus-auth-ms": func(c *CustomClaims) { c.Issuer = "icarus-auth-ms" },
		"no iss":                 func(c *CustomClaims) { c.Issuer = "" },
		"no aud":                 func(c *CustomClaims) { c.Audience = nil },
		"aud nomos":              func(c *CustomClaims) { c.Audience = jwt.ClaimStrings{"nomos"} },
		"nbf in future":          func(c *CustomClaims) { c.NotBefore = jwt.NewNumericDate(time.Now().Add(5 * time.Minute)) },
		"no exp":                 func(c *CustomClaims) { c.ExpiresAt = nil },
	} {
		c := base()
		mutate(&c)
		if _, err := m.VerifyToken(sign(c)); err == nil {
			t.Errorf("%s: want rejected", name)
		}
	}
}
