package tests

// RFC 9068 explicit JWT typing (typ: at+jwt) and RFC 9700 refresh-token family
// reuse detection.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"icarus-auth-ms/internal/crypto"
	common "icarus-common/crypto"
)

func TestRFC9068_ExplicitAccessTokenTyp(t *testing.T) {
	ts, _, tm, _, issuer := newWP6Server(t)

	tok, err := tm.Issue(crypto.Principal{
		ID:   "7c9e6679-7425-40de-944b-e07fc1f90ae7",
		Name: "alice",
		Type: crypto.PrincipalUser,
	}, crypto.Grants{})
	if err != nil {
		t.Fatal(err)
	}

	parsed, _, err := jwt.NewParser().ParseUnverified(tok, &common.CustomClaims{})
	if err != nil {
		t.Fatal(err)
	}
	if got := parsed.Header["typ"]; got != common.AccessTokenType {
		t.Fatalf("typ header: got %v, want %q", got, common.AccessTokenType)
	}

	// Token with wrong typ (plain JWT) must be rejected by both TokenManager and TokenVerifier.
	wrongTyp := jwt.NewWithClaims(jwt.SigningMethodRS256, common.CustomClaims{
		Type:              common.PrincipalUser,
		PreferredUsername: "alice",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "7c9e6679-7425-40de-944b-e07fc1f90ae7",
			Issuer:    issuer,
			Audience:  jwt.ClaimStrings{common.Audience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	})
	wrongTyp.Header["kid"] = tm.KeyID
	wrongTyp.Header["typ"] = "JWT"
	wrongStr, err := wrongTyp.SignedString(tm.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := tm.VerifyToken(wrongStr); err == nil {
		t.Error("TokenManager accepted token with typ=JWT; want rejected")
	}
	verifier := common.NewTokenVerifier(ts.URL + "/certs")
	if _, err := verifier.VerifyToken(wrongStr); err == nil {
		t.Error("TokenVerifier accepted token with typ=JWT; want rejected")
	}
}

func TestRFC9700_RefreshTokenReuseRevokesFamily(t *testing.T) {
	ts, repo, _, _, _ := newWP6Server(t)

	// Login to get initial refresh token (R1) in family F1.
	if err := seedTestAdmin(repo); err != nil {
		t.Fatal(err)
	}
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "admin123"})
	res, err := http.Post(ts.URL+"/api/v1/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("login status: got %d, want 200", res.StatusCode)
	}
	var loginResp struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&loginResp); err != nil {
		t.Fatal(err)
	}
	r1 := loginResp.RefreshToken

	// Rotate R1 -> R2.
	refresh := func(tok string) (int, string) {
		body, _ := json.Marshal(map[string]string{"refresh_token": tok})
		resp, err := http.Post(ts.URL+"/api/v1/refresh", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			RefreshToken string `json:"refresh_token"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out.RefreshToken
	}

	status, r2 := refresh(r1)
	if status != http.StatusOK || r2 == "" {
		t.Fatalf("first rotation failed: status=%d r2_empty=%v", status, r2 == "")
	}

	// Replaying R1 must fail with 401 and revoke the entire family (including R2).
	if st, _ := refresh(r1); st != http.StatusUnauthorized {
		t.Fatalf("replaying R1: got %d, want 401", st)
	}

	// R2 must now also be revoked.
	if st, _ := refresh(r2); st != http.StatusUnauthorized {
		t.Fatalf("using R2 after R1 reuse: got %d, want 401", st)
	}
}
