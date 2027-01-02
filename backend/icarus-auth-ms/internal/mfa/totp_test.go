package mfa

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestTOTP_GenerateVerifyAndReplayProtection(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	code, err := GenerateCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 6 {
		t.Fatalf("expected 6-digit code, got %q", code)
	}

	step, ok := VerifyCode(secret, code, now, 0)
	if !ok {
		t.Fatal("expected valid TOTP code to verify")
	}
	// Replaying the same step must be rejected.
	if _, ok := VerifyCode(secret, code, now, step); ok {
		t.Fatal("replayed TOTP code must be rejected")
	}
	// Wrong code must be rejected.
	if _, ok := VerifyCode(secret, "000000", now, 0); ok && code != "000000" {
		t.Fatal("wrong TOTP code must be rejected")
	}
	// Clock skew of +30s is accepted when step > lastUsedStep.
	if skewStep, ok := VerifyCode(secret, code, now.Add(30*time.Second), step-1); !ok || skewStep != step {
		t.Fatalf("expected ±1 step tolerance, got ok=%v step=%d want=%d", ok, skewStep, step)
	}
	// Provisioning URI carries required otpauth parameters.
	uri := ProvisioningURI("Icarus", "alice", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("unexpected otpauth URI: %q", uri)
	}
}

func TestSecretEncryptionRoundTrip(t *testing.T) {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	secret := "JBSWY3DPEHPK3PXP"
	enc, err := EncryptSecret(key, secret)
	if err != nil {
		t.Fatal(err)
	}
	if enc == secret || strings.Contains(enc, secret) {
		t.Fatal("encrypted secret must not contain plaintext")
	}
	dec, err := DecryptSecret(key, enc)
	if err != nil {
		t.Fatal(err)
	}
	if dec != secret {
		t.Fatalf("decrypted mismatch: got %q want %q", dec, secret)
	}
	// Wrong key fails authentication.
	key[0] ^= 0xff
	if _, err := DecryptSecret(key, enc); err == nil {
		t.Fatal("decrypting with wrong key must fail")
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, err := GenerateRecoveryCodes(DefaultRecoveryCodeCount)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != DefaultRecoveryCodeCount {
		t.Fatalf("want %d recovery codes, got %d", DefaultRecoveryCodeCount, len(codes))
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 14 { // XXXX-XXXX-XXXX
			t.Fatalf("unexpected recovery code format: %q", c)
		}
		h := HashRecoveryCode(c)
		if seen[h] {
			t.Fatalf("duplicate recovery code generated")
		}
		seen[h] = true
		// Hyphens and casing are normalized when hashing.
		if HashRecoveryCode(strings.ToLower(strings.ReplaceAll(c, "-", ""))) != h {
			t.Fatalf("recovery code normalization mismatch for %q", c)
		}
	}
}
