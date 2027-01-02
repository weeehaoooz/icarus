// Package mfa implements RFC 6238 TOTP, AES-256-GCM secret encryption, and
// single-use recovery codes using the Go standard library only.
package mfa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// PeriodSeconds is the standard RFC 6238 TOTP time-step duration.
	PeriodSeconds = 30
	// Digits is the standard 6-digit TOTP length.
	Digits = 6
	// DefaultRecoveryCodeCount is the number of single-use recovery codes issued.
	DefaultRecoveryCodeCount = 8
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret creates a 160-bit random secret encoded as unpadded Base32.
func GenerateSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return b32.EncodeToString(raw), nil
}

// ProvisioningURI returns an otpauth:// URI for authenticator apps.
func ProvisioningURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{
		"secret":    {secret},
		"issuer":    {issuer},
		"algorithm": {"SHA1"},
		"digits":    {fmt.Sprintf("%d", Digits)},
		"period":    {fmt.Sprintf("%d", PeriodSeconds)},
	}
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

// GenerateCode computes the 6-digit RFC 6238 TOTP code for secret at time at.
func GenerateCode(secret string, at time.Time) (string, error) {
	return codeForStep(secret, at.Unix()/PeriodSeconds)
}

func codeForStep(secret string, step int64) (string, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := b32.DecodeString(norm)
	if err != nil {
		return "", fmt.Errorf("invalid base32 secret: %w", err)
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(step))

	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	truncated := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	otp := truncated % 1_000_000
	return fmt.Sprintf("%06d", otp), nil
}

// VerifyCode validates a 6-digit TOTP code allowing ±1 time step of clock skew.
// Any step <= lastUsedStep is rejected to prevent replay within the same window.
// Returns the matched step on success.
func VerifyCode(secret, code string, now time.Time, lastUsedStep int64) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != Digits {
		return 0, false
	}
	currentStep := now.Unix() / PeriodSeconds
	for _, delta := range []int64{-1, 0, 1} {
		step := currentStep + delta
		if step <= lastUsedStep {
			continue
		}
		expected, err := codeForStep(secret, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// EncryptSecret encrypts plaintext with AES-256-GCM and returns base64(nonce||ciphertext).
func EncryptSecret(key [32]byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret decodes base64(nonce||ciphertext) and decrypts with AES-256-GCM.
func DecryptSecret(key [32]byte, encoded string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ciphertext too short")
	}
	plain, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// GenerateRecoveryCodes creates n high-entropy human-readable codes (XXXX-XXXX-XXXX).
func GenerateRecoveryCodes(n int) ([]string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // excludes ambiguous 0/O/1/I
	codes := make([]string, 0, n)
	for i := 0; i < n; i++ {
		raw := make([]byte, 12)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		var b strings.Builder
		for j, v := range raw {
			if j == 4 || j == 8 {
				b.WriteByte('-')
			}
			b.WriteByte(alphabet[int(v)%len(alphabet)])
		}
		codes = append(codes, b.String())
	}
	return codes, nil
}

// HashRecoveryCode normalizes and SHA-256 hashes a recovery code for storage.
func HashRecoveryCode(code string) string {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}
