package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// MinSigningKeyBits is the smallest RSA signing key auth-ms accepts (Security WP7, F13).
const MinSigningKeyBits = 2048

// ErrSigningKeyMissing means the signing key file does not exist and generation is not allowed.
var ErrSigningKeyMissing = errors.New("signing key not found")

// LoadSigningKey loads the RSA private key that signs tokens from path (PEM,
// PKCS#1 "RSA PRIVATE KEY" or PKCS#8 "PRIVATE KEY"). The public key is derived
// from it, never read from a separate file, so the two can't disagree.
//
// If the file is missing it is generated (2048-bit, mode 0600) only when
// allowGenerate is true (ICARUS_ENV=dev); otherwise ErrSigningKeyMissing is
// returned and the caller must refuse to start. Keys under MinSigningKeyBits
// are rejected.
func LoadSigningKey(path string, allowGenerate bool) (key *rsa.PrivateKey, generated bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if !allowGenerate {
			return nil, false, fmt.Errorf("%w at %s", ErrSigningKeyMissing, path)
		}
		key, err = generateSigningKey(path)
		return key, err == nil, err
	}
	if err != nil {
		return nil, false, fmt.Errorf("failed to read signing key %s: %w", path, err)
	}
	key, err = parseRSAPrivateKey(data)
	if err != nil {
		return nil, false, fmt.Errorf("signing key %s: %w", path, err)
	}
	if bits := key.N.BitLen(); bits < MinSigningKeyBits {
		return nil, false, fmt.Errorf("signing key %s is %d bits; at least %d required", path, bits, MinSigningKeyBits)
	}
	if err := key.Validate(); err != nil {
		return nil, false, fmt.Errorf("signing key %s is invalid: %w", path, err)
	}
	return key, false, nil
}

func parseRSAPrivateKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("not a PEM file")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("PKCS#8 key is not RSA")
		}
		return rk, nil
	default:
		return nil, fmt.Errorf("unsupported PEM type %q", block.Type)
	}
}

func generateSigningKey(path string) (*rsa.PrivateKey, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("failed to create keys directory: %w", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, MinSigningKeyBits)
	if err != nil {
		return nil, fmt.Errorf("failed to generate RSA key: %w", err)
	}
	privPem := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(path, privPem, 0600); err != nil {
		return nil, fmt.Errorf("failed to write signing key: %w", err)
	}
	return key, nil
}

// LoadOrGenerateKeys loads <keysDir>/app.rsa, generating it if missing. It is
// for tests and dev tooling only; the server uses LoadSigningKey, which never
// generates outside ICARUS_ENV=dev.
func LoadOrGenerateKeys(keysDir string) (*rsa.PrivateKey, *rsa.PublicKey, error) {
	key, _, err := LoadSigningKey(filepath.Join(keysDir, "app.rsa"), true)
	if err != nil {
		return nil, nil, err
	}
	return key, &key.PublicKey, nil
}
