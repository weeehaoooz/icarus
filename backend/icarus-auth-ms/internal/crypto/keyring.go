package crypto

// Signing key ring (Phase 2 WP2).
//
// ICARUS_SIGNING_KEYS_DIR holds one RSA private key per file, named
// <kid>.pem (PKCS#1 or #8, >= MinSigningKeyBits). Every key in the directory
// is published in the JWKS; exactly one signs new tokens:
//
//   - ICARUS_SIGNING_KEY_ACTIVE names it (it must exist);
//   - if unset, the ring must hold exactly one key, which is active.
//
// There is deliberately no "newest wins" rule: during rotation a new key must
// be published before it signs anything, so activating it is always explicit.
//
// A missing or empty directory is filled with one generated key only when
// generation is allowed (ICARUS_ENV=dev); otherwise loading fails.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	common "icarus-common/crypto"
)

// KidPattern is what a kid (and so a key file name without .pem) may contain.
var KidPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// SigningKey is one key of the ring.
type SigningKey struct {
	Kid     string
	Private *rsa.PrivateKey
}

// KeyRing is the set of published signing keys plus the active one.
type KeyRing struct {
	Keys   []SigningKey // sorted by kid
	Active SigningKey
}

// SingleKeyRing wraps one key (the WP7 single-file layout) in a ring. Its kid
// is the RFC 7638 thumbprint, so it is stable across restarts.
func SingleKeyRing(key *rsa.PrivateKey) *KeyRing {
	k := SigningKey{Kid: common.Thumbprint(&key.PublicKey), Private: key}
	return &KeyRing{Keys: []SigningKey{k}, Active: k}
}

// Public returns the public key for kid.
func (r *KeyRing) Public(kid string) (*rsa.PublicKey, bool) {
	for _, k := range r.Keys {
		if k.Kid == kid {
			return &k.Private.PublicKey, true
		}
	}
	return nil, false
}

// LoadKeyRing loads every <kid>.pem in dir and picks the active key (see the
// package comment). generated reports whether a dev key was created.
func LoadKeyRing(dir, activeKid string, allowGenerate bool) (ring *KeyRing, generated bool, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("failed to read signing keys dir %s: %w", dir, err)
	}

	var keys []SigningKey
	for _, e := range entries {
		name := e.Name()
		// Skip hidden entries (Kubernetes Secret volumes add ..data and
		// timestamped dirs) and anything that isn't <kid>.pem.
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".pem") {
			continue
		}
		kid := strings.TrimSuffix(name, ".pem")
		if !KidPattern.MatchString(kid) {
			return nil, false, fmt.Errorf("signing key file %q: kid must match %s", name, KidPattern)
		}
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			continue
		}
		key, err := readSigningKeyFile(path)
		if err != nil {
			return nil, false, err
		}
		keys = append(keys, SigningKey{Kid: kid, Private: key})
	}

	if len(keys) == 0 {
		if !allowGenerate {
			return nil, false, fmt.Errorf("%w: no <kid>.pem files in %s", ErrSigningKeyMissing, dir)
		}
		kid, _, err := GenerateRingKey(dir, MinSigningKeyBits)
		if err != nil {
			return nil, false, err
		}
		key, err := readSigningKeyFile(filepath.Join(dir, kid+".pem"))
		if err != nil {
			return nil, false, err
		}
		keys = []SigningKey{{Kid: kid, Private: key}}
		generated = true
	}

	sort.Slice(keys, func(i, j int) bool { return keys[i].Kid < keys[j].Kid })
	ring = &KeyRing{Keys: keys}
	switch {
	case activeKid != "":
		found := false
		for _, k := range keys {
			if k.Kid == activeKid {
				ring.Active, found = k, true
			}
		}
		if !found {
			return nil, false, fmt.Errorf("active signing key %q not found in %s", activeKid, dir)
		}
	case len(keys) == 1:
		ring.Active = keys[0]
	default:
		kids := make([]string, len(keys))
		for i, k := range keys {
			kids[i] = k.Kid
		}
		return nil, false, fmt.Errorf("%d signing keys in %s (%s): set ICARUS_SIGNING_KEY_ACTIVE to the one that signs", len(keys), dir, strings.Join(kids, ", "))
	}
	return ring, generated, nil
}

// GenerateRingKey writes a new RSA key to dir as <kid>.pem (mode 0600) and
// returns its kid: <UTC yyyymmdd>-<first 8 chars of the RFC 7638 thumbprint>.
// It never overwrites an existing file.
func GenerateRingKey(dir string, bits int) (kid, path string, err error) {
	if bits < MinSigningKeyBits {
		return "", "", fmt.Errorf("key size %d below minimum %d", bits, MinSigningKeyBits)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", fmt.Errorf("failed to create signing keys dir: %w", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate RSA key: %w", err)
	}
	kid = time.Now().UTC().Format("20060102") + "-" + common.Thumbprint(&key.PublicKey)[:8]
	path = filepath.Join(dir, kid+".pem")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", "", fmt.Errorf("failed to create %s: %w", path, err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}); err != nil {
		return "", "", fmt.Errorf("failed to write %s: %w", path, err)
	}
	return kid, path, nil
}

// readSigningKeyFile parses and checks one existing key file.
func readSigningKeyFile(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read signing key %s: %w", path, err)
	}
	key, err := parseRSAPrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("signing key %s: %w", path, err)
	}
	if bits := key.N.BitLen(); bits < MinSigningKeyBits {
		return nil, fmt.Errorf("signing key %s is %d bits; at least %d required", path, bits, MinSigningKeyBits)
	}
	if err := key.Validate(); err != nil {
		return nil, fmt.Errorf("signing key %s is invalid: %w", path, err)
	}
	return key, nil
}
