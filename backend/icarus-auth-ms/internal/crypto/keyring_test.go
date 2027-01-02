package crypto

// Phase 2 WP2: signing key ring loading, active-key rule and kid headers.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	common "icarus-common/crypto"
)

func writeRingKey(t *testing.T, dir, name string, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestWP2_RingActiveKeyRule(t *testing.T) {
	dir := t.TempDir()
	writeRingKey(t, dir, "2026-a.pem", 2048)

	// One key: it is active.
	ring, gen, err := LoadKeyRing(dir, "", false)
	if err != nil || gen || ring.Active.Kid != "2026-a" {
		t.Fatalf("single key: got ring=%v gen=%v err=%v", ring, gen, err)
	}

	// A second key is published but must not become active by itself.
	writeRingKey(t, dir, "2027-b.pem", 2048)
	if _, _, err := LoadKeyRing(dir, "", false); err == nil || !strings.Contains(err.Error(), "ICARUS_SIGNING_KEY_ACTIVE") {
		t.Errorf("two keys, no active: want refusal naming ICARUS_SIGNING_KEY_ACTIVE, got %v", err)
	}
	ring, _, err = LoadKeyRing(dir, "2026-a", false)
	if err != nil || ring.Active.Kid != "2026-a" || len(ring.Keys) != 2 {
		t.Fatalf("explicit active: got %+v err=%v", ring, err)
	}
	if _, ok := ring.Public("2027-b"); !ok {
		t.Error("inactive key must still be in the ring (published)")
	}
	if _, _, err := LoadKeyRing(dir, "nope", false); err == nil {
		t.Error("unknown active kid: want error")
	}
}

func TestWP2_RingRejectsBadFilesAndSkipsK8sEntries(t *testing.T) {
	dir := t.TempDir()
	writeRingKey(t, dir, "good.pem", 2048)
	// Kubernetes Secret volume layout: hidden ..data dir and timestamped dir.
	if err := os.MkdirAll(filepath.Join(dir, "..2026_12_31_00_00_00.1"), 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "README"), []byte("not a key"), 0600)
	if ring, _, err := LoadKeyRing(dir, "", false); err != nil || len(ring.Keys) != 1 {
		t.Fatalf("hidden/non-.pem entries must be skipped: ring=%v err=%v", ring, err)
	}

	weak := t.TempDir()
	writeRingKey(t, weak, "weak.pem", 1024)
	if _, _, err := LoadKeyRing(weak, "", false); err == nil || !strings.Contains(err.Error(), "bits") {
		t.Errorf("1024-bit key: want rejected, got %v", err)
	}

	badName := t.TempDir()
	writeRingKey(t, badName, "bad kid!.pem", 2048)
	if _, _, err := LoadKeyRing(badName, "", false); err == nil {
		t.Error("kid with invalid characters: want rejected")
	}
}

func TestWP2_RingGeneratesOnlyInDev(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ring")
	if _, _, err := LoadKeyRing(dir, "", false); !errors.Is(err, ErrSigningKeyMissing) {
		t.Fatalf("empty ring outside dev: want ErrSigningKeyMissing, got %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("nothing may be written outside dev")
	}
	ring, gen, err := LoadKeyRing(dir, "", true)
	if err != nil || !gen {
		t.Fatalf("dev: want generated, got gen=%v err=%v", gen, err)
	}
	again, gen2, err := LoadKeyRing(dir, "", true)
	if err != nil || gen2 || again.Active.Kid != ring.Active.Kid {
		t.Errorf("dev reload: want same key, not regenerated (gen=%v err=%v)", gen2, err)
	}
}

func TestWP2_GenerateRingKeyNaming(t *testing.T) {
	dir := t.TempDir()
	kid, path, err := GenerateRingKey(dir, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if !KidPattern.MatchString(kid) || len(kid) != len("20060102-")+8 || filepath.Base(path) != kid+".pem" {
		t.Errorf("unexpected kid/path %q %q", kid, path)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0600 {
		t.Errorf("key file mode %v, want 0600", info.Mode().Perm())
	}
	if _, _, err := GenerateRingKey(dir, 1024); err == nil {
		t.Error("1024-bit generation: want refused")
	}
}

func TestWP2_TokensCarryActiveKidAndVerifyAcrossRing(t *testing.T) {
	dir := t.TempDir()
	oldKey := writeRingKey(t, dir, "old.pem", 2048)
	writeRingKey(t, dir, "new.pem", 2048)

	// Before rotation: "old" signs.
	ring, _, err := LoadKeyRing(dir, "old", false)
	if err != nil {
		t.Fatal(err)
	}
	before := NewTokenManagerWithRing(ring, "icarus-auth-ms")
	oldTok, err := before.Issue(Principal{ID: "7c9e6679-7425-40de-944b-e07fc1f90ae7", Name: "alice", Type: PrincipalUser}, Grants{})
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, _ := jwt.NewParser().ParseUnverified(oldTok, &CustomClaims{})
	if parsed.Header["kid"] != "old" {
		t.Errorf("kid header: got %v, want old", parsed.Header["kid"])
	}

	// After activating "new", tokens signed by "old" (still published) verify.
	ring2, _, _ := LoadKeyRing(dir, "new", false)
	after := NewTokenManagerWithRing(ring2, "icarus-auth-ms")
	if _, err := after.VerifyToken(oldTok); err != nil {
		t.Errorf("token from the previous active key: want accepted during overlap, got %v", err)
	}
	newTok, _ := after.Issue(Principal{ID: "7c9e6679-7425-40de-944b-e07fc1f90ae7", Name: "alice", Type: PrincipalUser}, Grants{})
	if p, _, _ := jwt.NewParser().ParseUnverified(newTok, &CustomClaims{}); p.Header["kid"] != "new" {
		t.Errorf("after activation kid: got %v, want new", p.Header["kid"])
	}

	// Once "old" is removed from the ring, its tokens fail.
	_ = os.Remove(filepath.Join(dir, "old.pem"))
	ring3, _, _ := LoadKeyRing(dir, "", false)
	if _, err := NewTokenManagerWithRing(ring3, "icarus-auth-ms").VerifyToken(oldTok); err == nil {
		t.Error("token from a retired key: want rejected")
	}

	// No kid: rejected even when signed by a ring key with typ=at+jwt.
	bareTok := jwt.NewWithClaims(jwt.SigningMethodRS256, CustomClaims{Type: "user"})
	bareTok.Header["typ"] = common.AccessTokenType
	bare, _ := bareTok.SignedString(oldKey)
	if _, err := before.VerifyToken(bare); !errors.Is(err, common.ErrMissingKid) {
		t.Errorf("no kid: want ErrMissingKid, got %v", err)
	}
}

func TestWP2_SingleFileCompatUsesThumbprintKid(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m := NewTokenManager(key, &key.PublicKey, "icarus-auth-ms")
	if m.KeyID != common.Thumbprint(&key.PublicKey) || len(m.Ring.Keys) != 1 {
		t.Errorf("single-key manager: kid %q, ring %d keys", m.KeyID, len(m.Ring.Keys))
	}
}
