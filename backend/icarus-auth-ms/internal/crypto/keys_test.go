package crypto

// Security WP7 (F13): the signing key comes from a file (a Secret in Helm) and is
// generated only in dev.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeKey(t *testing.T, path string, block *pem.Block) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWP7_MissingKeyOutsideDevIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.rsa")
	if _, _, err := LoadSigningKey(path, false); !errors.Is(err, ErrSigningKeyMissing) {
		t.Fatalf("want ErrSigningKeyMissing, got %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("no key may be written outside dev")
	}
}

func TestWP7_DevGeneratesOnceThenReloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "app.rsa")
	k1, gen, err := LoadSigningKey(path, true)
	if err != nil || !gen {
		t.Fatalf("dev: want generated key, got gen=%v err=%v", gen, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("generated key must be mode 0600: %v %v", fi, err)
	}
	k2, gen, err := LoadSigningKey(path, false)
	if err != nil || gen {
		t.Fatalf("reload: want existing key, got gen=%v err=%v", gen, err)
	}
	if !k1.Equal(k2) {
		t.Fatalf("reloaded key differs from the generated one")
	}
}

func TestWP7_ExistingKeysLoadPKCS1AndPKCS8(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p1 := filepath.Join(dir, "pkcs1.pem")
	writeKey(t, p1, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	p8 := filepath.Join(dir, "pkcs8.pem")
	writeKey(t, p8, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	for _, p := range []string{p1, p8} {
		got, gen, err := LoadSigningKey(p, false)
		if err != nil || gen || !got.Equal(key) {
			t.Errorf("%s: want the supplied key, got gen=%v err=%v", filepath.Base(p), gen, err)
		}
	}
}

func TestWP7_WeakOrBadKeyIsRefused(t *testing.T) {
	dir := t.TempDir()
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(dir, "weak.pem")
	writeKey(t, pw, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(weak)})
	if _, _, err := LoadSigningKey(pw, true); err == nil {
		t.Errorf("1024-bit key: want error")
	}
	pg := filepath.Join(dir, "garbage.pem")
	if err := os.WriteFile(pg, []byte("not a key"), 0600); err != nil {
		t.Fatal(err)
	}
	// A present-but-broken file must never be replaced by a generated key, even in dev.
	if _, _, err := LoadSigningKey(pg, true); err == nil {
		t.Errorf("garbage key: want error")
	}
	if b, _ := os.ReadFile(pg); string(b) != "not a key" {
		t.Errorf("broken key file was overwritten")
	}
}
