// Package svcclients registers the in-cluster service clients (svc-admin-ms,
// svc-workflow-ms, ...) that call auth-ms's internal routes.
//
// Each service's RSA private key is a file <client_id>.pem in one directory (a
// Kubernetes Secret in Helm). auth-ms derives the public keys, creates or updates the
// clients, and grants them the icarus:internal role. auth-ms already signs every
// token, so reading these keys does not extend what it can do.
package svcclients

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
	"strings"

	"icarus-auth-ms/internal/models"
	"icarus-common/authz"
)

// Role is the internal-routes role, by ID (token roles are role IDs since Phase 2 WP4).
const Role = authz.InternalRole

var clientIDPattern = regexp.MustCompile(`^svc-[a-z0-9-]+$`)

// Repo is the subset of the repository the bootstrap needs.
type Repo interface {
	GetClientByID(clientID string) (*models.Client, error)
	CreateClient(clientID, publicKey string) error
	UpdateClientKey(clientID, publicKey string) error
	GetClientRoleIDs(clientID string) ([]string, error)
	AssignClientRoles(clientID string, roles []string) error
	EnsureGlobalRole(id, moduleID, name, description string) error
}

// Bootstrap registers every <client_id>.pem in dir. Client IDs listed in generate
// get a new key written to dir first if theirs is missing (local development only).
// It returns the registered client IDs.
func Bootstrap(repo Repo, dir string, generate []string) ([]string, error) {
	if dir == "" {
		return nil, nil
	}
	for _, id := range generate {
		if err := generateIfMissing(dir, id); err != nil {
			return nil, err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read service keys dir: %w", err)
	}
	var done []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".pem") {
			continue // includes the ..data links in mounted Secrets
		}
		id := strings.TrimSuffix(name, ".pem")
		if !clientIDPattern.MatchString(id) {
			return nil, fmt.Errorf("service key %q: client id must match %s", name, clientIDPattern)
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		pub, err := publicPEM(raw)
		if err != nil {
			return nil, fmt.Errorf("service key %q: %w", name, err)
		}
		if err := register(repo, id, pub); err != nil {
			return nil, fmt.Errorf("register %s: %w", id, err)
		}
		done = append(done, id)
	}
	return done, nil
}

func register(repo Repo, id, pub string) error {
	existing, err := repo.GetClientByID(id)
	switch {
	case err != nil:
		if err := repo.CreateClient(id, pub); err != nil {
			return err
		}
	case existing.PublicKey != pub:
		// The key file is the source of truth (e.g. a rotated Secret).
		if err := repo.UpdateClientKey(id, pub); err != nil {
			return err
		}
	}
	if err := repo.EnsureGlobalRole(Role, "icarus-auth-ms", "icarus:internal", "Service-to-service access to internal routes"); err != nil {
		return err
	}
	roles, err := repo.GetClientRoleIDs(id)
	if err != nil {
		return err
	}
	for _, r := range roles {
		if r == Role {
			return nil
		}
	}
	return repo.AssignClientRoles(id, append(roles, Role))
}

// ParsePrivateKey reads a PKCS#1 or PKCS#8 RSA private key PEM.
func ParsePrivateKey(raw []byte) (*rsa.PrivateKey, error) {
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

func publicPEM(raw []byte) (string, error) {
	k, err := ParsePrivateKey(raw)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

func generateIfMissing(dir, id string) error {
	if !clientIDPattern.MatchString(id) {
		return fmt.Errorf("client id %q must match %s", id, clientIDPattern)
	}
	path := filepath.Join(dir, id+".pem")
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	return os.WriteFile(path, data, 0o600)
}
