package tests

import (
	"testing"

	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/repository"

	"golang.org/x/crypto/bcrypt"
)

// seedTestAdmin creates the platform admin "admin" / "admin123" that the black-box
// tests log in with. Production has no default admin: see internal/bootstrap (WP4).
func seedTestAdmin(repo *repository.SQLRepository) error {
	hash, err := bcrypt.GenerateFromPassword([]byte("admin123"), bcrypt.MinCost)
	if err != nil {
		return err
	}
	id, err := repo.CreateUser("admin", "admin@example.com", "System", "Admin", string(hash))
	if err != nil {
		return err
	}
	return repo.AssignPlatformAdminRole(id)
}

// userToken mints an access token for an existing user, as login would: sub is the
// user's public UUID (Phase 2 WP3).
func userToken(t *testing.T, repo *repository.SQLRepository, tm *crypto.TokenManager, username string, g crypto.Grants) string {
	t.Helper()
	u, err := repo.GetUserByUsername(username)
	if err != nil {
		t.Fatalf("userToken: %v", err)
	}
	tok, err := tm.Issue(crypto.Principal{ID: u.PublicID, Name: u.Username, Type: crypto.PrincipalUser}, g)
	if err != nil {
		t.Fatalf("userToken: %v", err)
	}
	return tok
}

// principalToken mints a token for an arbitrary principal (which may not exist).
func principalToken(t *testing.T, tm *crypto.TokenManager, id, name, typ string, g crypto.Grants) string {
	t.Helper()
	tok, err := tm.Issue(crypto.Principal{ID: id, Name: name, Type: typ}, g)
	if err != nil {
		t.Fatalf("principalToken: %v", err)
	}
	return tok
}
