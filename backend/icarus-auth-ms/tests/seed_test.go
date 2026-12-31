package tests

import (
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
