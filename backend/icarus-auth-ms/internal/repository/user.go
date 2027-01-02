package repository

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"icarus-auth-ms/internal/models"
)

// NewPublicID returns a random RFC 4122 version 4 UUID: the immutable public
// identifier of a user or client, carried as the token sub (Phase 2 WP3).
func NewPublicID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// CreateUser inserts a user with active status defaulting to true.
func (r *SQLRepository) CreateUser(username, email, firstName, lastName, passwordHash string) (int64, error) {
	return r.CreateUserWithStatus(username, email, firstName, lastName, passwordHash, true)
}

// ErrPrincipalNameTaken is returned when a username would collide with a client_id
// or a client_id with a username. Users and clients share the token `sub` namespace,
// so the same name must never exist as both.
var ErrPrincipalNameTaken = errors.New("name is already used by another user or client")

// CreateUserWithStatus inserts a user with explicit active status.
func (r *SQLRepository) CreateUserWithStatus(username, email, firstName, lastName, passwordHash string, isActive bool) (int64, error) {
	if taken, err := r.ClientExists(username); err != nil {
		return 0, err
	} else if taken {
		return 0, ErrPrincipalNameTaken
	}
	publicID := NewPublicID()
	if r.driver == "postgres" {
		var id int64
		err := r.db.QueryRow(`
			INSERT INTO users (public_id, username, email, first_name, last_name, password_hash, is_active)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			RETURNING id`,
			publicID, username, email, firstName, lastName, passwordHash, isActive).Scan(&id)
		if err != nil {
			return 0, err
		}
		return id, nil
	}

	result, err := r.db.Exec(`INSERT INTO users (public_id, username, email, first_name, last_name, password_hash, is_active) VALUES (?, ?, ?, ?, ?, ?, ?)`, publicID, username, email, firstName, lastName, passwordHash, isActive)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

// GetUserByUsername retrieves a user by login name.
func (r *SQLRepository) GetUserByUsername(username string) (*models.User, error) {
	return r.getUserWhere("username", username)
}

// GetUserByID retrieves a user by internal row ID.
func (r *SQLRepository) GetUserByID(id int64) (*models.User, error) {
	return r.getUserWhere("id", id)
}

// GetUserByPublicID retrieves a user by the immutable public UUID carried as the
// token sub (Phase 2 WP3). Every lookup from token claims goes through here.
func (r *SQLRepository) GetUserByPublicID(publicID string) (*models.User, error) {
	if publicID == "" {
		return nil, errors.New("user not found")
	}
	return r.getUserWhere("public_id", publicID)
}

// getUserWhere loads one user; col is one of the fixed names above, never user input.
func (r *SQLRepository) getUserWhere(col string, val interface{}) (*models.User, error) {
	var u models.User
	var emailVal, firstNameVal, lastNameVal, publicIDVal sql.NullString
	q := `SELECT id, public_id, username, email, first_name, last_name, password_hash, is_active, must_change_password, created_at FROM users WHERE ` + col + ` = ?`
	if r.driver == "postgres" {
		q = strings.Replace(q, "?", "$1", 1)
	}
	row := r.db.QueryRow(q, val)

	var err error
	if r.driver == "postgres" {
		err = row.Scan(&u.ID, &publicIDVal, &u.Username, &emailVal, &firstNameVal, &lastNameVal, &u.PasswordHash, &u.IsActive, &u.MustChangePassword, &u.CreatedAt)
	} else {
		var createdAtStr string
		err = row.Scan(&u.ID, &publicIDVal, &u.Username, &emailVal, &firstNameVal, &lastNameVal, &u.PasswordHash, &u.IsActive, &u.MustChangePassword, &createdAtStr)
		if err == nil {
			if u.CreatedAt, err = parseTime(createdAtStr); err != nil {
				u.CreatedAt, err = time.Now(), nil
			}
		}
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("user not found")
		}
		return nil, err
	}
	u.PublicID = publicIDVal.String
	u.Email = emailVal.String
	u.FirstName = firstNameVal.String
	u.LastName = lastNameVal.String
	return &u, nil
}

// SetUserPassword replaces a user's password hash and sets must_change_password.
func (r *SQLRepository) SetUserPassword(id int64, passwordHash string, mustChange bool) error {
	var err error
	if r.driver == "postgres" {
		_, err = r.db.Exec(`UPDATE users SET password_hash = $1, must_change_password = $2 WHERE id = $3`, passwordHash, mustChange, id)
	} else {
		_, err = r.db.Exec(`UPDATE users SET password_hash = ?, must_change_password = ? WHERE id = ?`, passwordHash, mustChange, id)
	}
	return err
}
