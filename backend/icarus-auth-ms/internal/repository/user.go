package repository

import (
	"icarus-auth-ms/internal/models"
	"database/sql"
	"errors"
	"time"
)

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
	if r.driver == "postgres" {
		var id int64
		err := r.db.QueryRow(`
			INSERT INTO users (username, email, first_name, last_name, password_hash, is_active) 
			VALUES ($1, $2, $3, $4, $5, $6) 
			RETURNING id`,
			username, email, firstName, lastName, passwordHash, isActive).Scan(&id)
		if err != nil {
			return 0, err
		}
		return id, nil
	}

	result, err := r.db.Exec(`INSERT INTO users (username, email, first_name, last_name, password_hash, is_active) VALUES (?, ?, ?, ?, ?, ?)`, username, email, firstName, lastName, passwordHash, isActive)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

// GetUserByUsername retrieves a user.
func (r *SQLRepository) GetUserByUsername(username string) (*models.User, error) {
	var u models.User
	var emailVal, firstNameVal, lastNameVal sql.NullString

	if r.driver == "postgres" {
		row := r.db.QueryRow(`SELECT id, username, email, first_name, last_name, password_hash, is_active, must_change_password, created_at FROM users WHERE username = $1`, username)
		err := row.Scan(&u.ID, &u.Username, &emailVal, &firstNameVal, &lastNameVal, &u.PasswordHash, &u.IsActive, &u.MustChangePassword, &u.CreatedAt)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, errors.New("user not found")
			}
			return nil, err
		}
		u.Email = emailVal.String
		u.FirstName = firstNameVal.String
		u.LastName = lastNameVal.String

		return &u, nil
	}

	row := r.db.QueryRow(`SELECT id, username, email, first_name, last_name, password_hash, is_active, must_change_password, created_at FROM users WHERE username = ?`, username)

	var createdAtStr string
	err := row.Scan(&u.ID, &u.Username, &emailVal, &firstNameVal, &lastNameVal, &u.PasswordHash, &u.IsActive, &u.MustChangePassword, &createdAtStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("user not found")
		}
		return nil, err
	}

	u.Email = emailVal.String
	u.FirstName = firstNameVal.String
	u.LastName = lastNameVal.String

	u.CreatedAt, err = parseTime(createdAtStr)
	if err != nil {
		u.CreatedAt = time.Now()
	}

	return &u, nil
}

// GetUserByID retrieves a user by ID.
func (r *SQLRepository) GetUserByID(id int64) (*models.User, error) {
	var u models.User
	var emailVal, firstNameVal, lastNameVal sql.NullString

	if r.driver == "postgres" {
		row := r.db.QueryRow(`SELECT id, username, email, first_name, last_name, password_hash, is_active, must_change_password, created_at FROM users WHERE id = $1`, id)
		err := row.Scan(&u.ID, &u.Username, &emailVal, &firstNameVal, &lastNameVal, &u.PasswordHash, &u.IsActive, &u.MustChangePassword, &u.CreatedAt)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, errors.New("user not found")
			}
			return nil, err
		}
		u.Email = emailVal.String
		u.FirstName = firstNameVal.String
		u.LastName = lastNameVal.String

		return &u, nil
	}

	row := r.db.QueryRow(`SELECT id, username, email, first_name, last_name, password_hash, is_active, must_change_password, created_at FROM users WHERE id = ?`, id)

	var createdAtStr string
	err := row.Scan(&u.ID, &u.Username, &emailVal, &firstNameVal, &lastNameVal, &u.PasswordHash, &u.IsActive, &u.MustChangePassword, &createdAtStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("user not found")
		}
		return nil, err
	}

	u.Email = emailVal.String
	u.FirstName = firstNameVal.String
	u.LastName = lastNameVal.String

	u.CreatedAt, err = parseTime(createdAtStr)
	if err != nil {
		u.CreatedAt = time.Now()
	}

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
