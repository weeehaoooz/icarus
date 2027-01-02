package models

import "time"

type User struct {
	ID           int64     `json:"id"`
	// PublicID is the immutable UUID used as the token sub (Phase 2 WP3).
	PublicID     string    `json:"public_id"`
	Username     string    `json:"username"`
	Email        string    `json:"email"`
	FirstName    string    `json:"first_name"`
	LastName     string    `json:"last_name"`
	PasswordHash string    `json:"-"`
	IsActive     bool      `json:"is_active"`
	// MustChangePassword is set on bootstrapped admins (Security WP4, F8). Until the
	// user changes their password, login and refresh issue tokens with no roles.
	MustChangePassword bool `json:"must_change_password"`
	CreatedAt    time.Time `json:"created_at"`
	Roles        []string  `json:"roles,omitempty"`
}
