package models

import "time"

// UserTOTP holds a user's encrypted TOTP enrollment state (Phase 4 WP3).
type UserTOTP struct {
	UserID           int64      `json:"user_id"`
	SecretCiphertext string     `json:"-"`
	Enabled          bool       `json:"enabled"`
	LastUsedStep     int64      `json:"-"`
	CreatedAt        time.Time  `json:"created_at"`
	EnabledAt        *time.Time `json:"enabled_at,omitempty"`
}
