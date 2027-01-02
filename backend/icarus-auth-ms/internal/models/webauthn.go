package models

import "time"

// WebAuthnCredential holds a registered passkey/WebAuthn credential (Phase 5 WP3).
type WebAuthnCredential struct {
	ID             string     `json:"id"`
	UserID         int64      `json:"-"`
	Name           string     `json:"name"`
	CredentialJSON string     `json:"-"`
	SignCount      uint32     `json:"sign_count"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
}
