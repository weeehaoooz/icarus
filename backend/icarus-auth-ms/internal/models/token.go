package models

import "time"

type RefreshToken struct {
	Token     string    `json:"token"`
	UserID    int64     `json:"user_id"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
	// Scope the refresh token was issued for (Phase 2 WP4); empty = system scope.
	TenantID   string `json:"tenant_id,omitempty"`
	ModuleCode string `json:"module_code,omitempty"`
}
