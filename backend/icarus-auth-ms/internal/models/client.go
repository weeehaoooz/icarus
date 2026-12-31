package models

import "time"

type Client struct {
	// PublicID is the immutable UUID used as the token sub (Phase 2 WP3).
	PublicID  string    `json:"public_id"`
	ClientID  string    `json:"client_id"`
	PublicKey string    `json:"public_key"`
	CreatedAt time.Time `json:"created_at"`
	Roles     []string  `json:"roles,omitempty"`
}
