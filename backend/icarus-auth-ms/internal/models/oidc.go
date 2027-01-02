package models

import "time"

// IdPSession represents an authenticated browser session on the Icarus OP origin.
// The ID stored in the database is the SHA-256 hash of the HttpOnly cookie value.
type IdPSession struct {
	ID            string     `json:"id"`
	UserID        int64      `json:"user_id"`
	TenantID      string     `json:"tenant_id,omitempty"`
	ModuleCode    string     `json:"module_code,omitempty"`
	ACR           string     `json:"acr"`
	AMR           []string   `json:"amr"`
	AuthTime      time.Time  `json:"auth_time"`
	IdleExpiresAt time.Time  `json:"idle_expires_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	CreatedAt     time.Time  `json:"created_at"`
}

// OIDCAuthRequest represents an in-flight /authorize request (code + PKCE S256 only).
type OIDCAuthRequest struct {
	ID                  string     `json:"id"`
	ClientID            string     `json:"client_id"`
	RedirectURI         string     `json:"redirect_uri"`
	ResponseType        string     `json:"response_type"`
	Scopes              []string   `json:"scopes"`
	State               string     `json:"state,omitempty"`
	Nonce               string     `json:"nonce,omitempty"`
	CodeChallenge       string     `json:"code_challenge"`
	CodeChallengeMethod string     `json:"code_challenge_method"`
	TenantID            string     `json:"tenant_id,omitempty"`
	ModuleCode          string     `json:"module_code,omitempty"`
	UserID              int64      `json:"user_id,omitempty"`
	ACR                 string     `json:"acr,omitempty"`
	AMR                 []string   `json:"amr,omitempty"`
	AuthTime            *time.Time `json:"auth_time,omitempty"`
	Done                bool       `json:"done"`
	CodeHash            string     `json:"-"`
	CodeExpiresAt       *time.Time `json:"-"`
	CodeUsedAt          *time.Time `json:"-"`
	ExpiresAt           time.Time  `json:"expires_at"`
	CreatedAt           time.Time  `json:"created_at"`
}
