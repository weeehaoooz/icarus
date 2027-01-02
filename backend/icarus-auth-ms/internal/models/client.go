package models

import "time"

type Client struct {
	// PublicID is the immutable UUID used as the token sub (Phase 2 WP3).
	PublicID  string    `json:"public_id"`
	ClientID  string    `json:"client_id"`
	PublicKey string    `json:"public_key"`
	CreatedAt time.Time `json:"created_at"`
	Roles     []string  `json:"roles,omitempty"`
	// Phase 3 OIDC relying-party metadata.
	RedirectURIs           []string `json:"redirect_uris,omitempty"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitempty"`
	BackchannelLogoutURI   string   `json:"backchannel_logout_uri,omitempty"`
	AllowedAudiences       []string `json:"allowed_audiences,omitempty"`
	GrantTypes             []string `json:"grant_types,omitempty"`
	ClientType             string   `json:"client_type,omitempty"`
	FirstParty             bool     `json:"first_party"`
}
