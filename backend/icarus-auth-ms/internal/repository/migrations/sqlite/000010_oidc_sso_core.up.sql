-- Phase 3 SSO OP core: OIDC client registry metadata, server-side IdP sessions,
-- and authorization-code + PKCE request state.

ALTER TABLE clients ADD COLUMN redirect_uris TEXT NOT NULL DEFAULT '[]';
ALTER TABLE clients ADD COLUMN post_logout_redirect_uris TEXT NOT NULL DEFAULT '[]';
ALTER TABLE clients ADD COLUMN backchannel_logout_uri TEXT NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN allowed_audiences TEXT NOT NULL DEFAULT '["icarus"]';
ALTER TABLE clients ADD COLUMN grant_types TEXT NOT NULL DEFAULT '["client_credentials"]';
ALTER TABLE clients ADD COLUMN client_type TEXT NOT NULL DEFAULT 'confidential';
ALTER TABLE clients ADD COLUMN first_party BOOLEAN NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS idp_sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    tenant_id TEXT NOT NULL DEFAULT '',
    module_code TEXT NOT NULL DEFAULT '',
    acr TEXT NOT NULL DEFAULT 'pwd',
    amr TEXT NOT NULL DEFAULT '["pwd"]',
    auth_time DATETIME NOT NULL,
    idle_expires_at DATETIME NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_idp_sessions_user_id ON idp_sessions (user_id);

CREATE TABLE IF NOT EXISTS oidc_auth_requests (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    response_type TEXT NOT NULL DEFAULT 'code',
    scopes TEXT NOT NULL DEFAULT '[]',
    state TEXT NOT NULL DEFAULT '',
    nonce TEXT NOT NULL DEFAULT '',
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL DEFAULT 'S256',
    tenant_id TEXT NOT NULL DEFAULT '',
    module_code TEXT NOT NULL DEFAULT '',
    user_id INTEGER,
    acr TEXT NOT NULL DEFAULT 'pwd',
    amr TEXT NOT NULL DEFAULT '["pwd"]',
    auth_time DATETIME,
    done BOOLEAN NOT NULL DEFAULT 0,
    code_hash TEXT NOT NULL DEFAULT '',
    code_expires_at DATETIME,
    code_used_at DATETIME,
    expires_at DATETIME NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(client_id) REFERENCES clients(client_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_oidc_auth_requests_code_hash ON oidc_auth_requests (code_hash);
