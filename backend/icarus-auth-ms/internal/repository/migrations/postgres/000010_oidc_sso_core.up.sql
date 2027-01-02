-- Phase 3 SSO OP core: OIDC client registry metadata, server-side IdP sessions,
-- and authorization-code + PKCE request state.

ALTER TABLE clients ADD COLUMN IF NOT EXISTS redirect_uris TEXT NOT NULL DEFAULT '[]';
ALTER TABLE clients ADD COLUMN IF NOT EXISTS post_logout_redirect_uris TEXT NOT NULL DEFAULT '[]';
ALTER TABLE clients ADD COLUMN IF NOT EXISTS backchannel_logout_uri TEXT NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN IF NOT EXISTS allowed_audiences TEXT NOT NULL DEFAULT '["icarus"]';
ALTER TABLE clients ADD COLUMN IF NOT EXISTS grant_types TEXT NOT NULL DEFAULT '["client_credentials"]';
ALTER TABLE clients ADD COLUMN IF NOT EXISTS client_type TEXT NOT NULL DEFAULT 'confidential';
ALTER TABLE clients ADD COLUMN IF NOT EXISTS first_party BOOLEAN NOT NULL DEFAULT TRUE;

CREATE TABLE IF NOT EXISTS idp_sessions (
    id TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    tenant_id TEXT NOT NULL DEFAULT '',
    module_code TEXT NOT NULL DEFAULT '',
    acr TEXT NOT NULL DEFAULT 'pwd',
    amr TEXT NOT NULL DEFAULT '["pwd"]',
    auth_time TIMESTAMPTZ NOT NULL,
    idle_expires_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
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
    user_id BIGINT,
    acr TEXT NOT NULL DEFAULT 'pwd',
    amr TEXT NOT NULL DEFAULT '["pwd"]',
    auth_time TIMESTAMPTZ,
    done BOOLEAN NOT NULL DEFAULT FALSE,
    code_hash TEXT NOT NULL DEFAULT '',
    code_expires_at TIMESTAMPTZ,
    code_used_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(client_id) REFERENCES clients(client_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_oidc_auth_requests_code_hash ON oidc_auth_requests (code_hash);
