-- Phase 5 WP3: Passkeys / WebAuthn credentials and single-use ceremony sessions.
CREATE TABLE IF NOT EXISTS user_webauthn_credentials (
    id TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    name TEXT NOT NULL DEFAULT 'Passkey',
    credential_json TEXT NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMPTZ,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_user_webauthn_credentials_user_id
    ON user_webauthn_credentials (user_id);

CREATE TABLE IF NOT EXISTS webauthn_sessions (
    id TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL DEFAULT 0,
    kind TEXT NOT NULL,
    session_json TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);
