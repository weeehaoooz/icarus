-- Phase 4 WP3: TOTP MFA (RFC 6238) with encrypted secrets and single-use recovery codes.
CREATE TABLE IF NOT EXISTS user_mfa_totp (
    user_id BIGINT PRIMARY KEY,
    secret_ciphertext TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    last_used_step BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    enabled_at TIMESTAMPTZ,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS user_mfa_recovery_codes (
    id TEXT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    code_hash TEXT NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_user_mfa_recovery_codes_user_id
    ON user_mfa_recovery_codes (user_id);
