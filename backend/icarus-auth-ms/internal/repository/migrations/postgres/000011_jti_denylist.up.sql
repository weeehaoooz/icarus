-- Phase 4 WP1: jti denylist for revoked access tokens (RFC 7662 introspection & RFC 7009 revocation).
CREATE TABLE IF NOT EXISTS revoked_access_jtis (
    jti TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_revoked_access_jtis_expires_at
    ON revoked_access_jtis (expires_at);
