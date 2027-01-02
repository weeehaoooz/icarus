-- Phase 2 WP6: jti replay store for RFC 7523 private_key_jwt client assertions.
CREATE TABLE IF NOT EXISTS used_client_assertion_jtis (
    jti TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_used_client_assertion_jtis_expires_at
    ON used_client_assertion_jtis (expires_at);
