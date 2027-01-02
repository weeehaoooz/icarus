-- RFC 9700 refresh-token rotation & reuse detection: group rotated tokens into
-- families and keep used tokens instead of deleting them so replay revokes the family.
ALTER TABLE refresh_tokens ADD COLUMN family_id TEXT NOT NULL DEFAULT '';

ALTER TABLE refresh_tokens ADD COLUMN used_at DATETIME;

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family_id
    ON refresh_tokens (family_id);
