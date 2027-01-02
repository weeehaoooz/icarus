-- Not run by the SQLite runner (up only); kept for symmetry with postgres.
ALTER TABLE refresh_tokens DROP COLUMN module_code;
ALTER TABLE refresh_tokens DROP COLUMN tenant_id;
