-- Security WP6 (F12): refresh tokens are now stored as SHA-256 hashes.
-- Existing rows hold raw tokens and can never match a hash, so drop them: everyone logs in once.
DELETE FROM refresh_tokens;
