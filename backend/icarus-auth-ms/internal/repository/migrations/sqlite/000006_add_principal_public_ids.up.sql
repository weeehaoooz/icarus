-- Phase 2 WP3: every user and client gets an immutable public UUID, used as the
-- token sub instead of the (mutable, collision-prone) username or client_id.
-- Backfill generates v4-shaped ids in SQL, and new rows get one from Go on insert (no semicolons in comments: the runner splits on them).
ALTER TABLE users ADD COLUMN public_id TEXT;
UPDATE users SET public_id = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE public_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_public_id ON users(public_id);
ALTER TABLE clients ADD COLUMN public_id TEXT;
UPDATE clients SET public_id = lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2) || '-' || substr('89ab', 1 + (abs(random()) % 4), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6))) WHERE public_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_clients_public_id ON clients(public_id);
