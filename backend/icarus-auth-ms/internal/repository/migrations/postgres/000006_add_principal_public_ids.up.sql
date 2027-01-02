-- Phase 2 WP3: every user and client gets an immutable public UUID (token sub).
ALTER TABLE users ADD COLUMN IF NOT EXISTS public_id TEXT;
UPDATE users SET public_id = gen_random_uuid()::text WHERE public_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_public_id ON users(public_id);
ALTER TABLE clients ADD COLUMN IF NOT EXISTS public_id TEXT;
UPDATE clients SET public_id = gen_random_uuid()::text WHERE public_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_clients_public_id ON clients(public_id);
