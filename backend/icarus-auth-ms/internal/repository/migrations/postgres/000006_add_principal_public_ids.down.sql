DROP INDEX IF EXISTS idx_clients_public_id;
ALTER TABLE clients DROP COLUMN IF EXISTS public_id;
DROP INDEX IF EXISTS idx_users_public_id;
ALTER TABLE users DROP COLUMN IF EXISTS public_id;
