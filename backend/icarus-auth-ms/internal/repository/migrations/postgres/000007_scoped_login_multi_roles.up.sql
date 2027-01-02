ALTER TABLE user_tenant_module_roles DROP CONSTRAINT IF EXISTS user_tenant_module_roles_user_id_tenant_id_module_id_key;
ALTER TABLE user_tenant_module_roles ADD CONSTRAINT user_tenant_module_roles_user_id_tenant_id_module_id_role_id_key UNIQUE (user_id, tenant_id, module_id, role_id);
ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '';
ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS module_code TEXT NOT NULL DEFAULT '';
