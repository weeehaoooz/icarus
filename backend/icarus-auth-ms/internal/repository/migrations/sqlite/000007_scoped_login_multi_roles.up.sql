-- Phase 2 WP4: several roles per (user, tenant, module), and refresh tokens that
-- remember the scope they were issued for. Rebuild, because SQLite can't drop a
-- UNIQUE constraint. No semicolons inside statements (the runner splits on them).
CREATE TABLE IF NOT EXISTS user_tenant_module_roles_p2wp4 (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    tenant_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    role_id TEXT NOT NULL,
    assigned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    FOREIGN KEY(module_id) REFERENCES modules(id) ON DELETE CASCADE,
    FOREIGN KEY(role_id) REFERENCES roles(id) ON DELETE CASCADE,
    UNIQUE(user_id, tenant_id, module_id, role_id)
);

INSERT OR IGNORE INTO user_tenant_module_roles_p2wp4 (id, user_id, tenant_id, module_id, role_id, assigned_at)
SELECT id, user_id, tenant_id, module_id, role_id, assigned_at FROM user_tenant_module_roles;

DROP TABLE user_tenant_module_roles;

ALTER TABLE user_tenant_module_roles_p2wp4 RENAME TO user_tenant_module_roles;

ALTER TABLE refresh_tokens ADD COLUMN tenant_id TEXT NOT NULL DEFAULT '';

ALTER TABLE refresh_tokens ADD COLUMN module_code TEXT NOT NULL DEFAULT '';
