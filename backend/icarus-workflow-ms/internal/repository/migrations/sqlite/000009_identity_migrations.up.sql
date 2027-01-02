-- Phase 2 WP3: one-time data migrations that need another service (auth-ms) run
-- from Go at startup, and record completion here so they run once.
CREATE TABLE IF NOT EXISTS identity_migrations (
    name    TEXT PRIMARY KEY,
    done_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
