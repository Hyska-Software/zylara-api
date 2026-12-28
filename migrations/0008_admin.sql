-- Private admin console: two-factor operator credentials, short-lived sessions,
-- immutable admin audit trail and persistent availability overrides for models
-- and upstream providers. Additive by design.

CREATE TABLE IF NOT EXISTS admin_users (
    id UUID PRIMARY KEY,
    label TEXT NOT NULL,
    access_key_prefix TEXT NOT NULL UNIQUE,
    access_key_hash TEXT NOT NULL,
    totp_secret_enc TEXT NOT NULL,
    totp_last_step BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS admin_users_status_idx ON admin_users (status);

CREATE TABLE IF NOT EXISTS admin_sessions (
    id UUID PRIMARY KEY,
    admin_id UUID NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    user_agent TEXT,
    ip_hash TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    idle_expires_at TIMESTAMPTZ NOT NULL,
    absolute_expires_at TIMESTAMPTZ NOT NULL,
    reauth_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS admin_sessions_admin_idx
    ON admin_sessions (admin_id, revoked_at, absolute_expires_at);
CREATE INDEX IF NOT EXISTS admin_sessions_expiry_idx
    ON admin_sessions (idle_expires_at, absolute_expires_at);

CREATE TABLE IF NOT EXISTS admin_audit_log (
    id BIGSERIAL PRIMARY KEY,
    admin_id UUID REFERENCES admin_users(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,
    request_id TEXT,
    ip_hash TEXT,
    user_agent_hash TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS admin_audit_created_idx
    ON admin_audit_log (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS admin_audit_admin_idx
    ON admin_audit_log (admin_id, created_at DESC);
CREATE INDEX IF NOT EXISTS admin_audit_action_idx
    ON admin_audit_log (action, created_at DESC);

CREATE TABLE IF NOT EXISTS upstream_admin_state (
    upstream TEXT PRIMARY KEY,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by UUID REFERENCES admin_users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Administratively disabled models stay disabled across catalog syncs: the
-- sync job owns `enabled` (catalog availability), the console owns this flag.
ALTER TABLE upstream_models
    ADD COLUMN IF NOT EXISTS admin_enabled BOOLEAN NOT NULL DEFAULT TRUE;
CREATE INDEX IF NOT EXISTS upstream_models_admin_enabled_idx
    ON upstream_models (admin_enabled) WHERE admin_enabled = FALSE;
