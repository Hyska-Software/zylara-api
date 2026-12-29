-- Managed pool of upstream provider API keys.
--
-- Secrets are stored encrypted (AES-256-GCM with per-row AAD via the app
-- keyring); only prefix/last four are exposed to the admin UI. Revoked rows
-- keep their fingerprint and metadata but clear `secret_enc`, which also
-- prevents an environment-supplied key from being re-imported after revocation.

CREATE TABLE IF NOT EXISTS upstream_api_keys (
    id UUID PRIMARY KEY,
    upstream TEXT NOT NULL,
    label TEXT NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
    source TEXT NOT NULL DEFAULT 'admin' CHECK (source IN ('env', 'admin')),
    key_prefix TEXT NOT NULL,
    key_last_four TEXT NOT NULL,
    secret_enc TEXT,
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'revoked')),
    created_by UUID REFERENCES admin_users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    disabled_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    last_success_at TIMESTAMPTZ,
    last_error_at TIMESTAMPTZ,
    last_error_code TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    cooldown_until TIMESTAMPTZ,
    UNIQUE (upstream, fingerprint)
);

CREATE INDEX IF NOT EXISTS upstream_api_keys_pool_idx
    ON upstream_api_keys (upstream, status, cooldown_until);

CREATE INDEX IF NOT EXISTS upstream_api_keys_created_idx
    ON upstream_api_keys (created_at DESC, id DESC);
