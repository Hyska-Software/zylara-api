-- Administrative management of inference API keys: reversible deactivation,
-- per-key spending caps and metadata-only operator actions. Additive by design:
-- the inference key secret is never stored in plaintext, so operators can only
-- inspect prefix/last four and manage lifecycle/usage options.

ALTER TABLE api_keys
    ADD COLUMN IF NOT EXISTS admin_disabled_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS admin_disabled_reason TEXT,
    ADD COLUMN IF NOT EXISTS usage_limit_micro_usd BIGINT
        CHECK (usage_limit_micro_usd IS NULL OR usage_limit_micro_usd >= 0),
    ADD COLUMN IF NOT EXISTS usage_limit_period TEXT NOT NULL DEFAULT 'monthly'
        CHECK (usage_limit_period IN ('daily', 'monthly', 'total'));

CREATE INDEX IF NOT EXISTS api_keys_created_idx
    ON api_keys (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS usage_records_api_key_created_idx
    ON usage_records (api_key_id, created_at DESC);
