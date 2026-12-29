-- Credit quota: replace the micro-USD wallet with credits.
--
-- Conversion rule: US$ 1.00 of legacy balance becomes 800 credits (the entry
-- pack sells 8,000 credits for US$ 10.00). In micro units, every legacy
-- micro-USD becomes 800 micro-credits (1 credit = 1,000,000 micro-credits).
--
-- Legacy usage/ledger/purchase history is converted with the same factor so
-- wallets, ledgers and purchases keep reconciling. `usage_records.cost_micro_usd`
-- stays as the real provider cost in micro-USD; the charged amount moves to
-- `cost_credits_micros`.
--
-- One-time packs and monthly subscription invoices share the `purchases` table
-- (`kind = 'pack' | 'subscription'`). `subscriptions` stores the current state
-- of a Stripe subscription; its initial checkout is `pending` until the first
-- paid invoice grants the credits.

-- Holds are short-lived reservations; never carry an old-rate hold across the
-- migration. Any in-flight request settles as released/expired and is retried.
UPDATE credit_holds
   SET status = 'expired', settled_at = COALESCE(settled_at, now())
 WHERE status = 'held';

-- Wallet
ALTER TABLE wallets RENAME COLUMN balance_micro_usd TO balance_credits_micros;
UPDATE wallets
   SET balance_credits_micros = (balance_credits_micros::numeric * 800)::bigint;

-- Holds
ALTER TABLE credit_holds RENAME COLUMN amount_micro_usd TO amount_credits_micros;
ALTER TABLE credit_holds
    RENAME CONSTRAINT credit_holds_amount_micro_usd_check TO credit_holds_amount_credits_micros_check;
UPDATE credit_holds
   SET amount_credits_micros = (amount_credits_micros::numeric * 800)::bigint;

-- Append-only ledger
ALTER TABLE credit_ledger RENAME COLUMN amount_micro_usd TO amount_credits_micros;
ALTER TABLE credit_ledger RENAME COLUMN balance_after_micro_usd TO balance_after_credits_micros;
UPDATE credit_ledger
   SET amount_credits_micros = (amount_credits_micros::numeric * 800)::bigint,
       balance_after_credits_micros = (balance_after_credits_micros::numeric * 800)::bigint;

-- Monthly limit and low-balance threshold
ALTER TABLE account_limits RENAME COLUMN monthly_limit_micro_usd TO monthly_limit_credits_micros;
ALTER TABLE account_limits RENAME COLUMN low_balance_threshold_micro_usd TO low_balance_threshold_credits_micros;
UPDATE account_limits
   SET monthly_limit_credits_micros = (monthly_limit_credits_micros::numeric * 800)::bigint,
       low_balance_threshold_credits_micros = (low_balance_threshold_credits_micros::numeric * 800)::bigint;

-- Purchases (one-time packs and subscription invoices)
ALTER TABLE purchases RENAME COLUMN credits_micro_usd TO credits_micros;
UPDATE purchases
   SET credits_micros = (credits_micros::numeric * 800)::bigint;
ALTER TABLE purchases
    ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'pack'
        CHECK (kind IN ('pack', 'subscription')),
    ADD COLUMN IF NOT EXISTS stripe_invoice_hash TEXT,
    ADD COLUMN IF NOT EXISTS stripe_subscription_hash TEXT,
    ADD COLUMN IF NOT EXISTS billing_reason TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS purchases_invoice_hash_idx
    ON purchases (stripe_invoice_hash)
    WHERE stripe_invoice_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS purchases_subscription_hash_idx
    ON purchases (stripe_subscription_hash);

-- Usage: provider cost stays in cost_micro_usd; charged credits live separately.
ALTER TABLE usage_records
    ADD COLUMN IF NOT EXISTS cost_credits_micros BIGINT NOT NULL DEFAULT 0;
UPDATE usage_records
   SET cost_credits_micros = (cost_micro_usd::numeric * 800)::bigint;
ALTER TABLE usage_records
    ADD CONSTRAINT usage_records_cost_credits_micros_check CHECK (cost_credits_micros >= 0);

-- Inference API key spending caps
ALTER TABLE api_keys RENAME COLUMN usage_limit_micro_usd TO usage_limit_credits_micros;
ALTER TABLE api_keys
    RENAME CONSTRAINT api_keys_usage_limit_micro_usd_check TO api_keys_usage_limit_credits_micros_check;
UPDATE api_keys
   SET usage_limit_credits_micros = (usage_limit_credits_micros::numeric * 800)::bigint
 WHERE usage_limit_credits_micros IS NOT NULL;

-- Recurring credit plans. A user has at most one open subscription at a time;
-- `expired`/`canceled`/`incomplete_expired` rows do not block a new checkout.
CREATE TABLE IF NOT EXISTS subscriptions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    plan_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    stripe_checkout_session_hash TEXT,
    stripe_subscription_hash TEXT,
    current_period_start TIMESTAMPTZ,
    current_period_end TIMESTAMPTZ,
    cancel_at_period_end BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    canceled_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS subscriptions_checkout_hash_idx
    ON subscriptions (stripe_checkout_session_hash)
    WHERE stripe_checkout_session_hash IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS subscriptions_subscription_hash_idx
    ON subscriptions (stripe_subscription_hash)
    WHERE stripe_subscription_hash IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS subscriptions_open_per_user_idx
    ON subscriptions (user_id)
    WHERE status IN ('pending', 'active', 'trialing', 'past_due', 'unpaid', 'paused', 'incomplete');
CREATE INDEX IF NOT EXISTS subscriptions_user_idx
    ON subscriptions (user_id, created_at DESC);
