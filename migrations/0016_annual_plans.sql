-- Annual plans: billed once a year with a discount, same monthly credit quota.
--
-- The paid annual invoice grants the first monthly quota and schedules the
-- remaining eleven through `next_credit_at`; the background billing job grants
-- each monthly quota while the subscription stays active/trialing. Monthly
-- plans keep `next_credit_at = NULL` and continue to grant on every invoice.
ALTER TABLE subscriptions
    ADD COLUMN IF NOT EXISTS billing_interval TEXT NOT NULL DEFAULT 'month'
        CHECK (billing_interval IN ('month', 'year')),
    ADD COLUMN IF NOT EXISTS next_credit_at TIMESTAMPTZ;

-- Existing subscriptions are monthly and need no scheduled grant.
UPDATE subscriptions
   SET billing_interval = 'month'
 WHERE billing_interval IS NULL;

CREATE INDEX IF NOT EXISTS subscriptions_annual_due_idx
    ON subscriptions (next_credit_at)
    WHERE billing_interval = 'year'
      AND next_credit_at IS NOT NULL
      AND status IN ('active', 'trialing');
