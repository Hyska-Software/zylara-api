-- Business/team plans: a plan owner shares one wallet with invited members.
--
-- `billing_user_id` is the wallet owner charged for a hold/usage record;
-- `user_id` remains the actor (owner or member) that made the request. Existing
-- rows belong to their own user, so both columns are backfilled with `user_id`.
--
-- One team per owner (`teams.owner_user_id UNIQUE`) and one team per member
-- (`team_members.user_id UNIQUE`). Team access is active only while the linked
-- subscription is active/trialing; the team row stays for history and cleanup.

ALTER TABLE credit_holds
    ADD COLUMN IF NOT EXISTS billing_user_id UUID REFERENCES users(id) ON DELETE CASCADE;
UPDATE credit_holds
   SET billing_user_id = user_id
 WHERE billing_user_id IS NULL;
ALTER TABLE credit_holds
    ALTER COLUMN billing_user_id SET NOT NULL;
CREATE INDEX IF NOT EXISTS credit_holds_billing_status_idx
    ON credit_holds (billing_user_id, status, expires_at);

ALTER TABLE usage_records
    ADD COLUMN IF NOT EXISTS billing_user_id UUID REFERENCES users(id) ON DELETE CASCADE;
UPDATE usage_records
   SET billing_user_id = user_id
 WHERE billing_user_id IS NULL;
ALTER TABLE usage_records
    ALTER COLUMN billing_user_id SET NOT NULL;
CREATE INDEX IF NOT EXISTS usage_billing_created_idx
    ON usage_records (billing_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS usage_billing_user_created_idx
    ON usage_records (billing_user_id, user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS teams (
    id UUID PRIMARY KEY,
    owner_user_id UUID NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    max_members INTEGER NOT NULL CHECK (max_members BETWEEN 2 AND 100),
    subscription_id UUID REFERENCES subscriptions(id) ON DELETE SET NULL,
    allowed_models TEXT[],
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS teams_subscription_idx ON teams (subscription_id);

CREATE TABLE IF NOT EXISTS team_members (
    team_id UUID NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    monthly_limit_credits_micros BIGINT
        CHECK (monthly_limit_credits_micros IS NULL OR monthly_limit_credits_micros >= 0),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (team_id, user_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS team_members_user_uidx ON team_members (user_id);
