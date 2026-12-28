-- Profile management: pending e-mail change confirmation. Verification codes
-- reuse the existing `email_tokens` table (hashed, expiring, one-time), so no
-- extra token table is needed.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS pending_email_enc TEXT,
    ADD COLUMN IF NOT EXISTS pending_email_hash TEXT,
    ADD COLUMN IF NOT EXISTS pending_email_requested_at TIMESTAMPTZ;
