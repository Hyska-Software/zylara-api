-- Role-based access control for admin operators. Existing admins become
-- owners by default; new rows must explicitly use one of the allowed roles.

ALTER TABLE admin_users
    ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'owner';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM pg_constraint
         WHERE conname = 'admin_users_role_check'
           AND conrelid = 'admin_users'::regclass
    ) THEN
        ALTER TABLE admin_users
            ADD CONSTRAINT admin_users_role_check
            CHECK (role IN ('owner', 'operator', 'read_only'));
    END IF;
END
$$;

CREATE INDEX IF NOT EXISTS admin_users_active_role_idx
    ON admin_users (role)
    WHERE status = 'active';
