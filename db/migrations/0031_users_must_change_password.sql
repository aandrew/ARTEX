-- Forced password change flag on the users table.
--
-- Set to TRUE when an administrator supplies a password for another account
-- (account creation, admin password reset, or reset-password.sh). Existing
-- accounts and the first-run /setup operator flow stay FALSE; the flag is
-- cleared atomically when the user changes their own password.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;
