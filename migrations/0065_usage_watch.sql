-- Verigence Security: usage detail per person (product owner, 23 Dec 2026).
--
-- SuperAdmin can see, for chosen people only, which addresses (IPs) they use Verigence from, how often they
-- sign in, how long they use it and which screens. It is OFF for everyone: a person has it only while there is
-- an open row in security.usage_watch, and SuperAdmin opens and closes that row person by person. There is no
-- "everyone" setting on purpose.
--   * security.usage_watch: one row per period a person's usage detail was on; disabled_at_utc NULL = on now.
--   * security.usage_addresses: while it is on, each address the person's signed-in app or browser was seen from,
--     one row per person, India-time day and address. Nothing is written for anyone else.
-- Sign-ins themselves are already kept for everyone in security.login_attempts (0042); unchanged.
-- Additive and idempotent.

BEGIN;

CREATE TABLE IF NOT EXISTS security.usage_watch (
  watch_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES security.users(user_id) ON DELETE CASCADE,
  enabled_by_user_id uuid NOT NULL,
  enabled_at_utc timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
  disabled_by_user_id uuid,
  disabled_at_utc timestamptz,
  CHECK ((disabled_at_utc IS NULL) = (disabled_by_user_id IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS usage_watch_one_open
  ON security.usage_watch (user_id) WHERE disabled_at_utc IS NULL;

CREATE TABLE IF NOT EXISTS security.usage_addresses (
  user_id uuid NOT NULL REFERENCES security.users(user_id) ON DELETE CASCADE,
  seen_date date NOT NULL,
  source_ip text NOT NULL CHECK (length(source_ip) <= 64),
  times_seen integer NOT NULL DEFAULT 1,
  first_seen_at_utc timestamptz NOT NULL,
  last_seen_at_utc timestamptz NOT NULL,
  PRIMARY KEY (user_id, seen_date, source_ip)
);

COMMIT;
