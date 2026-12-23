-- Verigence Security: registered-location check per person (product owner, 23 Dec 2026).
--
-- For the people SuperAdmin switches it on for, and nobody else, signing in works only from a registered location;
-- from anywhere else it is refused with "You are not logging in from your registered location." OFF for everyone by
-- default, with no "everyone" setting.
--   * location_check_people: one row per period it was on for a person; disabled_at_utc NULL = on now.
--   * registered_locations: where the person may sign in from (centre and radius); removed_at_utc NULL = in use.
--     The first clear reading after the check is switched on is registered by itself; until then nothing is refused.
--   * location_check_attempts: each check and its result, so SuperAdmin can register a place from it.
-- Additive and idempotent.

BEGIN;

CREATE TABLE IF NOT EXISTS security.location_check_people (
  check_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES security.users(user_id) ON DELETE CASCADE,
  enabled_by_user_id uuid NOT NULL,
  enabled_at_utc timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
  disabled_by_user_id uuid,
  disabled_at_utc timestamptz,
  CHECK ((disabled_at_utc IS NULL) = (disabled_by_user_id IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS location_check_people_one_open
  ON security.location_check_people (user_id) WHERE disabled_at_utc IS NULL;

CREATE TABLE IF NOT EXISTS security.registered_locations (
  location_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES security.users(user_id) ON DELETE CASCADE,
  label text NOT NULL CHECK (length(btrim(label)) BETWEEN 2 AND 80),
  latitude double precision NOT NULL CHECK (latitude BETWEEN -90 AND 90),
  longitude double precision NOT NULL CHECK (longitude BETWEEN -180 AND 180),
  radius_m integer NOT NULL DEFAULT 500 CHECK (radius_m BETWEEN 100 AND 50000),
  added_by_user_id uuid NOT NULL,
  added_at_utc timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
  removed_by_user_id uuid,
  removed_at_utc timestamptz,
  CHECK ((removed_at_utc IS NULL) = (removed_by_user_id IS NULL))
);
CREATE INDEX IF NOT EXISTS registered_locations_user_ix ON security.registered_locations (user_id);

CREATE TABLE IF NOT EXISTS security.location_check_attempts (
  attempt_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES security.users(user_id) ON DELETE CASCADE,
  checked_at_utc timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
  session_id uuid,
  result text NOT NULL CHECK (result IN ('ALLOWED','RECORDED','ELSEWHERE','UNCLEAR','NO_LOCATION')),
  latitude double precision,
  longitude double precision,
  accuracy_m double precision,
  distance_m double precision,
  source_ip text CHECK (source_ip IS NULL OR length(source_ip) <= 64)
);
CREATE INDEX IF NOT EXISTS location_check_attempts_user_ix
  ON security.location_check_attempts (user_id, checked_at_utc DESC);

COMMIT;
