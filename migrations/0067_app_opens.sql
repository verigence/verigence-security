-- Verigence Security: every time Verigence is opened, not only password sign-ins (product owner, 23 Dec 2026).
--
-- "Keep me signed in" reopens Verigence with no password, so someone who uses it every day showed one sign-in weeks
-- ago and the app version of that day. One row per person, India-time day and device: how many times it was
-- reopened, first and last, and the version it reported. No address is kept here (see 0065 for chosen people).
-- Additive and idempotent.

BEGIN;

CREATE TABLE IF NOT EXISTS security.app_opens (
  user_id uuid NOT NULL REFERENCES security.users(user_id) ON DELETE CASCADE,
  open_date date NOT NULL,
  device_id uuid NOT NULL,
  device_type text CHECK (device_type IS NULL OR length(device_type) <= 12),
  platform text CHECK (platform IS NULL OR length(platform) <= 20),
  app_version text CHECK (app_version IS NULL OR length(app_version) <= 30),
  os_version text CHECK (os_version IS NULL OR length(os_version) <= 60),
  device_model text CHECK (device_model IS NULL OR length(device_model) <= 100),
  browser text CHECK (browser IS NULL OR length(browser) <= 60),
  times_opened integer NOT NULL DEFAULT 1,
  first_opened_at_utc timestamptz NOT NULL,
  last_opened_at_utc timestamptz NOT NULL,
  PRIMARY KEY (user_id, open_date, device_id)
);

-- The device behind each sign-in: which Windows / Android / iOS, which phone, which browser.
ALTER TABLE security.login_attempts ADD COLUMN IF NOT EXISTS os_version text
  CHECK (os_version IS NULL OR length(os_version) <= 60);
ALTER TABLE security.login_attempts ADD COLUMN IF NOT EXISTS device_model text
  CHECK (device_model IS NULL OR length(device_model) <= 100);
ALTER TABLE security.login_attempts ADD COLUMN IF NOT EXISTS browser text
  CHECK (browser IS NULL OR length(browser) <= 60);

COMMIT;
