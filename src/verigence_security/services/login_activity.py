from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import text
from sqlalchemy.orm import Session

from verigence_security.api.schemas import HumanDeviceContext
from verigence_security.config import Settings
from verigence_security.db.session import build_session_factory

logger = logging.getLogger(__name__)

RECENT_LOGINS = 5
# What the app reports on its own: native app = MOBILE + ANDROID.
_APP_LOGIN = "device_type='MOBILE' AND platform='ANDROID'"


def record_login_attempt(
    settings: Settings,
    *,
    identifier: str,
    user_id: str | None,
    outcome: str,
    reason: str | None,
    device_type: str | None,
    platform: str | None,
    app_version: str | None,
    source_ip: str | None,
    device: HumanDeviceContext | None = None,
) -> None:
    """Writes one row about a sign-in attempt, in its own transaction so a refused sign-in is still
    recorded. It never raises and never delays the sign-in result: a failure here is only logged."""
    try:
        factory = build_session_factory(settings)
        if factory is None:
            return
        # Only an e-mail address is kept as "who tried"; anything else typed in that box (a password
        # pasted by mistake, say) is not stored.
        typed = identifier.strip().lower()
        who = typed if "@" in typed and len(typed) <= 320 else None
        session = factory()
        try:
            session.execute(
                text(
                    "INSERT INTO security.login_attempts (identifier,user_id,outcome,reason,device_type,"
                    "platform,app_version,source_ip,os_version,device_model,browser)"
                    " VALUES (:i,CAST(:u AS uuid),:o,:r,:dt,:p,:v,:ip,:os,:model,:browser)"
                ),
                {
                    "i": who,
                    "u": user_id,
                    "o": outcome,
                    "r": (reason or None) and reason[:80],
                    "dt": device_type,
                    "p": platform,
                    "v": app_version and app_version[:30],
                    "ip": source_ip and source_ip[:64],
                    **_device_details(device),
                },
            )
            session.commit()
        finally:
            session.close()
    except Exception:  # noqa: BLE001 - recording must never block a sign-in
        logger.warning("login_attempt_not_recorded")


def _device_details(device: HumanDeviceContext | None) -> dict[str, str | None]:
    """The system, the phone and the browser as the app or page reported them."""
    if device is None:
        return {"os": None, "model": None, "browser": None}
    # The app's own web view is not a browser anyone chose.
    on_app = device.deviceType == "MOBILE"
    browser = " ".join(p for p in (device.browserName, (device.browserVersion or "").split(".")[0]) if p)
    return {
        "os": (device.osVersion or "")[:60] or None,
        "model": (device.deviceModel or "")[:100] or None,
        "browser": None if on_app else browser[:60] or None,
    }


def record_open(settings: Settings, *, user_id: str, device: HumanDeviceContext) -> None:
    """Verigence reopened with "Keep me signed in" (no password, so no sign-in attempt). In its own transaction; it
    never raises, so a failure here never affects staying signed in."""
    try:
        factory = build_session_factory(settings)
        if factory is None:
            return
        now = datetime.now(UTC)
        session = factory()
        try:
            session.execute(
                text(
                    "INSERT INTO security.app_opens (user_id,open_date,device_id,device_type,platform,app_version,"
                    "os_version,device_model,browser,first_opened_at_utc,last_opened_at_utc)"
                    " VALUES (CAST(:u AS uuid),:day,CAST(:d AS uuid),:dt,:p,:v,:os,:model,:browser,:now,:now)"
                    " ON CONFLICT (user_id,open_date,device_id) DO UPDATE SET"
                    " times_opened=security.app_opens.times_opened+1,last_opened_at_utc=EXCLUDED.last_opened_at_utc,"
                    " platform=COALESCE(EXCLUDED.platform,security.app_opens.platform),"
                    " app_version=COALESCE(EXCLUDED.app_version,security.app_opens.app_version),"
                    " os_version=COALESCE(EXCLUDED.os_version,security.app_opens.os_version),"
                    " device_model=COALESCE(EXCLUDED.device_model,security.app_opens.device_model),"
                    " browser=COALESCE(EXCLUDED.browser,security.app_opens.browser)"
                ),
                {"u": user_id, "day": now.astimezone(ZoneInfo("Asia/Kolkata")).date(),
                 "d": str(device.deviceId), "dt": device.deviceType, "p": device.platform,
                 "v": device.appVersion and device.appVersion[:30], "now": now, **_device_details(device)},
            )
            session.commit()
        finally:
            session.close()
    except Exception:  # noqa: BLE001 - recording must never block a signed-in person
        logger.warning("app_open_not_recorded")


class LoginActivityService:
    def __init__(self, session: Session) -> None:
        self.session = session

    def record_download(self, *, user_id: str, app_version: str | None, source_ip: str | None) -> None:
        try:
            self.session.execute(
                text(
                    # clock_timestamp(), not the column default (the
                    # transaction's start): the moment of the download, and
                    # two downloads never share a timestamp, so "the version
                    # they took last" is never ambiguous.
                    "INSERT INTO security.app_downloads (user_id,app_version,source_ip,downloaded_at_utc)"
                    " VALUES (CAST(:u AS uuid),:v,:ip,clock_timestamp())"
                ),
                {"u": user_id, "v": app_version and app_version[:30], "ip": source_ip and source_ip[:64]},
            )
            self.session.commit()
        except Exception:  # noqa: BLE001 - recording a download must never break it
            self.session.rollback()
            logger.warning("app_download_not_recorded")

    def _recent(self) -> dict[str, list[dict[str, Any]]]:
        """Each person's last RECENT_LOGINS logins with the device used, newest first (product owner 2026-12-23)."""
        rows = self.session.execute(
            text(
                """
                SELECT * FROM (
                  SELECT e.*, row_number() OVER (PARTITION BY uid ORDER BY at DESC) AS rn FROM (
                    SELECT user_id::text AS uid, attempted_at_utc AS at, 'SIGN_IN' AS how, device_type, platform,
                           os_version, device_model, browser, app_version
                    FROM security.login_attempts WHERE outcome='SUCCESS' AND user_id IS NOT NULL
                    UNION ALL
                    SELECT user_id::text, last_opened_at_utc, 'REOPENED', device_type, platform,
                           os_version, device_model, browser, app_version
                    FROM security.app_opens
                  ) e
                ) x WHERE rn <= :n ORDER BY uid, rn
                """
            ),
            {"n": RECENT_LOGINS},
        ).mappings()
        out: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            out.setdefault(r["uid"], []).append(_login(r))
        return out

    def report(self) -> dict[str, Any]:
        people = (
            self.session.execute(
                text(
                    f"""
                WITH attempts AS (
                  SELECT a.*, COALESCE(a.user_id,
                    (SELECT u.user_id FROM security.users u WHERE lower(u.primary_email)=a.identifier LIMIT 1)
                  ) AS uid
                  FROM security.login_attempts a
                ),
                att AS (
                  SELECT uid,
                    count(*) FILTER (WHERE outcome='SUCCESS') AS ok,
                    count(*) FILTER (WHERE outcome='FAILED') AS failed,
                    count(*) FILTER (WHERE outcome='SUCCESS' AND {_APP_LOGIN}) AS app_ok,
                    count(*) FILTER (WHERE outcome='SUCCESS' AND NOT ({_APP_LOGIN})) AS web_ok,
                    -- A phone's browser. The web app named iPhones MACOS and Android phones LINUX until 23 Dec 2026.
                    count(*) FILTER (WHERE outcome='SUCCESS' AND device_type='WEB' AND platform IN ('ANDROID','IOS'))
                      AS phone_web_ok,
                    min(attempted_at_utc) FILTER (WHERE outcome='SUCCESS') AS first_ok,
                    max(attempted_at_utc) FILTER (WHERE outcome='SUCCESS') AS last_ok,
                    max(attempted_at_utc) AS last_at
                  FROM attempts WHERE uid IS NOT NULL GROUP BY uid
                ),
                last_try AS (
                  SELECT DISTINCT ON (uid) uid, outcome, reason
                  FROM attempts WHERE uid IS NOT NULL ORDER BY uid, attempted_at_utc DESC
                ),
                opens AS (
                  SELECT user_id AS uid, sum(times_opened) AS times,
                         sum(times_opened) FILTER (WHERE device_type='MOBILE') AS app_times
                  FROM security.app_opens GROUP BY user_id
                ),
                -- Every sign the person was there, whatever kept them signed in: a sign-in, a reopening, or the
                -- 15-minute renewal of an open session (human_access_sessions).
                signs AS (
                  SELECT uid, attempted_at_utc AS at, COALESCE({_APP_LOGIN}, false) AS on_app, app_version
                  FROM attempts WHERE uid IS NOT NULL AND outcome='SUCCESS'
                  UNION ALL
                  SELECT user_id, last_opened_at_utc, device_type='MOBILE' AND platform='ANDROID', app_version
                  FROM security.app_opens
                  UNION ALL
                  SELECT s.user_id, s.last_seen_at_utc, s.device_type='MOBILE' AND d.platform='ANDROID', NULL
                  FROM security.human_access_sessions s
                  JOIN security.human_devices d ON d.user_id=s.user_id AND d.device_id=s.device_id
                  UNION ALL
                  SELECT user_id, last_seen_at_utc, device_type='MOBILE' AND platform='ANDROID', app_version
                  FROM security.human_devices
                ),
                seen AS (
                  SELECT uid, max(at) AS last_seen, max(at) FILTER (WHERE on_app) AS last_app_seen
                  FROM signs GROUP BY uid
                ),
                last_app AS (
                  SELECT DISTINCT ON (uid) uid, app_version
                  FROM signs WHERE on_app AND app_version IS NOT NULL
                  ORDER BY uid, at DESC
                ),
                dl AS (
                  SELECT user_id AS uid, count(*) AS downloads, min(downloaded_at_utc) AS first_dl,
                         max(downloaded_at_utc) AS last_dl
                  FROM security.app_downloads GROUP BY user_id
                ),
                -- Which app each person took, and when: the version of their
                -- most recent download, and their last 20 downloads, so the
                -- SuperAdmin can see who has which app (product owner
                -- 2026-10-30: "history ... who have downloaded the mobile app
                -- and they are on which version").
                last_dl AS (
                  SELECT DISTINCT ON (user_id) user_id AS uid, app_version
                  FROM security.app_downloads
                  ORDER BY user_id, downloaded_at_utc DESC, download_id DESC
                ),
                dl_history AS (
                  SELECT uid,
                         array_agg(at ORDER BY at DESC, download_id DESC) AS history_at,
                         array_agg(version ORDER BY at DESC, download_id DESC) AS history_version
                  FROM (
                    SELECT user_id AS uid, downloaded_at_utc AS at, app_version AS version, download_id,
                           row_number() OVER (PARTITION BY user_id
                             ORDER BY downloaded_at_utc DESC, download_id DESC) AS rn
                    FROM security.app_downloads
                  ) recent WHERE rn <= 20 GROUP BY uid
                )
                SELECT u.user_id::text AS user_id, u.display_name, u.primary_email, u.status,
                       COALESCE(u.is_employee,false) AS is_employee,
                       COALESCE(att.ok,0) AS ok, COALESCE(att.failed,0) AS failed,
                       COALESCE(att.app_ok,0) AS app_ok, COALESCE(att.web_ok,0) AS web_ok,
                       att.first_ok, att.last_ok, att.last_at,
                       last_try.outcome AS last_outcome, last_try.reason AS last_reason,
                       last_app.app_version, seen.last_seen, seen.last_app_seen,
                       COALESCE(att.phone_web_ok,0) AS phone_web_ok,
                       COALESCE(opens.times,0) AS opens, COALESCE(opens.app_times,0) AS app_opens,
                       COALESCE(dl.downloads,0) AS downloads, dl.first_dl, dl.last_dl,
                       last_dl.app_version AS downloaded_version,
                       dl_history.history_at, dl_history.history_version
                FROM security.users u
                LEFT JOIN att ON att.uid=u.user_id
                LEFT JOIN last_try ON last_try.uid=u.user_id
                LEFT JOIN last_app ON last_app.uid=u.user_id
                LEFT JOIN seen ON seen.uid=u.user_id
                LEFT JOIN opens ON opens.uid=u.user_id
                LEFT JOIN dl ON dl.uid=u.user_id
                LEFT JOIN last_dl ON last_dl.uid=u.user_id
                LEFT JOIN dl_history ON dl_history.uid=u.user_id
                WHERE u.primary_email IS NOT NULL
                ORDER BY lower(u.display_name)
                """
                )
            )
            .mappings()
            .all()
        )
        unknown = (
            self.session.execute(
                text(
                    """
                SELECT a.identifier, count(*) AS attempts, max(a.attempted_at_utc) AS last_at
                FROM security.login_attempts a
                WHERE a.user_id IS NULL AND a.identifier IS NOT NULL
                  AND NOT EXISTS (SELECT 1 FROM security.users u WHERE lower(u.primary_email)=a.identifier)
                GROUP BY a.identifier ORDER BY max(a.attempted_at_utc) DESC LIMIT 100
                """
                )
            )
            .mappings()
            .all()
        )
        recent = self._recent()
        return {
            "people": [{**_person(r), "recentLogins": recent.get(r["user_id"], [])} for r in people],
            "unknown": [
                {"identifier": r["identifier"], "attempts": int(r["attempts"]), "lastAt": _iso(r["last_at"])}
                for r in unknown
            ],
        }


def _login(row: Any) -> dict[str, Any]:
    return {
        "at": _iso(row["at"]),
        # SIGN_IN: with the password. REOPENED: "Keep me signed in"; the last time that day on that device.
        "how": row["how"],
        "deviceType": row["device_type"],
        "platform": row["platform"],
        "osVersion": row["os_version"],
        "deviceModel": row["device_model"],
        "browser": row["browser"],
        "appVersion": row["app_version"],
    }


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _state(row: Any) -> str:
    if row["app_ok"]:
        return "APP_SIGNED_IN"
    if row["downloads"]:
        return "DOWNLOADED"
    if row["ok"]:
        return "WEB_ONLY"
    if row["failed"]:
        return "TRIED_FAILED"
    return "NOT_TRIED"


def _person(row: Any) -> dict[str, Any]:
    return {
        "userId": row["user_id"],
        "name": row["display_name"],
        "email": row["primary_email"],
        "userStatus": row["status"],
        "isEmployee": bool(row["is_employee"]),
        "state": _state(row),
        "loginsOk": int(row["ok"]),
        "loginsFailed": int(row["failed"]),
        "appLogins": int(row["app_ok"]),
        "webLogins": int(row["web_ok"]),
        # Of the web sign-ins, those from a phone's browser.
        "phoneWebLogins": int(row["phone_web_ok"]),
        # Reopened with "Keep me signed in", no password; counted from 23 Dec 2026.
        "opens": int(row["opens"]),
        "appOpens": int(row["app_opens"]),
        # The last sign of them: a sign-in, a reopening or an open session renewed.
        "lastSeenAt": _iso(row["last_seen"]),
        "lastAppSeenAt": _iso(row["last_app_seen"]),
        "firstLoginAt": _iso(row["first_ok"]),
        "lastLoginAt": _iso(row["last_ok"]),
        "lastAttemptAt": _iso(row["last_at"]),
        "lastOutcome": row["last_outcome"],
        "lastReason": row["last_reason"],
        "appVersion": row["app_version"],
        "downloads": int(row["downloads"]),
        "firstDownloadAt": _iso(row["first_dl"]),
        "lastDownloadAt": _iso(row["last_dl"]),
        # The version of their most recent download, and their last 20
        # downloads (newest first). ``appVersion`` above is what their app
        # last reported (signing in or reopening) -- what they are running.
        "lastDownloadVersion": row["downloaded_version"],
        "downloadHistory": [
            {"at": _iso(at), "version": version}
            for at, version in zip(row["history_at"] or [], row["history_version"] or [], strict=False)
        ],
    }
