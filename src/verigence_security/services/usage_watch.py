"""Usage detail per person (product owner, 23 Dec 2026).

For the people SuperAdmin switches it on for, and nobody else: the addresses (IPs) they use Verigence from and
their sign-ins. Time and screens are Audit Core's (its engagement report). Off for everyone by default. The
person is never told by the apps, so nothing here appears in any /me route."""

from __future__ import annotations

import json
import logging
from datetime import UTC, date, datetime, time, timedelta
from typing import Any
from uuid import uuid4
from zoneinfo import ZoneInfo

from sqlalchemy import text
from sqlalchemy.orm import Session

from verigence_security.config import Settings
from verigence_security.db.session import build_session_factory

logger = logging.getLogger(__name__)

IST = ZoneInfo("Asia/Kolkata")
MAX_DAYS = 93


class UsageDetailOff(Exception):
    """Usage detail is not on for this person."""


def record_address(settings: Settings, *, user_id: str, source_ip: str | None) -> None:
    """Notes the address a signed-in person was just seen from, only while their usage detail is on. In its own
    transaction; it never raises, so a failure here never affects staying signed in."""
    if not source_ip:
        return
    try:
        factory = build_session_factory(settings)
        if factory is None:
            return
        now = datetime.now(UTC)
        session = factory()
        try:
            session.execute(
                text(
                    """
                    INSERT INTO security.usage_addresses
                        (user_id,seen_date,source_ip,first_seen_at_utc,last_seen_at_utc)
                    SELECT w.user_id,CAST(:day AS date),CAST(:ip AS text),:now,:now FROM security.usage_watch w
                    WHERE w.user_id=CAST(:u AS uuid) AND w.disabled_at_utc IS NULL
                    ON CONFLICT (user_id,seen_date,source_ip) DO UPDATE SET
                        times_seen=security.usage_addresses.times_seen+1,
                        last_seen_at_utc=EXCLUDED.last_seen_at_utc
                    """
                ),
                {"u": user_id, "day": now.astimezone(IST).date(), "ip": source_ip[:64], "now": now},
            )
            session.commit()
        finally:
            session.close()
    except Exception:  # noqa: BLE001 - recording must never block a signed-in person
        logger.warning("usage_address_not_recorded")


class UsageWatchService:
    def __init__(self, session: Session) -> None:
        self.session = session

    def people(self) -> list[dict[str, Any]]:
        """Every active person, and anyone whose usage detail is on, with whether it is on."""
        rows = self.session.execute(
            text(
                """
                SELECT u.user_id::text AS user_id, u.display_name, u.primary_email,
                       w.enabled_at_utc, b.display_name AS enabled_by,
                       ARRAY(SELECT DISTINCT r.role_key::text FROM security.user_tenant_operating_roles r
                             WHERE r.user_id=u.user_id AND r.status='ACTIVE' ORDER BY 1) AS roles,
                       EXISTS(SELECT 1 FROM security.location_check_people c
                              WHERE c.user_id=u.user_id AND c.disabled_at_utc IS NULL) AS location_check
                FROM security.users u
                LEFT JOIN security.usage_watch w ON w.user_id=u.user_id AND w.disabled_at_utc IS NULL
                LEFT JOIN security.users b ON b.user_id=w.enabled_by_user_id
                WHERE u.primary_email IS NOT NULL AND (u.status='ACTIVE' OR w.user_id IS NOT NULL)
                ORDER BY lower(u.display_name)
                """
            )
        ).mappings()
        return [
            {
                "userId": r["user_id"],
                "name": r["display_name"],
                "email": r["primary_email"],
                "roles": list(r["roles"] or []),
                "enabled": r["enabled_at_utc"] is not None,
                "enabledAt": _iso(r["enabled_at_utc"]),
                "enabledBy": r["enabled_by"],
                "locationCheck": bool(r["location_check"]),
            }
            for r in rows
        ]

    def set_person(self, *, user_id: str, enabled: bool, actor_user_id: str, correlation_id: str) -> None:
        now = datetime.now(UTC)
        params = {"u": user_id, "a": actor_user_id, "now": now}
        try:
            if enabled:
                known = self.session.execute(
                    text("SELECT 1 FROM security.users WHERE user_id=CAST(:u AS uuid) AND status='ACTIVE'"), params
                ).first()
                if known is None:
                    raise LookupError("The person must be an active Verigence user")
                sql = (
                    "INSERT INTO security.usage_watch (user_id,enabled_by_user_id,enabled_at_utc)"
                    " VALUES (CAST(:u AS uuid),CAST(:a AS uuid),:now)"
                    " ON CONFLICT (user_id) WHERE disabled_at_utc IS NULL DO NOTHING RETURNING watch_id"
                )
            else:
                sql = (
                    "UPDATE security.usage_watch SET disabled_at_utc=:now,disabled_by_user_id=CAST(:a AS uuid)"
                    " WHERE user_id=CAST(:u AS uuid) AND disabled_at_utc IS NULL RETURNING watch_id"
                )
            changed = self.session.execute(text(sql), params).first() is not None
            if changed:
                self._audit(user_id, enabled, actor_user_id, correlation_id, now)
            self.session.commit()
        except Exception:
            self.session.rollback()
            raise

    def report(self, *, user_id: str, start: date, end: date) -> dict[str, Any]:
        if end < start or (end - start).days >= MAX_DAYS:
            raise ValueError(f"Choose a range of 1 to {MAX_DAYS} days")
        person = next((p for p in self.people() if p["userId"] == user_id), None)
        if person is None or not person["enabled"]:
            raise UsageDetailOff
        p = {
            "u": user_id,
            "e": str(person["email"]).lower(),
            "sd": start,
            "ed": end,
            "s": datetime.combine(start, time.min, IST),
            "x": datetime.combine(end + timedelta(days=1), time.min, IST),
        }
        sign_ins = [
            {
                "at": _iso(r["attempted_at_utc"]),
                "outcome": r["outcome"],
                "reason": r["reason"],
                "deviceType": r["device_type"],
                "platform": r["platform"],
                "appVersion": r["app_version"],
                "osVersion": r["os_version"],
                "deviceModel": r["device_model"],
                "browser": r["browser"],
                "ip": r["source_ip"],
            }
            for r in self.session.execute(
                text(
                    """
                    SELECT attempted_at_utc,outcome,reason,device_type,platform,app_version,source_ip,
                           os_version,device_model,browser
                    FROM security.login_attempts
                    WHERE (user_id=CAST(:u AS uuid) OR (user_id IS NULL AND identifier=:e))
                      AND attempted_at_utc>=:s AND attempted_at_utc<:x
                    ORDER BY attempted_at_utc DESC LIMIT 1000
                    """
                ),
                p,
            ).mappings()
        ]
        # Only successful sign-ins count as the person's address: anyone can type their e-mail address.
        addresses = [
            {
                "ip": r["ip"],
                "signIns": int(r["sign_ins"]),
                "daysSeen": int(r["days_seen"]),
                "platforms": list(r["platforms"] or []),
                "firstSeenAt": _iso(r["first_at"]),
                "lastSeenAt": _iso(r["last_at"]),
                "otherPeople": int(r["other_people"]),
            }
            for r in self.session.execute(
                text(
                    """
                    WITH seen AS (
                      SELECT source_ip AS ip, 1 AS sign_ins, platform,
                             (attempted_at_utc AT TIME ZONE 'Asia/Kolkata')::date AS day,
                             attempted_at_utc AS first_at, attempted_at_utc AS last_at
                      FROM security.login_attempts
                      WHERE user_id=CAST(:u AS uuid) AND outcome='SUCCESS' AND source_ip IS NOT NULL
                        AND attempted_at_utc>=:s AND attempted_at_utc<:x
                      UNION ALL
                      SELECT source_ip, 0, NULL, seen_date, first_seen_at_utc, last_seen_at_utc
                      FROM security.usage_addresses
                      WHERE user_id=CAST(:u AS uuid) AND seen_date BETWEEN :sd AND :ed
                    )
                    SELECT ip, sum(sign_ins) AS sign_ins, count(DISTINCT day) AS days_seen,
                           array_agg(DISTINCT platform) FILTER (WHERE platform IS NOT NULL) AS platforms,
                           min(first_at) AS first_at, max(last_at) AS last_at,
                           (SELECT count(DISTINCT o.user_id) FROM security.login_attempts o
                            WHERE o.source_ip=seen.ip AND o.outcome='SUCCESS'
                              AND o.user_id<>CAST(:u AS uuid)) AS other_people
                    FROM seen GROUP BY ip ORDER BY max(last_at) DESC
                    """
                ),
                p,
            ).mappings()
        ]
        opens = [
            {
                "day": r["open_date"].isoformat(),
                "deviceType": r["device_type"],
                "platform": r["platform"],
                "appVersion": r["app_version"],
                "osVersion": r["os_version"],
                "deviceModel": r["device_model"],
                "browser": r["browser"],
                "times": int(r["times_opened"]),
                "firstAt": _iso(r["first_opened_at_utc"]),
                "lastAt": _iso(r["last_opened_at_utc"]),
            }
            for r in self.session.execute(
                text(
                    """
                    SELECT open_date,device_type,platform,app_version,times_opened,first_opened_at_utc,
                           last_opened_at_utc,os_version,device_model,browser
                    FROM security.app_opens
                    WHERE user_id=CAST(:u AS uuid) AND open_date BETWEEN :sd AND :ed
                    ORDER BY last_opened_at_utc DESC LIMIT 1000
                    """
                ),
                p,
            ).mappings()
        ]
        projects = [
            {"tenantId": r["tenant_id"], "name": r["name"], "role": r["role_key"]}
            for r in self.session.execute(
                text(
                    """
                    SELECT r.tenant_id::text AS tenant_id, t.tenant_name AS name, r.role_key
                    FROM security.user_tenant_operating_roles r
                    JOIN security.tenants t ON t.tenant_id=r.tenant_id
                    WHERE r.user_id=CAST(:u AS uuid) AND r.status='ACTIVE' ORDER BY t.tenant_name
                    """
                ),
                p,
            ).mappings()
        ]
        return {
            "person": person,
            "from": start.isoformat(),
            "to": end.isoformat(),
            "addresses": addresses,
            "signIns": sign_ins,
            "opens": opens,
            "projects": projects,
        }

    def _audit(self, user_id: str, enabled: bool, actor_user_id: str, correlation_id: str, now: datetime) -> None:
        self.session.execute(
            text(
                """
                INSERT INTO security.admin_change_records (
                    admin_change_id,correlation_id,scope_type,tenant_id,actor_user_id,
                    operation_key,resource_type,resource_id,outcome,
                    before_state_json,after_state_json,occurred_at_utc
                ) VALUES (
                    CAST(:id AS uuid),:corr,'PLATFORM',NULL,CAST(:actor AS uuid),
                    'security.usage_watch.manage','USAGE_WATCH',:resource,
                    'SUCCESS',CAST(:before AS jsonb),CAST(:after AS jsonb),:now
                )
                """
            ),
            {
                "id": str(uuid4()),
                "corr": correlation_id,
                "actor": actor_user_id,
                "resource": user_id,
                "before": json.dumps({"enabled": not enabled}),
                "after": json.dumps({"enabled": enabled}),
                "now": now,
            },
        )


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None
