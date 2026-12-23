"""Registered-location check per person (product owner, 23 Dec 2026).

A person it is on for can sign in, reopen or carry on using Verigence only from a registered location. Off for
everyone by default; SuperAdmin switches it on person by person. SuperAdmin accounts are never checked. The location
is the device's own (GPS / Wi-Fi), asked for only from the people the check is on for. An IP address is not used to
decide: internet providers change it, and it does not say where someone is."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.orm import Session

from verigence_security.config import Settings
from verigence_security.core.errors import security_error
from verigence_security.db.session import build_session_factory
from verigence_security.services.geo import haversine_meters

logger = logging.getLogger(__name__)

# A reading vaguer than this cannot confirm that someone is at a place (a computer with no Wi-Fi falls back to
# its internet address, which can be kilometres out).
MAX_ACCURACY_M = 1000.0
# How long one passed check covers the renewals of the same open session.
PASS_HOURS = 12
MAX_LOCATIONS = 10
DEFAULT_RADIUS_M = 500
FIRST_LABEL = "First sign-in (captured)"
MESSAGE_ELSEWHERE = "You are not logging in from your registered location."
MESSAGE_UNCLEAR = (
    "Your location could not be confirmed. Turn on location and Wi-Fi on this device, then try again."
)
MESSAGE_NEEDED = "Allow Verigence to use your location, then try again."


@dataclass(frozen=True, slots=True)
class Fix:
    latitude: float
    longitude: float
    accuracy_m: float


@dataclass(frozen=True, slots=True)
class Place:
    latitude: float
    longitude: float
    radius_m: float


def location_fix(location: Any) -> Fix | None:
    """The location as the apps send it (schemas.HumanLocation), or None."""
    return Fix(location.latitude, location.longitude, location.accuracyM) if location else None


def judge(fix: Fix, places: list[Place]) -> tuple[str, float]:
    """(ALLOWED, ELSEWHERE or UNCLEAR, metres to the nearest place). The reading's own error is given to the person:
    it is ELSEWHERE only when the whole of the reading's circle is outside."""
    distances = [(haversine_meters(fix.latitude, fix.longitude, p.latitude, p.longitude), p.radius_m) for p in places]
    distance = min(d for d, _ in distances)
    outside_by = min(d - radius for d, radius in distances)
    if outside_by > fix.accuracy_m:
        return "ELSEWHERE", distance
    if fix.accuracy_m > MAX_ACCURACY_M:
        return "UNCLEAR", distance
    return "ALLOWED", distance


def _is_on(session: Any, user_id: str) -> datetime | None:
    row = session.execute(
        text(
            "SELECT enabled_at_utc FROM security.location_check_people"
            " WHERE user_id=CAST(:u AS uuid) AND disabled_at_utc IS NULL"
        ),
        {"u": user_id},
    ).first()
    return row[0] if row else None


def _on_or_none(session: Any, user_id: str, is_super_admin: bool) -> datetime | None:
    """When the check was switched on for this person. If that cannot be read the person goes through: a database
    problem must not lock everyone out."""
    if is_super_admin:
        return None
    try:
        return _is_on(session, user_id)
    except Exception:  # noqa: BLE001
        logger.warning("location_check_unreadable")
        return None


def _places(session: Any, user_id: str) -> list[Place]:
    return [
        Place(float(r[0]), float(r[1]), float(r[2]))
        for r in session.execute(
            text(
                "SELECT latitude,longitude,radius_m FROM security.registered_locations"
                " WHERE user_id=CAST(:u AS uuid) AND removed_at_utc IS NULL"
            ),
            {"u": user_id},
        )
    ]


def _record(
    settings: Settings, *, user_id: str, session_id: UUID | None, result: str, fix: Fix | None,
    distance: float | None, source_ip: str | None,
) -> None:
    """In its own transaction, so a refused check is still kept."""
    try:
        factory = build_session_factory(settings)
        if factory is None:
            return
        session = factory()
        try:
            session.execute(
                text(
                    "INSERT INTO security.location_check_attempts"
                    " (user_id,session_id,result,latitude,longitude,accuracy_m,distance_m,source_ip,checked_at_utc)"
                    " VALUES (CAST(:u AS uuid),CAST(:s AS uuid),:r,:lat,:lon,:acc,:d,:ip,:now)"
                ),
                {
                    "u": user_id,
                    "s": str(session_id) if session_id else None,
                    "r": result,
                    "lat": fix.latitude if fix else None,
                    "lon": fix.longitude if fix else None,
                    "acc": fix.accuracy_m if fix else None,
                    "d": distance,
                    "ip": source_ip and source_ip[:64],
                    "now": datetime.now(UTC),
                },
            )
            session.commit()
        finally:
            session.close()
    except Exception:  # noqa: BLE001 - the answer to the person never depends on this row
        logger.warning("location_check_not_recorded")


def _register_first(settings: Settings, *, user_id: str, fix: Fix) -> None:
    """Keeps this place as the person's registered location, in the name of the SuperAdmin who switched the check
    on. The row of the check is locked, so two sign-ins at once register one place."""
    try:
        factory = build_session_factory(settings)
        if factory is None:
            return
        session = factory()
        try:
            now = datetime.now(UTC)
            row = session.execute(
                text(
                    "SELECT enabled_by_user_id::text FROM security.location_check_people"
                    " WHERE user_id=CAST(:u AS uuid) AND disabled_at_utc IS NULL FOR UPDATE"
                ),
                {"u": user_id},
            ).first()
            if row is None or _places(session, user_id):
                return
            session.execute(
                text(
                    "INSERT INTO security.registered_locations"
                    " (user_id,label,latitude,longitude,radius_m,added_by_user_id,added_at_utc)"
                    " VALUES (CAST(:u AS uuid),:l,:lat,:lon,:r,CAST(:a AS uuid),:now)"
                ),
                {"u": user_id, "l": FIRST_LABEL, "lat": fix.latitude, "lon": fix.longitude, "r": DEFAULT_RADIUS_M,
                 "a": row[0], "now": now},
            )
            session.commit()
        finally:
            session.close()
    except Exception:  # noqa: BLE001 - the next sign-in registers it instead
        logger.warning("first_location_not_registered")


def require_registered_location(
    session: Any, settings: Settings, *, user_id: str, is_super_admin: bool, session_id: UUID,
    asked: bool, fix: Fix | None, source_ip: str | None,
) -> None:
    """At sign-in and when a remembered session reopens. ``asked`` is true when the app has already asked the device
    for its location; until then a checked person gets LOCATION_REQUIRED, which makes the app ask."""
    if _on_or_none(session, user_id, is_super_admin) is None:
        return
    places = _places(session, user_id)
    if fix is None and not asked:
        raise security_error("LOCATION_REQUIRED", MESSAGE_NEEDED)
    if not places:
        # The first clear reading after the check is switched on becomes the registered location (product owner,
        # 23 Dec 2026). One too vague to be a reference, or none, is only noted and the person goes through.
        clear = fix is not None and fix.accuracy_m <= MAX_ACCURACY_M
        if fix is not None and clear:
            _register_first(settings, user_id=user_id, fix=fix)
        _record(settings, user_id=user_id, session_id=session_id,
                result="NO_LOCATION" if fix is None else "ALLOWED" if clear else "RECORDED",
                fix=fix, distance=0.0 if clear else None, source_ip=source_ip)
        return
    if fix is None:
        _record(settings, user_id=user_id, session_id=session_id, result="NO_LOCATION", fix=None, distance=None,
                source_ip=source_ip)
        raise security_error("LOCATION_UNCLEAR", MESSAGE_NEEDED)
    result, distance = judge(fix, places)
    _record(settings, user_id=user_id, session_id=session_id, result=result, fix=fix, distance=distance,
            source_ip=source_ip)
    if result == "ELSEWHERE":
        raise security_error("LOCATION_NOT_REGISTERED", MESSAGE_ELSEWHERE)
    if result == "UNCLEAR":
        raise security_error("LOCATION_UNCLEAR", MESSAGE_UNCLEAR)


def require_checked_session(session: Any, *, user_id: str, is_super_admin: bool, session_id: UUID) -> None:
    """At the 15-minute renewal of an open session: it must have passed the check in the last 12 hours, since the
    check was switched on and since a location was last taken away. Otherwise the app reopens the session, which
    checks the location again."""
    enabled_at = _on_or_none(session, user_id, is_super_admin)
    if enabled_at is None or not _places(session, user_id):
        return
    passed = session.execute(
        text(
            """
            SELECT 1 FROM security.location_check_attempts a
            WHERE a.user_id=CAST(:u AS uuid) AND a.session_id=CAST(:s AS uuid) AND a.result='ALLOWED'
              AND a.checked_at_utc>=:since AND a.checked_at_utc>=:on
              AND a.checked_at_utc>=COALESCE((SELECT max(removed_at_utc) FROM security.registered_locations
                                              WHERE user_id=CAST(:u AS uuid)),'-infinity'::timestamptz)
            LIMIT 1
            """
        ),
        {"u": user_id, "s": str(session_id), "on": enabled_at,
         "since": datetime.now(UTC) - timedelta(hours=PASS_HOURS)},
    ).first()
    if passed is None:
        raise security_error("LOCATION_REQUIRED", MESSAGE_NEEDED)


def require_no_location_check(session: Any, *, user_id: str, is_super_admin: bool) -> None:
    """Another Verigence app reopening its own remembered sign-in cannot say where the person is, so a checked person
    signs in again through Verigence, where the location is checked."""
    if _on_or_none(session, user_id, is_super_admin) is not None and _places(session, user_id):
        raise security_error("AUTH_TOKEN_INVALID", "Sign in again through Verigence")


class LocationCheckService:
    """SuperAdmin's side: who it is on for, where they may sign in from, and what was checked."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def view(self, user_id: str) -> dict[str, Any]:
        enabled_at = _is_on(self.session, user_id)
        locations = self.session.execute(
            text(
                "SELECT location_id::text AS id,label,latitude,longitude,radius_m,added_at_utc"
                " FROM security.registered_locations WHERE user_id=CAST(:u AS uuid) AND removed_at_utc IS NULL"
                " ORDER BY added_at_utc"
            ),
            {"u": user_id},
        ).mappings()
        attempts = self.session.execute(
            text(
                "SELECT checked_at_utc,result,latitude,longitude,accuracy_m,distance_m,source_ip"
                " FROM security.location_check_attempts WHERE user_id=CAST(:u AS uuid)"
                " ORDER BY checked_at_utc DESC LIMIT 50"
            ),
            {"u": user_id},
        ).mappings()
        return {
            "enabled": enabled_at is not None,
            "enabledAt": enabled_at.isoformat() if enabled_at else None,
            "locations": [
                {"locationId": r["id"], "label": r["label"], "latitude": r["latitude"], "longitude": r["longitude"],
                 "radiusM": r["radius_m"], "addedAt": r["added_at_utc"].isoformat()}
                for r in locations
            ],
            "attempts": [
                {"at": r["checked_at_utc"].isoformat(), "result": r["result"], "latitude": r["latitude"],
                 "longitude": r["longitude"], "accuracyM": r["accuracy_m"], "distanceM": r["distance_m"],
                 "ip": r["source_ip"]}
                for r in attempts
            ],
        }

    def set_person(self, *, user_id: str, enabled: bool, actor_user_id: str, correlation_id: str) -> None:
        now = datetime.now(UTC)
        params = {"u": user_id, "a": actor_user_id, "now": now}
        if enabled:
            self._require_user(user_id)
            sql = (
                "INSERT INTO security.location_check_people (user_id,enabled_by_user_id,enabled_at_utc)"
                " VALUES (CAST(:u AS uuid),CAST(:a AS uuid),:now)"
                " ON CONFLICT (user_id) WHERE disabled_at_utc IS NULL DO NOTHING RETURNING check_id"
            )
        else:
            sql = (
                "UPDATE security.location_check_people SET disabled_at_utc=:now,disabled_by_user_id=CAST(:a AS uuid)"
                " WHERE user_id=CAST(:u AS uuid) AND disabled_at_utc IS NULL RETURNING check_id"
            )
        self._change(sql, params, user_id, {"enabled": enabled}, actor_user_id, correlation_id)

    def add_location(
        self, *, user_id: str, label: str, latitude: float, longitude: float, radius_m: int, actor_user_id: str,
        correlation_id: str,
    ) -> None:
        self._require_user(user_id)
        if len(_places(self.session, user_id)) >= MAX_LOCATIONS:
            raise ValueError(f"A person can have at most {MAX_LOCATIONS} registered locations")
        self._change(
            "INSERT INTO security.registered_locations"
            " (user_id,label,latitude,longitude,radius_m,added_by_user_id,added_at_utc)"
            " VALUES (CAST(:u AS uuid),:l,:lat,:lon,:r,CAST(:a AS uuid),:now) RETURNING location_id",
            {"u": user_id, "l": label.strip(), "lat": latitude, "lon": longitude, "r": radius_m,
             "a": actor_user_id, "now": datetime.now(UTC)},
            user_id, {"locationAdded": label.strip(), "radiusM": radius_m}, actor_user_id, correlation_id,
        )

    def remove_location(self, *, user_id: str, location_id: str, actor_user_id: str, correlation_id: str) -> None:
        done = self._change(
            "UPDATE security.registered_locations SET removed_at_utc=:now,removed_by_user_id=CAST(:a AS uuid)"
            " WHERE user_id=CAST(:u AS uuid) AND location_id=CAST(:l AS uuid) AND removed_at_utc IS NULL"
            " RETURNING location_id",
            {"u": user_id, "l": location_id, "a": actor_user_id, "now": datetime.now(UTC)},
            user_id, {"locationRemoved": location_id}, actor_user_id, correlation_id,
        )
        if not done:
            raise LookupError("No such registered location")

    def _require_user(self, user_id: str) -> None:
        known = self.session.execute(
            text("SELECT 1 FROM security.users WHERE user_id=CAST(:u AS uuid) AND status='ACTIVE'"), {"u": user_id}
        ).first()
        if known is None:
            raise LookupError("The person must be an active Verigence user")

    def _change(
        self, sql: str, params: dict[str, Any], user_id: str, after: dict[str, Any], actor_user_id: str,
        correlation_id: str,
    ) -> bool:
        try:
            changed = self.session.execute(text(sql), params).first() is not None
            if changed:
                self.session.execute(
                    text(
                        "INSERT INTO security.admin_change_records (admin_change_id,correlation_id,scope_type,"
                        "tenant_id,actor_user_id,operation_key,resource_type,resource_id,outcome,after_state_json,"
                        "occurred_at_utc) VALUES (CAST(:id AS uuid),:c,'PLATFORM',NULL,CAST(:a AS uuid),"
                        "'security.location_check.manage','LOCATION_CHECK',:r,'SUCCESS',CAST(:after AS jsonb),:now)"
                    ),
                    {"id": str(uuid4()), "c": correlation_id, "a": actor_user_id, "r": user_id,
                     "after": json.dumps(after), "now": datetime.now(UTC)},
                )
            self.session.commit()
            return changed
        except Exception:
            self.session.rollback()
            raise
