"""Registered-location check per person against PostgreSQL (product owner, 23 Dec 2026)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from verigence_security.core.errors import SecurityError
from verigence_security.services import location_check
from verigence_security.services.location_check import (
    Fix,
    LocationCheckService,
    require_checked_session,
    require_no_location_check,
    require_registered_location,
)

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="TEST_DATABASE_URL is required for Neon/PostgreSQL integration tests",
)
NEAR = Fix(30.7050, 76.7185, 40)
FAR = Fix(28.6139, 77.2090, 40)


def _url(url: str) -> str:
    for prefix in ("postgresql+asyncpg://", "postgresql://", "postgres://"):
        if url.startswith(prefix):
            return "postgresql+psycopg://" + url.removeprefix(prefix)
    return url


@pytest.fixture
def session(monkeypatch: pytest.MonkeyPatch) -> Iterator[Session]:
    assert TEST_DATABASE_URL is not None
    engine = create_engine(_url(TEST_DATABASE_URL), pool_pre_ping=True)
    conn = engine.connect()
    outer = conn.begin()
    db = Session(bind=conn, join_transaction_mode="create_savepoint")
    monkeypatch.setattr(
        location_check,
        "build_session_factory",
        lambda _settings: lambda: Session(bind=conn, join_transaction_mode="create_savepoint"),
    )
    try:
        yield db
    finally:
        db.close()
        outer.rollback()
        conn.close()
        engine.dispose()


def _user(db: Session, name: str) -> str:
    user_id = str(uuid4())
    p = {"i": user_id, "d": name, "e": f"{name}.{user_id[:8]}@example.test", "n": datetime.now(UTC)}
    db.execute(text("INSERT INTO security.security_principals VALUES (:i,'USER',:e,'ACTIVE',:n,:n)"), p)
    db.execute(
        text("INSERT INTO security.users (user_id,display_name,primary_email,status,created_at_utc,updated_at_utc)"
             " VALUES (:i,:d,:e,'ACTIVE',:n,:n)"),
        p,
    )
    return user_id


def test_the_whole_way_round(session: Session) -> None:
    settings: Any = object()
    admin, person, other = (_user(session, n) for n in ("admin", "person", "other"))
    service = LocationCheckService(session)
    who = {"user_id": person, "actor_user_id": admin, "correlation_id": "c"}

    def enter(user_id: str, sid: UUID, fix: Fix | None = NEAR) -> str | None:
        try:
            require_registered_location(session, settings, user_id=user_id, is_super_admin=False, session_id=sid,
                                        asked=True, fix=fix, source_ip="10.0.0.1")
        except SecurityError as exc:
            return exc.code
        return None

    def renew(user_id: str, sid: UUID) -> str | None:
        try:
            require_checked_session(session, user_id=user_id, is_super_admin=False, session_id=sid)
        except SecurityError as exc:
            return exc.code
        return None

    assert service.view(person)["enabled"] is False
    open_before = uuid4()
    assert renew(person, open_before) is None

    service.set_person(enabled=True, **who)
    service.set_person(enabled=True, **who)
    assert enter(person, uuid4(), Fix(28.6139, 77.2090, 3000)) is None  # too vague to be the reference
    assert service.view(person)["locations"] == []
    assert renew(person, open_before) is None
    first = uuid4()
    assert enter(person, first) is None  # the first clear reading is registered by itself
    assert len(service.view(person)["locations"]) == 1
    assert renew(person, first) is None
    assert renew(person, open_before) == "LOCATION_REQUIRED"  # a session that never passed is asked again
    sid = uuid4()
    assert enter(person, sid) is None
    assert renew(person, sid) is None
    assert enter(person, uuid4(), FAR) == "LOCATION_NOT_REGISTERED"
    with pytest.raises(SecurityError):
        require_no_location_check(session, user_id=person, is_super_admin=False)
    assert enter(other, uuid4(), FAR) is None and renew(other, uuid4()) is None

    seen = service.view(person)
    assert [a["result"] for a in seen["attempts"]] == ["ELSEWHERE", "ALLOWED", "ALLOWED", "RECORDED"]
    assert service.view(other)["attempts"] == []

    service.add_location(label="Home", latitude=28.6139, longitude=77.2090, radius_m=500, **who)
    assert enter(person, uuid4(), FAR) is None
    service.remove_location(location_id=seen["locations"][0]["locationId"], **who)
    assert renew(person, sid) == "LOCATION_REQUIRED"  # its location was taken away
    assert enter(person, uuid4()) == "LOCATION_NOT_REGISTERED"

    service.set_person(enabled=False, **who)
    assert enter(person, uuid4()) is None and renew(person, uuid4()) is None
    with pytest.raises(LookupError):
        service.remove_location(location_id=str(uuid4()), **who)
