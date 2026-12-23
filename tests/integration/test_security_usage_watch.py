"""Usage detail per person against PostgreSQL (product owner, 23 Dec 2026)."""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from verigence_security.services import usage_watch
from verigence_security.services.usage_watch import UsageDetailOff, UsageWatchService, record_address

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="TEST_DATABASE_URL is required for Neon/PostgreSQL integration tests",
)
TODAY = datetime.now(usage_watch.IST).date()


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
        usage_watch,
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


def _sign_in(db: Session, user_id: str, ip: str, outcome: str = "SUCCESS") -> None:
    db.execute(
        text("INSERT INTO security.login_attempts (user_id,outcome,platform,source_ip)"
             " VALUES (CAST(:u AS uuid),:o,'WINDOWS',:ip)"),
        {"u": user_id, "o": outcome, "ip": ip},
    )


def _kept(db: Session, user_id: str) -> int:
    return int(db.execute(
        text("SELECT count(*) FROM security.usage_addresses WHERE user_id=CAST(:u AS uuid)"), {"u": user_id}
    ).scalar_one())


def _set(db: Session, user_id: str, admin: str, enabled: bool) -> None:
    UsageWatchService(db).set_person(user_id=user_id, enabled=enabled, actor_user_id=admin, correlation_id="c")


def test_off_by_default_then_on_for_one_person_only(session: Session) -> None:
    settings: Any = object()
    admin, watched, other = (_user(session, n) for n in ("admin", "watched", "other"))
    service = UsageWatchService(session)
    mine = [p for p in service.people() if p["userId"] in {admin, watched, other}]
    assert len(mine) == 3 and not any(p["enabled"] for p in mine)

    record_address(settings, user_id=watched, source_ip="10.0.0.1")
    assert _kept(session, watched) == 0
    with pytest.raises(UsageDetailOff):
        service.report(user_id=watched, start=TODAY, end=TODAY)

    _set(session, watched, admin, True)
    _set(session, watched, admin, True)  # twice is the same as once
    _sign_in(session, watched, "10.0.0.1")
    _sign_in(session, watched, "10.9.9.9", "FAILED")
    _sign_in(session, other, "10.0.0.1")
    for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.2"):
        record_address(settings, user_id=watched, source_ip=ip)
        record_address(settings, user_id=other, source_ip=ip)
    assert _kept(session, watched) == 2
    assert _kept(session, other) == 0

    got = service.report(user_id=watched, start=TODAY, end=TODAY)
    by_ip = {a["ip"]: a for a in got["addresses"]}
    assert set(by_ip) == {"10.0.0.1", "10.0.0.2"}  # a failed attempt is not the person's address
    assert by_ip["10.0.0.1"]["signIns"] == 1 and by_ip["10.0.0.1"]["otherPeople"] == 1
    assert by_ip["10.0.0.2"]["signIns"] == 0 and by_ip["10.0.0.2"]["daysSeen"] == 1
    assert len(got["signIns"]) == 2 and got["opens"] == []
    yesterday = TODAY - timedelta(days=1)
    assert service.report(user_id=watched, start=yesterday, end=yesterday)["addresses"] == []

    _set(session, watched, admin, False)
    record_address(settings, user_id=watched, source_ip="10.0.0.3")
    assert _kept(session, watched) == 2
    with pytest.raises(UsageDetailOff):
        service.report(user_id=watched, start=TODAY, end=TODAY)
    audited = session.execute(
        text("SELECT count(*) FROM security.admin_change_records WHERE resource_type='USAGE_WATCH'"
             " AND resource_id=:u"), {"u": watched},
    ).scalar_one()
    assert audited == 2


def test_a_range_is_checked(session: Session) -> None:
    with pytest.raises(ValueError):
        UsageWatchService(session).report(user_id=str(uuid4()), start=date(2026, 12, 2), end=date(2026, 12, 1))
