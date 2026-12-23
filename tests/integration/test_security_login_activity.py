from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from verigence_security.api.schemas import HumanDeviceContext
from verigence_security.services import login_activity
from verigence_security.services.login_activity import LoginActivityService

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="TEST_DATABASE_URL is required for Neon/PostgreSQL integration tests",
)


def _url(url: str) -> str:
    for prefix in ("postgresql+asyncpg://", "postgresql://", "postgres://"):
        if url.startswith(prefix):
            return "postgresql+psycopg://" + url.removeprefix(prefix)
    return url


@pytest.fixture
def session() -> Iterator[Session]:
    assert TEST_DATABASE_URL is not None
    engine = create_engine(_url(TEST_DATABASE_URL), pool_pre_ping=True)
    conn = engine.connect()
    outer = conn.begin()
    db = Session(bind=conn, join_transaction_mode="create_savepoint")
    try:
        yield db
    finally:
        db.close()
        outer.rollback()
        conn.close()
        engine.dispose()


def _user(db: Session, name: str) -> tuple[str, str]:
    user_id = str(uuid4())
    now = datetime.now(UTC)
    email = f"{name}.{user_id[:8]}@example.test"
    db.execute(text("INSERT INTO security.security_principals VALUES (:i,'USER',:e,'ACTIVE',:n,:n)"),
               {"i": user_id, "e": email, "n": now})
    db.execute(
        text("INSERT INTO security.users (user_id,display_name,primary_email,status,created_at_utc,updated_at_utc)"
             " VALUES (:i,:d,:e,'ACTIVE',:n,:n)"),
        {"i": user_id, "d": name, "e": email, "n": now},
    )
    return user_id, email


def _attempt(db: Session, email: str, outcome: str, *, user: str | None = None, reason: str | None = None,
             device: str | None = None, platform: str | None = None, version: str | None = None) -> None:
    db.execute(
        text("INSERT INTO security.login_attempts"
             " (identifier,user_id,outcome,reason,device_type,platform,app_version,attempted_at_utc)"
             # The real clock: one test transaction has one CURRENT_TIMESTAMP, which would leave no last attempt.
             " VALUES (:e,CAST(:u AS uuid),:o,:r,:d,:p,:v,clock_timestamp())"),
        {"e": email, "u": user, "o": outcome, "r": reason, "d": device, "p": platform, "v": version},
    )


def _row(report: dict, user_id: str) -> dict:
    return next(p for p in report["people"] if p["userId"] == user_id)


def test_the_report_tells_each_person_apart(session: Session) -> None:
    service = LoginActivityService(session)
    app_user, app_email = _user(session, "appuser")
    got_apk, apk_email = _user(session, "gotapk")
    web_user, web_email = _user(session, "webonly")
    failed_user, failed_email = _user(session, "failedonly")
    silent_user, _ = _user(session, "silent")

    _attempt(session, app_email, "FAILED", reason="clerk_password_verification_rejected")
    _attempt(session, app_email, "SUCCESS", user=app_user, device="WEB", platform="WINDOWS")
    _attempt(session, app_email, "SUCCESS", user=app_user, device="MOBILE", platform="ANDROID", version="1.4")
    service.record_download(user_id=got_apk, app_version="1.4", source_ip="1.2.3.4")
    _attempt(session, apk_email, "SUCCESS", user=got_apk, device="WEB", platform="MACOS")
    _attempt(session, web_email, "SUCCESS", user=web_user, device="WEB", platform="LINUX")
    # A failed attempt has no user id: it is matched by the e-mail address typed.
    _attempt(session, failed_email.upper().lower(), "FAILED", reason="security_identity_resolution_failed")
    _attempt(session, failed_email, "FAILED", reason="clerk_password_verification_rejected")
    _attempt(session, "stranger@example.test", "FAILED", reason="security_identity_resolution_failed")

    report = service.report()

    app_row = _row(report, app_user)
    assert (app_row["state"], app_row["loginsOk"], app_row["loginsFailed"]) == ("APP_SIGNED_IN", 2, 1)
    assert (app_row["appLogins"], app_row["webLogins"], app_row["appVersion"]) == (1, 1, "1.4")
    assert _row(report, got_apk)["state"] == "DOWNLOADED"
    assert _row(report, got_apk)["downloads"] == 1
    # Which app they took, and when (2026-10-30).
    apk_row = _row(report, got_apk)
    assert apk_row["lastDownloadVersion"] == "1.4"
    assert [h["version"] for h in apk_row["downloadHistory"]] == ["1.4"]
    assert apk_row["downloadHistory"][0]["at"] == apk_row["lastDownloadAt"]
    service.record_download(user_id=got_apk, app_version="1.5", source_ip="1.2.3.4")
    again = _row(service.report(), got_apk)
    assert again["downloads"] == 2 and again["lastDownloadVersion"] == "1.5"
    assert [h["version"] for h in again["downloadHistory"]] == ["1.5", "1.4"]
    # Nobody with no download has a history.
    assert _row(report, web_user)["downloadHistory"] == []
    assert _row(report, web_user)["lastDownloadVersion"] is None
    assert _row(report, web_user)["state"] == "WEB_ONLY"
    failed = _row(report, failed_user)
    assert (failed["state"], failed["loginsFailed"], failed["lastOutcome"]) == ("TRIED_FAILED", 2, "FAILED")
    assert failed["lastReason"] == "clerk_password_verification_rejected"
    assert _row(report, silent_user)["state"] == "NOT_TRIED"
    assert [u["identifier"] for u in report["unknown"]] == ["stranger@example.test"]


def test_a_reopening_counts_and_names_the_version_in_use(session: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    """2026-12-23: someone reopening the app every day showed one sign-in long ago and that day's version."""
    person, email = _user(session, "daily")
    _attempt(session, email, "SUCCESS", user=person, device="MOBILE", platform="ANDROID", version="1.4")
    _attempt(session, email, "SUCCESS", user=person, device="WEB", platform="IOS")
    session.execute(text("UPDATE security.login_attempts SET attempted_at_utc = now() - interval '20 days'"
                         " WHERE user_id = CAST(:u AS uuid)"), {"u": person})
    before = _row(LoginActivityService(session).report(), person)
    assert (before["appVersion"], before["opens"], before["phoneWebLogins"]) == ("1.4", 0, 1)
    assert before["lastSeenAt"] == before["lastLoginAt"]

    bind = session.get_bind()
    monkeypatch.setattr(
        login_activity, "build_session_factory",
        lambda _settings: lambda: Session(bind=bind, join_transaction_mode="create_savepoint"),
    )
    settings: Any = object()
    phone = HumanDeviceContext(deviceId=uuid4(), deviceType="MOBILE", platform="ANDROID", osVersion="14",
                               deviceModel="SM-A155F", browserName="Capacitor WebView", appVersion="1.10")
    for _ in range(2):
        login_activity.record_open(settings, user_id=person, device=phone)
    office = HumanDeviceContext(deviceId=uuid4(), deviceType="WEB", platform="WINDOWS", osVersion="11",
                                browserName="Chrome", browserVersion="140.0.1")
    login_activity.record_open(settings, user_id=person, device=office)
    login_activity.record_login_attempt(settings, identifier=email, user_id=person, outcome="SUCCESS", reason=None,
                                        device_type="WEB", platform="WINDOWS", app_version=None, source_ip="1.2.3.4",
                                        device=office)
    after = _row(LoginActivityService(session).report(), person)
    assert (after["loginsOk"], after["opens"], after["appOpens"], after["appVersion"]) == (3, 3, 2, "1.10")
    assert after["lastSeenAt"] > before["lastLoginAt"]
    # The last logins, newest first, with the device behind each; never the address.
    # (The sign-in carries the test transaction's start as its time, so only the set is compared.)
    assert {(r["how"], r["platform"], r["osVersion"], r["deviceModel"], r["browser"])
            for r in after["recentLogins"][:3]} == {
        ("SIGN_IN", "WINDOWS", "11", None, "Chrome 140"), ("REOPENED", "WINDOWS", "11", None, "Chrome 140"),
        ("REOPENED", "ANDROID", "14", "SM-A155F", None)}
    assert len(after["recentLogins"]) == 5 and "ip" not in after["recentLogins"][0]
    for _ in range(3):
        _attempt(session, email, "SUCCESS", user=person, device="WEB", platform="WINDOWS")
    assert len(_row(LoginActivityService(session).report(), person)["recentLogins"]) == 5
    assert after["lastAppSeenAt"] <= after["lastSeenAt"]
    # A person never on the app has no app time, whatever they do on the web.
    web, web_email = _user(session, "webperson")
    _attempt(session, web_email, "SUCCESS", user=web, device="WEB", platform="WINDOWS")
    assert _row(LoginActivityService(session).report(), web)["lastAppSeenAt"] is None
