from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from verigence_security.core.errors import SecurityError
from verigence_security.services import location_check
from verigence_security.services.location_check import Fix, Place, judge, require_registered_location

OFFICE = Place(30.7046, 76.7179, 500)
NEAR = Fix(30.7050, 76.7185, 40)
FAR = Fix(28.6139, 77.2090, 40)


def test_the_reading_is_judged_with_its_own_error() -> None:
    assert judge(NEAR, [OFFICE])[0] == "ALLOWED"
    assert judge(FAR, [OFFICE])[0] == "ELSEWHERE"
    assert judge(FAR, [OFFICE, Place(28.6139, 77.2090, 500)])[0] == "ALLOWED"
    # About 1.1 km away, right to 700 m: may be inside. Right to 50 m: is not.
    assert judge(Fix(30.7146, 76.7179, 700), [OFFICE])[0] == "ALLOWED"
    assert judge(Fix(30.7146, 76.7179, 50), [OFFICE])[0] == "ELSEWHERE"
    # A reading good only to kilometres confirms nothing, but can still be clearly elsewhere.
    assert judge(Fix(30.7050, 76.7185, 3000), [OFFICE])[0] == "UNCLEAR"
    assert judge(Fix(28.6139, 77.2090, 3000), [OFFICE])[0] == "ELSEWHERE"


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    w = SimpleNamespace(on=True, places=[OFFICE], kept=[], first=[])
    monkeypatch.setattr(location_check, "_register_first", lambda _s, **k: w.first.append(k["fix"]))
    monkeypatch.setattr(location_check, "_is_on", lambda _s, _u: "since" if w.on else None)
    monkeypatch.setattr(location_check, "_places", lambda _s, _u: w.places)
    monkeypatch.setattr(location_check, "_record", lambda _s, **k: w.kept.append(k["result"]))
    return w


def _check(*, asked: bool = True, fix: Fix | None = None, is_super_admin: bool = False) -> str | None:
    settings: Any = object()
    try:
        require_registered_location(object(), settings, user_id="u", is_super_admin=is_super_admin,
                                    session_id=uuid4(), asked=asked, fix=fix, source_ip=None)
    except SecurityError as exc:
        return exc.code
    return None


def test_nobody_else_is_asked_or_stopped(world: SimpleNamespace) -> None:
    assert _check(asked=False, is_super_admin=True) is None
    world.on = False
    assert _check(asked=False) is None
    assert world.kept == []


def test_a_checked_person_is_asked_then_let_in_or_refused(world: SimpleNamespace) -> None:
    assert _check(asked=False) == "LOCATION_REQUIRED"
    assert world.kept == []
    assert _check(fix=NEAR) is None
    assert _check(fix=FAR) == "LOCATION_NOT_REGISTERED"
    assert _check(fix=None) == "LOCATION_UNCLEAR"
    assert world.kept == ["ALLOWED", "ELSEWHERE", "NO_LOCATION"]


def test_the_first_clear_reading_is_registered_and_nobody_is_refused_before_it(world: SimpleNamespace) -> None:
    world.places = []
    assert _check(fix=None) is None
    assert _check(fix=Fix(28.6139, 77.2090, 3000)) is None  # too vague to be a reference
    assert world.first == []
    assert _check(fix=FAR) is None
    assert world.first == [FAR]
    assert world.kept == ["NO_LOCATION", "RECORDED", "ALLOWED"]
