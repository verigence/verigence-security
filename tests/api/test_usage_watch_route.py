from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from verigence_security.api.platform_dependencies import platform_session
from verigence_security.api.routes import usage_watch
from verigence_security.api.v2_human_dependencies import security_human_actor
from verigence_security.main import app
from verigence_security.services.usage_watch import UsageDetailOff
from verigence_security.services.v2_human_actor import AdminScope, HumanActorContext

client = TestClient(app)
BASE = "/security/v1/admin/usage-detail"
USER = "00000000-0000-4000-8000-000000000002"


@pytest.fixture(autouse=True)
def _overrides() -> Iterator[None]:
    app.dependency_overrides[platform_session] = lambda: object()
    yield
    app.dependency_overrides.clear()


def _as(*scopes: AdminScope) -> None:
    actor = HumanActorContext(
        user_id="00000000-0000-4000-8000-000000000001", clerk_subject="u", admin_scopes=tuple(scopes)
    )
    app.dependency_overrides[security_human_actor] = lambda: actor


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    seen: list[Any] = []

    class _Service:
        def __init__(self, session: object) -> None:
            _ = session

        def people(self) -> list[Any]:
            seen.append("people")
            return []

        def set_person(self, **kwargs: Any) -> None:
            seen.append((kwargs["user_id"], kwargs["enabled"]))

        def report(self, **kwargs: Any) -> dict[str, Any]:
            seen.append("report")
            raise UsageDetailOff

    monkeypatch.setattr(usage_watch, "UsageWatchService", _Service)
    return seen


def test_nobody_but_super_admin_can_read_or_switch(calls: list[Any]) -> None:
    _as(AdminScope("TenantAdmin", "TENANT", "t1"))
    assert client.get(BASE).status_code == 403
    assert client.put(f"{BASE}/users/{USER}", json={"enabled": True}).status_code == 403
    assert client.get(f"{BASE}/users/{USER}/report?from=2026-12-22&to=2026-12-23").status_code == 403
    assert calls == []


def test_super_admin_switches_one_person_and_an_off_person_has_no_report(calls: list[Any]) -> None:
    _as(AdminScope("SuperAdmin", "PLATFORM", None))
    assert client.get(BASE).json() == {"people": []}
    assert client.put(f"{BASE}/users/{USER}", json={"enabled": True}).json() == {"userId": USER, "enabled": True}
    assert client.get(f"{BASE}/users/{USER}/report?from=2026-12-22&to=2026-12-23").status_code == 409
    assert calls == ["people", (USER, True), "report"]
