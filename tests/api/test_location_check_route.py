from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from verigence_security.api.platform_dependencies import platform_session
from verigence_security.api.v2_human_dependencies import security_human_actor
from verigence_security.main import app
from verigence_security.services.v2_human_actor import HumanActorContext

client = TestClient(app)
URL = "/security/v1/admin/location-check/users/00000000-0000-4000-8000-000000000002"


@pytest.fixture(autouse=True)
def _someone() -> Iterator[None]:
    app.dependency_overrides[platform_session] = lambda: object()
    app.dependency_overrides[security_human_actor] = lambda: HumanActorContext(
        user_id="00000000-0000-4000-8000-000000000001", clerk_subject="u", admin_scopes=()
    )
    yield
    app.dependency_overrides.clear()


def test_only_super_admin_sees_or_changes_it() -> None:
    place = {"label": "Office", "latitude": 30.7, "longitude": 76.7}
    assert client.get(URL).status_code == 403
    assert client.put(URL, json={"enabled": True}).status_code == 403
    assert client.post(f"{URL}/locations", json=place).status_code == 403
    assert client.delete(f"{URL}/locations/00000000-0000-4000-8000-000000000003").status_code == 403
