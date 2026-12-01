from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.enums import Role


@pytest.fixture
def analyst(make_user: Any) -> dict[str, str]:
    _, headers = make_user("analyst", Role.analyst)
    return dict(headers)


@pytest.fixture
def asset(client: TestClient, make_user: Any) -> str:
    _, admin = make_user("admin", Role.admin)
    r = client.post(
        "/assets",
        json={
            "name": "app",
            "criticality": "high",
            "exposure": "internal",
            "data_sensitivity": "internal",
        },
        headers=admin,
    )
    assert r.status_code == 201, r.text
    return str(r.json()["id"])
