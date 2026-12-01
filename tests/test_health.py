import pytest
from fastapi.testclient import TestClient

from app.main import create_app


@pytest.mark.portable
def test_healthz() -> None:
    assert TestClient(create_app()).get("/healthz").json() == {"status": "ok"}
