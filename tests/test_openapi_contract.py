import json
from pathlib import Path

import pytest

from app.main import create_app

SNAPSHOT = Path("docs/openapi.json")


@pytest.mark.portable
def test_openapi_matches_committed_contract() -> None:
    # Regenerate with: make openapi. A diff here is a contract change and needs its own commit.
    assert json.loads(SNAPSHOT.read_text()) == create_app().openapi()
