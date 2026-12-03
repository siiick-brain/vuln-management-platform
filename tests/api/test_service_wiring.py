"""Routes that hand off to triage and report services."""

from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.enums import Role
from app.models import TriageNote
from tests.api.conftest import audit_actions, count, make_asset, make_finding

pytestmark = pytest.mark.portable


def test_impact_and_notes_go_through_the_triage_service(
    db: Session, client: TestClient, make_user: Any
) -> None:
    _, h = make_user("analyst", Role.analyst)
    fid = make_finding(db, make_asset(db))
    missing = client.put(f"/findings/{fid}/impact", json={"status": "not_affected"}, headers=h)
    assert missing.status_code == 422
    ok = client.put(
        f"/findings/{fid}/impact",
        json={"status": "not_affected", "justification": "component_not_present"},
        headers=h,
    )
    assert ok.status_code == 200 and ok.json()["impact_status"] == "not_affected"
    assert (
        client.post(f"/findings/{fid}/notes", json={"body": "  checked  "}, headers=h).status_code
        == 201
    )
    assert count(db, TriageNote) == 1
    assert {"finding.impact", "finding.note"} <= set(audit_actions(db))


def test_score_job_runs_in_the_background_and_reports_progress(
    db: Session, client: TestClient, make_user: Any
) -> None:
    _, admin = make_user("admin", Role.admin)
    _, viewer = make_user("viewer", Role.viewer)
    make_finding(db, make_asset(db))
    started = client.post("/score-jobs", headers=admin)
    assert started.status_code == 202
    job = client.get(f"/score-jobs/{started.json()['id']}", headers=viewer).json()
    assert job["status"] == "done" and job["batches_done"] == job["batches_total"] == 1
    assert client.post("/score-jobs", headers=viewer).status_code == 403


@pytest.mark.parametrize(("fmt", "media"), [("csv", "text/csv"), ("md", "text/markdown")])
def test_release_report_exports(
    db: Session, client: TestClient, make_user: Any, fmt: str, media: str
) -> None:
    _, h = make_user("viewer", Role.viewer)
    make_asset(db)
    r = client.get("/reports/releases", params={"format": fmt}, headers=h)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith(media)
