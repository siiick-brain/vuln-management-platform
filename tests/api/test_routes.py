import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import Role
from app.lifecycle.states import FindingState
from app.models import AuditLog, Finding, Release, TriageNote
from tests.api.conftest import audit_actions, make_asset, make_finding

DIGEST = "sha256:" + "c" * 64


@pytest.mark.portable
def test_release_registration_and_paging(db: Session, client: TestClient, make_user: Any) -> None:
    _, h = make_user("a", Role.analyst)
    asset = make_asset(db)
    url = f"/assets/{asset}/releases"
    first = client.post(
        url, json={"name": "1.0", "sequence": 10, "artifact_digest": DIGEST}, headers=h
    )
    assert first.status_code == 201
    assert (first.json()["sequence"], first.json()["artifact_digest"]) == (10, DIGEST)
    auto = client.post(url, json={"name": "1.1"}, headers=h).json()
    assert auto["sequence"] == 11

    dup_name = client.post(url, json={"name": "1.0"}, headers=h)
    assert (dup_name.status_code, dup_name.json()["error"]) == (409, "conflict")
    dup_seq = client.post(url, json={"name": "2.0", "sequence": 11}, headers=h)
    assert (dup_seq.status_code, dup_seq.json()["retryable"]) == (409, False)
    missing = client.post(f"/assets/{uuid.uuid4()}/releases", json={"name": "x"}, headers=h)
    assert missing.status_code == 404

    page = client.get(url, params={"limit": 1}, headers=h).json()
    assert [r["name"] for r in page["items"]] == ["1.0"]
    rest = client.get(url, params={"limit": 1, "cursor": page["next_cursor"]}, headers=h).json()
    assert [r["name"] for r in rest["items"]] == ["1.1"] and rest["next_cursor"] is None
    db.expire_all()
    assert len(list(db.scalars(select(Release)))) == 2
    assert audit_actions(db) == ["release.create", "release.create"]


@pytest.mark.portable
def test_asset_filters(db: Session, client: TestClient, make_user: Any) -> None:
    _, h = make_user("v", Role.viewer)
    make_asset(db, "a")
    r = client.get("/assets", params={"criticality": "high"}, headers=h).json()
    assert [a["name"] for a in r["items"]] == ["a"]
    assert client.get("/assets", params={"criticality": "low"}, headers=h).json()["items"] == []


@pytest.mark.portable
def test_impact_update_is_validated_and_audited(
    db: Session, client: TestClient, make_user: Any
) -> None:
    _, h = make_user("a", Role.analyst)
    fid = make_finding(db, make_asset(db))
    url = f"/findings/{fid}/impact"
    bad = client.put(url, json={"status": "not_affected"}, headers=h)
    assert (bad.status_code, bad.json()["error"]) == (422, "justification_required")
    ok = client.put(
        url,
        json={"status": "not_affected", "justification": "vulnerable_code_not_present"},
        headers=h,
    )
    assert ok.status_code == 200 and ok.json()["impact_status"] == "not_affected"
    db.expire_all()
    f = db.get_one(Finding, fid)
    assert f.impact_justification == "vulnerable_code_not_present"
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "finding.impact")).one()
    assert entry.detail["before"] == {"status": "under_investigation", "justification": None}


@pytest.mark.portable
def test_note_is_stored_and_audited_without_its_text(
    db: Session, client: TestClient, make_user: Any
) -> None:
    _, h = make_user("a", Role.analyst)
    fid = make_finding(db, make_asset(db))
    r = client.post(f"/findings/{fid}/notes", json={"body": "exploit in /admin"}, headers=h)
    assert r.status_code == 201
    db.expire_all()
    note = db.scalars(select(TriageNote)).one()
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "finding.note")).one()
    assert entry.detail == {"note_id": str(note.id), "chars": len("exploit in /admin")}
    assert "exploit" not in str(entry.detail)


@pytest.mark.portable
def test_triage_routes_call_the_lifecycle(db: Session, client: TestClient, make_user: Any) -> None:
    _, analyst = make_user("a", Role.analyst)
    _, admin = make_user("root", Role.admin)
    asset = make_asset(db)
    fid = make_finding(db, asset)
    r = client.post(
        f"/findings/{fid}/dismiss",
        json={"state": "false_positive", "reason": "package not shipped"},
        headers=analyst,
    )
    assert r.json()["status"] == "false_positive"
    assert client.post(f"/findings/{fid}/revoke", headers=analyst).json()["status"] == "reopened"
    r = client.post(
        f"/findings/{fid}/accept-risk",
        json={"until": "2999-01-01T00:00:00Z", "reason": "compensating control in place"},
        headers=admin,
    )
    assert r.json()["status"] == FindingState.risk_accepted
    assert audit_actions(db) == ["finding.dismiss", "finding.revoke", "finding.accept_risk"]


@pytest.mark.portable
def test_findings_open_filter_and_applying_scans(
    db: Session, client: TestClient, make_user: Any
) -> None:
    _, h = make_user("v", Role.viewer)
    asset = make_asset(db)
    open_id = make_finding(db, asset, FindingState.fixed)
    make_finding(db, asset, FindingState.verified)
    items = client.get("/findings", params={"status": "open"}, headers=h).json()["items"]
    assert [i["id"] for i in items] == [str(open_id)]
    assert items[0]["applying_scans"] == []
