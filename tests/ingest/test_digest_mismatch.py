"""One digest per release (ADR-006): a moved tag is refused and audited."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import AuditLog, Release, Scan
from tests.ingest.support import DIGEST_B, DIGEST_C, post_scan, trivy_report


@pytest.mark.portable
def test_other_digest_for_existing_release_is_409_and_audited(
    client: TestClient, db: Session, analyst: dict[str, str], asset: str
) -> None:
    ok = post_scan(
        client, analyst, asset, "B", trivy_report([("CVE-2026-1", "musl", "1")], digest=DIGEST_B)
    )
    assert ok.status_code == 202, ok.text
    moved = post_scan(
        client, analyst, asset, "B", trivy_report([("CVE-2026-2", "zlib", "1")], digest=DIGEST_C)
    )
    assert moved.status_code == 409
    assert moved.json()["error"] == "digest_mismatch"
    db.rollback()
    assert db.scalar(select(func.count()).select_from(Scan)) == 1
    assert db.scalars(select(Release.artifact_digest)).all() == [DIGEST_B]
    entry = db.scalars(
        select(AuditLog).where(AuditLog.action == "scan.reject").order_by(AuditLog.id.desc())
    ).first()
    assert entry is not None and entry.outcome == "rejected"
    assert entry.detail["reason"] == "digest_mismatch"
    assert (entry.detail["expected"], entry.detail["got"]) == (DIGEST_B, DIGEST_C)


@pytest.mark.portable
def test_query_digest_must_match_report_digest(
    client: TestClient, db: Session, analyst: dict[str, str], asset: str
) -> None:
    r = post_scan(client, analyst, asset, "B", trivy_report([], digest=DIGEST_B), digest=DIGEST_C)
    assert r.status_code == 422
    assert r.json()["error"] == "digest_conflict"
    db.rollback()
    assert db.scalar(select(func.count()).select_from(Scan)) == 0
