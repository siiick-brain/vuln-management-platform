"""Scan identity per ADR-006: same bytes for another release is another scan."""

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import AuditLog, LocationPresence, Observation, Release, Scan
from tests.ingest.support import DIGEST_A, DIGEST_B, DIGEST_C, post_scan, trivy_report


@pytest.mark.portable
def test_identical_bytes_for_two_releases_are_two_scans(
    client: TestClient, db: Session, analyst: dict[str, str], asset: str
) -> None:
    first = post_scan(
        client,
        analyst,
        asset,
        "A",
        trivy_report([("CVE-2026-1", "musl", "1.2.4-r2")]),
        digest=DIGEST_A,
    )
    assert first.status_code == 202, first.text
    # A clean report of the same image type, byte for byte the same for B and C.
    clean = trivy_report([])
    b = post_scan(client, analyst, asset, "B", clean, digest=DIGEST_B).json()
    c = post_scan(client, analyst, asset, "C", clean, digest=DIGEST_C).json()
    assert b["id"] != c["id"]
    assert b["content_hash"] == c["content_hash"]
    assert not b["replay"] and not c["replay"]
    assert b["release_id"] != c["release_id"]
    assert b["ingest_status"] == c["ingest_status"] == "applied"
    # Each release gets its own absence evidence for the location seen in A.
    rows = db.scalars(select(LocationPresence).where(LocationPresence.present.is_(False))).all()
    assert {(str(r.scan_id), str(r.release_id), r.artifact_digest) for r in rows} == {
        (b["id"], b["release_id"], DIGEST_B),
        (c["id"], c["release_id"], DIGEST_C),
    }


@pytest.mark.portable
def test_retry_replays_without_new_observations(
    client: TestClient, db: Session, analyst: dict[str, str], asset: str
) -> None:
    report = trivy_report([("CVE-2026-1", "musl", "1.2.4-r2"), ("CVE-2026-2", "zlib", "1.3-r0")])
    first = post_scan(client, analyst, asset, "B", report, digest=DIGEST_B).json()
    again = post_scan(client, analyst, asset, "B", report, digest=DIGEST_B)
    assert again.status_code == 202
    assert again.json()["id"] == first["id"] and again.json()["replay"] is True
    assert db.scalar(select(func.count()).select_from(Scan)) == 1
    assert db.scalar(select(func.count()).select_from(Observation)) == 2
    assert (
        db.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.action == "scan.replay")
        )
        == 1
    )


@pytest.mark.portable
def test_report_without_ecosystem_coverage_is_unknown(
    client: TestClient, db: Session, analyst: dict[str, str], asset: str
) -> None:
    post_scan(
        client,
        analyst,
        asset,
        "A",
        trivy_report([("CVE-2026-1", "musl", "1.2.4-r2")]),
        digest=DIGEST_A,
    )
    # No package result at all: the report never says which ecosystems it examined.
    r = post_scan(
        client, analyst, asset, "B", trivy_report([], ecosystem_type=None), digest=DIGEST_B
    )
    assert r.status_code == 202, r.text
    assert r.json()["scope"]["ecosystems"] is None
    scan = db.get_one(Scan, uuid.UUID(r.json()["id"]))
    assert scan.scope["ecosystems"] is None
    # Unknown coverage is never absence evidence.
    assert (
        db.scalars(select(LocationPresence).where(LocationPresence.scan_id == scan.id)).all() == []
    )


@pytest.mark.portable
def test_first_scan_sets_the_release_digest(
    client: TestClient, db: Session, analyst: dict[str, str], asset: str
) -> None:
    r = post_scan(client, analyst, asset, "B", trivy_report([], digest=DIGEST_B))
    assert r.status_code == 202, r.text
    release = db.get_one(Release, uuid.UUID(r.json()["release_id"]))
    assert release.artifact_digest == DIGEST_B
    # Later reports without a digest inherit the one the release already has.
    later = post_scan(client, analyst, asset, "B", trivy_report([("CVE-2026-1", "musl", "1")]))
    assert later.status_code == 202, later.text
    assert later.json()["artifact_digest"] == DIGEST_B
