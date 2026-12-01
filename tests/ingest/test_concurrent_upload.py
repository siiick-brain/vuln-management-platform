"""Concurrent duplicate uploads collapse to one scan record (ADR-006)."""

import threading
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.main import create_app
from app.models import Observation, Scan
from tests.ingest.support import DIGEST_B, post_scan, trivy_report


@pytest.mark.postgres_only
def test_same_upload_twice_at_once_leaves_one_scan(
    db: Session, analyst: dict[str, str], asset: str
) -> None:
    report = trivy_report(
        [(f"CVE-2026-{i}", f"pkg{i}", "1.0-r0") for i in range(20)], digest=DIGEST_B
    )
    start = threading.Barrier(2)
    responses: list[Any] = [None, None]

    def upload(slot: int) -> None:
        # Each thread has its own app, client and therefore its own database session.
        client = TestClient(create_app())
        start.wait(timeout=10)
        responses[slot] = post_scan(client, analyst, asset, "B", report)

    threads = [threading.Thread(target=upload, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    assert [r.status_code for r in responses] == [202, 202], [r.text for r in responses]
    bodies = [r.json() for r in responses]
    assert bodies[0]["id"] == bodies[1]["id"]
    assert sorted(b["replay"] for b in bodies) == [False, True]
    db.rollback()
    assert db.scalar(select(func.count()).select_from(Scan)) == 1
    # Only one of the two applied the report.
    assert db.scalar(select(func.count()).select_from(Observation)) == 20
    scan = db.scalars(select(Scan)).one()
    assert scan.ingest_status == "applied"
