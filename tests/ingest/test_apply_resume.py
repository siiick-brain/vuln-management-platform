"""A crash in the middle of apply is resumable and its absence evidence stays hidden."""

import hashlib
import io
import os
import subprocess
import sys
import uuid
from dataclasses import dataclass
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth import Principal
from app.enums import EventKind, IngestStatus, Role
from app.errors import AppError
from app.ingest.service import FAULT_EXIT_CODE, abandon_apply, accept
from app.lifecycle.coverage import digest_evidence, verification_pending
from app.lifecycle.states import FindingState
from app.models import (
    ApiKey,
    AuditLog,
    Finding,
    FindingLocation,
    LifecycleEvent,
    LocationPresence,
    Release,
    Scan,
)
from tests.ingest.support import DIGEST_A, DIGEST_B, post_scan, trivy_report

PACKAGES = ["pkg0", "pkg1", "pkg2", "pkg3"]


def principal(db: Session, headers_user: Any, role: Role) -> Principal:
    key_id = db.scalars(select(ApiKey.id).where(ApiKey.user_id == headers_user.id)).one()
    return Principal(user_id=headers_user.id, key_id=key_id, role=role)


def run_worker(scan_id: uuid.UUID, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "app.ingest.worker", "resume", str(scan_id)],
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )


@dataclass
class Crashed:
    scan_id: uuid.UUID
    release_b: uuid.UUID
    absent: Finding  # fixed in B and gone from B: absence written before the crash
    reopened: Finding  # fixed in B but present in B: the batch that crashed
    pending: Finding  # present in B, after the crash point
    report: bytes


def crash_mid_apply(client: TestClient, db: Session, make_user: Any, asset: str) -> Crashed:
    user, analyst = make_user("fixer", Role.analyst)
    report_a = trivy_report([(f"CVE-2026-{i}", p, "1.0-r0") for i, p in enumerate(PACKAGES)])
    assert post_scan(client, analyst, asset, "A", report_a, digest=DIGEST_A).status_code == 202
    db.rollback()
    findings = sorted(db.scalars(select(Finding)).all(), key=lambda f: f.id)
    assert len(findings) == 4
    absent, present, reopened, pending = findings
    release_b = Release(asset_id=uuid.UUID(asset), name="B", sequence=1, artifact_digest=DIGEST_B)
    db.add(release_b)
    db.commit()
    for f in (absent, reopened):
        r = client.post(
            f"/findings/{f.id}/fix",
            json={"release_id": str(release_b.id), "fixed_in_version": "1.0-r1"},
            headers=analyst,
        )
        assert r.status_code == 200, r.text

    by_identity = {f"pkg:apk/{p}": i for i, p in enumerate(PACKAGES)}
    in_b = [
        (
            f"CVE-2026-{by_identity[f.purl_identity]}",
            PACKAGES[by_identity[f.purl_identity]],
            "1.0-r0",
        )
        for f in (present, reopened, pending)
    ]
    report_b = trivy_report(in_b)
    scan, replay, _ = accept(
        db,
        asset_id=uuid.UUID(asset),
        release_name="B",
        fmt="trivy",
        body=io.BytesIO(report_b),
        size=len(report_b),
        content_hash=hashlib.sha256(report_b).hexdigest(),
        digest=DIGEST_B,
        p=principal(db, user, Role.analyst),
    )
    assert not replay and scan.ingest_status == IngestStatus.pending
    db.commit()

    crashed = run_worker(scan.id, FAULT_CRASH_AFTER_REOPEN_BATCH="1", INGEST_BATCH_SIZE="1")
    assert crashed.returncode == FAULT_EXIT_CODE, crashed.stderr
    db.expire_all()
    return Crashed(scan.id, release_b.id, absent, reopened, pending, report_b)


def _loc_ids(db: Session, f: Finding) -> list[FindingLocation]:
    return list(db.scalars(select(FindingLocation).where(FindingLocation.finding_id == f.id)))


def _presence(db: Session, f: Finding, scan_id: uuid.UUID) -> list[bool]:
    return list(
        db.scalars(
            select(LocationPresence.present)
            .join(FindingLocation, FindingLocation.id == LocationPresence.location_id)
            .where(FindingLocation.finding_id == f.id, LocationPresence.scan_id == scan_id)
        )
    )


@pytest.mark.portable
def test_crash_is_resumable_and_absence_stays_invisible(
    client: TestClient, db: Session, make_user: Any, asset: str
) -> None:
    c = crash_mid_apply(client, db, make_user, asset)
    _, verifier = make_user("verifier", Role.analyst)
    scan = db.get_one(Scan, c.scan_id)
    assert scan.ingest_status == IngestStatus.applying
    assert scan.apply_cursor == c.reopened.id

    # The reopen is the one transition allowed before the scan is applied.
    reopened = db.get_one(Finding, c.reopened.id)
    assert reopened.status == FindingState.reopened
    # Absence by omission was written for the earlier batch but does not count yet.
    absent = db.get_one(Finding, c.absent.id)
    assert _presence(db, absent, c.scan_id) == [False]
    assert absent.status == FindingState.fixed
    assert verification_pending(db, absent)
    assert not digest_evidence(db, absent, _loc_ids(db, absent), DIGEST_B).covered
    blocked = client.post(
        f"/findings/{absent.id}/verifications",
        json={"release_id": str(c.release_b), "artifact_digest": DIGEST_B},
        headers=verifier,
    )
    assert blocked.status_code == 409 and blocked.json()["error"] == "scan_in_progress"
    assert _presence(db, db.get_one(Finding, c.pending.id), c.scan_id) == []

    done = run_worker(c.scan_id)
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == [str(c.scan_id), "applied"]
    db.expire_all()
    assert db.get_one(Scan, c.scan_id).ingest_status == IngestStatus.applied
    assert _presence(db, db.get_one(Finding, c.pending.id), c.scan_id) == [True]
    absent = db.get_one(Finding, c.absent.id)
    assert not verification_pending(db, absent)
    assert digest_evidence(db, absent, _loc_ids(db, absent), DIGEST_B).covered
    reopen_events = db.scalar(
        select(func.count())
        .select_from(LifecycleEvent)
        .where(LifecycleEvent.scan_id == c.scan_id, LifecycleEvent.kind == EventKind.reopened)
    )
    assert reopen_events == 1
    ok = client.post(
        f"/findings/{absent.id}/verifications",
        json={"release_id": str(c.release_b), "artifact_digest": DIGEST_B},
        headers=verifier,
    )
    assert ok.status_code == 201, ok.text


@pytest.mark.portable
def test_reupload_of_unfinished_scan_resumes_it(
    client: TestClient, db: Session, make_user: Any, asset: str
) -> None:
    c = crash_mid_apply(client, db, make_user, asset)
    _, analyst = make_user("retry", Role.analyst)
    r = post_scan(client, analyst, asset, "B", c.report, digest=DIGEST_B)
    assert r.status_code == 202, r.text
    body = r.json()
    assert body["id"] == str(c.scan_id) and body["replay"] is True
    assert body["ingest_status"] == "applied"
    db.expire_all()
    assert _presence(db, db.get_one(Finding, c.pending.id), c.scan_id) == [True]


@pytest.mark.portable
def test_abandon_keeps_reopens_and_never_counts_absence(
    client: TestClient, db: Session, make_user: Any, asset: str
) -> None:
    c = crash_mid_apply(client, db, make_user, asset)
    admin_user, _ = make_user("root", Role.admin)
    analyst_user, _ = make_user("someone", Role.analyst)
    with pytest.raises(AppError) as denied:
        abandon_apply(
            db,
            c.scan_id,
            "worker crashed during the demo",
            principal(db, analyst_user, Role.analyst),
        )
    assert denied.value.status == 403

    scan = abandon_apply(
        db, c.scan_id, "worker crashed during the demo", principal(db, admin_user, Role.admin)
    )
    assert scan.ingest_status == IngestStatus.failed
    db.expire_all()
    assert db.get_one(Finding, c.reopened.id).status == FindingState.reopened
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "scan.abandon")).one()
    assert entry.actor_user_id == admin_user.id
    assert entry.detail["reason"] == "worker crashed during the demo"
    assert entry.detail["apply_cursor"] == str(c.reopened.id)
    assert verification_pending(db, db.get_one(Finding, c.absent.id))

    # An abandoned scan is not revived by a retry of the same bytes.
    _, analyst = make_user("retry", Role.analyst)
    r = post_scan(client, analyst, asset, "B", c.report, digest=DIGEST_B)
    assert r.json()["replay"] is True and r.json()["ingest_status"] == "failed"
    with pytest.raises(AppError) as again:
        abandon_apply(db, c.scan_id, "second attempt", principal(db, admin_user, Role.admin))
    assert again.value.status == 409
