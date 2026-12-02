"""Merge outcomes that depend on lifecycle.recompute_state (ADR-001 rule 3)."""

import uuid
from datetime import timedelta

import pytest
from sqlalchemy.orm import Session

from app.db import utcnow
from app.enums import (
    CompletionStatus,
    CoverageMode,
    EventKind,
    IngestStatus,
    Role,
    Validity,
    VerificationType,
)
from app.lifecycle.states import FindingState
from app.models import (
    Asset,
    Finding,
    FindingLocation,
    LifecycleEvent,
    LocationPresence,
    Release,
    Scan,
    User,
    VerificationRecord,
    VerificationScan,
)
from tests.triage.helpers import digest, make_asset, match, record

PURL = "pkg:npm/left-pad@1.0.0"


def scan(db: Session, asset: Asset, rel: Release, prefix: str) -> Scan:
    s = Scan(
        asset_id=asset.id,
        release_id=rel.id,
        artifact_digest=digest(1),
        scanner_name="trivy",
        scanner_version=prefix,
        coverage_mode=CoverageMode.partial,
        scope={"ecosystems": ["npm"], "layers": [], "path_prefixes": [prefix]},
        scope_hash=uuid.uuid4().hex * 2,
        content_hash=uuid.uuid4().hex * 2,
        completion_status=CompletionStatus.complete,
        ingest_status=IngestStatus.applied,
    )
    db.add(s)
    db.flush()
    return s


def absent_at(db: Session, f: Finding, rel: Release, s: Scan, path: str) -> None:
    loc = FindingLocation(
        finding_id=f.id,
        location_key=f"path={path}",
        path=path,
        first_seen_release_id=rel.id,
        last_seen_release_id=rel.id,
    )
    db.add(loc)
    db.flush()
    db.add(
        LocationPresence(
            location_id=loc.id,
            scan_id=s.id,
            release_id=rel.id,
            artifact_digest=digest(1),
            present=False,
        )
    )


@pytest.mark.portable
def test_verification_superseded_when_cited_scans_miss_a_merged_location(db: Session) -> None:
    asset = make_asset(db)
    a = db.get_one(Finding, match(db, asset, record("CVE-2024-1000", PURL)))
    b = db.get_one(Finding, match(db, asset, record("GHSA-1000-0000-0000", PURL)))
    a.first_seen_at = utcnow() - timedelta(hours=1)
    rel = Release(asset_id=asset.id, name="r1", sequence=1, artifact_digest=digest(1))
    verifier = User(name="verifier", role=Role.analyst)
    db.add_all([rel, verifier])
    db.flush()
    cited = scan(db, asset, rel, "/app")
    later = scan(db, asset, rel, "/opt")
    absent_at(db, a, rel, cited, "/app/node_modules/left-pad")
    absent_at(db, b, rel, later, "/opt/vendor/left-pad")
    v = VerificationRecord(
        finding_id=a.id,
        release_id=rel.id,
        artifact_digest=digest(1),
        verifier_id=verifier.id,
        verification_type=VerificationType.independent,
    )
    db.add(v)
    db.flush()
    db.add(VerificationScan(verification_id=v.id, scan_id=cited.id))
    # Lifecycle finds the sign-off a verified finding stands on through its verified event.
    db.add(
        LifecycleEvent(
            finding_id=a.id,
            kind=EventKind.verified,
            from_state=FindingState.fixed,
            to_state=FindingState.verified,
            verification_id=v.id,
        )
    )
    a.status, a.fix_release_id = FindingState.verified, rel.id
    b.status, b.fix_release_id = FindingState.fixed, rel.id
    db.commit()

    match(db, asset, record("GHSA-1000-0000-0000", PURL, aliases=("CVE-2024-1000",)))

    db.expire_all()
    assert db.get_one(VerificationRecord, v.id).validity == Validity.superseded_by_merge
    assert db.get_one(Finding, a.id).status == FindingState.fixed
