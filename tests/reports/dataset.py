"""A small multi-asset history written straight to the tables, with known report answers."""

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.enums import (
    CompletionStatus,
    CoverageMode,
    Criticality,
    DataSensitivity,
    Exposure,
    IngestStatus,
    SupersededReason,
    Validity,
    VerificationType,
)
from app.lifecycle.states import FindingState
from app.models import (
    Asset,
    Finding,
    FindingLocation,
    LocationPresence,
    Release,
    Scan,
    User,
    VerificationRecord,
    VerificationScan,
)

SCOPE = {"ecosystems": ["npm"], "layers": [], "path_prefixes": []}


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


@dataclass
class World:
    now: datetime
    user: User
    assets: dict[str, Asset] = field(default_factory=dict)
    releases: dict[str, Release] = field(default_factory=dict)
    scans: dict[str, Scan] = field(default_factory=dict)
    findings: dict[str, Finding] = field(default_factory=dict)


def asset(db: Session, w: World, key: str, name: str) -> Asset:
    a = Asset(
        name=name,
        criticality=Criticality.high,
        exposure=Exposure.public,
        data_sensitivity=DataSensitivity.internal,
    )
    db.add(a)
    db.flush()
    w.assets[key] = a
    return a


def release(db: Session, w: World, key: str, a: Asset, seq: int, age_days: int) -> Release:
    r = Release(
        asset_id=a.id,
        name=f"{key}-1.{seq}",
        sequence=seq,
        artifact_digest="sha256:" + sha(key),
        created_at=w.now - timedelta(days=age_days),
    )
    db.add(r)
    db.flush()
    w.releases[key] = r
    return r


def scan(
    db: Session,
    w: World,
    key: str,
    r: Release,
    status: IngestStatus = IngestStatus.applied,
    age_days: int = 0,
) -> Scan:
    assert r.artifact_digest is not None
    s = Scan(
        asset_id=r.asset_id,
        release_id=r.id,
        artifact_digest=r.artifact_digest,
        scanner_name="trivy",
        scanner_version="0.77.0",
        coverage_mode=CoverageMode.whole_artifact,
        scope=SCOPE,
        scope_hash=sha("scope"),
        content_hash=sha(key),
        completion_status=CompletionStatus.complete,
        ingest_status=status,
        created_at=w.now - timedelta(days=age_days),
    )
    db.add(s)
    db.flush()
    w.scans[key] = s
    return s


def finding(
    db: Session,
    w: World,
    key: str,
    first: Release,
    status: FindingState,
    *,
    seen_days: int = 30,
    due_days: int = 365,
    fix: Release | None = None,
) -> Finding:
    f = Finding(
        asset_id=first.asset_id,
        purl_identity=f"pkg:npm/{key}",
        ecosystem="npm",
        status=status,
        fix_release_id=fix.id if fix else None,
        score_bp=5000,
        sla_due_at=w.now + timedelta(days=due_days),
        first_seen_at=w.now - timedelta(days=seen_days),
    )
    db.add(f)
    db.flush()
    loc = FindingLocation(
        finding_id=f.id,
        location_key=f"path=/app/{key}|layer=",
        path=f"/app/{key}",
        first_seen_release_id=first.id,
        last_seen_release_id=first.id,
    )
    db.add(loc)
    db.flush()
    w.findings[key] = f
    return f


def presence(db: Session, f: Finding, s: Scan, present: bool) -> None:
    loc = db.scalars(select(FindingLocation).where(FindingLocation.finding_id == f.id)).one()
    db.add(
        LocationPresence(
            location_id=loc.id,
            scan_id=s.id,
            release_id=s.release_id,
            artifact_digest=s.artifact_digest,
            present=present,
        )
    )


def verification(
    db: Session,
    w: World,
    f: Finding,
    r: Release,
    s: Scan,
    vtype: VerificationType,
    age_days: int,
    validity: Validity = Validity.valid,
) -> VerificationRecord:
    assert r.artifact_digest is not None
    v = VerificationRecord(
        finding_id=f.id,
        release_id=r.id,
        artifact_digest=r.artifact_digest,
        verifier_id=w.user.id,
        verification_type=vtype,
        validity=validity,
        superseded_reason=None if validity == Validity.valid else SupersededReason.coverage,
        justification="single maintainer, reviewed by admin" if vtype == "admin_override" else None,
        decided_at=w.now - timedelta(days=age_days),
    )
    db.add(v)
    db.flush()
    db.add(VerificationScan(verification_id=v.id, scan_id=s.id))
    return v


def build(db: Session, user: User) -> World:
    """Asset A has three releases and every kind of status; asset B has two open findings.

    Expected rows for A (r0, r1, r2):
      new 2/4/1, open 2/4/3, fixed 0/1/3, pending 0/0/1, accepted 0/1/1,
      sla breaches 1/2/2, independent 0/1/0, override 0/0/1, mttr -/240/360 hours.
    """
    w = World(now=utcnow(), user=user)
    a = asset(db, w, "A", "payments-api")
    b = asset(db, w, "B", "ledger-worker")
    r0, r1, r2 = (
        release(db, w, k, a, i, age)
        for i, (k, age) in enumerate([("r0", 30), ("r1", 20), ("r2", 10)])
    )
    b0, b1 = (release(db, w, k, b, i, age) for i, (k, age) in enumerate([("b0", 30), ("b1", 5)]))
    s = {k: scan(db, w, f"s-{k}", w.releases[k]) for k in ("r0", "r1", "r2", "b0", "b1")}

    finding(db, w, "f1", r0, FindingState.found, due_days=-25)
    f2 = finding(db, w, "f2", r0, FindingState.verified, seen_days=30, fix=r1)
    f3 = finding(db, w, "f3", r1, FindingState.fixed, due_days=-15, fix=r2)
    f4 = finding(db, w, "f4", r1, FindingState.fixed, fix=r2)
    finding(db, w, "f5", r1, FindingState.risk_accepted)
    finding(db, w, "f6", r2, FindingState.false_positive)
    finding(db, w, "f7", r2, FindingState.duplicate)
    f8 = finding(db, w, "f8", r1, FindingState.verified, seen_days=20, fix=r2)
    finding(db, w, "f9", b0, FindingState.assigned)
    finding(db, w, "f10", b1, FindingState.reopened)

    # f3 is still present on r2's digest, so its fix is unproven; f4 is cleanly absent.
    presence(db, f3, s["r2"], True)
    presence(db, f4, s["r2"], False)
    verification(db, w, f2, r1, s["r1"], VerificationType.independent, age_days=20)
    verification(db, w, f8, r2, s["r2"], VerificationType.admin_override, age_days=5)
    # A superseded record never counts.
    verification(
        db, w, f4, r2, s["r2"], VerificationType.independent, 3, Validity.superseded_by_merge
    )
    db.commit()
    return w
