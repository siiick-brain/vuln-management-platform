"""Retention jobs from ADR-005.

Raw report blobs go after RETENTION_RAW_DAYS. Normalized evidence (observations,
presence records and SBOM components) goes after RETENTION_EVIDENCE_DAYS, except
for scans cited by a valid verification decided inside that window: those keep
their evidence so the verification stays explainable. Scan summary rows are kept
in every case, because lifecycle events, evidence marks and verification records
point at them and they hold the digest, scanner, scope and counts a reviewer needs.

Batches are id ranges over candidate scans, claimed with SKIP LOCKED and an expiry
through the same job tables and claim rule as the score recompute (ADR-007).
"""

import os
import socket
import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, and_, delete, exists, or_, select, update
from sqlalchemy.orm import Session

from app.audit import audit
from app.config import get_settings
from app.db import get_engine, utcnow
from app.enums import JobKind, JobStatus, Validity
from app.lifecycle.coverage import covers_location
from app.lifecycle.service import lock_findings
from app.models import (
    Component,
    FindingLocation,
    Job,
    JobBatch,
    LocationPresence,
    Observation,
    RawReport,
    Release,
    Scan,
    VerificationRecord,
    VerificationScan,
)
from app.triage.recompute import CLAIM_TTL, claim_batch

# shortcut: findings, score history and lifecycle history older than the evidence
# window are kept; purge them once a finding-level archive exists for audits.
BATCH_SIZE = 200
# Evidence rows change presence, so each chunk takes its findings' locks (ADR-007);
# a chunk keeps that lock set small enough for the 5 s triage lock timeout.
CHUNK_SIZE = 1000


def _cutoffs(now: datetime) -> tuple[datetime, datetime]:
    s = get_settings()
    return (
        now - timedelta(days=s.retention_raw_days),
        now - timedelta(days=s.retention_evidence_days),
    )


def _raw_due(raw_cutoff: datetime) -> ColumnElement[bool]:
    return exists().where(
        RawReport.scan_id == Scan.id,
        RawReport.content.is_not(None),
        RawReport.received_at < raw_cutoff,
    )


def _cited(evidence_cutoff: datetime) -> ColumnElement[bool]:
    return exists().where(
        VerificationScan.scan_id == Scan.id,
        VerificationRecord.id == VerificationScan.verification_id,
        VerificationRecord.validity == Validity.valid,
        VerificationRecord.decided_at >= evidence_cutoff,
    )


def _evidence_due(evidence_cutoff: datetime) -> ColumnElement[bool]:
    has_rows = or_(
        exists().where(Observation.scan_id == Scan.id),
        exists().where(LocationPresence.scan_id == Scan.id),
        exists().where(Component.scan_id == Scan.id),
    )
    return and_(Scan.created_at < evidence_cutoff, ~_cited(evidence_cutoff), has_rows)


def start_job(
    session: Session,
    *,
    now: datetime | None = None,
    batch_size: int = BATCH_SIZE,
    user_id: uuid.UUID | None = None,
) -> Job:
    """Fix the cutoffs once and split the scans with something to purge into id ranges."""
    now = now or utcnow()
    raw_cutoff, evidence_cutoff = _cutoffs(now)
    job = Job(
        kind=JobKind.retention,
        status=JobStatus.pending,
        params={
            "raw_cutoff": raw_cutoff.isoformat(),
            "evidence_cutoff": evidence_cutoff.isoformat(),
        },
        created_by=user_id,
    )
    session.add(job)
    session.flush()
    ids = list(
        session.scalars(
            select(Scan.id)
            .where(or_(_raw_due(raw_cutoff), _evidence_due(evidence_cutoff)))
            .order_by(Scan.id)
        )
    )
    for n, start in enumerate(range(0, len(ids), batch_size)):
        chunk = ids[start : start + batch_size]
        session.add(
            JobBatch(job_id=job.id, batch_no=n, first_item_id=chunk[0], last_item_id=chunk[-1])
        )
    job.batches_total = -(-len(ids) // batch_size)
    if not ids:
        job.status, job.finished_at = JobStatus.done, utcnow()
    audit(
        session,
        "retention.start",
        "job",
        job.id,
        user_id=user_id,
        raw_cutoff=raw_cutoff.isoformat(),
        evidence_cutoff=evidence_cutoff.isoformat(),
        scans=len(ids),
        batches=job.batches_total,
    )
    session.commit()
    return job


def _purge_evidence(session: Session, scan_id: uuid.UUID, chunk_size: int) -> int:
    finding_ids = sorted(
        set(session.scalars(select(Observation.finding_id).where(Observation.scan_id == scan_id)))
        | set(
            session.scalars(
                select(FindingLocation.finding_id)
                .join(LocationPresence, LocationPresence.location_id == FindingLocation.id)
                .where(LocationPresence.scan_id == scan_id)
            )
        )
    )
    deleted = 0
    for start in range(0, len(finding_ids), chunk_size):
        chunk = finding_ids[start : start + chunk_size]
        lock_findings(session, chunk)
        locs = select(FindingLocation.id).where(FindingLocation.finding_id.in_(chunk))
        res = session.execute(
            delete(LocationPresence).where(
                LocationPresence.scan_id == scan_id, LocationPresence.location_id.in_(locs)
            )
        )
        deleted += int(res.rowcount)  # type: ignore[attr-defined]
        res = session.execute(
            delete(Observation).where(
                Observation.scan_id == scan_id, Observation.finding_id.in_(chunk)
            )
        )
        deleted += int(res.rowcount)  # type: ignore[attr-defined]
        session.commit()
    res = session.execute(delete(Component).where(Component.scan_id == scan_id))
    deleted += int(res.rowcount)  # type: ignore[attr-defined]
    session.commit()
    return deleted


def _still_mine(session: Session, batch_id: uuid.UUID, worker: str, ttl: timedelta) -> bool:
    """Extend the claim if this worker still holds it, so a long batch is not taken over."""
    res = session.execute(
        update(JobBatch)
        .where(
            JobBatch.id == batch_id,
            JobBatch.claimed_by == worker,
            JobBatch.status == JobStatus.running,
        )
        .values(claim_expires_at=utcnow() + ttl)
    )
    session.commit()
    return bool(res.rowcount)  # type: ignore[attr-defined]


def run_batch(
    session: Session,
    batch: JobBatch,
    worker: str,
    *,
    ttl: timedelta = CLAIM_TTL,
    chunk_size: int = CHUNK_SIZE,
) -> bool:
    """Purge one claimed range. Every step is idempotent, so a retaken claim is safe."""
    job = session.get_one(Job, batch.job_id)
    raw_cutoff = datetime.fromisoformat(job.params["raw_cutoff"])
    evidence_cutoff = datetime.fromisoformat(job.params["evidence_cutoff"])
    in_range = and_(Scan.id >= batch.first_item_id, Scan.id <= batch.last_item_id)
    now = utcnow()
    raw = session.execute(
        update(RawReport)
        .where(
            RawReport.scan_id.in_(select(Scan.id).where(in_range)),
            RawReport.content.is_not(None),
            RawReport.received_at < raw_cutoff,
        )
        .values(content=None, purged_at=now)
    ).rowcount  # type: ignore[attr-defined]
    session.commit()
    scans = list(
        session.scalars(
            select(Scan.id).where(in_range, _evidence_due(evidence_cutoff)).order_by(Scan.id)
        )
    )
    rows = 0
    for s in scans:
        if not _still_mine(session, batch.id, worker, ttl):
            return False
        rows += _purge_evidence(session, s, chunk_size)
    if not _still_mine(session, batch.id, worker, ttl):
        return False
    session.execute(
        update(JobBatch)
        .where(JobBatch.id == batch.id)
        .values(status=JobStatus.done, finished_at=utcnow(), claim_expires_at=None)
    )
    done, total = session.execute(
        update(Job)
        .where(Job.id == job.id)
        .values(batches_done=Job.batches_done + 1, items_done=Job.items_done + len(scans))
        .returning(Job.batches_done, Job.batches_total)
    ).one()
    audit(
        session,
        "retention.batch",
        "job",
        job.id,
        batch_no=batch.batch_no,
        worker=worker,
        raw_purged=raw,
        evidence_scans=[str(s) for s in scans],
        evidence_rows=rows,
    )
    if done == total:
        session.execute(
            update(Job).where(Job.id == job.id).values(status=JobStatus.done, finished_at=utcnow())
        )
        audit(session, "retention.done", "job", job.id, batches=total)
    session.commit()
    return True


def run_worker(
    session: Session,
    job_id: uuid.UUID,
    worker: str | None = None,
    *,
    ttl: timedelta = CLAIM_TTL,
    chunk_size: int = CHUNK_SIZE,
) -> int:
    worker = worker or f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
    finished = 0
    while (batch := claim_batch(session, job_id, worker, ttl)) is not None:
        try:
            finished += run_batch(session, batch, worker, ttl=ttl, chunk_size=chunk_size)
        except Exception:
            session.rollback()
            raise
    return finished


def run(now: datetime | None = None) -> uuid.UUID:
    """One scheduled retention run in its own session."""
    with Session(get_engine(), expire_on_commit=False) as session:
        job = start_job(session, now=now)
        run_worker(session, job.id)
        return job.id


def explain_verification(session: Session, verification_id: uuid.UUID) -> dict[str, Any]:
    """What a reviewer needs to audit a verification, from normalized evidence only.

    Uses no raw report and no observation, so it answers the same before and after
    either is purged.
    """
    v = session.get_one(VerificationRecord, verification_id)
    release = session.get_one(Release, v.release_id)
    scans = list(
        session.scalars(
            select(Scan)
            .join(VerificationScan, VerificationScan.scan_id == Scan.id)
            .where(VerificationScan.verification_id == v.id)
            .order_by(Scan.id)
        )
    )
    locations = list(
        session.scalars(
            select(FindingLocation)
            .where(FindingLocation.finding_id == v.finding_id)
            .order_by(FindingLocation.location_key)
        )
    )
    return {
        "verification_id": str(v.id),
        "finding_id": str(v.finding_id),
        "release": release.name,
        "artifact_digest": v.artifact_digest,
        "decision": {
            "verification_type": v.verification_type.value,
            "validity": v.validity.value,
            "verifier_id": str(v.verifier_id),
            "decided_at": v.decided_at.isoformat(),
        },
        "scans": [
            {
                "scan_id": str(s.id),
                "scanner": s.scanner_name,
                "scanner_version": s.scanner_version,
                "artifact_digest": s.artifact_digest,
                "coverage_mode": s.coverage_mode.value,
                "scope": s.scope,
                "completion_status": s.completion_status.value,
                "content_hash": s.content_hash,
                "record_count": s.record_count,
            }
            for s in scans
        ],
        "locations_covered": [
            loc.location_key for loc in locations if any(covers_location(s, loc) for s in scans)
        ],
    }
