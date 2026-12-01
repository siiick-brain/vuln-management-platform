"""Bulk score recompute as a resumable background job (ADR-002, ADR-007).

Findings are split into id ranges. Workers claim a range with SKIP LOCKED and an
expiry, so a crashed worker's range is picked up again once the claim lapses. Each
finished finding gets a job_progress row in the same transaction as any history row,
so a retry skips finished work. History itself cannot duplicate either: rescore only
writes when (score_version, inputs_hash) differs from the latest row.
"""

import os
import socket
import uuid
from collections.abc import Sequence
from datetime import timedelta

from sqlalchemy import and_, or_, select, update
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import get_engine, utcnow
from app.enums import JobKind, JobStatus
from app.errors import AppError
from app.lifecycle.service import lock_findings
from app.lifecycle.states import FindingState
from app.models import Finding, Job, JobBatch, JobProgress
from app.triage.scoring import ensure_score_version, prioritizer, rescore

BATCH_SIZE = 5000
# A batch commits in chunks so finding row locks are held for a few hundred rescorings,
# not five thousand; triage writes wait on those locks with a 5 s timeout.
CHUNK_SIZE = 500
CLAIM_TTL = timedelta(minutes=5)


def start_job(
    session: Session,
    *,
    user_id: uuid.UUID | None = None,
    key_id: uuid.UUID | None = None,
    batch_size: int = BATCH_SIZE,
) -> Job:
    """Record the job and its id-range batches. Workers do the scoring."""
    p = prioritizer()
    ensure_score_version(session, p)
    job = Job(
        kind=JobKind.score_recompute,
        status=JobStatus.pending,
        params={"score_version": p.score_version},
        created_by=user_id,
    )
    session.add(job)
    session.flush()
    lo: uuid.UUID | None = None
    n = 0
    while True:
        q = select(Finding.id).order_by(Finding.id).limit(1)
        first = session.scalar(q.where(Finding.id > lo) if lo else q)
        if first is None:
            break
        upper = select(Finding.id).where(Finding.id >= first).order_by(Finding.id)
        last = session.scalar(upper.offset(batch_size - 1).limit(1)) or session.scalar(
            select(Finding.id).order_by(Finding.id.desc()).limit(1)
        )
        assert last is not None
        session.add(JobBatch(job_id=job.id, batch_no=n, first_item_id=first, last_item_id=last))
        n += 1
        lo = last
    job.batches_total = n
    if n == 0:
        job.status, job.finished_at = JobStatus.done, utcnow()
    audit(
        session,
        "score_job.start",
        "job",
        job.id,
        user_id=user_id,
        key_id=key_id,
        score_version=p.score_version,
        batches=n,
    )
    session.commit()
    return job


def get_job(session: Session, job_id: uuid.UUID) -> Job:
    job = session.get(Job, job_id)
    if job is None or job.kind != JobKind.score_recompute:
        raise AppError(404, "not_found", "score job not found")
    return job


def claim_batch(
    session: Session, job_id: uuid.UUID, worker: str, ttl: timedelta = CLAIM_TTL
) -> JobBatch | None:
    now = utcnow()
    batch = session.scalars(
        select(JobBatch)
        .where(
            JobBatch.job_id == job_id,
            or_(
                JobBatch.status == JobStatus.pending,
                and_(JobBatch.status == JobStatus.running, JobBatch.claim_expires_at < now),
            ),
        )
        .order_by(JobBatch.batch_no)
        .limit(1)
        .with_for_update(skip_locked=True)
    ).first()
    if batch is None:
        session.rollback()
        return None
    batch.status, batch.claimed_by, batch.claim_expires_at = JobStatus.running, worker, now + ttl
    session.execute(
        update(Job)
        .where(Job.id == job_id, Job.status == JobStatus.pending)
        .values(status=JobStatus.running)
    )
    session.commit()
    return batch


def _still_mine(session: Session, batch_id: uuid.UUID, worker: str, ttl: timedelta) -> bool:
    res = session.execute(
        update(JobBatch)
        .where(
            JobBatch.id == batch_id,
            JobBatch.claimed_by == worker,
            JobBatch.status == JobStatus.running,
        )
        .values(claim_expires_at=utcnow() + ttl)
    )
    return bool(res.rowcount)  # type: ignore[attr-defined]


def run_batch(
    session: Session,
    batch: JobBatch,
    worker: str,
    *,
    ttl: timedelta = CLAIM_TTL,
    chunk_size: int = CHUNK_SIZE,
) -> bool:
    """Score one claimed range. False when the claim was lost to another worker."""
    job_id = batch.job_id
    done = select(JobProgress.item_id).where(JobProgress.job_id == job_id)
    todo: Sequence[uuid.UUID] = list(
        session.scalars(
            select(Finding.id)
            .where(
                Finding.id >= batch.first_item_id,
                Finding.id <= batch.last_item_id,
                Finding.status != FindingState.duplicate,
                Finding.id.not_in(done),
            )
            .order_by(Finding.id)
        )
    )
    session.rollback()
    for start in range(0, len(todo), chunk_size):
        chunk = todo[start : start + chunk_size]
        findings = lock_findings(session, chunk)
        # Re-read under the locks: a worker that took over an expired claim may have
        # finished some of these while this one was waiting.
        finished = set(
            session.scalars(
                select(JobProgress.item_id).where(
                    JobProgress.job_id == job_id, JobProgress.item_id.in_(chunk)
                )
            )
        )
        n = 0
        for f in findings:
            if f.id in finished or f.status == FindingState.duplicate:
                continue
            rescore(session, f)
            session.add(JobProgress(job_id=job_id, item_id=f.id))
            n += 1
        if not _still_mine(session, batch.id, worker, ttl):
            session.rollback()
            return False
        session.execute(update(Job).where(Job.id == job_id).values(items_done=Job.items_done + n))
        session.commit()
    if not _still_mine(session, batch.id, worker, ttl):
        session.rollback()
        return False
    session.execute(
        update(JobBatch)
        .where(JobBatch.id == batch.id)
        .values(status=JobStatus.done, finished_at=utcnow(), claim_expires_at=None)
    )
    done_count, total = session.execute(
        update(Job)
        .where(Job.id == job_id)
        .values(batches_done=Job.batches_done + 1)
        .returning(Job.batches_done, Job.batches_total)
    ).one()
    if done_count == total:
        session.execute(
            update(Job).where(Job.id == job_id).values(status=JobStatus.done, finished_at=utcnow())
        )
        audit(session, "score_job.done", "job", job_id, batches=total)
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
    """Claim and score batches until none is left. Returns the batches this worker finished.

    An exception leaves the claim in place; it lapses after the ttl and the batch is
    picked up again, by this worker or another.
    """
    worker = worker or f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"
    finished = 0
    while (batch := claim_batch(session, job_id, worker, ttl)) is not None:
        try:
            finished += run_batch(session, batch, worker, ttl=ttl, chunk_size=chunk_size)
        except Exception:
            session.rollback()
            raise
    return finished


def work(job_id: uuid.UUID) -> int:
    """Entry point for a background task: its own session, independent of the request."""
    with Session(get_engine(), expire_on_commit=False) as session:
        return run_worker(session, job_id)
