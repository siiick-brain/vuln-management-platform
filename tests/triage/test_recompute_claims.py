"""Two recompute workers never process the same batch (ADR-002, ADR-007)."""

import threading
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_engine
from app.enums import JobStatus
from app.models import Job, JobBatch, JobProgress
from app.triage import recompute
from tests.triage.helpers import make_asset, match, record


def seed(db: Session, n: int) -> None:
    asset = make_asset(db)
    for i in range(n):
        match(db, asset, record(f"CVE-2024-{3000 + i}", "pkg:npm/x@1.0.0"))


@pytest.mark.postgres_only
def test_two_workers_never_share_a_batch(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    seed(db, 24)
    job_id = recompute.start_job(db, batch_size=3).id
    seen: list[tuple[str, int]] = []
    lock = threading.Lock()
    real = recompute.run_batch

    def tracked(session: Session, batch: JobBatch, worker: str, **kw: Any) -> bool:
        with lock:
            seen.append((worker, batch.batch_no))
        return real(session, batch, worker, **kw)

    monkeypatch.setattr(recompute, "run_batch", tracked)
    gate = threading.Barrier(2)

    def worker(name: str) -> int:
        with Session(get_engine()) as s:
            gate.wait(timeout=10)
            return recompute.run_worker(s, job_id, name, chunk_size=1)

    with ThreadPoolExecutor(2) as pool:
        done = [f.result(timeout=120) for f in [pool.submit(worker, w) for w in ("w1", "w2")]]
    assert sum(done) == 8
    batch_counts = Counter(b for _, b in seen)
    assert sorted(batch_counts) == list(range(8))
    assert set(batch_counts.values()) == {1}
    db.expire_all()
    j = db.get_one(Job, job_id)
    assert (j.status, j.batches_done, j.items_done) == (JobStatus.done, 8, 24)
    items = list(db.scalars(select(JobProgress.item_id).where(JobProgress.job_id == job_id)))
    assert len(items) == len(set(items)) == 24


@pytest.mark.postgres_only
def test_locked_batch_is_skipped_and_stays_pending(db: Session) -> None:
    seed(db, 4)
    job = recompute.start_job(db, batch_size=2)
    with Session(get_engine()) as holder:
        # Another worker is mid-claim on batch 0: its row lock is held, nothing committed.
        held = holder.scalars(
            select(JobBatch)
            .where(JobBatch.job_id == job.id, JobBatch.batch_no == 0)
            .with_for_update()
        ).one()
        held_id: uuid.UUID = held.id
        with Session(get_engine()) as other:
            claimed = recompute.claim_batch(other, job.id, "w2")
            assert claimed is not None and claimed.batch_no == 1
            assert recompute.run_batch(other, claimed, "w2")
            assert recompute.claim_batch(other, job.id, "w2") is None
        db.expire_all()
        assert db.get_one(JobBatch, held_id).status == JobStatus.pending
        holder.rollback()
    # Once the lock is released the skipped batch is still there to claim.
    assert recompute.run_worker(db, job.id, "w3") == 1
    db.expire_all()
    assert db.get_one(Job, job.id).status == JobStatus.done
