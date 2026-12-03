"""Two retention workers never claim the same batch (ADR-005, ADR-007)."""

import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_engine, utcnow
from app.enums import JobStatus, Role
from app.models import Job, JobBatch, RawReport, User
from app.reports import retention
from tests.reports import dataset, retention_data


def seed(db: Session, make_user: Any, n: int) -> dataset.World:
    user, _ = make_user("admin", Role.admin)
    w = dataset.World(now=utcnow(), user=db.get_one(User, user.id))
    f = retention_data.build(db, w)
    for i in range(n):
        s = dataset.scan(db, w, f"old{i}", w.releases["r0"], age_days=800)
        retention_data.evidence(db, w, f, s, 800)
    db.commit()
    return w


@pytest.mark.postgres_only
def test_two_workers_never_share_a_batch(
    db: Session, make_user: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = seed(db, make_user, 12)
    job_id = retention.start_job(db, now=w.now, batch_size=2).id
    seen: list[tuple[str, int]] = []
    lock = threading.Lock()
    real = retention.run_batch

    def tracked(session: Session, batch: JobBatch, worker: str, **kw: Any) -> bool:
        with lock:
            seen.append((worker, batch.batch_no))
        return real(session, batch, worker, **kw)

    monkeypatch.setattr(retention, "run_batch", tracked)
    gate = threading.Barrier(2)

    def worker(name: str) -> int:
        with Session(get_engine()) as s:
            gate.wait(timeout=10)
            return retention.run_worker(s, job_id, name)

    with ThreadPoolExecutor(2) as pool:
        done = [f.result(timeout=120) for f in [pool.submit(worker, x) for x in ("w1", "w2")]]
    assert sum(done) == 6
    per_batch = Counter(b for _, b in seen)
    assert sorted(per_batch) == list(range(6)) and set(per_batch.values()) == {1}
    db.expire_all()
    job = db.get_one(Job, job_id)
    assert (job.status, job.batches_done, job.items_done) == (JobStatus.done, 6, 12)
    assert all(r.content is None for r in db.scalars(select(RawReport)))


@pytest.mark.postgres_only
def test_locked_batch_is_skipped_then_claimable(db: Session, make_user: Any) -> None:
    w = seed(db, make_user, 4)
    job = retention.start_job(db, now=w.now, batch_size=2)
    with Session(get_engine()) as holder:
        held = holder.scalars(
            select(JobBatch)
            .where(JobBatch.job_id == job.id, JobBatch.batch_no == 0)
            .with_for_update()
        ).one()
        with Session(get_engine()) as other:
            assert retention.run_worker(other, job.id, "w2") == 1
        db.expire_all()
        assert db.get_one(JobBatch, held.id).status == JobStatus.pending
        holder.rollback()
    with Session(get_engine()) as other:
        assert retention.run_worker(other, job.id, "w2") == 1
    db.expire_all()
    assert db.get_one(Job, job.id).status == JobStatus.done
