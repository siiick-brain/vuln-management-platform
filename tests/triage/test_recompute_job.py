"""Bulk recompute: batching, progress, retry and resume (ADR-002)."""

import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.db import utcnow
from app.enums import Exposure, JobStatus, ScoreReason
from app.models import Asset, AuditLog, Finding, Job, JobBatch, JobProgress, ScoreHistory
from app.triage import recompute
from tests.triage.helpers import history, make_asset, match, record


def findings(db: Session, n: int, asset: Asset | None = None) -> tuple[Asset, list[uuid.UUID]]:
    asset = asset or make_asset(db)
    ids = [match(db, asset, record(f"CVE-2024-{2000 + i}", "pkg:npm/x@1.0.0")) for i in range(n)]
    return asset, sorted(ids)


def expire_claims(db: Session, job_id: uuid.UUID) -> None:
    db.execute(
        update(JobBatch)
        .where(JobBatch.job_id == job_id)
        .values(claim_expires_at=utcnow() - timedelta(seconds=1))
    )
    db.commit()


def progress(db: Session, job_id: uuid.UUID) -> list[uuid.UUID]:
    return list(db.scalars(select(JobProgress.item_id).where(JobProgress.job_id == job_id)))


def total_history(db: Session) -> int:
    return int(db.scalar(select(func.count()).select_from(ScoreHistory)) or 0)


@pytest.mark.portable
def test_job_batches_by_id_range_and_reports_progress(db: Session) -> None:
    _, ids = findings(db, 5)
    job = recompute.start_job(db, batch_size=2)
    batches = db.scalars(
        select(JobBatch).where(JobBatch.job_id == job.id).order_by(JobBatch.batch_no)
    ).all()
    assert [(b.first_item_id, b.last_item_id) for b in batches] == [
        (ids[0], ids[1]),
        (ids[2], ids[3]),
        (ids[4], ids[4]),
    ]
    assert recompute.run_worker(db, job.id, "w1") == 3
    db.expire_all()
    job = recompute.get_job(db, job.id)
    assert (job.status, job.batches_done, job.batches_total, job.items_done) == (
        JobStatus.done,
        3,
        3,
        5,
    )
    assert job.finished_at is not None
    assert sorted(progress(db, job.id)) == ids
    assert total_history(db) == 5
    actions = set(db.scalars(select(AuditLog.action)))
    assert {"score_job.start", "score_job.done"} <= actions


@pytest.mark.portable
def test_default_batch_size_is_5000() -> None:
    assert recompute.BATCH_SIZE == 5000


@pytest.mark.portable
def test_empty_job_is_done_at_once(db: Session) -> None:
    job = recompute.start_job(db)
    assert (job.status, job.batches_total) == (JobStatus.done, 0)


@pytest.mark.portable
def test_retrying_the_final_job_writes_no_fourth_entry(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    asset, (fid,) = findings(db, 1)
    for exposure in (Exposure.internal, Exposure.public):
        asset.exposure = exposure
        db.commit()
        job = recompute.start_job(db)
        assert recompute.run_worker(db, job.id, "w1") == 1
    asset.exposure = Exposure.internal
    db.commit()
    # The final job crashes after its chunk committed but before the batch was marked done.
    final = recompute.start_job(db)
    real = recompute._still_mine
    calls = {"n": 0}

    def crash_at_finish(*args: Any, **kwargs: Any) -> bool:
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("worker died")
        return real(*args, **kwargs)

    monkeypatch.setattr(recompute, "_still_mine", crash_at_finish)
    with pytest.raises(RuntimeError):
        recompute.run_worker(db, final.id, "w1")
    monkeypatch.setattr(recompute, "_still_mine", real)
    assert progress(db, final.id) == [fid]
    assert [h.inputs["exposure"] for h in history(db, fid)] == ["internal", "public", "internal"]
    expire_claims(db, final.id)
    assert recompute.run_worker(db, final.id, "w2") == 1
    # Running the finished job again finds nothing to claim.
    assert recompute.run_worker(db, final.id, "w3") == 0
    db.expire_all()
    done = recompute.get_job(db, final.id)
    assert (done.status, done.batches_done, done.items_done) == (JobStatus.done, 1, 1)
    rows = history(db, fid)
    assert len(rows) == 3
    assert [r.reason for r in rows] == [
        ScoreReason.initial,
        ScoreReason.input_change,
        ScoreReason.input_change,
    ]


@pytest.mark.portable
def test_resume_after_failure(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    _, ids = findings(db, 5)
    job = recompute.start_job(db, batch_size=5)
    real = recompute.rescore
    seen: list[uuid.UUID] = []

    def flaky(session: Session, f: Finding, **kw: Any) -> bool:
        if len(seen) == 3:
            seen.append(f.id)
            raise RuntimeError("feed parse blew up")
        seen.append(f.id)
        return real(session, f, **kw)

    monkeypatch.setattr(recompute, "rescore", flaky)
    with pytest.raises(RuntimeError):
        recompute.run_worker(db, job.id, "w1", chunk_size=2)
    monkeypatch.setattr(recompute, "rescore", real)
    # The first chunk of two committed; the failed chunk rolled back.
    assert sorted(progress(db, job.id)) == ids[:2]
    assert total_history(db) == 2
    # Nothing is claimable until the dead worker's claim lapses.
    assert recompute.run_worker(db, job.id, "w2") == 0
    expire_claims(db, job.id)
    assert recompute.run_worker(db, job.id, "w2", chunk_size=2) == 1
    db.expire_all()
    j = db.get_one(Job, job.id)
    assert (j.status, j.items_done) == (JobStatus.done, 5)
    assert sorted(progress(db, job.id)) == ids
    assert total_history(db) == 5
    assert all(len(history(db, i)) == 1 for i in ids)
