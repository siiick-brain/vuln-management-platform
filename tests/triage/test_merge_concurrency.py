"""Concurrent creation and overlapping merges on real PostgreSQL connections."""

import threading
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import get_engine, utcnow
from app.lifecycle.states import FindingState
from app.models import Finding, MergeRecord
from app.triage.matching import match_record, merge
from tests.triage.helpers import live, make_asset, match, record


def in_threads(n: int, work: Callable[[Session, int], object]) -> list[object]:
    """Run work in n threads, each with its own connection, released together."""
    gate = threading.Barrier(n)

    def run(i: int) -> object:
        with Session(get_engine()) as s:
            gate.wait(timeout=10)
            out = work(s, i)
            s.commit()
            return out

    with ThreadPoolExecutor(n) as pool:
        return [f.result(timeout=60) for f in [pool.submit(run, i) for i in range(n)]]


@pytest.mark.postgres_only
def test_concurrent_creation_of_one_new_finding(db: Session) -> None:
    asset = make_asset(db)
    asset_id = asset.id  # read before the threads start; the test session is not shared
    r = record("CVE-2024-7777", "pkg:pypi/example-lib@1.0")
    results = in_threads(4, lambda s, i: match_record(s, asset_id, r, f"scanner-{i}"))
    assert len(set(results)) == 1
    assert [f.id for f in live(db, asset)] == [results[0]]


@pytest.mark.postgres_only
def test_overlapping_merges_in_opposite_order_do_not_deadlock(db: Session) -> None:
    asset = make_asset(db)
    purl = "pkg:npm/left-pad@1.0.0"
    ids = [match(db, asset, record(f"CVE-2024-{5000 + i}", purl)) for i in range(3)]
    lo, mid, hi = sorted(ids)
    # The shared finding is the oldest, so it survives whichever merge lands first.
    db.get_one(Finding, mid).first_seen_at = utcnow() - timedelta(days=1)
    db.commit()
    # One submits (hi, mid), the other (mid, lo): opposite id order, overlapping on mid.
    orders: list[list[uuid.UUID]] = [[hi, mid], [mid, lo]]
    survivors = in_threads(2, lambda s, i: merge(s, orders[i]))
    assert survivors == [mid, mid]
    db.expire_all()
    (survivor,) = live(db, asset)
    assert survivor.id == mid
    dups = db.scalars(select(Finding).where(Finding.status == FindingState.duplicate)).all()
    assert {d.merged_into_id for d in dups} == {survivor.id}
    assert db.scalar(select(func.count()).select_from(MergeRecord)) == 2
