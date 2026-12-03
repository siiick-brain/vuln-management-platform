"""ADR-007 at scale: a multi-batch apply crashes after its first reopen batch, then resumes.

VMP_PARTIAL_FINALIZE_FINDINGS sets the finding count (default 3500, four batches of
1000). The scheduled benchmark workflow runs the 50k variant.
"""

import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import func, select

from app.enums import EventKind, IngestStatus
from app.lifecycle.states import FindingState
from app.models import Finding, LifecycleEvent, Scan
from tests.lifecycle import builders as b
from tests.lifecycle.apply_driver import CRASH_EXIT
from tests.lifecycle.conftest import World

pytestmark = pytest.mark.postgres_only

ROOT = Path(__file__).resolve().parents[2]
N = int(os.environ.get("VMP_PARTIAL_FINALIZE_FINDINGS", "3500"))
FIXED = 25  # spread over every batch, so batches before and after the crash both hold some


def _vuln(i: int) -> dict[str, object]:
    return b.vuln(b.APP, f"CVE-2031-{i:06d}", f"pkg-{i}")


def _driver(*args: str, crash: bool) -> int:
    env = {**os.environ, "APP_ENV": "test", "INGEST_BATCH_SIZE": "1000"}
    env.pop("FAULT_CRASH_AFTER_REOPEN_BATCH", None)
    if crash:
        env["FAULT_CRASH_AFTER_REOPEN_BATCH"] = "1"
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "tests.lifecycle.apply_driver", *args],
        cwd=ROOT,
        env=env,
        timeout=1800,
        capture_output=True,
        check=False,
    )
    if done.returncode not in (0, CRASH_EXIT):
        print(done.stderr.decode()[-2000:])
    return done.returncode


def _reopen_events(w: World, scan_id: uuid.UUID) -> list[LifecycleEvent]:
    return list(
        w.db.scalars(
            select(LifecycleEvent).where(
                LifecycleEvent.scan_id == scan_id, LifecycleEvent.kind == EventKind.reopened
            )
        )
    )


def test_partial_finalize_visibility_and_exactly_once_resume(w: World, tmp_path: Path) -> None:
    report_a = b.trivy([_vuln(i) for i in range(N)])
    w.scan("A", report_a)
    b.new_release(w.db, w.asset, "B")
    b.new_release(w.db, w.asset, "C")
    ordered = sorted(
        w.db.scalars(select(Finding).where(Finding.asset_id == w.asset)), key=lambda f: f.id
    )
    assert len(ordered) == N
    step = N // FIXED
    fixed = [ordered[i * step] for i in range(FIXED)]
    for f in fixed:
        w.fix(f, "B")
    other = b.make_asset(w.db, "other")
    w.scan("A", b.trivy([_vuln(i) for i in range(5)]), asset=other)

    report_c = tmp_path / "c.json"
    report_c.write_bytes(b.trivy([_vuln(i) for i in range(N)], nonce="C"))
    rc = _driver(
        "start",
        str(w.asset),
        "C",
        b.digest(f"{w.asset}/C"),
        str(report_c),
        str(w.owner.user_id),
        str(w.owner.key_id),
        crash=True,
    )
    assert rc == CRASH_EXIT
    w.db.expire_all()
    scan = w.db.scalars(select(Scan).where(Scan.release_id == w.release("C").id)).one()
    assert scan.ingest_status == IngestStatus.applying

    # Reopens from committed batches are visible and tagged; later batches are untouched.
    early = _reopen_events(w, scan.id)
    assert 0 < len(early) < FIXED
    reopened = {e.finding_id for e in early}
    for f in fixed:
        body = w.get(f)
        assert body["applying_scans"] == [str(scan.id)]
        assert body["status"] == ("reopened" if f.id in reopened else "fixed")
    rows = w.report()
    assert rows and all(r["provisional"] and r["applying_scans"] == [str(scan.id)] for r in rows)

    # The other asset sees nothing of the applying scan.
    other_finding = b.finding(w.db, other, "CVE-2031-000000")
    assert w.get(other_finding)["applying_scans"] == []
    assert all(not r["provisional"] for r in w.report(other))

    assert _driver("resume", str(scan.id), crash=False) == 0
    w.db.expire_all()
    assert w.db.get_one(Scan, scan.id).ingest_status == IngestStatus.applied
    events = _reopen_events(w, scan.id)
    assert sorted(e.finding_id for e in events) == sorted(f.id for f in fixed)
    for f in fixed:
        assert w.db.get_one(Finding, f.id).status == FindingState.reopened
    dupes = w.db.execute(
        select(LifecycleEvent.finding_id, LifecycleEvent.kind, func.count())
        .where(LifecycleEvent.scan_id == scan.id)
        .group_by(LifecycleEvent.finding_id, LifecycleEvent.kind)
        .having(func.count() > 1)
    ).all()
    assert dupes == []
    assert all(not r["provisional"] and r["applying_scans"] == [] for r in w.report())
