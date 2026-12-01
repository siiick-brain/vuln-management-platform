"""ADR-007 visibility: a real crash after the first reopen batch, then resume or abandon."""

import os
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from app.enums import EventKind, IngestStatus
from app.lifecycle import service as lc
from app.models import (
    AuditLog,
    EvidenceMark,
    Finding,
    FindingLocation,
    LocationPresence,
    Release,
    Scan,
)
from tests.lifecycle import builders as b
from tests.lifecycle.apply_driver import CRASH_EXIT
from tests.lifecycle.conftest import World

pytestmark = pytest.mark.postgres_only

ROOT = Path(__file__).resolve().parents[2]
PKGS = ("left-pad", "is-odd", "is-even")


def _vid(pkg: str) -> str:
    return f"CVE-2030-{PKGS.index(pkg) + 1:04d}"


def _setup(w: World, asset: uuid.UUID) -> None:
    """Three npm findings, all fixed in B; B itself is never scanned."""
    w.scan("A", b.trivy([b.vuln(b.APP, _vid(p), p) for p in PKGS]), asset=asset)
    b.new_release(w.db, asset, "B")
    b.new_release(w.db, asset, "C")
    for p in PKGS:
        w.fix(w.finding(_vid(p), asset), "B", asset)


def _report_c(reintroduced: str) -> bytes:
    return b.trivy([b.vuln(b.APP, _vid(reintroduced), reintroduced)])


def _driver(*args: str, crash: bool) -> int:
    env = {**os.environ, "APP_ENV": "test", "INGEST_BATCH_SIZE": "1"}
    env.pop("FAULT_CRASH_AFTER_REOPEN_BATCH", None)
    if crash:
        env["FAULT_CRASH_AFTER_REOPEN_BATCH"] = "1"
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "tests.lifecycle.apply_driver", *args],
        cwd=ROOT,
        env=env,
        timeout=120,
        capture_output=True,
        check=False,
    )
    if done.returncode not in (0, CRASH_EXIT):
        print(done.stderr.decode()[-2000:])
    return done.returncode


def _crash_mid_apply(w: World, tmp_path: Path) -> tuple[uuid.UUID, list[Finding]]:
    """Batches run in finding id order, so the last id is the one C reintroduces.

    Its batch is the first to reopen; the two before it have already written
    absence rows for C when the process dies.
    """
    _setup(w, w.asset)
    ordered = sorted((w.finding(_vid(p)) for p in PKGS), key=lambda f: f.id)
    report = tmp_path / "c.json"
    report.write_bytes(_report_c(_pkg(w, ordered[-1])))
    rc = _driver(
        "start",
        str(w.asset),
        "C",
        b.digest(f"{w.asset}/C"),
        str(report),
        str(w.owner.user_id),
        str(w.owner.key_id),
        crash=True,
    )
    assert rc == CRASH_EXIT
    w.db.expire_all()
    scan = w.db.scalars(select(Scan).where(Scan.release_id == w.release("C").id)).one()
    assert scan.ingest_status == IngestStatus.applying
    return scan.id, ordered


def _pkg(w: World, f: Finding) -> str:
    aliases = w.client.get(f"/findings/{f.id}", headers=w.h_reviewer).json()["aliases"]
    return PKGS[int(aliases[0][-4:]) - 1]


def _events(w: World, f: Finding) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = w.client.get(
        f"/findings/{f.id}/events", headers=w.h_reviewer
    ).json()
    return out


def _presence(w: World, f: Finding, scan_id: uuid.UUID | None = None) -> dict[str, bool]:
    q = (
        select(Release.name, LocationPresence.present)
        .join(Release, Release.id == LocationPresence.release_id)
        .join(FindingLocation, FindingLocation.id == LocationPresence.location_id)
        .where(FindingLocation.finding_id == f.id)
    )
    if scan_id:
        q = q.where(LocationPresence.scan_id == scan_id)
    return {rel: present for rel, present in w.db.execute(q)}


def _snapshot(w: World, asset: uuid.UUID) -> dict[str, Any]:
    """What a reader can see per package, independent of ids and timestamps."""
    w.db.expire_all()
    out: dict[str, Any] = {}
    for p in PKGS:
        f = w.finding(_vid(p), asset)
        body = w.get(f)
        presence = sorted(_presence(w, f).items())
        mark = w.db.get(EvidenceMark, f.id)
        out[p] = {
            "status": body["status"],
            "pending": body["verification_pending"],
            "events": [(e["kind"], e["from_state"], e["to_state"]) for e in _events(w, f)],
            "mark": mark.release_sequence if mark else None,
            "presence": presence,
        }
    return out


def test_crash_then_resume_matches_an_uninterrupted_run(w: World, tmp_path: Path) -> None:
    scan_id, (first, second, last) = _crash_mid_apply(w, tmp_path)
    twin = b.make_asset(w.db, "twin")
    _setup(w, twin)
    w.scan("C", _report_c(_pkg(w, last)), asset=twin)

    # The reopen is visible at once and tagged with the scan.
    body = w.get(last)
    assert body["status"] == "reopened" and body["applying_scans"] == [str(scan_id)]
    reopens = [e for e in _events(w, last) if e["kind"] == "reopened"]
    assert [e["scan_id"] for e in reopens] == [str(scan_id)]
    assert w.get(first)["applying_scans"] == [str(scan_id)]
    row_c = next(r for r in w.report() if r["release_name"] == "C")
    assert row_c["provisional"] is True and row_c["applying_scans"] == [str(scan_id)]
    assert all(not r["provisional"] for r in w.report(twin))
    assert w.get(w.finding(_vid(PKGS[0]), twin))["applying_scans"] == []

    # Absence rows from the applying scan exist but grant nothing yet.
    for f in (first, second):
        assert _presence(w, f, scan_id) == {"C": False}
        assert w.get(f)["verification_pending"] is True
        r = w.verify_api(f, "C")
        assert r.status_code == 409 and r.json()["error"] == "scan_in_progress"
        assert r.json()["scan_ids"] == [str(scan_id)]

    assert _driver("resume", str(scan_id), crash=False) == 0
    row_c = next(r for r in w.report() if r["release_name"] == "C")
    assert row_c["provisional"] is False and row_c["applying_scans"] == []
    assert len([e for e in _events(w, last) if e["kind"] == "reopened"]) == 1
    assert _snapshot(w, w.asset) == _snapshot(w, twin)
    assert w.get(first)["verification_pending"] is False
    assert w.verify_api(first, "C").status_code == 201


def test_abandon_keeps_committed_reopens(w: World, tmp_path: Path) -> None:
    scan_id, (first, _, last) = _crash_mid_apply(w, tmp_path)
    lc.abandon_scan(w.db, scan_id, "runner died, rescanning from CI", w.admin)

    body = w.get(last)
    assert body["status"] == "reopened" and body["applying_scans"] == []
    assert [e["scan_id"] for e in _events(w, last) if e["kind"] == "reopened"] == [str(scan_id)]
    entry = w.db.scalars(select(AuditLog).where(AuditLog.action == "scan.abandon")).one()
    assert entry.target_id == str(scan_id) and entry.actor_user_id == w.admin.user_id
    assert entry.detail["reason"] == "runner died, rescanning from CI"
    assert all(not r["provisional"] for r in w.report())
    # Absence written before the crash never becomes evidence.
    assert w.get(first)["verification_pending"] is True
    assert w.verify_api(first, "C").json()["error"] == "coverage_incomplete"
    assert _driver("resume", str(scan_id), crash=False) == 1  # an abandoned apply stays dead
    assert w.db.get(Scan, scan_id).ingest_status == IngestStatus.failed  # type: ignore[union-attr]
    kinds = [e.kind for e in b.events(w.db, last.id)]
    assert kinds.count(EventKind.reopened) == 1
