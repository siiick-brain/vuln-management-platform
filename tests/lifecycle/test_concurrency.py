"""Verification against apply, merge and finalize, each side in its own transaction."""

import threading
import time
import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_engine
from app.enums import EventKind
from app.lifecycle.states import FindingState
from app.main import create_app
from app.models import AuditLog, Finding, VerificationRecord
from app.triage.matching import merge
from tests.lifecycle import builders as b
from tests.lifecycle.conftest import World

pytestmark = pytest.mark.postgres_only

GHSA = "GHSA-aaaa-bbbb-cccc"


def _awaiting_signoff(w: World, *vulns: dict[str, Any]) -> Finding:
    w.scan("A", b.trivy(list(vulns) or [b.vuln(b.APP)]))
    b.new_release(w.db, w.asset, "B")
    b.new_release(w.db, w.asset, "C")
    f = w.fix(w.finding(), "B")
    w.scan("B", b.trivy())
    return f


def _verify_on_thread(
    w: World,
    f: Finding,
    release: str,
    out: dict[str, Any],
    go: threading.Barrier | None = None,
) -> threading.Thread:
    rel = w.release(release)
    payload = {"release_id": str(rel.id), "artifact_digest": rel.artifact_digest}

    def run() -> None:
        client = TestClient(create_app())
        if go:
            go.wait()
        t0 = time.monotonic()
        r = client.post(f"/findings/{f.id}/verifications", json=payload, headers=w.h_reviewer)
        out.update(status=r.status_code, body=r.json(), waited=time.monotonic() - t0)

    return threading.Thread(target=run)


def _audit_actions(w: World, *targets: uuid.UUID) -> list[str]:
    return list(
        w.db.scalars(
            select(AuditLog.action)
            .where(AuditLog.target_id.in_([str(t) for t in targets]))
            .order_by(AuditLog.id)
        )
    )


def test_verification_during_relevant_apply_is_refused_then_scan_reopens(w: World) -> None:
    f = _awaiting_signoff(w)
    with b.held_apply(w.owner, w.asset, "C", b.trivy([b.vuln(b.APP)])) as held:
        out: dict[str, Any] = {}
        t = _verify_on_thread(w, f, "B", out)
        t.start()
        t.join(30)
        assert out["status"] == 409 and out["body"]["error"] == "scan_in_progress"
        assert out["body"]["scan_ids"] == [str(held)]
    w.db.expire_all()
    assert w.finding().status == FindingState.reopened
    reopen = [e for e in b.events(w.db, f.id) if e.kind == EventKind.reopened]
    assert [e.scan_id for e in reopen] == [held]
    assert w.db.scalars(select(VerificationRecord)).all() == []
    assert _audit_actions(w, f.id)[-2:] == ["finding.link_fix", "finding.reopen"]


def test_verification_racing_merge_names_the_survivor(w: World) -> None:
    f = _awaiting_signoff(w, b.vuln(b.APP), b.vuln(b.APP, vid=GHSA))
    other = w.finding(GHSA)
    survivor_id = min((f, other), key=lambda x: (x.first_seen_at, x.id)).id
    loser = other if survivor_id == f.id else f
    # The loser must be verifiable on its own, so the only reason to refuse is the merge.
    if loser.status != FindingState.fixed:
        w.fix(loser, "B")
        w.scan("B", b.trivy(nonce="cover the loser"))

    locked, release = threading.Event(), threading.Event()

    def do_merge() -> None:
        with Session(get_engine()) as s:
            merge(s, [f.id, other.id])
            locked.set()
            release.wait(30)
            s.commit()

    m = threading.Thread(target=do_merge)
    m.start()
    assert locked.wait(30)
    out: dict[str, Any] = {}
    v = _verify_on_thread(w, loser, "B", out)
    v.start()
    time.sleep(0.5)  # the verification is now queued on the finding lock
    release.set()
    m.join(30)
    v.join(30)

    assert out["waited"] >= 0.4
    assert out["status"] == 409 and out["body"]["error"] == "finding_merged"
    assert out["body"]["survivor_id"] == str(survivor_id)
    w.db.expire_all()
    assert w.db.get(Finding, loser.id).status == FindingState.duplicate  # type: ignore[union-attr]
    assert w.db.scalars(select(VerificationRecord)).all() == []
    assert "finding.verify" not in _audit_actions(w, f.id, other.id)
    assert "finding.merge" in _audit_actions(w, loser.id)


@pytest.mark.parametrize("attempt", range(3))
def test_verification_racing_reopening_finalize_is_ordered(w: World, attempt: int) -> None:
    f = _awaiting_signoff(w)
    out: dict[str, Any] = {}
    go = threading.Barrier(2)

    def scan() -> None:
        go.wait()
        with Session(get_engine()) as s:
            b.ingest(s, w.owner, w.asset, "C", b.trivy([b.vuln(b.APP)]))

    s = threading.Thread(target=scan)
    v = _verify_on_thread(w, f, "B", out, go)
    s.start()
    v.start()
    s.join(60)
    v.join(60)

    w.db.expire_all()
    assert w.finding().status == FindingState.reopened
    kinds = [
        e.kind for e in b.events(w.db, f.id) if e.kind in (EventKind.verified, EventKind.reopened)
    ]
    actions = [a for a in _audit_actions(w, f.id) if a in ("finding.verify", "finding.reopen")]
    if out["status"] == 201:
        assert kinds == [EventKind.verified, EventKind.reopened]
        assert actions == ["finding.verify", "finding.reopen"]
    else:
        assert out["status"] == 409, out
        assert out["body"]["error"] in (
            "scan_in_progress",
            "presence_in_later_release",
            "invalid_transition",
        )
        assert kinds == [EventKind.reopened]
        assert actions == ["finding.reopen"]
        assert w.db.scalars(select(VerificationRecord)).all() == []
