"""ADR-006 reopen rule and the evidence high-water mark."""

import pytest
from sqlalchemy import select

from app.enums import CompletionStatus, EventKind
from app.lifecycle.states import FindingState
from app.models import EvidenceMark, FindingLocation, LocationPresence
from tests.lifecycle import builders as b
from tests.lifecycle.conftest import World

pytestmark = pytest.mark.portable


def _verified_on_b(w: World) -> None:
    w.scan("A", b.trivy([b.vuln(b.APP)]))
    b.new_release(w.db, w.asset, "B")
    w.fix(w.finding(), "B")
    w.scan("B", b.trivy())
    r = w.verify_api(w.finding(), "B")
    assert r.status_code == 201, r.text


def _reopens(w: World) -> list[object]:
    return [e for e in b.events(w.db, w.finding().id) if e.kind == EventKind.reopened]


def _presence(w: World, release: str) -> list[bool]:
    rel = w.release(release)
    return list(
        w.db.scalars(
            select(LocationPresence.present)
            .join(FindingLocation, FindingLocation.id == LocationPresence.location_id)
            .where(
                FindingLocation.finding_id == w.finding().id,
                LocationPresence.release_id == rel.id,
            )
        )
    )


def test_qualifying_scan_of_later_release_reopens_verified(w: World) -> None:
    _verified_on_b(w)
    b.new_release(w.db, w.asset, "C")
    scan = w.scan("C", b.trivy([b.vuln(b.APP)]))
    assert w.finding().status == FindingState.reopened
    (ev,) = _reopens(w)
    assert ev.scan_id == scan.id  # type: ignore[attr-defined]
    # The original sign-off stays valid in history; the reopen event says why it no longer holds.
    (rec,) = w.client.get(f"/findings/{w.finding().id}/verifications", headers=w.h_reviewer).json()
    assert rec["validity"] == "valid"
    mark = w.db.get(EvidenceMark, w.finding().id)
    assert mark is not None and (mark.release_sequence, mark.scan_id) == (
        w.release("C").sequence,
        scan.id,
    )


@pytest.mark.parametrize("completion", [CompletionStatus.partial, CompletionStatus.failed])
def test_partial_and_failed_scans_never_verify_or_reopen(
    w: World, completion: CompletionStatus
) -> None:
    w.scan("A", b.trivy([b.vuln(b.APP)]))
    b.new_release(w.db, w.asset, "B")
    w.fix(w.finding(), "B")
    w.scan("B", b.trivy(), completion=completion)
    assert w.get(w.finding())["verification_pending"]
    assert w.verify_api(w.finding(), "B").json()["error"] == "coverage_incomplete"

    w.scan("B", b.trivy(nonce="clean"))
    assert w.verify_api(w.finding(), "B").status_code == 201
    b.new_release(w.db, w.asset, "C")
    w.scan("C", b.trivy([b.vuln(b.APP)]), completion=completion)
    assert w.finding().status == FindingState.verified
    assert _presence(w, "C") == [True]  # observation kept, state untouched
    assert _reopens(w) == []


def test_delayed_clean_scan_of_earlier_release_leaves_reopen(w: World) -> None:
    _verified_on_b(w)
    b.new_release(w.db, w.asset, "C")
    w.scan("C", b.trivy([b.vuln(b.APP)]))
    assert w.finding().status == FindingState.reopened
    w.scan("B", b.trivy(root="/app", nonce="late"))
    assert w.finding().status == FindingState.reopened
    assert len(_reopens(w)) == 1


def test_scan_below_the_mark_is_presence_evidence_only(w: World) -> None:
    w.scan("A", b.trivy([b.vuln(b.APP)]))
    b.new_release(w.db, w.asset, "B")
    b.new_release(w.db, w.asset, "C")
    w.fix(w.finding(), "B")
    w.scan("C", b.trivy())
    assert w.verify_api(w.finding(), "C").status_code == 201
    # B is at or after the fix, but C already holds the mark, so B cannot move state.
    w.scan("B", b.trivy([b.vuln(b.APP)]))
    assert w.finding().status == FindingState.verified
    assert _presence(w, "B") == [True]
    assert _reopens(w) == []


def test_unseen_scan_of_earlier_release_adds_evidence_only(w: World) -> None:
    _verified_on_b(w)
    w.scan("A", b.trivy([b.vuln(b.APP)], nonce="second scanner run"))
    assert w.finding().status == FindingState.verified
    assert sorted(_presence(w, "A")) == [True, True]
    assert _reopens(w) == []


def test_presence_on_fixed_finding_in_fix_release_reopens(w: World) -> None:
    w.scan("A", b.trivy([b.vuln(b.APP)]))
    b.new_release(w.db, w.asset, "B")
    w.fix(w.finding(), "B")
    before = w.finding().sla_due_at
    w.scan("B", b.trivy([b.vuln(b.APP)]))
    f = w.finding()
    assert f.status == FindingState.reopened
    assert f.sla_due_at is not None and before is not None and f.sla_due_at > before


@pytest.mark.parametrize("state", ["wont_fix", "false_positive", "risk_accepted"])
def test_dismissed_and_accepted_do_not_reopen_on_presence(w: World, state: str) -> None:
    w.scan("A", b.trivy([b.vuln(b.APP)]))
    f = w.finding()
    f.status = FindingState(state)
    w.db.commit()
    b.new_release(w.db, w.asset, "B")
    w.scan("B", b.trivy([b.vuln(b.APP)]))
    assert w.finding().status == FindingState(state)
    assert _presence(w, "B") == [True]
