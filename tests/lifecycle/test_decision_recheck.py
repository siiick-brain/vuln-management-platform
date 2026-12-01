"""ADR-003 decision-time recheck: each 409, in the documented order."""

import pytest

from app.enums import EventKind, IngestStatus
from app.lifecycle.states import FindingState
from app.models import Finding, Scan
from app.triage.matching import merge
from tests.lifecycle import builders as b
from tests.lifecycle.conftest import World

pytestmark = pytest.mark.portable


def _awaiting_signoff(w: World, *paths: str) -> Finding:
    w.scan("A", b.trivy([b.vuln(p) for p in paths]))
    b.new_release(w.db, w.asset, "B")
    w.fix(w.finding(), "B")
    w.scan("B", b.trivy(root="/app"))
    f = w.finding()
    assert w.get(f)["verification_pending"] is False
    return f


def _error(r: object) -> str:
    body = r.json()  # type: ignore[attr-defined]
    assert r.status_code in (403, 409, 422), body  # type: ignore[attr-defined]
    err: str = body["error"]
    return err


def test_location_found_after_page_opened_is_not_covered(w: World) -> None:
    f = _awaiting_signoff(w, b.APP)
    page = w.get(f)  # the verifier opens the finding here
    assert page["status"] == "fixed"
    w.scan("A", b.trivy([b.vuln(b.APP), b.vuln(b.WORKER)], nonce="deeper scan"))
    assert w.finding().status == FindingState.fixed  # A is before the fix: no reopen
    assert _error(w.verify_api(f, "B")) == "coverage_incomplete"
    assert w.finding().status == FindingState.fixed


@pytest.mark.parametrize("already_reopened", [False, True])
def test_later_presence_blocks_signoff_on_earlier_digest(w: World, already_reopened: bool) -> None:
    f = _awaiting_signoff(w, b.APP)
    b.new_release(w.db, w.asset, "C")
    if already_reopened:
        w.scan("C", b.trivy([b.vuln(b.APP)], nonce="first scanner"))
        assert w.finding().status == FindingState.reopened
    w.scan("C", b.trivy([b.vuln(b.APP)]))
    assert w.finding().status == FindingState.reopened
    reopens = [e for e in b.events(w.db, f.id) if e.kind == EventKind.reopened]
    assert len(reopens) == 1  # the confirming scan in the variant caused no transition
    assert _error(w.verify_api(f, "B")) == "presence_in_later_release"
    assert w.finding().status == FindingState.reopened


def test_presence_on_the_digest(w: World) -> None:
    f = _awaiting_signoff(w, b.APP)
    w.scan("B", b.trivy([b.vuln(b.APP)], root="/app", nonce="dirty"))
    assert _error(w.verify_api(f, "B")) == "presence_on_digest"


def test_release_not_eligible_when_digest_is_not_the_release(w: World) -> None:
    f = _awaiting_signoff(w, b.APP)
    b.new_release(w.db, w.asset, "C")
    w.scan("C", b.trivy(root="/app"))
    r = w.client.post(
        f"/findings/{f.id}/verifications",
        json={
            "release_id": str(w.release("B").id),
            "artifact_digest": w.release("C").artifact_digest,
        },
        headers=w.h_reviewer,
    )
    assert _error(r) == "release_not_eligible"


def test_release_before_fix_is_not_eligible(w: World) -> None:
    w.scan("A", b.trivy([b.vuln(b.APP)]))
    b.new_release(w.db, w.asset, "B")
    b.new_release(w.db, w.asset, "C")
    w.fix(w.finding(), "C")
    w.scan("B", b.trivy(root="/app"))
    assert _error(w.verify_api(w.finding(), "B")) == "release_not_eligible"


def test_assignee_cannot_verify_independently(w: World) -> None:
    f = _awaiting_signoff(w, b.APP)
    assert _error(w.verify_api(f, "B", w.h_owner)) == "verifier_is_assignee"
    assert w.verify_api(f, "B").status_code == 201


def test_merged_id_names_survivor(w: World) -> None:
    f = _awaiting_signoff(w, b.APP)
    w.scan("A", b.trivy([b.vuln(b.WORKER, vid="GHSA-aaaa-bbbb-cccc")], nonce="osv"))
    other = w.finding("GHSA-aaaa-bbbb-cccc")
    survivor = merge(w.db, [f.id, other.id])
    w.db.commit()
    merged = other if survivor == f.id else f
    r = w.verify_api(merged, "B")
    assert _error(r) == "finding_merged"
    assert r.json()["survivor_id"] == str(survivor)


def test_relevant_applying_scan_is_retryable(w: World) -> None:
    f = _awaiting_signoff(w, b.APP)
    scan = w.db.get(Scan, w.scan("B", b.trivy(root="/app", nonce="next")).id)
    assert scan is not None
    scan.ingest_status = IngestStatus.applying  # held mid-apply
    w.db.commit()
    r = w.verify_api(f, "B")
    assert _error(r) == "scan_in_progress"
    assert r.json()["retryable"] is True and r.json()["scan_ids"] == [str(scan.id)]


def test_status_must_be_fixed(w: World) -> None:
    w.scan("A", b.trivy([b.vuln(b.APP)]))
    b.new_release(w.db, w.asset, "B")
    w.scan("B", b.trivy(root="/app"))
    assert _error(w.verify_api(w.finding(), "B")) == "invalid_transition"
