"""ADR-001 rule 3 through app.triage.matching.merge."""

import pytest

from app.enums import EventKind
from app.lifecycle.states import FindingState
from app.models import Finding
from app.triage.matching import merge
from tests.lifecycle import builders as b
from tests.lifecycle.conftest import World

pytestmark = pytest.mark.portable

GHSA = "GHSA-aaaa-bbbb-cccc"


def _two_copies(w: World, fix_other: str) -> tuple[Finding, Finding]:
    """X (CVE, /app) and Y (GHSA, /worker): one vulnerability the alias data has not joined yet."""
    w.scan("A", b.trivy([b.vuln(b.APP), b.vuln(b.WORKER, vid=GHSA)]))
    for name in ("B", "C"):
        b.new_release(w.db, w.asset, name)
    x, y = w.finding(), w.finding(GHSA)
    assert x.id != y.id
    w.fix(x, "B")
    w.fix(y, fix_other)
    return x, y


def _merge(w: World, x: Finding, y: Finding) -> Finding:
    survivor = merge(w.db, [x.id, y.id])
    w.db.commit()
    w.db.expire_all()
    out = w.db.get(Finding, survivor)
    assert out is not None
    return out


def _verifications(w: World, f: Finding) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = w.client.get(
        f"/findings/{f.id}/verifications", headers=w.h_reviewer
    ).json()
    return rows


def test_late_alias_keeps_verification_when_cited_scans_covered_new_location(w: World) -> None:
    x, y = _two_copies(w, "B")
    w.scan("B", b.trivy())  # whole image, npm: covers /app and /worker
    assert w.verify_api(x, "B").status_code == 201
    s = _merge(w, x, y)
    assert s.status == FindingState.verified
    assert [v["validity"] for v in _verifications(w, s)] == ["valid"]


def test_late_alias_supersedes_on_coverage_when_cited_scans_missed_it(w: World) -> None:
    x, y = _two_copies(w, "B")
    w.scan("B", b.trivy(root="/app"))
    assert w.verify_api(x, "B").status_code == 201
    s = _merge(w, x, y)
    assert s.status == FindingState.fixed
    assert w.get(s)["verification_pending"] is True
    (rec,) = _verifications(w, s)
    assert (rec["validity"], rec["superseded_reason"]) == ("superseded_by_merge", "coverage")
    kinds = [e.kind for e in b.events(w.db, s.id)]
    assert EventKind.verified in kinds  # the original sign-off stays in history
    assert kinds[-2:] == [EventKind.verification_superseded, EventKind.merge]


def test_verified_on_b_merged_with_fixed_on_c_needs_c_evidence(w: World) -> None:
    x, y = _two_copies(w, "C")
    w.scan("B", b.trivy())
    assert w.verify_api(x, "B").status_code == 201
    s = _merge(w, x, y)
    assert (s.status, s.fix_release_id) == (FindingState.fixed, w.release("C").id)
    (rec,) = _verifications(w, s)
    assert (rec["validity"], rec["superseded_reason"]) == ("superseded_by_merge", "fix_release")
    assert w.get(s)["verification_pending"] is True
    assert w.verify_api(s, "B").json()["error"] == "release_not_eligible"

    w.scan("C", b.trivy())
    assert w.get(s)["verification_pending"] is False
    assert w.verify_api(s, "C", w.h_owner).json()["error"] == "verifier_is_assignee"
    r = w.verify_api(s, "C")
    assert r.status_code == 201, r.text
    assert w.release("C").artifact_digest == r.json()["artifact_digest"]
