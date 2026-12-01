"""ADR-006 absence: per location, per digest, ecosystem always required."""

import pytest

from app.enums import EventKind
from app.lifecycle.states import FindingState
from tests.lifecycle import builders as b
from tests.lifecycle.conftest import World

pytestmark = pytest.mark.portable


def _fixed_on_b(w: World, *paths: str) -> None:
    w.scan("A", b.trivy([b.vuln(p) for p in paths]))
    b.new_release(w.db, w.asset, "B")
    w.fix(w.finding(), "B")


def _pending(w: World) -> bool:
    body = w.get(w.finding())
    assert body["status"] == "fixed"
    pending: bool = body["verification_pending"]
    return pending


def test_clean_scan_of_another_directory_leaves_fix_pending(w: World) -> None:
    _fixed_on_b(w, b.APP)
    w.scan("B", b.trivy(root="/tools"))
    assert _pending(w)
    r = w.verify_api(w.finding(), "B")
    assert r.status_code == 409 and r.json()["error"] == "coverage_incomplete"


def test_os_only_whole_image_scan_says_nothing_about_npm(w: World) -> None:
    _fixed_on_b(w, b.APP)
    w.scan("B", b.trivy(types=("alpine",)))
    assert _pending(w)
    assert w.verify_api(w.finding(), "B").json()["error"] == "coverage_incomplete"


@pytest.mark.parametrize("root", [None, "/app"])
def test_unknown_ecosystem_coverage_never_verifies(w: World, root: str | None) -> None:
    _fixed_on_b(w, b.APP)
    # A result type the parser cannot name makes the whole scope unknown.
    w.scan("B", b.trivy(root=root, types=("npm", "mystery-pkg")))
    assert _pending(w)
    assert w.verify_api(w.finding(), "B").json()["error"] == "coverage_incomplete"


def test_second_copy_outside_clean_prefix_stays_pending_then_reopens(w: World) -> None:
    _fixed_on_b(w, b.APP, b.WORKER)
    w.scan("B", b.trivy(root="/app"))
    assert _pending(w)
    scan = w.scan("B", b.trivy([b.vuln(b.WORKER)], root="/worker"))
    f = w.finding()
    assert f.status == FindingState.reopened
    reopen = [e for e in b.events(w.db, f.id) if e.kind == EventKind.reopened]
    assert len(reopen) == 1 and reopen[0].scan_id == scan.id
    assert reopen[0].detail["locations"] == [f"path={b.WORKER}"]


def test_split_evidence_across_digests_verifies_neither(w: World) -> None:
    _fixed_on_b(w, b.APP, b.WORKER)
    b.new_release(w.db, w.asset, "C")
    w.scan("B", b.trivy(root="/app"))
    w.scan("C", b.trivy(root="/worker"))
    assert _pending(w)
    for rel in ("B", "C"):
        assert w.verify_api(w.finding(), rel).json()["error"] == "coverage_incomplete"

    app_on_c = w.scan("C", b.trivy(root="/app"))
    assert not _pending(w)
    assert w.verify_api(w.finding(), "B").json()["error"] == "coverage_incomplete"
    r = w.verify_api(w.finding(), "C")
    assert r.status_code == 201, r.text
    assert str(app_on_c.id) in r.json()["scan_ids"] and len(r.json()["scan_ids"]) == 2


def test_two_scans_of_one_digest_cover_together(w: World) -> None:
    _fixed_on_b(w, b.APP, b.WORKER)
    s1 = w.scan("B", b.trivy(root="/app"))
    assert _pending(w)
    s2 = w.scan("B", b.trivy(root="/worker"))
    assert not _pending(w)
    r = w.verify_api(w.finding(), "B")
    assert r.status_code == 201, r.text
    assert sorted(r.json()["scan_ids"]) == sorted([str(s1.id), str(s2.id)])


def test_same_digest_clean_then_presence_presence_wins(w: World) -> None:
    _fixed_on_b(w, b.APP)
    clean = w.scan("B", b.trivy(root="/app"))
    assert not _pending(w)
    dirty = w.scan("B", b.trivy([b.vuln(b.APP)], root="/app", nonce="again"))
    f = w.finding()
    assert f.status == FindingState.reopened
    conflicts = [e for e in b.events(w.db, f.id) if e.kind == EventKind.evidence_conflict]
    assert len(conflicts) == 1
    assert conflicts[0].scan_id == dirty.id
    assert conflicts[0].detail["other_scan_ids"] == [str(clean.id)]
    assert conflicts[0].detail["resolution"] == "presence_wins"
