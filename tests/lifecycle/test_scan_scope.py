"""ADR-003 relevant scan scope with a scan really held applying on another thread."""

import uuid

import pytest

from app.lifecycle.states import FindingState
from tests.lifecycle import builders as b
from tests.lifecycle.conftest import World

pytestmark = pytest.mark.postgres_only


def _verifiable(w: World, asset: uuid.UUID) -> None:
    """Fixed in R1; R1 and R2 both have clean whole-image scans."""
    w.scan("R0", b.trivy([b.vuln(b.APP)]), asset=asset)
    b.new_release(w.db, asset, "R1")
    b.new_release(w.db, asset, "R2")
    w.fix(w.finding(asset=asset), "R1", asset)
    w.scan("R1", b.trivy(), asset=asset)
    w.scan("R2", b.trivy(), asset=asset)


def test_applying_scan_only_blocks_relevant_verifications_on_its_asset(w: World) -> None:
    other = b.make_asset(w.db, "other")
    _verifiable(w, w.asset)
    _verifiable(w, other)
    mine, theirs = w.finding(), w.finding(asset=other)

    with b.held_apply(w.owner, w.asset, "R1", b.trivy(nonce="second scanner")) as held:
        # Another asset: no blocking, no provisional marks.
        assert w.get(theirs)["applying_scans"] == []
        assert all(not r["provisional"] for r in w.report(other))
        r = w.verify_api(theirs, "R1")
        assert r.status_code == 201, r.text

        # Same asset: provisional, and the same digest is relevant.
        assert w.get(mine)["applying_scans"] == [str(held)]
        assert all(r["provisional"] for r in w.report())
        r = w.verify_api(mine, "R1")
        assert r.status_code == 409 and r.json()["error"] == "scan_in_progress"
        assert r.json()["scan_ids"] == [str(held)]

        # A scan of a lower release with another digest is not relevant to R2.
        r = w.verify_api(mine, "R2")
        assert r.status_code == 201, r.text

    w.db.expire_all()
    assert w.finding().status == FindingState.verified
    assert w.get(mine)["applying_scans"] == []
