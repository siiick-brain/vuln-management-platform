"""SLA bands, patch tracking and the single open definition."""

from datetime import UTC, datetime, timedelta

import pytest

from app.lifecycle import service as lc
from app.lifecycle.coverage import patch_status
from app.lifecycle.sla import due_at, priority
from tests.lifecycle import builders as b
from tests.lifecycle.conftest import World

pytestmark = pytest.mark.portable


@pytest.mark.parametrize(
    ("score_bp", "band"),
    [(10000, ("p1", 7)), (7000, ("p1", 7)), (6999, ("p2", 30)), (5000, ("p2", 30)),
     (4999, ("p3", 90)), (3000, ("p3", 90)), (2999, ("p4", 180)), (0, ("p4", 180))],
)  # fmt: skip
def test_priority_bands(score_bp: int, band: tuple[str, int]) -> None:
    assert priority(score_bp) == band
    start = datetime(2026, 1, 1, tzinfo=UTC)
    assert due_at(score_bp, start) == start + timedelta(days=band[1])


def test_due_date_set_on_creation_from_current_inputs(w: World) -> None:
    w.scan("A", b.trivy([b.vuln(b.APP)]))
    f = w.finding()
    # HIGH without CVSS on a high-criticality public asset scores 51.25: p2.
    assert f.score_bp == 5125
    assert f.sla_due_at == f.first_seen_at + timedelta(days=30)


def test_patch_shipped_once_a_built_release_exists(w: World) -> None:
    w.scan("A", b.trivy([b.vuln(b.APP)]))
    b.new_release(w.db, w.asset, "B")
    f = w.fix(w.finding(), "B")
    st = patch_status(w.db, f)
    assert st is not None
    assert (st.fixed_in_version, st.fix_release_id, st.shipped) == (
        "1.0.1",
        w.release("B").id,
        False,
    )
    w.scan("B", b.trivy(types=("alpine",)))
    st = patch_status(w.db, f)
    assert st is not None and st.shipped and st.shipped_release_id == w.release("B").id


def test_api_open_count_equals_report_open_count(w: World) -> None:
    w.scan("A", b.trivy([b.vuln(b.APP), b.vuln(b.APP, vid="CVE-2030-0002", pkg="is-odd")]))
    b.new_release(w.db, w.asset, "B")
    w.fix(w.finding(), "B")  # fixed still counts as open
    other = w.finding("CVE-2030-0002")
    lc.dismiss(w.db, other.id, "false_positive", "not reachable in this build", w.reviewer)
    page = w.client.get(
        "/findings", params={"asset_id": str(w.asset), "status": "open"}, headers=w.h_reviewer
    ).json()
    latest = w.report()[-1]
    assert len(page["items"]) == latest["open"] == 1
