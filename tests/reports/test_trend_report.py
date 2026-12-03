"""Release trend report: counts, open parity with the API, exports and query budget."""

import csv
import io
import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlalchemy.orm import Session

from app.db import get_engine
from app.enums import IngestStatus, Role
from app.lifecycle.coverage import verification_pending
from app.lifecycle.states import FindingState
from app.models import User
from app.reports import render_release_report, trend_rows
from app.reports.trend import pending_finding_ids
from tests.reports import dataset


def build(db: Session, make_user: Any) -> tuple[dataset.World, dict[str, str]]:
    user, headers = make_user("viewer", Role.viewer)
    return dataset.build(db, db.get_one(User, user.id)), headers


def column(rows: list[Any], asset_id: Any, name: str) -> list[Any]:
    return [getattr(r, name) for r in rows if r.asset_id == asset_id]


@pytest.mark.portable
def test_counts_per_release(db: Session, make_user: Any) -> None:
    w, _ = build(db, make_user)
    rows = trend_rows(db, now=w.now)
    a = w.assets["A"].id
    assert column(rows, a, "release_name") == ["r0-1.0", "r1-1.1", "r2-1.2"]
    assert column(rows, a, "new") == [2, 4, 1]
    assert column(rows, a, "open") == [2, 4, 3]
    assert column(rows, a, "fixed") == [0, 1, 3]
    assert column(rows, a, "verification_pending") == [0, 0, 1]
    assert column(rows, a, "accepted") == [0, 1, 1]
    assert column(rows, a, "sla_breaches") == [1, 2, 2]
    assert column(rows, a, "verified_independent") == [0, 1, 0]
    assert column(rows, a, "verified_admin_override") == [0, 0, 1]
    assert column(rows, a, "mttr_hours") == [None, 240.0, 360.0]
    assert column(rows, w.assets["B"].id, "open") == [1, 2]


@pytest.mark.portable
def test_bulk_pending_matches_per_finding_rule(db: Session, make_user: Any) -> None:
    w, _ = build(db, make_user)
    fixed = [f for f in w.findings.values() if f.status == FindingState.fixed]
    expected = {f.id for f in fixed if verification_pending(db, f)}
    assert expected == {w.findings["f3"].id}
    assert pending_finding_ids(db, None) == expected


@pytest.mark.portable
def test_api_open_count_equals_report_open_count(
    db: Session, client: TestClient, make_user: Any
) -> None:
    w, headers = build(db, make_user)
    body, _ = render_release_report(db, None, "json")
    burndown = {b["asset_id"]: b["open"][-1]["open"] for b in json.loads(body)["burndown"]}
    for a in w.assets.values():
        page = client.get(
            "/findings",
            params={"status": "open", "asset_id": str(a.id), "limit": 200},
            headers=headers,
        ).json()
        assert len(page["items"]) == burndown[str(a.id)]
    total = client.get("/findings", params={"status": "open", "limit": 200}, headers=headers)
    assert len(total.json()["items"]) == sum(burndown.values()) == 5


@pytest.mark.portable
def test_applying_scan_marks_only_its_asset(db: Session, make_user: Any) -> None:
    w, _ = build(db, make_user)
    s = dataset.scan(db, w, "late", w.releases["b1"], IngestStatus.applying)
    db.commit()
    rows = trend_rows(db, now=w.now)
    b_rows = [r for r in rows if r.asset_id == w.assets["B"].id]
    a_rows = [r for r in rows if r.asset_id == w.assets["A"].id]
    assert all(r.provisional and r.applying_scans == [s.id] for r in b_rows)
    assert all(not r.provisional and r.applying_scans == [] for r in a_rows)


@contextmanager
def count_queries() -> Iterator[list[str]]:
    seen: list[str] = []

    def hook(*args: Any) -> None:
        seen.append(args[2])

    engine = get_engine()
    event.listen(engine, "before_cursor_execute", hook)
    try:
        yield seen
    finally:
        event.remove(engine, "before_cursor_execute", hook)


@pytest.mark.portable
def test_query_count_does_not_grow_with_findings(db: Session, make_user: Any) -> None:
    w, _ = build(db, make_user)
    db.expire_all()
    with count_queries() as before:
        trend_rows(db, now=w.now)
    r1, r2 = w.releases["r1"], w.releases["r2"]
    for i in range(30):
        dataset.finding(db, w, f"extra{i}", r1, FindingState.fixed, fix=r2)
    db.commit()
    db.expire_all()
    with count_queries() as after:
        trend_rows(db, now=w.now)
    assert len(after) == len(before)


@pytest.mark.portable
def test_exports(db: Session, make_user: Any) -> None:
    w, _ = build(db, make_user)
    w.assets["B"].name = "=HYPERLINK(1)|x"
    db.commit()
    body, media = render_release_report(db, None, "csv", now=w.now)
    assert media.startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(body)))
    assert len(rows) == 5
    assert {r["asset_name"] for r in rows} == {"payments-api", "'=HYPERLINK(1)|x"}
    assert [r["open"] for r in rows if r["asset_name"] == "payments-api"] == ["2", "4", "3"]

    body, media = render_release_report(db, None, "md", now=w.now)
    assert media.startswith("text/markdown")
    assert "=HYPERLINK(1)\\|x" in body and "payments-api: r0-1.0: 2, r1-1.1: 4, r2-1.2: 3" in body

    body, media = render_release_report(db, w.assets["A"].id, "json", now=w.now)
    doc = json.loads(body)
    assert media == "application/json"
    assert [r["open"] for r in doc["rows"]] == [2, 4, 3]
    assert doc["rows"][1]["mttr_hours"] == 240.0
