"""The ADR-005 indexes can serve Q1 and Q2 in keyset order without a Sort.

Small fixture with sequential scans disabled, so this checks the index design and
not the planner's judgment. A sequential scan on a table this small would be the
right call, which is why nothing here asserts its absence; the 1M-row benchmark
judges the planner's real choices. Bitmap scans are disabled too: they return rows
in heap order and always need a Sort, so with them on the question "can this
index deliver keyset order" never gets asked on a tiny table.
"""

import random
import urllib.parse
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, text
from sqlalchemy.orm import Session

from app.db import get_engine
from app.enums import Criticality, DataSensitivity, Exposure, Role
from app.lifecycle.states import FindingState
from app.models import Asset, Finding
from scripts.benchmark import list_findings_sql


def nodes(plan: dict[str, Any]) -> Iterator[dict[str, Any]]:
    yield plan
    for child in plan.get("Plans", []):
        yield from nodes(child)


def seed(db: Session) -> Asset:
    rng = random.Random(7)  # noqa: S311
    assets = [
        Asset(
            name=f"perf-{i}",
            criticality=Criticality.high,
            exposure=Exposure.public,
            data_sensitivity=DataSensitivity.internal,
        )
        for i in range(3)
    ]
    db.add_all(assets)
    db.flush()
    rows = [
        {
            "asset_id": a.id,
            "purl_identity": f"pkg:npm/p{i}",
            "ecosystem": "npm",
            "status": rng.choice(list(FindingState)) if a is not assets[0] else FindingState.found,
            "score_bp": rng.randrange(7000, 10001) if a is assets[0] else rng.randrange(0, 10001),
        }
        for a in assets
        for i in range(150)
    ]
    db.execute(insert(Finding), rows)
    db.commit()
    db.execute(text("ANALYZE findings"))
    db.commit()
    return assets[0]


def plan_for(statement: str, params: Any) -> dict[str, Any]:
    with get_engine().connect() as conn:
        conn.exec_driver_sql("SET LOCAL enable_seqscan = off")
        conn.exec_driver_sql("SET LOCAL enable_bitmapscan = off")
        (doc,) = conn.exec_driver_sql("EXPLAIN (FORMAT JSON) " + statement, params).one()
        conn.rollback()
    top: dict[str, Any] = doc[0]["Plan"]
    return top


def assert_served_by(plan: dict[str, Any], index: str) -> None:
    seen = list(nodes(plan))
    assert not [n for n in seen if "Sort" in n["Node Type"]], plan
    used = [n for n in seen if n["Node Type"] in ("Index Scan", "Index Only Scan")]
    assert [n["Index Name"] for n in used] == [index], plan


@pytest.mark.postgres_only
def test_q1_uses_score_id_index(db: Session, client: TestClient, make_user: Any) -> None:
    seed(db)
    _, headers = make_user("viewer", Role.viewer)
    statement, params = list_findings_sql(client, "/findings?limit=50", headers)
    assert_served_by(plan_for(statement, params), "ix_findings_score_id")


@pytest.mark.postgres_only
def test_q2_second_page_uses_open_asset_score_index(
    db: Session, client: TestClient, make_user: Any
) -> None:
    asset = seed(db)
    _, headers = make_user("viewer", Role.viewer)
    query = {"status": "open", "asset_id": str(asset.id), "min_score": 70, "sort": "-score"}
    first = client.get(
        f"/findings?{urllib.parse.urlencode({**query, 'limit': 50})}", headers=headers
    )
    cursor = first.json()["next_cursor"]
    assert cursor
    path = f"/findings?{urllib.parse.urlencode({**query, 'limit': 50, 'cursor': cursor})}"
    statement, params = list_findings_sql(client, path, headers)
    assert "score_bp <" in statement
    assert_served_by(plan_for(statement, params), "ix_findings_open_asset_score")
