"""ADR-002 formula: normalization, breakdown arithmetic, version pinning and tie order."""

import itertools
from datetime import date
from decimal import Decimal
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.enums import (
    Criticality,
    DataSensitivity,
    DependencyScope,
    Exposure,
    InstallState,
    Role,
)
from app.errors import AppError
from app.models import Finding
from app.triage.prioritizer import ScoreInputs
from app.triage.scoring import WeightedPrioritizer, ensure_score_version, prioritizer, rescore
from tests.triage.helpers import make_asset, match, record

WEIGHTS = {
    "severity": Decimal("0.35"),
    "epss": Decimal("0.20"),
    "kev": Decimal("0.15"),
    "asset_criticality": Decimal("0.15"),
    "exposure": Decimal("0.10"),
    "data_sensitivity": Decimal("0.05"),
}


def inputs(**kw: Any) -> ScoreInputs:
    base: dict[str, Any] = dict(
        cvss_vector=None,
        cvss_version=None,
        cvss_base=None,
        scanner_severity=None,
        epss_score=None,
        epss_percentile=None,
        epss_date=None,
        kev=False,
        kev_date_added=None,
        asset_criticality=Criticality.medium,
        exposure=Exposure.internal,
        data_sensitivity=DataSensitivity.internal,
        dependency_scope=DependencyScope.unknown,
        install_state=InstallState.unknown,
    )
    return ScoreInputs(**{**base, **kw})


P = WeightedPrioritizer("2026.1", WEIGHTS)


@pytest.mark.portable
@pytest.mark.parametrize(
    ("cvss", "sev", "pct", "kev", "scope", "install"),
    list(
        itertools.product(
            [None, Decimal("9.8"), Decimal("3.3")],
            ["CRITICAL", "low", None],
            [None, Decimal("0.12345"), Decimal("0.99999")],
            [False, True],
            [DependencyScope.runtime, DependencyScope.dev_only],
            [InstallState.installed, InstallState.declared_not_installed],
        )
    ),
)
def test_breakdown_sums_to_score(
    cvss: Decimal | None,
    sev: str | None,
    pct: Decimal | None,
    kev: bool,
    scope: DependencyScope,
    install: InstallState,
) -> None:
    b = P.score(
        inputs(
            cvss_base=cvss,
            scanner_severity=sev,
            epss_percentile=pct,
            kev=kev,
            dependency_scope=scope,
            install_state=install,
        )
    )
    assert sum(c.points for c in b.contributions) == b.score
    assert all(c.points == c.points.quantize(Decimal("0.01")) for c in b.contributions)
    assert Decimal(0) <= b.score <= Decimal(100)


@pytest.mark.portable
def test_normalization_table() -> None:
    b = P.score(
        inputs(
            cvss_base=Decimal("7.5"),
            epss_percentile=Decimal("0.5"),
            kev=True,
            asset_criticality=Criticality.critical,
            exposure=Exposure.public_authenticated,
            data_sensitivity=DataSensitivity.confidential,
        )
    )
    parts = {c.component: c for c in b.contributions}
    assert parts["severity"].normalized == Decimal("0.75")
    assert parts["severity"].points == Decimal("26.25")
    assert parts["epss"].points == Decimal("10.00")
    assert parts["kev"].points == Decimal("15")
    assert parts["asset_criticality"].points == Decimal("15")
    assert parts["exposure"].points == Decimal("7.00")
    assert parts["data_sensitivity"].points == Decimal("3.50")
    assert b.score == Decimal("76.75")


@pytest.mark.portable
def test_missing_epss_is_zero_and_flagged() -> None:
    parts = {c.component: c for c in P.score(inputs()).contributions}
    assert parts["epss"].missing and parts["epss"].points == 0
    assert parts["severity"].raw == "unknown" and parts["severity"].normalized == Decimal("0.5")


@pytest.mark.portable
@pytest.mark.parametrize(
    ("scope", "install", "m"),
    [
        (DependencyScope.unknown, InstallState.unknown, "1"),
        (DependencyScope.runtime, InstallState.installed, "1"),
        (DependencyScope.dev_only, InstallState.installed, "0.6"),
        (DependencyScope.runtime, InstallState.declared_not_installed, "0.5"),
    ],
)
def test_package_context_multiplier(scope: DependencyScope, install: InstallState, m: str) -> None:
    b = P.score(inputs(dependency_scope=scope, install_state=install))
    assert b.multiplier == Decimal(m)


@pytest.mark.portable
def test_weights_must_sum_to_one() -> None:
    with pytest.raises(ValueError, match="sum to 1"):
        WeightedPrioritizer("x", {**WEIGHTS, "kev": Decimal("0.16")})


@pytest.mark.portable
def test_changed_weights_need_a_new_version(db: Session) -> None:
    ensure_score_version(db, prioritizer())
    db.commit()
    drifted = WeightedPrioritizer(
        prioritizer().score_version,
        {**WEIGHTS, "kev": Decimal("0.10"), "exposure": Decimal("0.15")},
    )
    with pytest.raises(AppError) as exc:
        ensure_score_version(db, drifted)
    assert exc.value.code == "score_weights_drift"


@pytest.mark.portable
def test_inputs_carry_dates() -> None:
    b = P.score(inputs(epss_percentile=Decimal("0.4"), epss_date=date(2026, 12, 1)))
    assert b.inputs_hash != P.score(inputs(epss_percentile=Decimal("0.4"))).inputs_hash


@pytest.mark.portable
def test_equal_scores_order_by_id(db: Session, client: TestClient, make_user: Any) -> None:
    asset = make_asset(db)
    ids = []
    for n in range(4):
        f = db.get_one(Finding, match(db, asset, record(f"CVE-2024-100{n}", "pkg:npm/x@1.0.0")))
        rescore(db, f)
        ids.append(f.id)
    db.commit()
    _, h = make_user("viewer", Role.viewer)
    items = client.get("/findings", params={"asset_id": str(asset.id)}, headers=h).json()["items"]
    assert len({i["score"] for i in items}) == 1
    assert [i["id"] for i in items] == sorted(str(i) for i in ids)
