"""ADR-002 scoring. Contributions are rounded first so they always sum to the score."""

import hashlib
import json
import uuid
from dataclasses import asdict
from decimal import ROUND_HALF_EVEN, Decimal
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.enums import (
    Criticality,
    DataSensitivity,
    DependencyScope,
    Exposure,
    InstallState,
    ScoreReason,
)
from app.errors import AppError
from app.models import (
    Asset,
    Component,
    Finding,
    FindingAlias,
    FindingLocation,
    Observation,
    ScoreHistory,
    ScoreVersion,
)
from app.triage.feeds import load_feeds
from app.triage.prioritizer import Contribution, ScoreBreakdown, ScoreInputs

_SEVERITY = {"CRITICAL": "0.95", "HIGH": "0.8", "MEDIUM": "0.55", "LOW": "0.25"}
_CRITICALITY = {
    Criticality.low: "0.25",
    Criticality.medium: "0.5",
    Criticality.high: "0.75",
    Criticality.critical: "1",
}
_EXPOSURE = {Exposure.public: "1", Exposure.public_authenticated: "0.7", Exposure.internal: "0.4"}
_SENSITIVITY = {
    DataSensitivity.public: "0",
    DataSensitivity.internal: "0.4",
    DataSensitivity.confidential: "0.7",
    DataSensitivity.restricted: "1",
}
_CENT = Decimal("0.01")


def _q(d: Decimal) -> Decimal:
    return d.quantize(_CENT, rounding=ROUND_HALF_EVEN)


def canonical(inputs: ScoreInputs) -> dict[str, Any]:
    return {
        k: (str(v) if v is not None and not isinstance(v, bool) else v)
        for k, v in asdict(inputs).items()
    }


def inputs_hash(inputs: ScoreInputs) -> str:
    blob = json.dumps(canonical(inputs), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


class WeightedPrioritizer:
    def __init__(self, score_version: str, weights: dict[str, Decimal]) -> None:
        if abs(sum(weights.values(), Decimal(0)) - 1) > Decimal("1e-9"):
            raise ValueError("score weights must sum to 1")
        self.score_version = score_version
        self.weights = weights

    def score(self, inputs: ScoreInputs) -> ScoreBreakdown:
        if inputs.cvss_base is not None:
            sev, sev_raw = inputs.cvss_base / 10, f"CVSS {inputs.cvss_base}"
        else:
            sev_raw = inputs.scanner_severity or "unknown"
            sev = Decimal(_SEVERITY.get(sev_raw.upper(), "0.5"))
        values: dict[str, tuple[str | None, Decimal, bool]] = {
            "severity": (sev_raw, sev, False),
            "epss": (
                str(inputs.epss_percentile) if inputs.epss_percentile is not None else None,
                inputs.epss_percentile or Decimal(0),
                inputs.epss_percentile is None,
            ),
            "kev": (str(inputs.kev).lower(), Decimal(1 if inputs.kev else 0), False),
            "asset_criticality": (
                inputs.asset_criticality.value,
                Decimal(_CRITICALITY[inputs.asset_criticality]),
                False,
            ),
            "exposure": (inputs.exposure.value, Decimal(_EXPOSURE[inputs.exposure]), False),
            "data_sensitivity": (
                inputs.data_sensitivity.value,
                Decimal(_SENSITIVITY[inputs.data_sensitivity]),
                False,
            ),
        }
        m = Decimal(1)
        if inputs.install_state == InstallState.declared_not_installed:
            m = Decimal("0.5")
        elif inputs.dependency_scope == DependencyScope.dev_only:
            m = Decimal("0.6")
        parts = tuple(
            Contribution(
                name, raw, v, self.weights[name], _q(100 * self.weights[name] * v * m), missing
            )
            for name, (raw, v, missing) in values.items()
        )
        return ScoreBreakdown(
            score_version=self.score_version,
            inputs_hash=inputs_hash(inputs),
            multiplier=m,
            contributions=parts,
            score=sum((c.points for c in parts), Decimal(0)),
        )


def prioritizer() -> WeightedPrioritizer:
    s = get_settings()
    return WeightedPrioritizer(
        s.score_version, {k: Decimal(str(v)) for k, v in s.score_weights.items()}
    )


def ensure_score_version(session: Session, p: WeightedPrioritizer) -> None:
    """Refuse to score when configured weights differ from the stored ones for the version."""
    weights = {k: str(v) for k, v in sorted(p.weights.items())}
    row = session.get(ScoreVersion, p.score_version)
    if row is None:
        session.add(ScoreVersion(version=p.score_version, weights=weights))
        session.flush()
    elif row.weights != weights:
        raise AppError(500, "score_weights_drift", "weights changed without a new score_version")


def build_inputs(session: Session, finding: Finding) -> ScoreInputs:
    asset = session.get_one(Asset, finding.asset_id)
    aliases = list(
        session.scalars(select(FindingAlias.alias).where(FindingAlias.finding_id == finding.id))
    )
    feeds = load_feeds()
    # Newest EPSS date wins; the alias breaks ties so the pick never depends on row order.
    dated = sorted((feeds.epss[a].date, a) for a in aliases if a in feeds.epss)
    epss = feeds.epss[dated[-1][1]] if dated else None
    kev_dates = sorted(feeds.kev[a] for a in aliases if a in feeds.kev)
    cvss: dict[str, Any] | None = None
    severity: str | None = None
    # Deterministic pick: the first scored CVSS by observation id, so replays agree.
    for c, sev in session.execute(
        select(Observation.cvss, Observation.severity)
        .where(Observation.finding_id == finding.id)
        .order_by(Observation.id)
    ):
        if cvss is None and c and c.get("base") is not None:
            cvss = c
        severity = severity or sev
    scope, install = package_context(session, finding)
    return ScoreInputs(
        cvss_vector=cvss.get("vector") if cvss else None,
        cvss_version=cvss.get("version") if cvss else None,
        cvss_base=Decimal(str(cvss["base"])) if cvss else None,
        scanner_severity=severity,
        epss_score=epss.score if epss else None,
        epss_percentile=epss.percentile if epss else None,
        epss_date=epss.date if epss else None,
        kev=bool(kev_dates),
        kev_date_added=kev_dates[0] if kev_dates else None,
        asset_criticality=asset.criticality,
        exposure=asset.exposure,
        data_sensitivity=asset.data_sensitivity,
        dependency_scope=scope,
        install_state=install,
    )


def package_context(session: Session, finding: Finding) -> tuple[DependencyScope, InstallState]:
    """SBOM evidence per location of the finding (ADR-004).

    A location with no SBOM component counts as unknown, and unknown never lowers the
    score. So dev-only or declared-not-installed applies only when every location says
    so. That is also why a runtime copy merged into a dev-only finding raises its score.
    """
    keys = set(
        session.scalars(
            select(FindingLocation.location_key).where(FindingLocation.finding_id == finding.id)
        )
    )
    by_key: dict[str, set[tuple[DependencyScope, InstallState]]] = {k: set() for k in keys}
    for key, dep, inst in session.execute(
        select(Component.location_key, Component.dependency_scope, Component.install_state).where(
            Component.asset_id == finding.asset_id,
            Component.purl_identity == finding.purl_identity,
            Component.location_key.in_(keys),
        )
    ):
        by_key[key].add((dep, inst))
    if not by_key or any(not v for v in by_key.values()):
        return DependencyScope.unknown, InstallState.unknown
    deps = {d for v in by_key.values() for d, _ in v}
    insts = {i for v in by_key.values() for _, i in v}
    scope = (
        DependencyScope.runtime
        if DependencyScope.runtime in deps
        else DependencyScope.dev_only
        if deps == {DependencyScope.dev_only}
        else DependencyScope.unknown
    )
    install = (
        InstallState.installed
        if InstallState.installed in insts
        else InstallState.declared_not_installed
        if insts == {InstallState.declared_not_installed}
        else InstallState.unknown
    )
    return scope, install


def rescore(session: Session, finding: Finding, *, merged: bool = False) -> bool:
    """Write a history row only when (score_version, inputs_hash) changed. Caller holds the lock."""
    p = prioritizer()
    ensure_score_version(session, p)
    inputs = build_inputs(session, finding)
    b = p.score(inputs)
    latest = session.scalars(
        select(ScoreHistory)
        .where(ScoreHistory.finding_id == finding.id)
        .order_by(ScoreHistory.id.desc())
        .limit(1)
    ).one_or_none()
    if latest and (latest.score_version, latest.inputs_hash) == (b.score_version, b.inputs_hash):
        return False
    snapshot = canonical(inputs)
    if latest is None:
        reason, changed = ScoreReason.initial, None
    elif merged:
        reason, changed = (
            ScoreReason.merge,
            sorted(k for k in snapshot if latest.inputs.get(k) != snapshot[k]),
        )
    elif latest.score_version != b.score_version:
        reason, changed = ScoreReason.formula_change, None
    else:
        reason, changed = (
            ScoreReason.input_change,
            sorted(k for k in snapshot if latest.inputs.get(k) != snapshot[k]),
        )
    session.add(
        ScoreHistory(
            finding_id=finding.id,
            score_version=b.score_version,
            inputs=snapshot,
            inputs_hash=b.inputs_hash,
            contributions={
                "multiplier": str(b.multiplier),
                "parts": [
                    {
                        "component": c.component,
                        "raw": c.raw,
                        "normalized": str(c.normalized),
                        "weight": str(c.weight),
                        "points": str(c.points),
                        "missing": c.missing,
                    }
                    for c in b.contributions
                ],
            },
            score_bp=int(b.score * 100),
            reason=reason,
            changed_fields=changed,
        )
    )
    finding.score_bp = int(b.score * 100)
    finding.score_version = b.score_version
    return True


def latest_scores(session: Session, finding_id: uuid.UUID) -> list[ScoreHistory]:
    return list(
        session.scalars(
            select(ScoreHistory)
            .where(ScoreHistory.finding_id == finding_id)
            .order_by(ScoreHistory.id)
        )
    )
