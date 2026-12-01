from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from typing import Protocol

from app.enums import Criticality, DataSensitivity, DependencyScope, Exposure, InstallState


@dataclass(frozen=True)
class ScoreInputs:
    """The snapshot hashed into inputs_hash (ADR-002). Every field is dated or static."""

    cvss_vector: str | None
    cvss_version: str | None
    cvss_base: Decimal | None
    scanner_severity: str | None
    epss_score: Decimal | None
    epss_percentile: Decimal | None
    epss_date: date | None
    kev: bool
    kev_date_added: date | None
    asset_criticality: Criticality
    exposure: Exposure
    data_sensitivity: DataSensitivity
    dependency_scope: DependencyScope
    install_state: InstallState


@dataclass(frozen=True)
class Contribution:
    component: str
    raw: str | None
    normalized: Decimal
    weight: Decimal
    points: Decimal
    missing: bool = False


@dataclass(frozen=True)
class ScoreBreakdown:
    score_version: str
    inputs_hash: str
    multiplier: Decimal
    contributions: tuple[Contribution, ...]
    score: Decimal  # always equal to the sum of contribution points


class Prioritizer(Protocol):
    score_version: str

    def score(self, inputs: ScoreInputs) -> ScoreBreakdown: ...
