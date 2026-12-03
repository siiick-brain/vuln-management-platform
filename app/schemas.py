"""API contract. Request models forbid unknown fields so typos fail loudly."""

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

from app.enums import (
    CompletionStatus,
    CoverageMode,
    Criticality,
    DataSensitivity,
    DependencyScope,
    Exposure,
    ImpactStatus,
    IngestStatus,
    InstallState,
    Role,
    ScoreReason,
    SupersededReason,
    Validity,
    VerificationType,
)
from app.lifecycle.states import FindingState

Name = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=r"^[\w.\-/:@ ]+$")]
Digest = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]


class In(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ErrorOut(BaseModel):
    error: str
    message: str
    retryable: bool = False
    survivor_id: uuid.UUID | None = None
    scan_ids: list[uuid.UUID] = []


class Page[T](BaseModel):
    items: list[T]
    next_cursor: str | None


class AssetIn(In):
    name: Name
    criticality: Criticality
    exposure: Exposure
    data_sensitivity: DataSensitivity


class AssetOut(AssetIn):
    id: uuid.UUID
    created_at: datetime


class ReleaseIn(In):
    name: Name
    artifact_digest: Digest | None = None
    sequence: int | None = Field(default=None, ge=0, le=2_147_483_647)


class ReleaseOut(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    name: str
    sequence: int
    artifact_digest: str | None


class ComponentOut(BaseModel):
    purl: str
    ecosystem: str
    name: str
    version: str | None
    location_key: str
    dependency_scope: DependencyScope
    install_state: InstallState
    release_id: uuid.UUID


class ScanScopeOut(BaseModel):
    coverage_mode: CoverageMode
    ecosystems: list[str] | None
    layers: list[str]
    path_prefixes: list[str]


class ScanOut(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    release_id: uuid.UUID
    artifact_digest: str
    scanner_name: str
    scanner_version: str
    scope: ScanScopeOut
    completion_status: CompletionStatus
    ingest_status: IngestStatus
    content_hash: str
    record_count: int
    replay: bool = False


class AbandonIn(In):
    reason: Annotated[str, StringConstraints(min_length=10, max_length=2000)]


class ObservationOut(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    scanner_name: str
    scanner_version: str
    vuln_id: str
    package_name: str
    package_version: str
    purl: str | None
    location_key: str | None
    raw_pointer: str


class PresenceOut(BaseModel):
    release_id: uuid.UUID
    artifact_digest: str
    scan_id: uuid.UUID
    present: bool


class LocationOut(BaseModel):
    id: uuid.UUID
    path: str | None
    layer: str | None
    first_seen_release_id: uuid.UUID
    last_seen_release_id: uuid.UUID
    presence: list[PresenceOut]


class FindingOut(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    purl_identity: str
    aliases: list[str]
    status: FindingState
    verification_pending: bool
    assignee_id: uuid.UUID | None
    fix_release_id: uuid.UUID | None
    fixed_in_version: str | None
    risk_accepted_until: datetime | None
    score: Decimal
    score_version: str | None
    impact_status: ImpactStatus
    sla_due_at: datetime | None
    first_seen_at: datetime
    # Scans applying on this finding's asset (ADR-007); empty when none.
    applying_scans: list[uuid.UUID]


class ContributionOut(BaseModel):
    component: str
    raw: str | None
    normalized: Decimal
    weight: Decimal
    points: Decimal
    missing: bool


class ScoreEntryOut(BaseModel):
    effective_at: datetime
    score_version: str
    score: Decimal
    inputs: dict[str, object]
    inputs_hash: str
    contributions: list[ContributionOut]
    reason: ScoreReason
    changed_fields: list[str] | None


class ScoreOut(BaseModel):
    current: ScoreEntryOut
    history: list[ScoreEntryOut] | None = None


class LifecycleEventOut(BaseModel):
    kind: str
    from_state: FindingState | None
    to_state: FindingState | None
    scan_id: uuid.UUID | None
    actor_user_id: uuid.UUID | None
    detail: dict[str, object]
    at: datetime


class AssignIn(In):
    assignee_id: uuid.UUID


class FixIn(In):
    release_id: uuid.UUID
    fixed_in_version: Annotated[str, StringConstraints(max_length=128)] | None = None


class DismissIn(In):
    state: Literal["wont_fix", "false_positive"]
    reason: Annotated[str, StringConstraints(min_length=10, max_length=2000)]


class AcceptRiskIn(In):
    until: AwareDatetime
    reason: Annotated[str, StringConstraints(min_length=10, max_length=2000)]


class ImpactIn(In):
    status: ImpactStatus
    justification: (
        Literal[
            "component_not_present",
            "vulnerable_code_not_present",
            "vulnerable_code_not_in_execute_path",
            "vulnerable_code_cannot_be_controlled_by_adversary",
            "inline_mitigations_already_exist",
        ]
        | None
    ) = None


class NoteIn(In):
    body: Annotated[str, StringConstraints(min_length=1, max_length=10000)]


class VerifyIn(In):
    release_id: uuid.UUID
    artifact_digest: Digest
    verification_type: VerificationType = VerificationType.independent
    justification: Annotated[str, StringConstraints(min_length=20, max_length=2000)] | None = None


class VerificationOut(BaseModel):
    id: uuid.UUID
    finding_id: uuid.UUID
    release_id: uuid.UUID
    artifact_digest: str
    scan_ids: list[uuid.UUID]
    verifier_id: uuid.UUID
    verification_type: VerificationType
    validity: Validity
    superseded_reason: SupersededReason | None
    decided_at: datetime


class ScoreJobOut(BaseModel):
    id: uuid.UUID
    score_version: str
    status: str
    batches_total: int
    batches_done: int
    items_done: int


class ApiKeyIn(In):
    role: Role
    expires_at: AwareDatetime | None = None


class ApiKeyOut(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    prefix: str
    role: Role
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    rotated_from_id: uuid.UUID | None


class ApiKeyCreatedOut(ApiKeyOut):
    # Returned once at creation or rotation. Only a keyed hash is stored.
    key: str


class ReleaseReportRow(BaseModel):
    asset_id: uuid.UUID
    release_id: uuid.UUID
    release_name: str
    new: int
    fixed: int
    open: int
    accepted: int
    verification_pending: int
    verified_independent: int
    verified_admin_override: int
    provisional: bool
    applying_scans: list[uuid.UUID]
