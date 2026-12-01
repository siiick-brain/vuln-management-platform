"""Database contract. Table shapes follow ADR-001 through ADR-007.

Scores are stored as integer basis points (0 to 10000). Numeric round-trips
exactly on PostgreSQL but not on SQLite, and the portable tests must agree.
"""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    Enum,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base, BigIntPK, JSONType, utcnow
from app.enums import (
    CompletionStatus,
    CoverageMode,
    Criticality,
    DataSensitivity,
    DependencyScope,
    EventKind,
    Exposure,
    ImpactStatus,
    IngestStatus,
    InstallState,
    JobKind,
    JobStatus,
    Role,
    ScoreReason,
    SupersededReason,
    Validity,
    VerificationType,
)
from app.lifecycle.states import OPEN_STATES, FindingState


def _enum(cls: type[StrEnum]) -> Enum:
    # VARCHAR plus CHECK behaves the same on both databases, and adding a value
    # later needs no PostgreSQL ALTER TYPE.
    return Enum(
        cls,
        native_enum=False,
        create_constraint=True,
        length=32,
        name=None,
        values_callable=lambda e: [m.value for m in e],
    )


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(primary_key=True, default=uuid.uuid4)


def _created() -> Mapped[datetime]:
    return mapped_column(default=utcnow)


OPEN_STATES_SQL = "status IN ({})".format(", ".join(f"'{s.value}'" for s in sorted(OPEN_STATES)))


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(String(128), unique=True)
    role: Mapped[Role] = mapped_column(_enum(Role))
    created_at: Mapped[datetime] = _created()


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    # The prefix is a public lookup handle; only the keyed hash of the secret is stored.
    prefix: Mapped[str] = mapped_column(String(16), unique=True)
    key_hash: Mapped[str] = mapped_column(String(64))
    role: Mapped[Role] = mapped_column(_enum(Role))
    created_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    last_used_at: Mapped[datetime | None]
    rotated_from_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("api_keys.id"))


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(String(200), unique=True)
    criticality: Mapped[Criticality] = mapped_column(_enum(Criticality))
    exposure: Mapped[Exposure] = mapped_column(_enum(Exposure))
    data_sensitivity: Mapped[DataSensitivity] = mapped_column(_enum(DataSensitivity))
    created_at: Mapped[datetime] = _created()


class Release(Base):
    __tablename__ = "releases"
    __table_args__ = (
        UniqueConstraint("asset_id", "name"),
        UniqueConstraint("asset_id", "sequence"),
    )
    id: Mapped[uuid.UUID] = _uuid_pk()
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id"))
    name: Mapped[str] = mapped_column(String(200))
    sequence: Mapped[int]
    # One digest per release in v1 (ADR-006). Null until registration or first scan sets it.
    artifact_digest: Mapped[str | None] = mapped_column(String(80))
    created_at: Mapped[datetime] = _created()


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        UniqueConstraint(
            "asset_id",
            "release_id",
            "artifact_digest",
            "scanner_name",
            "scope_hash",
            "content_hash",
            name="uq_scans_identity",
        ),
    )
    id: Mapped[uuid.UUID] = _uuid_pk()
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id"))
    release_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("releases.id"))
    artifact_digest: Mapped[str] = mapped_column(String(80))
    scanner_name: Mapped[str] = mapped_column(String(64))
    scanner_version: Mapped[str] = mapped_column(String(64))
    coverage_mode: Mapped[CoverageMode] = mapped_column(_enum(CoverageMode))
    # {"ecosystems": [...] | null, "layers": [...], "path_prefixes": [...]}; null ecosystems
    # means unknown coverage, which never counts as absence evidence.
    scope: Mapped[dict[str, Any]] = mapped_column(JSONType)
    scope_hash: Mapped[str] = mapped_column(String(64))
    content_hash: Mapped[str] = mapped_column(String(64))
    completion_status: Mapped[CompletionStatus] = mapped_column(_enum(CompletionStatus))
    ingest_status: Mapped[IngestStatus] = mapped_column(_enum(IngestStatus))
    apply_cursor: Mapped[uuid.UUID | None]
    record_count: Mapped[int] = mapped_column(default=0)
    started_at: Mapped[datetime | None]
    completed_at: Mapped[datetime | None]
    applied_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = _created()


class RawReport(Base):
    __tablename__ = "raw_reports"
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"), primary_key=True)
    media_type: Mapped[str] = mapped_column(String(64))
    content: Mapped[bytes | None]
    size_bytes: Mapped[int]
    received_at: Mapped[datetime] = _created()
    purged_at: Mapped[datetime | None]


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint("score_bp BETWEEN 0 AND 10000", name="ck_findings_score_range"),
    )
    id: Mapped[uuid.UUID] = _uuid_pk()
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id"))
    purl_identity: Mapped[str] = mapped_column(String(512))
    ecosystem: Mapped[str] = mapped_column(String(32))
    status: Mapped[FindingState] = mapped_column(_enum(FindingState))
    verification_pending: Mapped[bool] = mapped_column(default=False)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    fix_release_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("releases.id"))
    fixed_in_version: Mapped[str | None] = mapped_column(String(128))
    risk_accepted_until: Mapped[datetime | None]
    merged_into_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("findings.id"))
    score_bp: Mapped[int] = mapped_column(default=0)
    score_version: Mapped[str | None] = mapped_column(String(32))
    impact_status: Mapped[ImpactStatus] = mapped_column(
        _enum(ImpactStatus), default=ImpactStatus.under_investigation
    )
    impact_justification: Mapped[str | None] = mapped_column(String(64))
    sla_due_at: Mapped[datetime | None]
    first_seen_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


# Q1 and Q2 from ADR-005. The partial predicate must track OPEN_STATES; a test checks it.
Index("ix_findings_score_id", Finding.score_bp.desc(), Finding.id)
Index(
    "ix_findings_open_asset_score",
    Finding.asset_id,
    Finding.score_bp.desc(),
    Finding.id,
    postgresql_where=text(OPEN_STATES_SQL),
    sqlite_where=text(OPEN_STATES_SQL),
)


class FindingAlias(Base):
    __tablename__ = "finding_aliases"
    # Alias leads the key because ingest matching looks findings up by alias.
    __table_args__ = (UniqueConstraint("alias", "finding_id"),)
    id: Mapped[uuid.UUID] = _uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"))
    alias: Mapped[str] = mapped_column(String(128))
    source: Mapped[str] = mapped_column(String(64))
    first_seen_at: Mapped[datetime] = _created()


class AliasLink(Base):
    __tablename__ = "alias_links"
    __table_args__ = (
        UniqueConstraint("alias_a", "alias_b"),
        CheckConstraint("alias_a < alias_b", name="ck_alias_links_order"),
    )
    id: Mapped[uuid.UUID] = _uuid_pk()
    alias_a: Mapped[str] = mapped_column(String(128))
    alias_b: Mapped[str] = mapped_column(String(128))
    source: Mapped[str] = mapped_column(String(64))
    first_seen_at: Mapped[datetime] = _created()


class FindingLocation(Base):
    __tablename__ = "finding_locations"
    __table_args__ = (UniqueConstraint("finding_id", "location_key"),)
    id: Mapped[uuid.UUID] = _uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"))
    # Canonical "path=<p>|layer=<l>"; empty string when the scanner gave neither.
    location_key: Mapped[str] = mapped_column(String(1024))
    path: Mapped[str | None] = mapped_column(String(1024))
    layer: Mapped[str | None] = mapped_column(String(80))
    first_seen_release_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("releases.id"))
    last_seen_release_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("releases.id"))
    created_at: Mapped[datetime] = _created()


class LocationPresence(Base):
    __tablename__ = "location_presence"
    __table_args__ = (UniqueConstraint("location_id", "scan_id"),)
    id: Mapped[uuid.UUID] = _uuid_pk()
    location_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding_locations.id"))
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"))
    release_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("releases.id"))
    artifact_digest: Mapped[str] = mapped_column(String(80))
    present: Mapped[bool]
    recorded_at: Mapped[datetime] = _created()


class Observation(Base):
    __tablename__ = "observations"
    # Unique per raw entry so a resumed apply cannot store the same entry twice.
    __table_args__ = (UniqueConstraint("finding_id", "scan_id", "raw_pointer"),)
    id: Mapped[uuid.UUID] = _uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"))
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"))
    location_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("finding_locations.id"))
    scanner_name: Mapped[str] = mapped_column(String(64))
    scanner_version: Mapped[str] = mapped_column(String(64))
    vuln_id: Mapped[str] = mapped_column(String(128))
    package_name: Mapped[str] = mapped_column(String(512))
    package_version: Mapped[str] = mapped_column(String(256))
    purl: Mapped[str | None] = mapped_column(String(1024))
    normalized_version: Mapped[str | None] = mapped_column(String(256))
    severity: Mapped[str | None] = mapped_column(String(16))
    cvss: Mapped[dict[str, Any] | None] = mapped_column(JSONType)
    raw_pointer: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[datetime] = _created()


class Component(Base):
    """SBOM inventory entry. Linked to findings by purl identity, not by foreign key."""

    __tablename__ = "components"
    __table_args__ = (UniqueConstraint("scan_id", "purl", "location_key"),)
    id: Mapped[uuid.UUID] = _uuid_pk()
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id"))
    release_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("releases.id"))
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"))
    purl: Mapped[str] = mapped_column(String(1024))
    purl_identity: Mapped[str] = mapped_column(String(512))
    ecosystem: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(512))
    version: Mapped[str | None] = mapped_column(String(256))
    location_key: Mapped[str] = mapped_column(String(1024), default="")
    dependency_scope: Mapped[DependencyScope] = mapped_column(_enum(DependencyScope))
    install_state: Mapped[InstallState] = mapped_column(_enum(InstallState))


class EvidenceMark(Base):
    __tablename__ = "evidence_marks"
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"), primary_key=True)
    release_sequence: Mapped[int]
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"))
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


class VerificationRecord(Base):
    __tablename__ = "verification_records"
    __table_args__ = (
        CheckConstraint(
            "verification_type <> 'admin_override' OR justification IS NOT NULL",
            name="ck_verification_override_justified",
        ),
        CheckConstraint(
            "(validity = 'valid') = (superseded_reason IS NULL)",
            name="ck_verification_superseded_reason",
        ),
    )
    id: Mapped[uuid.UUID] = _uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"))
    release_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("releases.id"))
    artifact_digest: Mapped[str] = mapped_column(String(80))
    verifier_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    verification_type: Mapped[VerificationType] = mapped_column(_enum(VerificationType))
    validity: Mapped[Validity] = mapped_column(_enum(Validity), default=Validity.valid)
    superseded_reason: Mapped[SupersededReason | None] = mapped_column(_enum(SupersededReason))
    justification: Mapped[str | None] = mapped_column(Text)
    decided_at: Mapped[datetime] = _created()
    superseded_at: Mapped[datetime | None]


class VerificationScan(Base):
    __tablename__ = "verification_scans"
    verification_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("verification_records.id"), primary_key=True
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"), primary_key=True)


class ScoreVersion(Base):
    __tablename__ = "score_versions"
    version: Mapped[str] = mapped_column(String(32), primary_key=True)
    weights: Mapped[dict[str, Any]] = mapped_column(JSONType)
    created_at: Mapped[datetime] = _created()


class ScoreHistory(Base):
    __tablename__ = "score_history"
    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"))
    effective_at: Mapped[datetime] = _created()
    score_version: Mapped[str] = mapped_column(ForeignKey("score_versions.version"))
    inputs: Mapped[dict[str, Any]] = mapped_column(JSONType)
    inputs_hash: Mapped[str] = mapped_column(String(64))
    contributions: Mapped[dict[str, Any]] = mapped_column(JSONType)
    score_bp: Mapped[int]
    reason: Mapped[ScoreReason] = mapped_column(_enum(ScoreReason))
    changed_fields: Mapped[list[str] | None] = mapped_column(JSONType)


class Job(Base):
    __tablename__ = "jobs"
    id: Mapped[uuid.UUID] = _uuid_pk()
    kind: Mapped[JobKind] = mapped_column(_enum(JobKind))
    status: Mapped[JobStatus] = mapped_column(_enum(JobStatus), default=JobStatus.pending)
    params: Mapped[dict[str, Any]] = mapped_column(JSONType)
    batches_total: Mapped[int] = mapped_column(default=0)
    batches_done: Mapped[int] = mapped_column(default=0)
    items_done: Mapped[int] = mapped_column(default=0)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = _created()
    finished_at: Mapped[datetime | None]


class JobBatch(Base):
    __tablename__ = "job_batches"
    __table_args__ = (UniqueConstraint("job_id", "batch_no"),)
    id: Mapped[uuid.UUID] = _uuid_pk()
    job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("jobs.id"))
    batch_no: Mapped[int]
    first_item_id: Mapped[uuid.UUID]
    last_item_id: Mapped[uuid.UUID]
    status: Mapped[JobStatus] = mapped_column(_enum(JobStatus), default=JobStatus.pending)
    claimed_by: Mapped[str | None] = mapped_column(String(128))
    claim_expires_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]


class JobProgress(Base):
    """(job_id, item_id) per finished item, so a retried job skips finished work."""

    __tablename__ = "job_progress"
    job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("jobs.id"), primary_key=True)
    item_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)


class MergeRecord(Base):
    __tablename__ = "merge_records"
    id: Mapped[uuid.UUID] = _uuid_pk()
    survivor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"))
    merged_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"), unique=True)
    rule_applied: Mapped[str] = mapped_column(String(64))
    detail: Mapped[dict[str, Any]] = mapped_column(JSONType)
    decided_at: Mapped[datetime] = _created()


class LifecycleEvent(Base):
    __tablename__ = "lifecycle_events"
    # Finalize idempotency key (ADR-007). NULL scan_id rows never collide, on either database.
    __table_args__ = (
        UniqueConstraint("scan_id", "finding_id", "kind", name="uq_lifecycle_finalize"),
    )
    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"))
    kind: Mapped[EventKind] = mapped_column(_enum(EventKind))
    from_state: Mapped[FindingState | None] = mapped_column(_enum(FindingState))
    to_state: Mapped[FindingState | None] = mapped_column(_enum(FindingState))
    scan_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scans.id"))
    merge_record_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("merge_records.id"))
    verification_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("verification_records.id"))
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    detail: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    at: Mapped[datetime] = _created()


class TriageNote(Base):
    __tablename__ = "triage_notes"
    id: Mapped[uuid.UUID] = _uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"))
    author_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = _created()


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = _created()
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    actor_key_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("api_keys.id"))
    action: Mapped[str] = mapped_column(String(64))
    target_type: Mapped[str] = mapped_column(String(32))
    target_id: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(16))
    detail: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    request_id: Mapped[str | None] = mapped_column(String(64))
