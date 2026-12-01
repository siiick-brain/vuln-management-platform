from enum import StrEnum


class Role(StrEnum):
    viewer = "viewer"
    analyst = "analyst"
    admin = "admin"


class Criticality(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Exposure(StrEnum):
    public = "public"
    public_authenticated = "public_authenticated"
    internal = "internal"


class DataSensitivity(StrEnum):
    public = "public"
    internal = "internal"
    confidential = "confidential"
    restricted = "restricted"


class CompletionStatus(StrEnum):
    complete = "complete"
    partial = "partial"
    failed = "failed"


class IngestStatus(StrEnum):
    pending = "pending"
    applying = "applying"
    applied = "applied"
    failed = "failed"


class CoverageMode(StrEnum):
    whole_artifact = "whole_artifact"
    partial = "partial"


class ImpactStatus(StrEnum):
    affected = "affected"
    not_affected = "not_affected"
    fixed = "fixed"
    under_investigation = "under_investigation"


class DependencyScope(StrEnum):
    runtime = "runtime"
    dev_only = "dev_only"
    unknown = "unknown"


class InstallState(StrEnum):
    installed = "installed"
    declared_not_installed = "declared_not_installed"
    unknown = "unknown"


class VerificationType(StrEnum):
    independent = "independent"
    admin_override = "admin_override"


class Validity(StrEnum):
    valid = "valid"
    superseded_by_merge = "superseded_by_merge"


class SupersededReason(StrEnum):
    fix_release = "fix_release"
    coverage = "coverage"


class ScoreReason(StrEnum):
    initial = "initial"
    formula_change = "formula_change"
    input_change = "input_change"
    merge = "merge"


class EventKind(StrEnum):
    created = "created"
    assigned = "assigned"
    fix_linked = "fix_linked"
    fix_withdrawn = "fix_withdrawn"
    verified = "verified"
    reopened = "reopened"
    dismissed = "dismissed"
    dismissal_revoked = "dismissal_revoked"
    risk_accepted = "risk_accepted"
    risk_expired = "risk_expired"
    merge = "merge"
    verification_superseded = "verification_superseded"
    location_added = "location_added"
    evidence_conflict = "evidence_conflict"


class JobKind(StrEnum):
    score_recompute = "score_recompute"
    retention = "retention"


class JobStatus(StrEnum):
    pending = "pending"
    running = "running"
    done = "done"
    failed = "failed"
