"""ADR-006 evidence rules. Only applied scans count, except presence-driven reopen."""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import CompletionStatus, CoverageMode, IngestStatus
from app.models import Finding, FindingLocation, LocationPresence, Release, Scan


def in_scope(scan: Scan, ecosystem: str) -> bool:
    """Complete and explicitly covering the ecosystem. Unknown coverage never qualifies."""
    ecosystems: list[str] = scan.scope.get("ecosystems") or []
    return (
        scan.completion_status == CompletionStatus.complete
        and bool(ecosystems)
        and ecosystem in ecosystems
    )


def covers_location(scan: Scan, loc: FindingLocation) -> bool:
    if scan.coverage_mode == CoverageMode.whole_artifact:
        return True
    if loc.path:
        for prefix in scan.scope.get("path_prefixes") or []:
            p = prefix.rstrip("/")
            if loc.path == p or loc.path.startswith(p + "/"):
                return True
    return bool(loc.layer) and loc.layer in (scan.scope.get("layers") or [])


@dataclass(frozen=True)
class DigestEvidence:
    covered: bool
    presence: bool
    scan_ids: list[uuid.UUID]


def digest_evidence(
    session: Session, finding: Finding, locations: Sequence[FindingLocation], digest: str
) -> DigestEvidence:
    scans = list(
        session.scalars(
            select(Scan)
            .where(Scan.asset_id == finding.asset_id, Scan.artifact_digest == digest)
            .order_by(Scan.id)
        )
    )
    loc_ids = [loc.id for loc in locations]
    presence = bool(
        loc_ids
        and session.scalars(
            select(LocationPresence.id)
            .where(
                LocationPresence.location_id.in_(loc_ids),
                LocationPresence.artifact_digest == digest,
                LocationPresence.present.is_(True),
            )
            .limit(1)
        ).first()
    )
    qualifying = [
        s
        for s in scans
        if s.ingest_status == IngestStatus.applied and in_scope(s, finding.ecosystem)
    ]
    used: set[uuid.UUID] = set()
    covered = bool(locations)
    for loc in locations:
        hits = [s.id for s in qualifying if covers_location(s, loc)]
        covered = covered and bool(hits)
        used.update(hits)
    return DigestEvidence(covered=covered, presence=presence, scan_ids=sorted(used))


def presence_after(
    session: Session, finding: Finding, loc_ids: Sequence[uuid.UUID], sequence: int
) -> bool:
    """Qualifying presence in a release with a sequence above the given one."""
    rows = session.execute(
        select(Scan)
        .join(LocationPresence, LocationPresence.scan_id == Scan.id)
        .join(Release, Release.id == LocationPresence.release_id)
        .where(
            LocationPresence.location_id.in_(loc_ids),
            LocationPresence.present.is_(True),
            Release.sequence > sequence,
            Scan.ingest_status == IngestStatus.applied,
        )
    ).scalars()
    return any(in_scope(s, finding.ecosystem) for s in rows)


def verification_pending(session: Session, finding: Finding) -> bool:
    """True while no digest at or after the fix release has full absence evidence."""
    if finding.fix_release_id is None:
        return False
    fix = session.get_one(Release, finding.fix_release_id)
    locations = list(
        session.scalars(select(FindingLocation).where(FindingLocation.finding_id == finding.id))
    )
    releases = session.scalars(
        select(Release).where(
            Release.asset_id == finding.asset_id,
            Release.sequence >= fix.sequence,
            Release.artifact_digest.is_not(None),
        )
    )
    for r in releases:
        assert r.artifact_digest is not None
        ev = digest_evidence(session, finding, locations, r.artifact_digest)
        if ev.covered and not ev.presence:
            return False
    return True
