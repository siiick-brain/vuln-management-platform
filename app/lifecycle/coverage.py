"""ADR-006 evidence rules. Only applied scans count, except presence-driven reopen."""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import CompletionStatus, CoverageMode, IngestStatus
from app.models import (
    EvidenceMark,
    Finding,
    FindingLocation,
    LocationPresence,
    Release,
    Scan,
    VerificationScan,
)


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
    covered, used = _coverage(scans, finding, locations)
    return DigestEvidence(covered=covered, presence=presence, scan_ids=used)


def _coverage(
    scans: Sequence[Scan], finding: Finding, locations: Sequence[FindingLocation]
) -> tuple[bool, list[uuid.UUID]]:
    """Every location needs one applied, complete, in-scope scan that covers it."""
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
    return covered, sorted(used)


def cited_scans_cover(
    session: Session,
    finding: Finding,
    locations: Sequence[FindingLocation],
    verification_id: uuid.UUID,
) -> bool:
    """ADR-001 rule 3: only the scans a verification cites may vouch for it after a merge."""
    scans = list(
        session.scalars(
            select(Scan)
            .join(VerificationScan, VerificationScan.scan_id == Scan.id)
            .where(VerificationScan.verification_id == verification_id)
        )
    )
    return _coverage(scans, finding, locations)[0]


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


def refresh_mark(session: Session, finding: Finding) -> EvidenceMark | None:
    """Bring the evidence high-water mark up to date. Caller holds the finding lock.

    Reading the mark recomputes it from applied qualifying scans, so a scan that
    became applied after its last batch was finalized is never missed.
    """
    rows = session.execute(
        select(Scan, Release.sequence)
        .join(Release, Release.id == Scan.release_id)
        .where(
            Scan.ingest_status == IngestStatus.applied,
            Scan.id.in_(
                select(LocationPresence.scan_id)
                .join(FindingLocation, FindingLocation.id == LocationPresence.location_id)
                .where(FindingLocation.finding_id == finding.id)
            ),
        )
    ).all()
    best = max(
        (
            (seq, s.applied_at or s.created_at, s.id)
            for s, seq in rows
            if in_scope(s, finding.ecosystem)
        ),
        default=None,
    )
    mark = session.get(EvidenceMark, finding.id)
    if best is None:
        return mark
    if mark is None:
        mark = EvidenceMark(finding_id=finding.id, release_sequence=best[0], scan_id=best[2])
        session.add(mark)
    elif (mark.release_sequence, mark.scan_id) != (best[0], best[2]):
        mark.release_sequence, mark.scan_id = best[0], best[2]
    return mark


@dataclass(frozen=True)
class PatchStatus:
    fix_release_id: uuid.UUID
    fixed_in_version: str | None
    shipped: bool
    shipped_release_id: uuid.UUID | None


def patch_status(session: Session, finding: Finding) -> PatchStatus | None:
    """Shipped once a built release (one with a digest) exists at or after the fix release.

    A release registered ahead of time has no digest yet, so linking a fix to a
    planned release reads as not shipped until that build exists.
    """
    if finding.fix_release_id is None:
        return None
    fix = session.get_one(Release, finding.fix_release_id)
    shipped = session.scalars(
        select(Release.id)
        .where(
            Release.asset_id == finding.asset_id,
            Release.sequence >= fix.sequence,
            Release.artifact_digest.is_not(None),
        )
        .order_by(Release.sequence)
        .limit(1)
    ).first()
    return PatchStatus(fix.id, finding.fixed_in_version, shipped is not None, shipped)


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
