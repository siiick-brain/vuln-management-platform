"""Scan ingestion: validate everything first, then apply in per-batch transactions (ADR-007)."""

import hashlib
import io
import itertools
import json
import os
import uuid
from collections import defaultdict
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import asdict
from typing import BinaryIO, Literal

from sqlalchemy import func, select
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit import audit
from app.auth import Principal
from app.config import get_settings
from app.db import utcnow
from app.enums import CoverageMode, EventKind, IngestStatus, Role
from app.errors import AppError
from app.ingest.cyclonedx import CycloneDxParser, SbomComponent
from app.ingest.osv import OsvParser
from app.ingest.protocol import NormalizedRecord, ReportMeta
from app.ingest.trivy import TrivyParser
from app.lifecycle.service import finalize_findings, lock_findings, mark_scan_applied
from app.lifecycle.states import FindingState
from app.models import (
    Asset,
    Component,
    Finding,
    FindingLocation,
    LifecycleEvent,
    LocationPresence,
    Observation,
    RawReport,
    Release,
    Scan,
)
from app.triage import purl as purls
from app.triage.matching import lock_identities, match_record, record_identity
from app.triage.scoring import rescore

Format = Literal["trivy", "osv", "cyclonedx"]
Parser = TrivyParser | OsvParser | CycloneDxParser
_MEDIA_TYPES: dict[str, Format] = {
    "application/vnd.trivy+json": "trivy",
    "application/vnd.osv+json": "osv",
    "application/vnd.cyclonedx+json": "cyclonedx",
}
_UNFINISHED = (IngestStatus.pending, IngestStatus.applying)
# Exit status of an apply worker stopped by FAULT_CRASH_AFTER_REOPEN_BATCH (EX_SOFTWARE).
FAULT_EXIT_CODE = 70


def _parser(fmt: Format) -> Parser:
    s = get_settings()
    if fmt == "trivy":
        return TrivyParser(s.upload_max_records, s.upload_max_depth)
    if fmt == "osv":
        return OsvParser(s.upload_max_records, s.upload_max_depth)
    return CycloneDxParser(s.upload_max_records, s.upload_max_depth)


def location_key(path: str | None, layer: str | None) -> str:
    # Path wins over layer: layer digests change every release, paths usually do not.
    if path:
        return f"path={path}"
    return f"layer={layer}" if layer else ""


def _audit_now(
    session: Session, action: str, target: object, p: Principal, outcome: str, **detail: object
) -> None:
    """Commit an audit row on its own so it survives the rollback of a rejected upload."""
    session.rollback()
    audit(
        session,
        action,
        "scan",
        target,
        outcome=outcome,
        user_id=p.user_id,
        key_id=p.key_id,
        **detail,
    )
    session.commit()


def _check_record(r: NormalizedRecord) -> None:
    """Reject values the columns cannot hold, so a long field fails validation, not apply."""
    limits = (
        (r.vuln_id, 128),
        (r.package_name, 512),
        (r.package_version, 256),
        (r.purl, 1024),
        (r.path, 1024),
        (r.layer, 80),
        *((a, 128) for a in r.aliases),
    )
    if any(v is not None and len(v) > n for v, n in limits):
        raise ValueError(f"a field of record {r.raw_pointer} is too long")
    if r.purl:
        purls.parse(r.purl)


def _validate(parser: Parser, body: BinaryIO) -> tuple[ReportMeta, int]:
    """Parse the whole report once without keeping it, so nothing is written for a bad one."""
    meta = parser.read_meta(body)
    if len(meta.scanner_name) > 64 or len(meta.scanner_version) > 64:
        raise ValueError("scanner name or version is too long")
    count = 0
    if isinstance(parser, CycloneDxParser):
        for c in parser.iter_components(body):
            count += 1
            if len(c.purl) > 1024 or len(c.name) > 512 or len(c.version or "") > 256:
                raise ValueError("a component field is too long")
    else:
        for r in parser.iter_records(body):
            count += 1
            _check_record(r)
    return meta, count


def _release(
    session: Session, asset_id: uuid.UUID, name: str, digest: str, p: Principal
) -> Release:
    rel = session.scalars(
        select(Release).where(Release.asset_id == asset_id, Release.name == name)
    ).one_or_none()
    if rel is None:
        seq = session.scalar(
            select(func.coalesce(func.max(Release.sequence), -1)).where(
                Release.asset_id == asset_id
            )
        )
        rel = Release(
            asset_id=asset_id,
            name=name,
            sequence=(seq if seq is not None else -1) + 1,
            artifact_digest=digest,
        )
        session.add(rel)
        try:
            session.flush()
        except IntegrityError:
            session.rollback()
            return _release(session, asset_id, name, digest, p)
    elif rel.artifact_digest is None:
        rel.artifact_digest = digest
    elif rel.artifact_digest != digest:
        # A moved tag must not inherit the evidence recorded for the old image.
        _audit_now(
            session,
            "scan.reject",
            None,
            p,
            "rejected",
            reason="digest_mismatch",
            release_id=rel.id,
            expected=rel.artifact_digest,
            got=digest,
        )
        raise AppError(409, "digest_mismatch", "release already has a different artifact digest")
    return rel


def accept(
    session: Session,
    *,
    asset_id: uuid.UUID,
    release_name: str,
    fmt: Format,
    body: BinaryIO,
    size: int,
    content_hash: str,
    digest: str | None,
    p: Principal,
) -> tuple[Scan, bool, Parser]:
    """Validate the report and record the scan as pending with its raw bytes.

    Returns the scan, whether it already existed and the parser that read it.
    """
    if session.get(Asset, asset_id) is None:
        raise AppError(404, "not_found", "asset not found")
    parser = _parser(fmt)
    try:
        meta, count = _validate(parser, body)
    except ValueError as exc:
        _audit_now(session, "scan.reject", None, p, "rejected", reason="invalid_report", format=fmt)
        raise AppError(422, "invalid_report", str(exc)) from exc
    if digest and meta.artifact_digest and digest != meta.artifact_digest:
        _audit_now(session, "scan.reject", None, p, "rejected", reason="digest_conflict")
        raise AppError(
            422, "digest_conflict", "artifact_digest differs from the digest in the report"
        )
    digest = digest or meta.artifact_digest
    if digest is None:
        existing = session.scalars(
            select(Release.artifact_digest).where(
                Release.asset_id == asset_id, Release.name == release_name
            )
        ).one_or_none()
        if not existing:
            _audit_now(session, "scan.reject", None, p, "rejected", reason="digest_required")
            raise AppError(
                422, "digest_required", "report has no artifact digest; pass artifact_digest"
            )
        digest = existing
    release = _release(session, asset_id, release_name, digest, p)
    scan, replay = _create_scan(session, asset_id, release, digest, meta, content_hash, count)
    if replay:
        audit(
            session,
            "scan.replay",
            "scan",
            scan.id,
            user_id=p.user_id,
            key_id=p.key_id,
            ingest_status=scan.ingest_status.value,
        )
        session.commit()
        return scan, True, parser
    body.seek(0)
    session.add(
        RawReport(
            scan_id=scan.id,
            media_type=f"application/vnd.{fmt}+json",
            content=body.read(),
            size_bytes=size,
        )
    )
    audit(
        session,
        "scan.upload",
        "scan",
        scan.id,
        user_id=p.user_id,
        key_id=p.key_id,
        format=fmt,
        release_id=release.id,
        records=count,
        # Misconfigurations stay in the raw report; they are not package findings.
        failed_config_checks=parser.failed_config_checks
        if isinstance(parser, TrivyParser)
        else None,
    )
    session.commit()
    return scan, False, parser


def ingest(
    session: Session,
    *,
    asset_id: uuid.UUID,
    release_name: str,
    fmt: Format,
    body: BinaryIO,
    size: int,
    content_hash: str,
    digest: str | None,
    p: Principal,
) -> tuple[Scan, bool]:
    scan, replay, parser = accept(
        session,
        asset_id=asset_id,
        release_name=release_name,
        fmt=fmt,
        body=body,
        size=size,
        content_hash=content_hash,
        digest=digest,
        p=p,
    )
    if scan.ingest_status in _UNFINISHED:
        # A retry of a scan whose apply died finishes it; the bytes are identical by identity.
        scan = apply_scan(session, scan.id, parser, body, p)
    return scan, replay


def _create_scan(
    session: Session,
    asset_id: uuid.UUID,
    release: Release,
    digest: str,
    meta: ReportMeta,
    content_hash: str,
    count: int,
) -> tuple[Scan, bool]:
    # A report that does not say how much it covered is treated as covering no location.
    mode = meta.scope.coverage_mode or CoverageMode.partial
    scope = asdict(meta.scope)
    scope.pop("coverage_mode")
    scope = {k: list(v) if v is not None else None for k, v in scope.items()}
    scope_hash = hashlib.sha256(
        json.dumps({"mode": mode, **scope}, sort_keys=True).encode()
    ).hexdigest()
    values = dict(
        id=uuid.uuid4(),
        asset_id=asset_id,
        release_id=release.id,
        artifact_digest=digest,
        scanner_name=meta.scanner_name,
        scanner_version=meta.scanner_version,
        coverage_mode=mode,
        scope=scope,
        scope_hash=scope_hash,
        content_hash=content_hash,
        completion_status=meta.completion_status,
        ingest_status=IngestStatus.pending,
        record_count=count,
        created_at=utcnow(),
    )
    dialect = postgresql if session.get_bind().dialect.name == "postgresql" else sqlite
    # The identity constraint makes concurrent duplicate uploads collapse to one row.
    stmt = dialect.insert(Scan).values(**values).on_conflict_do_nothing().returning(Scan.id)
    new_id = session.scalar(stmt)
    session.flush()
    if new_id is not None:
        return session.get_one(Scan, new_id), False
    existing = session.scalars(
        select(Scan)
        .where(
            Scan.asset_id == asset_id,
            Scan.release_id == release.id,
            Scan.artifact_digest == digest,
            Scan.scanner_name == meta.scanner_name,
            Scan.scope_hash == scope_hash,
            Scan.content_hash == content_hash,
        )
        .execution_options(populate_existing=True)
    ).one()
    return existing, True


@contextmanager
def _apply_claim(session: Session, scan_id: uuid.UUID) -> Iterator[bool]:
    """Yield whether this process may apply or abandon the scan.

    A session-level advisory lock on a connection of its own outlives the per-batch
    commits, and PostgreSQL drops it when a crashed worker's connection goes away,
    so a stranded scan is claimable again without a timeout.
    """
    engine = session.get_bind().engine
    if engine.dialect.name != "postgresql":
        # SQLite allows one writer at a time and backs only development and portable tests.
        yield True
        return
    key = int.from_bytes(scan_id.bytes[:8], "big", signed=True)
    with engine.connect() as conn:
        got = bool(conn.scalar(select(func.pg_try_advisory_lock(key))))
        conn.commit()
        try:
            yield got
        finally:
            if got:
                conn.scalar(select(func.pg_advisory_unlock(key)))
                conn.commit()


def apply_scan(
    session: Session, scan_id: uuid.UUID, parser: Parser, body: BinaryIO, p: Principal | None
) -> Scan:
    """Apply a pending scan, or resume one from apply_cursor. A no-op if someone else is."""
    with _apply_claim(session, scan_id) as claimed:
        scan = session.get_one(Scan, scan_id, populate_existing=True)
        if not claimed or scan.ingest_status not in _UNFINISHED:
            return scan
        resumed = scan.ingest_status == IngestStatus.applying
        scan.ingest_status = IngestStatus.applying
        session.commit()
        release = session.get_one(Release, scan.release_id)
        if isinstance(parser, CycloneDxParser):
            _store_components(session, scan, release, parser.iter_components(body))
        else:
            _apply_records(session, scan, release, parser.iter_records(body))
        scan.ingest_status, scan.applied_at = IngestStatus.applied, utcnow()
        audit(
            session,
            "scan.applied",
            "scan",
            scan.id,
            user_id=p.user_id if p else None,
            key_id=p.key_id if p else None,
            resumed=resumed,
        )
        session.commit()
        mark_scan_applied(session, scan.id)
    return scan


def resume(session: Session, scan_id: uuid.UUID) -> Scan:
    """Finish applying a scan from its stored raw report (worker entry point)."""
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise AppError(404, "not_found", "scan not found")
    raw = session.get(RawReport, scan_id)
    if raw is None or raw.content is None or raw.media_type not in _MEDIA_TYPES:
        raise AppError(409, "raw_report_unavailable", "the raw report of this scan is gone")
    parser = _parser(_MEDIA_TYPES[raw.media_type])
    return apply_scan(session, scan_id, parser, io.BytesIO(raw.content), None)


def abandon_apply(session: Session, scan_id: uuid.UUID, reason: str, p: Principal) -> Scan:
    """Give up on an unfinished apply (ADR-007 visibility rule 5).

    Reopens already committed stay with their events because they were true
    presence. Absence rows of the scan stay too but never count, since the scan
    never becomes applied.
    """
    if p.role != Role.admin:
        raise AppError(403, "forbidden", "abandoning an apply needs the admin role")
    with _apply_claim(session, scan_id) as claimed:
        scan = session.get(Scan, scan_id, populate_existing=True)
        if scan is None:
            raise AppError(404, "not_found", "scan not found")
        if not claimed:
            raise AppError(
                409, "scan_in_progress", "a worker is applying this scan", retryable=True
            )
        if scan.ingest_status not in _UNFINISHED:
            raise AppError(409, "invalid_state", f"scan is already {scan.ingest_status.value}")
        before = scan.ingest_status
        scan.ingest_status = IngestStatus.failed
        audit(
            session,
            "scan.abandon",
            "scan",
            scan.id,
            user_id=p.user_id,
            key_id=p.key_id,
            reason=reason,
            ingest_status_before=before.value,
            apply_cursor=scan.apply_cursor,
        )
        session.commit()
    return scan


def _apply_records(
    session: Session, scan: Scan, release: Release, records: Iterable[NormalizedRecord]
) -> None:
    size = get_settings().ingest_batch_size
    # shortcut: matched records wait in memory for their batch, bounded by upload_max_records;
    # stage them in a table before raising that cap far beyond 200k.
    by_finding: dict[uuid.UUID, list[NormalizedRecord]] = defaultdict(list)
    for chunk in itertools.batched(records, size):
        # Take every identity lock of the chunk up front in sorted order. Locking per
        # record in report order lets two concurrent scans wait on each other.
        lock_identities(session, scan.asset_id, (record_identity(r)[0] for r in chunk))
        for r in chunk:
            by_finding[match_record(session, scan.asset_id, r, scan.scanner_name)].append(r)
        session.commit()
    ids = set(by_finding)
    eco_scope = scan.scope.get("ecosystems")
    if eco_scope:
        # Findings the report omits still need finalize: that is where absence is recorded.
        ids |= set(
            session.scalars(
                select(Finding.id).where(
                    Finding.asset_id == scan.asset_id,
                    Finding.status != FindingState.duplicate,
                    Finding.ecosystem.in_(eco_scope),
                )
            )
        )
    ordered = sorted(i for i in ids if scan.apply_cursor is None or i > scan.apply_cursor)
    crash_after_reopen = os.environ.get("FAULT_CRASH_AFTER_REOPEN_BATCH") == "1"
    for start in range(0, len(ordered), size):
        batch = ordered[start : start + size]
        for fid in batch:
            _write_evidence(session, scan, release, fid, by_finding.get(fid, []))
        session.commit()
        finalize_findings(session, scan.id, batch)
        for f in lock_findings(session, batch):
            if f.status != FindingState.duplicate:
                rescore(session, f)
        scan.apply_cursor = batch[-1]
        session.commit()
        if crash_after_reopen and _reopened(session, scan.id, batch):
            # Fault injection for the demo and tests only; startup refuses it elsewhere.
            os._exit(FAULT_EXIT_CODE)


def _reopened(session: Session, scan_id: uuid.UUID, batch: list[uuid.UUID]) -> bool:
    return (
        session.scalars(
            select(LifecycleEvent.id).where(
                LifecycleEvent.scan_id == scan_id,
                LifecycleEvent.kind == EventKind.reopened,
                LifecycleEvent.finding_id.in_(batch),
            )
        ).first()
        is not None
    )


def _write_evidence(
    session: Session,
    scan: Scan,
    release: Release,
    finding_id: uuid.UUID,
    records: list[NormalizedRecord],
) -> None:
    for r in records:
        key = location_key(r.path, r.layer)
        loc = session.scalars(
            select(FindingLocation).where(
                FindingLocation.finding_id == finding_id, FindingLocation.location_key == key
            )
        ).one_or_none()
        if loc is None:
            loc = FindingLocation(
                finding_id=finding_id,
                location_key=key,
                path=r.path,
                layer=r.layer,
                first_seen_release_id=release.id,
                last_seen_release_id=release.id,
            )
            session.add(loc)
            session.flush()
        elif session.get_one(Release, loc.last_seen_release_id).sequence < release.sequence:
            loc.last_seen_release_id = release.id
        if (
            session.scalars(
                select(LocationPresence.id).where(
                    LocationPresence.location_id == loc.id, LocationPresence.scan_id == scan.id
                )
            ).first()
            is None
        ):
            session.add(
                LocationPresence(
                    location_id=loc.id,
                    scan_id=scan.id,
                    release_id=release.id,
                    artifact_digest=scan.artifact_digest,
                    present=True,
                )
            )
        if (
            session.scalars(
                select(Observation.id).where(
                    Observation.finding_id == finding_id,
                    Observation.scan_id == scan.id,
                    Observation.raw_pointer == r.raw_pointer,
                )
            ).first()
            is None
        ):
            session.add(
                Observation(
                    finding_id=finding_id,
                    scan_id=scan.id,
                    location_id=loc.id,
                    scanner_name=scan.scanner_name,
                    scanner_version=scan.scanner_version,
                    vuln_id=r.vuln_id,
                    package_name=r.package_name,
                    package_version=r.package_version,
                    purl=r.purl,
                    normalized_version=purls.normalize_version(purls.parse(r.purl))
                    if r.purl
                    else None,
                    severity=r.severity,
                    cvss=r.cvss,
                    raw_pointer=r.raw_pointer,
                )
            )
        session.flush()


def _store_components(
    session: Session, scan: Scan, release: Release, comps: Iterable[SbomComponent]
) -> None:
    """Inventory rows for "what is in this asset". Findings join them by purl identity."""
    size = get_settings().ingest_batch_size
    # A resumed SBOM apply skips what the crashed run already committed.
    seen: set[tuple[str, str]] = {
        (purl, key)
        for purl, key in session.execute(
            select(Component.purl, Component.location_key).where(Component.scan_id == scan.id)
        )
    }
    added = 0
    for c in comps:
        key = location_key(c.location, None)
        if (c.purl, key) in seen:
            continue
        seen.add((c.purl, key))
        p = purls.parse(c.purl)
        session.add(
            Component(
                asset_id=scan.asset_id,
                release_id=release.id,
                scan_id=scan.id,
                purl=c.purl,
                purl_identity=purls.identity(p, c.source_name),
                ecosystem=p.type,
                name=c.name,
                version=c.version,
                location_key=key,
                dependency_scope=c.dependency_scope,
                install_state=c.install_state,
            )
        )
        added += 1
        if added % size == 0:
            session.commit()
    session.commit()
