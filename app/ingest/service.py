"""Scan ingestion: validate everything first, then apply in per-batch transactions (ADR-007)."""

import hashlib
import json
import uuid
from collections import defaultdict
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
from app.enums import IngestStatus
from app.errors import AppError
from app.ingest.cyclonedx import CycloneDxParser, SbomComponent
from app.ingest.osv import OsvParser
from app.ingest.protocol import NormalizedRecord, ReportMeta
from app.ingest.trivy import TrivyParser
from app.lifecycle.service import finalize_findings, lock_findings
from app.lifecycle.states import FindingState
from app.models import (
    Asset,
    Component,
    Finding,
    FindingLocation,
    LocationPresence,
    Observation,
    RawReport,
    Release,
    Scan,
)
from app.triage import purl as purls
from app.triage.matching import match_record
from app.triage.scoring import rescore

Format = Literal["trivy", "osv", "cyclonedx"]


def _parser(fmt: Format) -> TrivyParser | OsvParser | CycloneDxParser:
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
    if session.get(Asset, asset_id) is None:
        raise AppError(404, "not_found", "asset not found")
    parser = _parser(fmt)
    try:
        meta = parser.read_meta(body)
        records: list[NormalizedRecord] = []
        components: list[SbomComponent] = []
        if isinstance(parser, CycloneDxParser):
            components = list(parser.iter_components(body))
        else:
            records = list(parser.iter_records(body))
        for r in records:
            if r.purl:
                purls.parse(r.purl)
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
    scan, replay = _create_scan(
        session, asset_id, release, digest, meta, content_hash, len(records) + len(components)
    )
    if replay:
        audit(session, "scan.replay", "scan", scan.id, user_id=p.user_id, key_id=p.key_id)
        session.commit()
        return scan, True
    body.seek(0)
    session.add(
        RawReport(
            scan_id=scan.id,
            media_type=f"application/vnd.{fmt}+json",
            content=body.read(),
            size_bytes=size,
        )
    )
    scan.ingest_status = IngestStatus.applying
    audit(
        session,
        "scan.upload",
        "scan",
        scan.id,
        user_id=p.user_id,
        key_id=p.key_id,
        format=fmt,
        release_id=release.id,
        records=scan.record_count,
    )
    session.commit()
    if components:
        _store_components(session, scan, release, components)
    else:
        apply(session, scan, release, records)
    scan.ingest_status, scan.applied_at = IngestStatus.applied, utcnow()
    session.commit()
    return scan, False


def _create_scan(
    session: Session,
    asset_id: uuid.UUID,
    release: Release,
    digest: str,
    meta: ReportMeta,
    content_hash: str,
    count: int,
) -> tuple[Scan, bool]:
    scope = asdict(meta.scope)
    scope.pop("coverage_mode")
    scope = {k: list(v) if v is not None else None for k, v in scope.items()}
    scope_hash = hashlib.sha256(
        json.dumps({"mode": meta.scope.coverage_mode, **scope}, sort_keys=True).encode()
    ).hexdigest()
    values = dict(
        id=uuid.uuid4(),
        asset_id=asset_id,
        release_id=release.id,
        artifact_digest=digest,
        scanner_name=meta.scanner_name,
        scanner_version=meta.scanner_version,
        coverage_mode=meta.scope.coverage_mode,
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
        select(Scan).where(
            Scan.asset_id == asset_id,
            Scan.release_id == release.id,
            Scan.artifact_digest == digest,
            Scan.scanner_name == meta.scanner_name,
            Scan.scope_hash == scope_hash,
            Scan.content_hash == content_hash,
        )
    ).one()
    return existing, True


def apply(session: Session, scan: Scan, release: Release, records: list[NormalizedRecord]) -> None:
    by_finding: dict[uuid.UUID, list[NormalizedRecord]] = defaultdict(list)
    for r in records:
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
    size = get_settings().ingest_batch_size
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
    session: Session, scan: Scan, release: Release, comps: list[SbomComponent]
) -> None:
    seen: set[tuple[str, str]] = set()
    for c in comps:
        p = purls.parse(c.purl)
        key = location_key(c.location, None)
        if (c.purl, key) in seen:
            continue
        seen.add((c.purl, key))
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
    session.commit()
