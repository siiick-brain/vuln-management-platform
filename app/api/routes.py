"""HTTP routes. Handlers not built yet return 501 so the OpenAPI contract stays whole.

Every error a route can return is listed in its OpenAPI responses by status and code,
so clients can branch on `error` without reading the handler.
"""

import hashlib
import tempfile
import uuid
from typing import Annotated, Any, BinaryIO, Literal, NoReturn, cast

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.views import (
    decode_cursor,
    encode_cursor,
    finding_out,
    get_readable,
    locations_out,
    score_entry,
    verification_out,
)
from app.audit import audit
from app.auth import Principal, issue_key, require
from app.config import get_settings
from app.db import get_session, utcnow
from app.enums import Criticality, Exposure, ImpactStatus, Role
from app.errors import AppError
from app.ingest.service import ingest
from app.lifecycle import service as lifecycle
from app.lifecycle.states import OPEN_STATES, FindingState
from app.models import (
    ApiKey,
    Asset,
    Component,
    Finding,
    FindingLocation,
    LifecycleEvent,
    Observation,
    Release,
    Scan,
    ScoreHistory,
    TriageNote,
    User,
    VerificationRecord,
)
from app.reports import applying_scans
from app.reports import release_report as build_release_report
from app.schemas import (
    AbandonIn,
    AcceptRiskIn,
    ApiKeyCreatedOut,
    ApiKeyIn,
    ApiKeyOut,
    AssetIn,
    AssetOut,
    AssignIn,
    ComponentOut,
    DismissIn,
    ErrorOut,
    FindingOut,
    FixIn,
    ImpactIn,
    LifecycleEventOut,
    LocationOut,
    NoteIn,
    ObservationOut,
    Page,
    ReleaseIn,
    ReleaseOut,
    ReleaseReportRow,
    ScanOut,
    ScanScopeOut,
    ScoreJobOut,
    ScoreOut,
    VerificationOut,
    VerifyIn,
)


def _errors(codes: dict[int, str]) -> dict[int | str, dict[str, Any]]:
    return {status: {"model": ErrorOut, "description": text} for status, text in codes.items()}


router = APIRouter(
    responses=_errors(
        {
            401: "unauthorized: missing, unknown, expired or revoked API key",
            403: "forbidden: the key's role is below the route's minimum (docs/rbac.md)",
            422: "validation_error: a parameter or the body failed validation",
            429: "rate_limited (retryable): wait for the Retry-After header",
        }
    )
)

Id = Annotated[uuid.UUID, Path()]
Limit = Annotated[int, Query(ge=1, le=200)]
Cursor = Annotated[str | None, Query(max_length=512)]
DB = Annotated[Session, Depends(get_session)]
Viewer = Annotated[Principal, Depends(require(Role.viewer))]
Analyst = Annotated[Principal, Depends(require(Role.analyst))]
Admin = Annotated[Principal, Depends(require(Role.admin))]


LIST = _errors({400: "invalid_cursor: tampered, malformed or issued for other filters"})
MERGED_READ = _errors(
    {
        308: "finding_merged: the Location header and survivor_id name the survivor",
        404: "not_found: no finding with this id",
    }
)
FINDING_WRITE = _errors(
    {
        404: "not_found: finding, or a referenced user or release, does not exist",
        409: "finding_merged (body names survivor_id) or invalid_transition",
        503: "lock_timeout (retryable): the finding is locked by another change",
    }
)
KEY_WRITE = _errors(
    {
        404: "not_found: no API key with this id",
        409: "invalid_state: the key is already revoked or expired",
    }
)


def _todo() -> NoReturn:
    raise HTTPException(status_code=501, detail="not implemented")


def _asset_out(a: Asset) -> AssetOut:
    return AssetOut(
        id=a.id,
        name=a.name,
        criticality=a.criticality,
        exposure=a.exposure,
        data_sensitivity=a.data_sensitivity,
        created_at=a.created_at,
    )


def _release_out(r: Release) -> ReleaseOut:
    return ReleaseOut(
        id=r.id,
        asset_id=r.asset_id,
        name=r.name,
        sequence=r.sequence,
        artifact_digest=r.artifact_digest,
    )


def _scan_out(s: Scan, replay: bool = False) -> ScanOut:
    return ScanOut(
        id=s.id,
        asset_id=s.asset_id,
        release_id=s.release_id,
        artifact_digest=s.artifact_digest,
        scanner_name=s.scanner_name,
        scanner_version=s.scanner_version,
        scope=ScanScopeOut(
            coverage_mode=s.coverage_mode,
            ecosystems=s.scope.get("ecosystems"),
            layers=s.scope.get("layers") or [],
            path_prefixes=s.scope.get("path_prefixes") or [],
        ),
        completion_status=s.completion_status,
        ingest_status=s.ingest_status,
        content_hash=s.content_hash,
        record_count=s.record_count,
        replay=replay,
    )


@router.post(
    "/assets",
    response_model=AssetOut,
    status_code=201,
    tags=["assets"],
    responses=_errors({409: "conflict: asset name already exists"}),
)
def create_asset(body: AssetIn, session: DB, p: Admin) -> AssetOut:
    if session.scalars(select(Asset.id).where(Asset.name == body.name)).first():
        raise AppError(409, "conflict", "asset name already exists")
    a = Asset(**body.model_dump())
    session.add(a)
    session.flush()
    audit(session, "asset.create", "asset", a.id, user_id=p.user_id, key_id=p.key_id)
    session.commit()
    return _asset_out(a)


@router.get("/assets", response_model=Page[AssetOut], tags=["assets"], responses=LIST)
def list_assets(
    session: DB,
    p: Viewer,
    criticality: Criticality | None = None,
    exposure: Exposure | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[AssetOut]:
    filters = {"criticality": criticality, "exposure": exposure}
    q = select(Asset).order_by(Asset.name).limit(limit + 1)
    if criticality:
        q = q.where(Asset.criticality == criticality)
    if exposure:
        q = q.where(Asset.exposure == exposure)
    if cursor:
        q = q.where(Asset.name > decode_cursor(cursor, filters)["n"])
    rows = list(session.scalars(q))
    nxt = encode_cursor({"n": rows[limit - 1].name, "f": filters}) if len(rows) > limit else None
    return Page[AssetOut](items=[_asset_out(a) for a in rows[:limit]], next_cursor=nxt)


@router.get(
    "/assets/{asset_id}/components",
    response_model=Page[ComponentOut],
    tags=["assets"],
    responses=LIST,
)
def list_components(
    asset_id: Id,
    session: DB,
    p: Viewer,
    release_id: uuid.UUID | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[ComponentOut]:
    """What is in this asset, from its SBOM uploads."""
    filters = {"asset": str(asset_id), "release": str(release_id) if release_id else None}
    q = (
        select(Component)
        .where(Component.asset_id == asset_id)
        .order_by(Component.id)
        .limit(limit + 1)
    )
    if release_id:
        q = q.where(Component.release_id == release_id)
    if cursor:
        q = q.where(Component.id > uuid.UUID(decode_cursor(cursor, filters)["i"]))
    rows = list(session.scalars(q))
    items = [
        ComponentOut(
            purl=c.purl,
            ecosystem=c.ecosystem,
            name=c.name,
            version=c.version,
            location_key=c.location_key,
            dependency_scope=c.dependency_scope,
            install_state=c.install_state,
            release_id=c.release_id,
        )
        for c in rows[:limit]
    ]
    nxt = encode_cursor({"i": str(rows[limit - 1].id), "f": filters}) if len(rows) > limit else None
    return Page[ComponentOut](items=items, next_cursor=nxt)


def _asset_or_404(session: Session, asset_id: uuid.UUID) -> Asset:
    a = session.get(Asset, asset_id)
    if a is None:
        raise AppError(404, "not_found", "asset not found")
    return a


@router.post(
    "/assets/{asset_id}/releases",
    response_model=ReleaseOut,
    status_code=201,
    tags=["releases"],
    responses=_errors(
        {
            404: "not_found: asset does not exist",
            409: "conflict: release name or sequence already used on this asset "
            "(retryable when the sequence was server assigned)",
        }
    ),
)
def create_release(asset_id: Id, body: ReleaseIn, session: DB, p: Analyst) -> ReleaseOut:
    """Register a release ahead of its scans. Sequence defaults to max + 1 (ADR-006)."""
    _asset_or_404(session, asset_id)
    taken = select(Release.id).where(Release.asset_id == asset_id, Release.name == body.name)
    if session.scalars(taken).first():
        raise AppError(409, "conflict", "release name already exists on this asset")
    seq = body.sequence
    if seq is None:
        top = session.scalar(select(func.max(Release.sequence)).where(Release.asset_id == asset_id))
        seq = 0 if top is None else top + 1
    r = Release(
        asset_id=asset_id, name=body.name, sequence=seq, artifact_digest=body.artifact_digest
    )
    session.add(r)
    try:
        session.flush()
    except IntegrityError as exc:
        # The unique constraints decide races; a concurrent auto-assigned sequence can retry.
        session.rollback()
        raise AppError(
            409,
            "conflict",
            "release name or sequence already exists on this asset",
            retryable=body.sequence is None,
        ) from exc
    audit(
        session,
        "release.create",
        "release",
        r.id,
        user_id=p.user_id,
        key_id=p.key_id,
        asset_id=asset_id,
        name=r.name,
        sequence=seq,
        artifact_digest=r.artifact_digest,
    )
    session.commit()
    return _release_out(r)


@router.get(
    "/assets/{asset_id}/releases",
    response_model=Page[ReleaseOut],
    tags=["releases"],
    responses=LIST | _errors({404: "not_found: asset does not exist"}),
)
def list_releases(
    asset_id: Id, session: DB, p: Viewer, limit: Limit = 50, cursor: Cursor = None
) -> Page[ReleaseOut]:
    _asset_or_404(session, asset_id)
    filters = {"asset": str(asset_id)}
    q = (
        select(Release)
        .where(Release.asset_id == asset_id)
        .order_by(Release.sequence)
        .limit(limit + 1)
    )
    if cursor:
        q = q.where(Release.sequence > int(decode_cursor(cursor, filters)["s"]))
    rows = list(session.scalars(q))
    nxt = (
        encode_cursor({"s": rows[limit - 1].sequence, "f": filters}) if len(rows) > limit else None
    )
    return Page[ReleaseOut](items=[_release_out(r) for r in rows[:limit]], next_cursor=nxt)


@router.post(
    "/scans",
    response_model=ScanOut,
    status_code=202,
    tags=["scans"],
    responses=_errors(
        {
            404: "not_found: asset does not exist",
            409: "digest_mismatch: the release already has a different artifact digest",
            413: "payload_too_large: body exceeds UPLOAD_MAX_BYTES, declared or as received",
            415: "unsupported_media_type: not application/json, or compressed content",
            422: "validation_error, invalid_report, digest_conflict or digest_required",
        }
    ),
    summary="Upload a Trivy, OSV-Scanner or CycloneDX JSON report as the raw request body",
)
async def upload_scan(
    request: Request,
    session: DB,
    p: Analyst,
    asset_id: uuid.UUID,
    release: Annotated[str, Query(min_length=1, max_length=200, pattern=r"^[\w.\-/:@ ]+$")],
    report_format: Annotated[Literal["trivy", "osv", "cyclonedx"], Query(alias="format")],
    artifact_digest: Annotated[str | None, Query(pattern=r"^sha256:[0-9a-f]{64}$")] = None,
) -> ScanOut:
    cap = get_settings().upload_max_bytes

    def reject(status: int, code: str, message: str) -> AppError:
        audit(
            session,
            "scan.reject",
            "scan",
            None,
            outcome="rejected",
            user_id=p.user_id,
            key_id=p.key_id,
            reason=code,
        )
        session.commit()
        return AppError(status, code, message)

    media = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if media != "application/json" and not (
        media.startswith("application/") and media.endswith("+json")
    ):
        raise reject(415, "unsupported_media_type", "send the report as application/json")
    if request.headers.get("content-encoding", "identity").lower() != "identity":
        raise reject(415, "unsupported_media_type", "compressed uploads are not accepted")
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > cap:
        raise reject(413, "payload_too_large", f"report exceeds {cap} bytes")
    # The auth lookup opened a transaction. End it so a slow sender cannot hold a pooled
    # connection, and on PostgreSQL an old snapshot, for as long as the body takes to arrive.
    session.rollback()
    digest = hashlib.sha256()
    size = 0
    spool = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)  # noqa: SIM115
    try:
        # The cap counts bytes actually received, so chunked bodies and lying headers stop here.
        async for chunk in request.stream():
            size += len(chunk)
            if size > cap:
                raise reject(413, "payload_too_large", f"report exceeds {cap} bytes")
            digest.update(chunk)
            spool.write(chunk)
        spool.seek(0)
        head = spool.read(4)
        spool.seek(0)
        if head[:2] == b"\x1f\x8b" or head[:4] == b"PK\x03\x04":
            raise reject(415, "unsupported_media_type", "compressed uploads are not accepted")
        scan, replay = await run_in_threadpool(
            ingest,
            session,
            asset_id=asset_id,
            release_name=release,
            fmt=report_format,
            body=cast(BinaryIO, spool),
            size=size,
            content_hash=digest.hexdigest(),
            digest=artifact_digest,
            p=p,
        )
    finally:
        spool.close()
    return _scan_out(scan, replay)


@router.get(
    "/scans/{scan_id}",
    response_model=ScanOut,
    tags=["scans"],
    responses=_errors({404: "not_found: no scan with this id"}),
)
def get_scan(scan_id: Id, session: DB, p: Viewer) -> ScanOut:
    s = session.get(Scan, scan_id)
    if s is None:
        raise AppError(404, "not_found", "scan not found")
    return _scan_out(s)


@router.post(
    "/scans/{scan_id}/abandon",
    response_model=ScanOut,
    tags=["scans"],
    responses=_errors(
        {
            404: "not_found: no scan with this id",
            409: "invalid_state: the scan is not pending or applying",
        }
    ),
)
def abandon_scan(scan_id: Id, body: AbandonIn, session: DB, p: Admin) -> ScanOut:
    return _scan_out(lifecycle.abandon_scan(session, scan_id, body.reason, p))


@router.get("/findings", response_model=Page[FindingOut], tags=["findings"], responses=LIST)
def list_findings(
    session: DB,
    p: Viewer,
    status: FindingState | Literal["open"] | None = None,
    asset_id: uuid.UUID | None = None,
    min_score: Annotated[float | None, Query(ge=0, le=100)] = None,
    sort: Literal["-score"] = "-score",
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[FindingOut]:
    filters = {"status": status, "asset": str(asset_id) if asset_id else None, "min": min_score}
    q = select(Finding).order_by(Finding.score_bp.desc(), Finding.id).limit(limit + 1)
    if status == "open":
        q = q.where(Finding.status.in_(sorted(OPEN_STATES)))
    elif status:
        q = q.where(Finding.status == status)
    if asset_id:
        q = q.where(Finding.asset_id == asset_id)
    if min_score is not None:
        q = q.where(Finding.score_bp >= round(min_score * 100))
    if cursor:
        c = decode_cursor(cursor, filters)
        s, i = int(c["s"]), uuid.UUID(c["i"])
        q = q.where((Finding.score_bp < s) | ((Finding.score_bp == s) & (Finding.id > i)))
    rows = list(session.scalars(q))
    applying: dict[uuid.UUID, list[uuid.UUID]] = {}
    items = []
    for f in rows[:limit]:
        if f.asset_id not in applying:
            applying[f.asset_id] = applying_scans(session, f.asset_id)
        items.append(finding_out(session, f, applying[f.asset_id]))
    last = rows[limit - 1] if len(rows) > limit else None
    nxt = encode_cursor({"s": last.score_bp, "i": str(last.id), "f": filters}) if last else None
    return Page[FindingOut](items=items, next_cursor=nxt)


@router.get(
    "/findings/{finding_id}", response_model=FindingOut, tags=["findings"], responses=MERGED_READ
)
def get_finding(finding_id: Id, session: DB, p: Viewer) -> FindingOut:
    return finding_out(session, get_readable(session, finding_id))


@router.get(
    "/findings/{finding_id}/observations",
    response_model=Page[ObservationOut],
    tags=["findings"],
    responses=MERGED_READ | LIST,
)
def list_observations(
    finding_id: Id, session: DB, p: Viewer, limit: Limit = 50, cursor: Cursor = None
) -> Page[ObservationOut]:
    f = get_readable(session, finding_id, "/observations")
    filters = {"finding": str(f.id)}
    q = (
        select(Observation)
        .where(Observation.finding_id == f.id)
        .order_by(Observation.id)
        .limit(limit + 1)
    )
    if cursor:
        q = q.where(Observation.id > uuid.UUID(decode_cursor(cursor, filters)["i"]))
    rows = list(session.scalars(q))
    keys = {
        loc.id: loc.location_key
        for loc in session.scalars(
            select(FindingLocation).where(
                FindingLocation.id.in_([o.location_id for o in rows if o.location_id])
            )
        )
    }
    items = [
        ObservationOut(
            id=o.id,
            scan_id=o.scan_id,
            scanner_name=o.scanner_name,
            scanner_version=o.scanner_version,
            vuln_id=o.vuln_id,
            package_name=o.package_name,
            package_version=o.package_version,
            purl=o.purl,
            location_key=keys.get(o.location_id) if o.location_id else None,
            raw_pointer=o.raw_pointer,
        )
        for o in rows[:limit]
    ]
    nxt = encode_cursor({"i": str(rows[limit - 1].id), "f": filters}) if len(rows) > limit else None
    return Page[ObservationOut](items=items, next_cursor=nxt)


@router.get(
    "/findings/{finding_id}/locations",
    response_model=list[LocationOut],
    tags=["findings"],
    responses=MERGED_READ,
)
def list_locations(finding_id: Id, session: DB, p: Viewer) -> list[LocationOut]:
    return locations_out(session, get_readable(session, finding_id, "/locations"))


@router.get(
    "/findings/{finding_id}/score",
    response_model=ScoreOut,
    tags=["findings"],
    responses=MERGED_READ | _errors({404: "not_found: finding missing or not scored yet"}),
)
def get_score(finding_id: Id, session: DB, p: Viewer, history: bool = False) -> ScoreOut:
    f = get_readable(session, finding_id, "/score")
    rows = list(
        session.scalars(
            select(ScoreHistory).where(ScoreHistory.finding_id == f.id).order_by(ScoreHistory.id)
        )
    )
    if not rows:
        raise AppError(404, "not_found", "finding has no score yet")
    return ScoreOut(
        current=score_entry(rows[-1]), history=[score_entry(h) for h in rows] if history else None
    )


@router.get(
    "/findings/{finding_id}/events",
    response_model=list[LifecycleEventOut],
    tags=["findings"],
    responses=MERGED_READ,
)
def list_events(finding_id: Id, session: DB, p: Viewer) -> list[LifecycleEventOut]:
    f = get_readable(session, finding_id, "/events")
    return [
        LifecycleEventOut(
            kind=e.kind.value,
            from_state=e.from_state,
            to_state=e.to_state,
            scan_id=e.scan_id,
            actor_user_id=e.actor_user_id,
            detail=e.detail,
            at=e.at,
        )
        for e in session.scalars(
            select(LifecycleEvent)
            .where(LifecycleEvent.finding_id == f.id)
            .order_by(LifecycleEvent.id)
        )
    ]


@router.post(
    "/findings/{finding_id}/assign",
    response_model=FindingOut,
    tags=["triage"],
    responses=FINDING_WRITE,
)
def assign(finding_id: Id, body: AssignIn, session: DB, p: Analyst) -> FindingOut:
    return finding_out(session, lifecycle.assign(session, finding_id, body.assignee_id, p))


@router.post(
    "/findings/{finding_id}/fix",
    response_model=FindingOut,
    tags=["triage"],
    responses=FINDING_WRITE,
)
def link_fix(finding_id: Id, body: FixIn, session: DB, p: Analyst) -> FindingOut:
    return finding_out(
        session, lifecycle.link_fix(session, finding_id, body.release_id, body.fixed_in_version, p)
    )


@router.delete(
    "/findings/{finding_id}/fix",
    response_model=FindingOut,
    tags=["triage"],
    responses=FINDING_WRITE,
)
def withdraw_fix(finding_id: Id, session: DB, p: Analyst) -> FindingOut:
    return finding_out(session, lifecycle.withdraw_fix(session, finding_id, p))


@router.post(
    "/findings/{finding_id}/dismiss",
    response_model=FindingOut,
    tags=["triage"],
    responses=FINDING_WRITE,
)
def dismiss(finding_id: Id, body: DismissIn, session: DB, p: Analyst) -> FindingOut:
    """false_positive needs analyst; wont_fix needs admin (ADR-003), enforced by the service."""
    return finding_out(session, lifecycle.dismiss(session, finding_id, body.state, body.reason, p))


@router.post(
    "/findings/{finding_id}/accept-risk",
    response_model=FindingOut,
    tags=["triage"],
    responses=FINDING_WRITE,
)
def accept_risk(finding_id: Id, body: AcceptRiskIn, session: DB, p: Admin) -> FindingOut:
    return finding_out(
        session, lifecycle.accept_risk(session, finding_id, body.until, body.reason, p)
    )


@router.post(
    "/findings/{finding_id}/revoke",
    response_model=FindingOut,
    tags=["triage"],
    responses=FINDING_WRITE,
)
def revoke(finding_id: Id, session: DB, p: Analyst) -> FindingOut:
    """Revoking a dismissal needs analyst; revoking a risk acceptance needs admin."""
    return finding_out(session, lifecycle.revoke(session, finding_id, p))


@router.put(
    "/findings/{finding_id}/impact",
    response_model=FindingOut,
    tags=["triage"],
    responses=FINDING_WRITE,
)
def set_impact(finding_id: Id, body: ImpactIn, session: DB, p: Analyst) -> FindingOut:
    # shortcut: updates the columns here until the triage service owns impact analysis;
    # call that service instead once it lands so the rules live in one place.
    if (body.status == ImpactStatus.not_affected) != (body.justification is not None):
        raise AppError(
            422, "invalid_justification", "a justification is required for not_affected only"
        )
    f = lifecycle.lock_live(session, finding_id)
    was = f.impact_status
    f.impact_status, f.impact_justification = body.status, body.justification
    audit(
        session,
        "finding.impact",
        "finding",
        f.id,
        user_id=p.user_id,
        key_id=p.key_id,
        status=body.status.value,
        justification=body.justification,
        was=was.value,
    )
    session.commit()
    return finding_out(session, f)


@router.post(
    "/findings/{finding_id}/notes", status_code=201, tags=["triage"], responses=FINDING_WRITE
)
def add_note(finding_id: Id, body: NoteIn, session: DB, p: Analyst) -> None:
    # shortcut: written here until the triage service owns notes; move the call there then.
    f = lifecycle.lock_live(session, finding_id)
    note = TriageNote(finding_id=f.id, author_id=p.user_id, body=body.body)
    session.add(note)
    session.flush()
    # The note text stays out of the audit detail: it may quote exploit details.
    audit(
        session,
        "finding.note",
        "finding",
        f.id,
        user_id=p.user_id,
        key_id=p.key_id,
        note_id=note.id,
    )
    session.commit()


@router.post(
    "/findings/{finding_id}/verifications",
    response_model=VerificationOut,
    status_code=201,
    tags=["verification"],
    responses=_errors(
        {
            403: "forbidden: role below analyst, or admin_override without the admin role",
            404: "not_found: finding missing, or the release is not on the finding's asset",
            409: "ADR-003 recheck, first failing check wins: finding_merged (body names "
            "survivor_id), scan_in_progress (retryable, body lists scan_ids), "
            "presence_on_digest, presence_in_later_release, invalid_transition, "
            "coverage_incomplete, release_not_eligible, verifier_is_assignee",
            422: "validation_error, or justification_required for admin_override",
            503: "lock_timeout (retryable): the finding is locked by another change",
        }
    ),
    description="Verify a fixed finding against one release and its artifact digest.",
)
def verify(finding_id: Id, body: VerifyIn, session: DB, p: Analyst) -> VerificationOut:
    record = lifecycle.verify(
        session,
        finding_id,
        body.release_id,
        body.artifact_digest,
        body.verification_type,
        body.justification,
        p,
    )
    return verification_out(session, record)


@router.get(
    "/findings/{finding_id}/verifications",
    response_model=list[VerificationOut],
    tags=["verification"],
    responses=MERGED_READ,
)
def list_verifications(finding_id: Id, session: DB, p: Viewer) -> list[VerificationOut]:
    f = get_readable(session, finding_id, "/verifications")
    rows = session.scalars(
        select(VerificationRecord)
        .where(VerificationRecord.finding_id == f.id)
        .order_by(VerificationRecord.decided_at)
    )
    return [verification_out(session, r) for r in rows]


@router.post("/score-jobs", response_model=ScoreJobOut, status_code=202, tags=["scoring"])
def start_score_job(p: Admin) -> ScoreJobOut:
    _todo()


@router.get("/score-jobs/{job_id}", response_model=ScoreJobOut, tags=["scoring"])
def get_score_job(job_id: Id, p: Viewer) -> ScoreJobOut:
    _todo()


@router.get("/reports/releases", response_model=list[ReleaseReportRow], tags=["reports"])
def release_report(
    session: DB,
    p: Viewer,
    asset_id: uuid.UUID | None = None,
    report_format: Annotated[Literal["json", "csv", "md"], Query(alias="format")] = "json",
) -> list[ReleaseReportRow]:
    if report_format != "json":
        _todo()
    return build_release_report(session, asset_id)


def _key_out(k: ApiKey) -> ApiKeyOut:
    return ApiKeyOut(
        id=k.id,
        user_id=k.user_id,
        prefix=k.prefix,
        role=k.role,
        created_at=k.created_at,
        expires_at=k.expires_at,
        revoked_at=k.revoked_at,
        rotated_from_id=k.rotated_from_id,
    )


def _created(k: ApiKey, plaintext: str) -> ApiKeyCreatedOut:
    return ApiKeyCreatedOut(**_key_out(k).model_dump(), key=plaintext)


def _live_key(session: Session, key_id: uuid.UUID) -> ApiKey:
    k = session.get(ApiKey, key_id, with_for_update=True)
    if k is None:
        raise AppError(404, "not_found", "API key not found")
    if k.revoked_at or (k.expires_at and k.expires_at <= utcnow()):
        raise AppError(409, "invalid_state", "API key is already revoked or expired")
    return k


@router.post(
    "/api-keys",
    response_model=ApiKeyCreatedOut,
    status_code=201,
    tags=["auth"],
    responses=_errors(
        {
            403: "forbidden, or role_exceeds_user: a key cannot outrank the caller's user",
            422: "validation_error, or invalid_expiry when expires_at is not in the future",
        }
    ),
)
def create_api_key(body: ApiKeyIn, session: DB, p: Admin) -> ApiKeyCreatedOut:
    """Issue a key for the calling user. The plaintext is in this response only."""
    if body.expires_at and body.expires_at <= utcnow():
        raise AppError(422, "invalid_expiry", "expires_at must be in the future")
    row, plaintext = issue_key(session, session.get_one(User, p.user_id), body.role)
    row.expires_at = body.expires_at
    audit(
        session,
        "api_key.create",
        "api_key",
        row.id,
        user_id=p.user_id,
        key_id=p.key_id,
        role=row.role.value,
        prefix=row.prefix,
        owner_id=row.user_id,
    )
    session.commit()
    return _created(row, plaintext)


@router.get("/api-keys", response_model=Page[ApiKeyOut], tags=["auth"], responses=LIST)
def list_api_keys(
    session: DB,
    p: Admin,
    user_id: uuid.UUID | None = None,
    include_revoked: bool = False,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[ApiKeyOut]:
    filters = {"user": str(user_id) if user_id else None, "revoked": include_revoked}
    q = select(ApiKey).order_by(ApiKey.id).limit(limit + 1)
    if user_id:
        q = q.where(ApiKey.user_id == user_id)
    if not include_revoked:
        q = q.where(ApiKey.revoked_at.is_(None))
    if cursor:
        q = q.where(ApiKey.id > uuid.UUID(decode_cursor(cursor, filters)["i"]))
    rows = list(session.scalars(q))
    nxt = encode_cursor({"i": str(rows[limit - 1].id), "f": filters}) if len(rows) > limit else None
    return Page[ApiKeyOut](items=[_key_out(k) for k in rows[:limit]], next_cursor=nxt)


@router.post(
    "/api-keys/{key_id}/rotate",
    response_model=ApiKeyCreatedOut,
    tags=["auth"],
    responses=KEY_WRITE
    | _errors({403: "forbidden, or role_exceeds_user: the owner's role is now below the key's"}),
)
def rotate_api_key(key_id: Id, session: DB, p: Admin) -> ApiKeyCreatedOut:
    """Replace a key: the new one keeps role, owner and expiry; the old one stops working now."""
    old = _live_key(session, key_id)
    new, plaintext = issue_key(session, session.get_one(User, old.user_id), old.role)
    new.expires_at, new.rotated_from_id = old.expires_at, old.id
    old.revoked_at = utcnow()
    audit(
        session,
        "api_key.rotate",
        "api_key",
        new.id,
        user_id=p.user_id,
        key_id=p.key_id,
        rotated_from=old.id,
        prefix=new.prefix,
        owner_id=old.user_id,
    )
    session.commit()
    return _created(new, plaintext)


@router.delete("/api-keys/{key_id}", status_code=204, tags=["auth"], responses=KEY_WRITE)
def revoke_api_key(key_id: Id, session: DB, p: Admin) -> None:
    k = _live_key(session, key_id)
    k.revoked_at = utcnow()
    audit(
        session,
        "api_key.revoke",
        "api_key",
        k.id,
        user_id=p.user_id,
        key_id=p.key_id,
        prefix=k.prefix,
        owner_id=k.user_id,
    )
    session.commit()
