"""HTTP routes. Handlers not built yet return 501 so the OpenAPI contract stays whole."""

import hashlib
import tempfile
import uuid
from typing import Annotated, Any, BinaryIO, Literal, NoReturn, cast

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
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
from app.auth import Principal, require
from app.config import get_settings
from app.db import get_session
from app.enums import Role
from app.errors import AppError
from app.ingest.service import ingest
from app.lifecycle import service as lifecycle
from app.lifecycle.states import OPEN_STATES, FindingState
from app.models import (
    Asset,
    Component,
    Finding,
    FindingLocation,
    LifecycleEvent,
    Observation,
    Release,
    Scan,
    ScoreHistory,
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

router = APIRouter()

Id = Annotated[uuid.UUID, Path()]
Limit = Annotated[int, Query(ge=1, le=200)]
Cursor = Annotated[str | None, Query(max_length=512)]
DB = Annotated[Session, Depends(get_session)]
Viewer = Annotated[Principal, Depends(require(Role.viewer))]
Analyst = Annotated[Principal, Depends(require(Role.analyst))]
Admin = Annotated[Principal, Depends(require(Role.admin))]


def _errors(*codes: int) -> dict[int | str, dict[str, Any]]:
    return {c: {"model": ErrorOut} for c in codes}


COMMON = _errors(400, 401, 403, 422, 429)
MERGED_READ: dict[int | str, dict[str, Any]] = {
    308: {"model": ErrorOut, "description": "finding_merged, Location is survivor"}
}
WRITE = _errors(404, 409, 503)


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


@router.post("/assets", response_model=AssetOut, status_code=201, tags=["assets"], responses=COMMON)
def create_asset(body: AssetIn, session: DB, p: Admin) -> AssetOut:
    if session.scalars(select(Asset.id).where(Asset.name == body.name)).first():
        raise AppError(409, "conflict", "asset name already exists")
    a = Asset(**body.model_dump())
    session.add(a)
    session.flush()
    audit(session, "asset.create", "asset", a.id, user_id=p.user_id, key_id=p.key_id)
    session.commit()
    return _asset_out(a)


@router.get("/assets", response_model=Page[AssetOut], tags=["assets"], responses=COMMON)
def list_assets(p: Viewer, limit: Limit = 50, cursor: Cursor = None) -> Page[AssetOut]:
    _todo()


@router.get("/assets/{asset_id}/components", response_model=Page[ComponentOut], tags=["assets"])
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


@router.post(
    "/assets/{asset_id}/releases",
    response_model=ReleaseOut,
    status_code=201,
    tags=["releases"],
    responses=COMMON | WRITE,
)
def create_release(asset_id: Id, body: ReleaseIn, session: DB, p: Analyst) -> ReleaseOut:
    _todo()


@router.get("/assets/{asset_id}/releases", response_model=Page[ReleaseOut], tags=["releases"])
def list_releases(
    asset_id: Id, session: DB, p: Viewer, limit: Limit = 50, cursor: Cursor = None
) -> Page[ReleaseOut]:
    rows = session.scalars(
        select(Release).where(Release.asset_id == asset_id).order_by(Release.sequence).limit(limit)
    )
    return Page[ReleaseOut](items=[_release_out(r) for r in rows], next_cursor=None)


@router.post(
    "/scans",
    response_model=ScanOut,
    status_code=202,
    tags=["scans"],
    responses=COMMON | WRITE | _errors(413, 415),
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

    if request.headers.get("content-encoding", "identity").lower() != "identity":
        raise reject(415, "unsupported_media_type", "compressed uploads are not accepted")
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > cap:
        raise reject(413, "payload_too_large", f"report exceeds {cap} bytes")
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


@router.get("/scans/{scan_id}", response_model=ScanOut, tags=["scans"], responses=COMMON)
def get_scan(scan_id: Id, session: DB, p: Viewer) -> ScanOut:
    s = session.get(Scan, scan_id)
    if s is None:
        raise AppError(404, "not_found", "scan not found")
    return _scan_out(s)


@router.post("/scans/{scan_id}/abandon", response_model=ScanOut, tags=["scans"], responses=WRITE)
def abandon_scan(scan_id: Id, body: AbandonIn, p: Admin) -> ScanOut:
    _todo()


@router.get("/findings", response_model=Page[FindingOut], tags=["findings"], responses=COMMON)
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
    responses=MERGED_READ,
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
    responses=MERGED_READ,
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
    "/findings/{finding_id}/assign", response_model=FindingOut, tags=["triage"], responses=WRITE
)
def assign(finding_id: Id, body: AssignIn, session: DB, p: Analyst) -> FindingOut:
    return finding_out(session, lifecycle.assign(session, finding_id, body.assignee_id, p))


@router.post(
    "/findings/{finding_id}/fix", response_model=FindingOut, tags=["triage"], responses=WRITE
)
def link_fix(finding_id: Id, body: FixIn, session: DB, p: Analyst) -> FindingOut:
    return finding_out(
        session, lifecycle.link_fix(session, finding_id, body.release_id, body.fixed_in_version, p)
    )


@router.delete(
    "/findings/{finding_id}/fix", response_model=FindingOut, tags=["triage"], responses=WRITE
)
def withdraw_fix(finding_id: Id, p: Analyst) -> FindingOut:
    _todo()


@router.post(
    "/findings/{finding_id}/dismiss", response_model=FindingOut, tags=["triage"], responses=WRITE
)
def dismiss(finding_id: Id, body: DismissIn, p: Analyst) -> FindingOut:
    _todo()


@router.post(
    "/findings/{finding_id}/accept-risk",
    response_model=FindingOut,
    tags=["triage"],
    responses=WRITE,
)
def accept_risk(finding_id: Id, body: AcceptRiskIn, p: Admin) -> FindingOut:
    _todo()


@router.post(
    "/findings/{finding_id}/revoke", response_model=FindingOut, tags=["triage"], responses=WRITE
)
def revoke(finding_id: Id, p: Analyst) -> FindingOut:
    _todo()


@router.put(
    "/findings/{finding_id}/impact", response_model=FindingOut, tags=["triage"], responses=WRITE
)
def set_impact(finding_id: Id, body: ImpactIn, p: Analyst) -> FindingOut:
    _todo()


@router.post("/findings/{finding_id}/notes", status_code=201, tags=["triage"], responses=WRITE)
def add_note(finding_id: Id, body: NoteIn, p: Analyst) -> None:
    _todo()


@router.post(
    "/findings/{finding_id}/verifications",
    response_model=VerificationOut,
    status_code=201,
    tags=["verification"],
    responses=WRITE,
    description=(
        "409 error codes: finding_merged (names survivor_id), scan_in_progress (retryable), "
        "presence_on_digest, presence_in_later_release, coverage_incomplete, "
        "release_not_eligible, verifier_is_assignee, invalid_transition."
    ),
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


@router.post(
    "/score-jobs", response_model=ScoreJobOut, status_code=202, tags=["scoring"], responses=WRITE
)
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


@router.post(
    "/api-keys", response_model=ApiKeyCreatedOut, status_code=201, tags=["auth"], responses=WRITE
)
def create_api_key(body: ApiKeyIn, p: Admin) -> ApiKeyCreatedOut:
    _todo()


@router.get("/api-keys", response_model=list[ApiKeyOut], tags=["auth"])
def list_api_keys(p: Admin) -> list[ApiKeyOut]:
    _todo()


@router.post(
    "/api-keys/{key_id}/rotate", response_model=ApiKeyCreatedOut, tags=["auth"], responses=WRITE
)
def rotate_api_key(key_id: Id, p: Admin) -> ApiKeyCreatedOut:
    _todo()


@router.delete("/api-keys/{key_id}", status_code=204, tags=["auth"], responses=WRITE)
def revoke_api_key(key_id: Id, p: Admin) -> None:
    _todo()
