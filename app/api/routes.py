"""OpenAPI contract stubs. Each handler returns 501 until it is implemented.

Every route requires an API key; the role shown is the minimum.
"""

import uuid
from typing import Annotated, Any, Literal, NoReturn

from fastapi import APIRouter, Depends, HTTPException, Path, Query

from app.auth import Principal, require
from app.enums import Role
from app.lifecycle.states import FindingState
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
    ScoreJobOut,
    ScoreOut,
    VerificationOut,
    VerifyIn,
)

router = APIRouter()

Id = Annotated[uuid.UUID, Path()]
Limit = Annotated[int, Query(ge=1, le=200)]
Cursor = Annotated[str | None, Query(max_length=512)]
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


@router.post("/assets", response_model=AssetOut, status_code=201, tags=["assets"], responses=COMMON)
def create_asset(p: Admin, body: AssetIn) -> AssetOut:
    _todo()


@router.get("/assets", response_model=Page[AssetOut], tags=["assets"], responses=COMMON)
def list_assets(p: Viewer, limit: Limit = 50, cursor: Cursor = None) -> Page[AssetOut]:
    _todo()


@router.get("/assets/{asset_id}/components", response_model=Page[ComponentOut], tags=["assets"])
def list_components(
    p: Viewer,
    asset_id: Id,
    release_id: uuid.UUID | None = None,
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[ComponentOut]:
    """What is in this asset, from its SBOM uploads."""
    _todo()


@router.post(
    "/assets/{asset_id}/releases",
    response_model=ReleaseOut,
    status_code=201,
    tags=["releases"],
    responses=COMMON | WRITE,
)
def create_release(p: Analyst, asset_id: Id, body: ReleaseIn) -> ReleaseOut:
    _todo()


@router.get("/assets/{asset_id}/releases", response_model=Page[ReleaseOut], tags=["releases"])
def list_releases(
    p: Viewer, asset_id: Id, limit: Limit = 50, cursor: Cursor = None
) -> Page[ReleaseOut]:
    _todo()


@router.post(
    "/scans",
    response_model=ScanOut,
    status_code=202,
    tags=["scans"],
    responses=COMMON | WRITE | _errors(413, 415),
    summary="Upload a Trivy, OSV-Scanner or CycloneDX JSON report as the raw request body",
)
def upload_scan(
    p: Analyst,
    asset_id: uuid.UUID,
    release: Annotated[str, Query(min_length=1, max_length=200, pattern=r"^[\w.\-/:@ ]+$")],
    report_format: Annotated[Literal["trivy", "osv", "cyclonedx"], Query(alias="format")],
    artifact_digest: Annotated[str | None, Query(pattern=r"^sha256:[0-9a-f]{64}$")] = None,
) -> ScanOut:
    _todo()


@router.get("/scans/{scan_id}", response_model=ScanOut, tags=["scans"], responses=COMMON)
def get_scan(p: Viewer, scan_id: Id) -> ScanOut:
    _todo()


@router.post("/scans/{scan_id}/abandon", response_model=ScanOut, tags=["scans"], responses=WRITE)
def abandon_scan(p: Admin, scan_id: Id, body: AbandonIn) -> ScanOut:
    _todo()


@router.get("/findings", response_model=Page[FindingOut], tags=["findings"], responses=COMMON)
def list_findings(
    p: Viewer,
    status: FindingState | Literal["open"] | None = None,
    asset_id: uuid.UUID | None = None,
    min_score: Annotated[float | None, Query(ge=0, le=100)] = None,
    sort: Literal["-score"] = "-score",
    limit: Limit = 50,
    cursor: Cursor = None,
) -> Page[FindingOut]:
    _todo()


@router.get(
    "/findings/{finding_id}", response_model=FindingOut, tags=["findings"], responses=MERGED_READ
)
def get_finding(p: Viewer, finding_id: Id) -> FindingOut:
    _todo()


@router.get(
    "/findings/{finding_id}/observations",
    response_model=Page[ObservationOut],
    tags=["findings"],
    responses=MERGED_READ,
)
def list_observations(
    p: Viewer, finding_id: Id, limit: Limit = 50, cursor: Cursor = None
) -> Page[ObservationOut]:
    _todo()


@router.get(
    "/findings/{finding_id}/locations",
    response_model=list[LocationOut],
    tags=["findings"],
    responses=MERGED_READ,
)
def list_locations(p: Viewer, finding_id: Id) -> list[LocationOut]:
    _todo()


@router.get(
    "/findings/{finding_id}/score",
    response_model=ScoreOut,
    tags=["findings"],
    responses=MERGED_READ,
)
def get_score(p: Viewer, finding_id: Id, history: bool = False) -> ScoreOut:
    _todo()


@router.get(
    "/findings/{finding_id}/events",
    response_model=list[LifecycleEventOut],
    tags=["findings"],
    responses=MERGED_READ,
)
def list_events(p: Viewer, finding_id: Id) -> list[LifecycleEventOut]:
    _todo()


@router.post(
    "/findings/{finding_id}/assign", response_model=FindingOut, tags=["triage"], responses=WRITE
)
def assign(p: Analyst, finding_id: Id, body: AssignIn) -> FindingOut:
    _todo()


@router.post(
    "/findings/{finding_id}/fix", response_model=FindingOut, tags=["triage"], responses=WRITE
)
def link_fix(p: Analyst, finding_id: Id, body: FixIn) -> FindingOut:
    _todo()


@router.delete(
    "/findings/{finding_id}/fix", response_model=FindingOut, tags=["triage"], responses=WRITE
)
def withdraw_fix(p: Analyst, finding_id: Id) -> FindingOut:
    _todo()


@router.post(
    "/findings/{finding_id}/dismiss", response_model=FindingOut, tags=["triage"], responses=WRITE
)
def dismiss(p: Analyst, finding_id: Id, body: DismissIn) -> FindingOut:
    _todo()


@router.post(
    "/findings/{finding_id}/accept-risk",
    response_model=FindingOut,
    tags=["triage"],
    responses=WRITE,
)
def accept_risk(p: Admin, finding_id: Id, body: AcceptRiskIn) -> FindingOut:
    _todo()


@router.post(
    "/findings/{finding_id}/revoke", response_model=FindingOut, tags=["triage"], responses=WRITE
)
def revoke(p: Analyst, finding_id: Id) -> FindingOut:
    _todo()


@router.put(
    "/findings/{finding_id}/impact", response_model=FindingOut, tags=["triage"], responses=WRITE
)
def set_impact(p: Analyst, finding_id: Id, body: ImpactIn) -> FindingOut:
    _todo()


@router.post("/findings/{finding_id}/notes", status_code=201, tags=["triage"], responses=WRITE)
def add_note(p: Analyst, finding_id: Id, body: NoteIn) -> None:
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
def verify(p: Analyst, finding_id: Id, body: VerifyIn) -> VerificationOut:
    _todo()


@router.get(
    "/findings/{finding_id}/verifications",
    response_model=list[VerificationOut],
    tags=["verification"],
    responses=MERGED_READ,
)
def list_verifications(p: Viewer, finding_id: Id) -> list[VerificationOut]:
    _todo()


@router.post(
    "/score-jobs", response_model=ScoreJobOut, status_code=202, tags=["scoring"], responses=WRITE
)
def start_score_job(p: Admin) -> ScoreJobOut:
    _todo()


@router.get("/score-jobs/{job_id}", response_model=ScoreJobOut, tags=["scoring"])
def get_score_job(p: Viewer, job_id: Id) -> ScoreJobOut:
    _todo()


@router.get("/reports/releases", response_model=list[ReleaseReportRow], tags=["reports"])
def release_report(
    p: Viewer,
    asset_id: uuid.UUID | None = None,
    report_format: Annotated[Literal["json", "csv", "md"], Query(alias="format")] = "json",
) -> list[ReleaseReportRow]:
    _todo()


@router.post(
    "/api-keys", response_model=ApiKeyCreatedOut, status_code=201, tags=["auth"], responses=WRITE
)
def create_api_key(p: Admin, body: ApiKeyIn) -> ApiKeyCreatedOut:
    _todo()


@router.get("/api-keys", response_model=list[ApiKeyOut], tags=["auth"])
def list_api_keys(p: Admin) -> list[ApiKeyOut]:
    _todo()


@router.post(
    "/api-keys/{key_id}/rotate", response_model=ApiKeyCreatedOut, tags=["auth"], responses=WRITE
)
def rotate_api_key(p: Admin, key_id: Id) -> ApiKeyCreatedOut:
    _todo()


@router.delete("/api-keys/{key_id}", status_code=204, tags=["auth"], responses=WRITE)
def revoke_api_key(p: Admin, key_id: Id) -> None:
    _todo()
