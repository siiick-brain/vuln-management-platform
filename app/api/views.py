"""Model to response conversion and signed keyset cursors."""

import base64
import hashlib
import hmac
import json
import uuid
from decimal import Decimal
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.enums import IngestStatus
from app.errors import AppError
from app.lifecycle.coverage import verification_pending
from app.lifecycle.states import FindingState
from app.models import (
    Finding,
    FindingAlias,
    FindingLocation,
    LocationPresence,
    Scan,
    ScoreHistory,
    VerificationRecord,
    VerificationScan,
)
from app.reports import applying_scans
from app.schemas import (
    ContributionOut,
    FindingOut,
    LocationOut,
    PresenceOut,
    ScoreEntryOut,
    VerificationOut,
)


def _key() -> bytes:
    pepper = get_settings().api_key_pepper.get_secret_value().encode()
    return hmac.new(pepper, b"cursor-v1", hashlib.sha256).digest()


def encode_cursor(data: dict[str, Any]) -> str:
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    sig = hmac.new(_key(), raw, hashlib.sha256).digest()[:16]
    return (
        base64.urlsafe_b64encode(raw).decode().rstrip("=")
        + "."
        + base64.urlsafe_b64encode(sig).decode().rstrip("=")
    )


def decode_cursor(cursor: str, filters: dict[str, Any]) -> dict[str, Any]:
    """Reject tampered cursors and cursors issued for a different filter set."""
    try:
        body, sig = cursor.split(".")
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        given = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
        data: dict[str, Any] = json.loads(raw)
    except ValueError as exc:
        raise AppError(400, "invalid_cursor", "cursor is malformed") from exc
    if not hmac.compare_digest(hmac.new(_key(), raw, hashlib.sha256).digest()[:16], given):
        raise AppError(400, "invalid_cursor", "cursor signature does not match")
    if data.get("f") != filters:
        raise AppError(400, "invalid_cursor", "cursor belongs to a different query")
    return data


def merged_redirect(f: Finding, suffix: str = "") -> AppError:
    return AppError(
        308,
        "finding_merged",
        "finding was merged; follow Location",
        survivor_id=f.merged_into_id,
        headers={"Location": f"/findings/{f.merged_into_id}{suffix}"},
    )


def get_readable(session: Session, finding_id: uuid.UUID, suffix: str = "") -> Finding:
    f = session.get(Finding, finding_id)
    if f is None:
        raise AppError(404, "not_found", "finding not found")
    if f.status == FindingState.duplicate:
        raise merged_redirect(f, suffix)
    return f


def finding_out(
    session: Session,
    f: Finding,
    applying: list[uuid.UUID] | None = None,
    aliases: list[str] | None = None,
) -> FindingOut:
    if aliases is None:
        aliases = sorted(
            session.scalars(select(FindingAlias.alias).where(FindingAlias.finding_id == f.id))
        )
    return FindingOut(
        id=f.id,
        asset_id=f.asset_id,
        purl_identity=f.purl_identity,
        aliases=aliases,
        status=f.status,
        verification_pending=f.status == FindingState.fixed and verification_pending(session, f),
        assignee_id=f.assignee_id,
        fix_release_id=f.fix_release_id,
        fixed_in_version=f.fixed_in_version,
        risk_accepted_until=f.risk_accepted_until,
        score=Decimal(f.score_bp) / 100,
        score_version=f.score_version,
        impact_status=f.impact_status,
        sla_due_at=f.sla_due_at,
        first_seen_at=f.first_seen_at,
        applying_scans=applying if applying is not None else applying_scans(session, f.asset_id),
    )


def locations_out(session: Session, f: Finding) -> list[LocationOut]:
    out = []
    for loc in session.scalars(
        select(FindingLocation)
        .where(FindingLocation.finding_id == f.id)
        .order_by(FindingLocation.created_at)
    ):
        presence = [
            PresenceOut(
                release_id=p.release_id,
                artifact_digest=p.artifact_digest,
                scan_id=p.scan_id,
                present=p.present,
            )
            for p in session.scalars(
                select(LocationPresence)
                .where(LocationPresence.location_id == loc.id)
                .order_by(LocationPresence.recorded_at)
            )
        ]
        out.append(
            LocationOut(
                id=loc.id,
                path=loc.path,
                layer=loc.layer,
                first_seen_release_id=loc.first_seen_release_id,
                last_seen_release_id=loc.last_seen_release_id,
                presence=presence,
            )
        )
    return out


def score_entry(h: ScoreHistory) -> ScoreEntryOut:
    return ScoreEntryOut(
        effective_at=h.effective_at,
        score_version=h.score_version,
        score=Decimal(h.score_bp) / 100,
        inputs=h.inputs,
        inputs_hash=h.inputs_hash,
        contributions=[
            ContributionOut(
                component=c["component"],
                raw=c["raw"],
                normalized=Decimal(c["normalized"]),
                weight=Decimal(c["weight"]),
                points=Decimal(c["points"]),
                missing=c["missing"],
            )
            for c in h.contributions["parts"]
        ],
        reason=h.reason,
        changed_fields=h.changed_fields,
    )


def verification_out(session: Session, r: VerificationRecord) -> VerificationOut:
    scans = sorted(
        session.scalars(
            select(VerificationScan.scan_id).where(VerificationScan.verification_id == r.id)
        )
    )
    return VerificationOut(
        id=r.id,
        finding_id=r.finding_id,
        release_id=r.release_id,
        artifact_digest=r.artifact_digest,
        scan_ids=scans,
        verifier_id=r.verifier_id,
        verification_type=r.verification_type,
        validity=r.validity,
        superseded_reason=r.superseded_reason,
        decided_at=r.decided_at,
    )


def page_context(
    session: Session, findings: list[Finding]
) -> tuple[dict[uuid.UUID, list[str]], dict[uuid.UUID, list[uuid.UUID]]]:
    """Aliases and applying scans for a whole page in two queries instead of two per row."""
    aliases: dict[uuid.UUID, list[str]] = {f.id: [] for f in findings}
    for fid, alias in session.execute(
        select(FindingAlias.finding_id, FindingAlias.alias)
        .where(FindingAlias.finding_id.in_(list(aliases)))
        .order_by(FindingAlias.alias)
    ):
        aliases[fid].append(alias)
    applying: dict[uuid.UUID, list[uuid.UUID]] = {f.asset_id: [] for f in findings}
    for asset_id, scan_id in session.execute(
        select(Scan.asset_id, Scan.id)
        .where(Scan.asset_id.in_(list(applying)), Scan.ingest_status == IngestStatus.applying)
        .order_by(Scan.id)
    ):
        applying[asset_id].append(scan_id)
    return aliases, applying
