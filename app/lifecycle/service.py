"""Lifecycle operations. Every change takes the finding row lock first (ADR-007)."""

import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.audit import audit
from app.auth import Principal
from app.config import get_settings
from app.enums import EventKind, IngestStatus, Role, SupersededReason, Validity, VerificationType
from app.errors import AppError
from app.lifecycle.coverage import covers_location, digest_evidence, in_scope, presence_after
from app.lifecycle.interfaces import RecomputeCause
from app.lifecycle.states import Actor, FindingState, is_allowed
from app.models import (
    Finding,
    FindingLocation,
    LifecycleEvent,
    LocationPresence,
    MergeRecord,
    Release,
    Scan,
    User,
    VerificationRecord,
    VerificationScan,
)

S = FindingState


def lock_findings(session: Session, ids: Sequence[uuid.UUID]) -> list[Finding]:
    """Lock in ascending id order so concurrent multi-finding work cannot deadlock."""
    if session.get_bind().dialect.name == "postgresql":
        ms = int(get_settings().lock_timeout_ms)
        session.execute(text(f"SET LOCAL lock_timeout = {ms}"))
    try:
        rows = list(
            session.scalars(
                select(Finding)
                .where(Finding.id.in_(sorted(set(ids))))
                .order_by(Finding.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
    except OperationalError as exc:
        session.rollback()
        raise AppError(503, "lock_timeout", "finding is busy, retry", retryable=True) from exc
    return rows


def lock_live(session: Session, finding_id: uuid.UUID) -> Finding:
    rows = lock_findings(session, [finding_id])
    if not rows:
        raise AppError(404, "not_found", "finding not found")
    f = rows[0]
    if f.status == S.duplicate:
        raise AppError(409, "finding_merged", "finding was merged", survivor_id=f.merged_into_id)
    return f


def _event(
    session: Session, f: Finding, kind: EventKind, to: FindingState | None, **kw: Any
) -> LifecycleEvent:
    ev = LifecycleEvent(finding_id=f.id, kind=kind, from_state=f.status, to_state=to, **kw)
    session.add(ev)
    if to is not None:
        f.status = to
    return ev


def _transition(
    session: Session,
    f: Finding,
    to: FindingState,
    actor: Actor,
    trigger: str,
    kind: EventKind,
    **kw: Any,
) -> LifecycleEvent:
    if not is_allowed(f.status, to, actor, trigger):
        raise AppError(409, "invalid_transition", f"cannot {trigger} from {f.status.value}")
    return _event(session, f, kind, to, **kw)


def _actor(p: Principal) -> Actor:
    return Actor.admin if p.role == Role.admin else Actor.analyst


def assign(
    session: Session, finding_id: uuid.UUID, assignee_id: uuid.UUID, p: Principal
) -> Finding:
    f = lock_live(session, finding_id)
    if session.get(User, assignee_id) is None:
        raise AppError(404, "not_found", "assignee not found")
    trigger = "reassign" if f.status == S.assigned else "assign"
    _transition(
        session,
        f,
        S.assigned,
        _actor(p),
        trigger,
        EventKind.assigned,
        actor_user_id=p.user_id,
        detail={"assignee_id": str(assignee_id)},
    )
    f.assignee_id = assignee_id
    audit(
        session,
        "finding.assign",
        "finding",
        f.id,
        user_id=p.user_id,
        key_id=p.key_id,
        assignee_id=assignee_id,
    )
    session.commit()
    return f


def link_fix(
    session: Session,
    finding_id: uuid.UUID,
    release_id: uuid.UUID,
    version: str | None,
    p: Principal,
) -> Finding:
    f = lock_live(session, finding_id)
    release = session.get(Release, release_id)
    if release is None or release.asset_id != f.asset_id:
        raise AppError(404, "not_found", "release not found on this asset")
    _transition(
        session,
        f,
        S.fixed,
        _actor(p),
        "link_fix",
        EventKind.fix_linked,
        actor_user_id=p.user_id,
        detail={"release_id": str(release_id), "fixed_in_version": version},
    )
    f.fix_release_id, f.fixed_in_version = release_id, version
    audit(
        session,
        "finding.link_fix",
        "finding",
        f.id,
        user_id=p.user_id,
        key_id=p.key_id,
        release_id=release_id,
    )
    session.commit()
    return f


def relevant_applying_scans(
    session: Session, f: Finding, release: Release, digest: str
) -> list[uuid.UUID]:
    """ADR-003 relevant scan scope: applying, same asset, same digest or a higher release."""
    return list(
        session.scalars(
            select(Scan.id)
            .join(Release, Release.id == Scan.release_id)
            .where(
                Scan.asset_id == f.asset_id,
                Scan.ingest_status == IngestStatus.applying,
                (Scan.artifact_digest == digest) | (Release.sequence > release.sequence),
            )
            .order_by(Scan.id)
        )
    )


def verify(
    session: Session,
    finding_id: uuid.UUID,
    release_id: uuid.UUID,
    digest: str,
    vtype: VerificationType,
    justification: str | None,
    p: Principal,
) -> VerificationRecord:
    """Decision-time recheck under the finding lock. Stale page evidence never counts."""
    f = lock_live(session, finding_id)
    release = session.get(Release, release_id)
    if release is None or release.asset_id != f.asset_id:
        raise AppError(404, "not_found", "release not found on this asset")
    applying = relevant_applying_scans(session, f, release, digest)
    if applying:
        raise AppError(
            409,
            "scan_in_progress",
            "a relevant scan is still applying",
            retryable=True,
            scan_ids=applying,
        )
    if f.status != S.fixed or f.fix_release_id is None:
        raise AppError(409, "invalid_transition", f"cannot verify from {f.status.value}")
    locations = list(
        session.scalars(select(FindingLocation).where(FindingLocation.finding_id == f.id))
    )
    ev = digest_evidence(session, f, locations, digest)
    if ev.presence:
        raise AppError(409, "presence_on_digest", "a scan of this digest shows the vulnerability")
    if presence_after(session, f, [loc.id for loc in locations], release.sequence):
        raise AppError(
            409, "presence_in_later_release", "a later release still shows the vulnerability"
        )
    if not ev.covered:
        raise AppError(
            409, "coverage_incomplete", "scans of this digest do not cover every known location"
        )
    fix = session.get_one(Release, f.fix_release_id)
    if release.sequence < fix.sequence or release.artifact_digest != digest:
        raise AppError(
            409, "release_not_eligible", "release is before the fix or digest does not match"
        )
    if vtype == VerificationType.independent and p.user_id == f.assignee_id:
        raise AppError(409, "verifier_is_assignee", "the assignee cannot verify independently")
    if vtype == VerificationType.admin_override and (p.role != Role.admin or not justification):
        raise AppError(403, "forbidden", "admin_override needs the admin role and a justification")
    record = VerificationRecord(
        finding_id=f.id,
        release_id=release.id,
        artifact_digest=digest,
        verifier_id=p.user_id,
        assignee_id=f.assignee_id,
        verification_type=vtype,
        justification=justification,
    )
    session.add(record)
    session.flush()
    session.add_all(VerificationScan(verification_id=record.id, scan_id=s) for s in ev.scan_ids)
    _transition(
        session,
        f,
        S.verified,
        _actor(p),
        "verify",
        EventKind.verified,
        actor_user_id=p.user_id,
        verification_id=record.id,
        detail={"type": vtype.value, "digest": digest},
    )
    audit(
        session,
        "finding.verify",
        "finding",
        f.id,
        user_id=p.user_id,
        key_id=p.key_id,
        type=vtype.value,
        digest=digest,
        assignee_id=f.assignee_id,
        verification_id=record.id,
    )
    session.commit()
    return record


def _event_exists(
    session: Session, scan_id: uuid.UUID, finding_id: uuid.UUID, kind: EventKind
) -> bool:
    return (
        session.scalars(
            select(LifecycleEvent.id).where(
                LifecycleEvent.scan_id == scan_id,
                LifecycleEvent.finding_id == finding_id,
                LifecycleEvent.kind == kind,
            )
        ).first()
        is not None
    )


def finalize_findings(
    session: Session, scan_id: uuid.UUID, finding_ids: Sequence[uuid.UUID]
) -> None:
    scan = session.get_one(Scan, scan_id)
    release = session.get_one(Release, scan.release_id)
    for f in lock_findings(session, finding_ids):
        if f.status == S.duplicate:
            continue
        locations = list(
            session.scalars(select(FindingLocation).where(FindingLocation.finding_id == f.id))
        )
        rows = {
            r.location_id: r
            for r in session.scalars(
                select(LocationPresence).where(
                    LocationPresence.scan_id == scan.id,
                    LocationPresence.location_id.in_([loc.id for loc in locations]),
                )
            )
        }
        observed = any(r.present for r in rows.values())
        if in_scope(scan, f.ecosystem):
            # Absence by omission. These rows only count once the scan is applied.
            for loc in locations:
                if loc.id not in rows and covers_location(scan, loc):
                    session.add(
                        LocationPresence(
                            location_id=loc.id,
                            scan_id=scan.id,
                            release_id=release.id,
                            artifact_digest=scan.artifact_digest,
                            present=False,
                        )
                    )
        if (
            observed
            and f.status in (S.fixed, S.verified)
            and f.fix_release_id is not None
            and in_scope(scan, f.ecosystem)
            and release.sequence >= session.get_one(Release, f.fix_release_id).sequence
            and not _event_exists(session, scan.id, f.id, EventKind.reopened)
        ):
            # The one transition allowed before the scan is applied: it only ever widens "open".
            _transition(
                session,
                f,
                S.reopened,
                Actor.system,
                "presence_scan",
                EventKind.reopened,
                scan_id=scan.id,
                detail={"release_id": str(release.id)},
            )
    session.commit()


def recompute_state(
    session: Session,
    finding_id: uuid.UUID,
    *,
    cause: RecomputeCause,
    merge_record_id: uuid.UUID | None,
) -> FindingState:
    """Merge reconciliation from ADR-001 rules 1 to 5, using applied evidence only."""
    (f,) = lock_findings(session, [finding_id])
    # One merge operation can fold several findings; its records share an "op" id.
    op = session.get_one(MergeRecord, merge_record_id).detail["op"] if merge_record_id else None
    merges = [
        m
        for m in session.scalars(select(MergeRecord).where(MergeRecord.survivor_id == f.id))
        if m.detail.get("op") == op
    ]
    now = {
        "status": f.status.value,
        "fix_release_id": str(f.fix_release_id) if f.fix_release_id else None,
    }
    group = [
        merges[0].detail["survivor_before"] if merges else now,
        *(m.detail["before"] for m in merges),
    ]
    states = {g["status"] for g in group}
    rule: str
    target: FindingState
    fix_ids = [g["fix_release_id"] for g in group]
    if len(states) == 1 and next(iter(states)) in ("wont_fix", "false_positive", "risk_accepted"):
        rule, target = "4_same_dismissal", S(next(iter(states)))
    elif all(fix_ids):
        fixes = [session.get_one(Release, uuid.UUID(x)) for x in fix_ids]
        fix = max(fixes, key=lambda r: r.sequence)
        f.fix_release_id = fix.id
        locations = list(
            session.scalars(select(FindingLocation).where(FindingLocation.finding_id == f.id))
        )
        if presence_after(session, f, [loc.id for loc in locations], fix.sequence - 1):
            rule, target = "1_presence_after_fix", S.reopened
        else:
            target, rule = S.fixed, "3_no_valid_verification"
            for rec in session.scalars(
                select(VerificationRecord).where(
                    VerificationRecord.finding_id == f.id,
                    VerificationRecord.validity == Validity.valid,
                )
            ):
                rel = session.get_one(Release, rec.release_id)
                reason = None
                if rel.sequence < fix.sequence:
                    reason = SupersededReason.fix_release
                elif not digest_evidence(session, f, locations, rec.artifact_digest).covered:
                    reason = SupersededReason.coverage
                if reason:
                    rec.validity, rec.superseded_reason = Validity.superseded_by_merge, reason
                    _event(
                        session,
                        f,
                        EventKind.verification_superseded,
                        None,
                        verification_id=rec.id,
                        merge_record_id=merge_record_id,
                        detail={"reason": reason.value},
                    )
                else:
                    target, rule = S.verified, "3_verification_still_valid"
    else:
        f.fix_release_id = None
        was_fixed = states & {"fixed", "verified"}
        rule = "2_partial_fix_link"
        target = S.reopened if was_fixed else (S.assigned if f.assignee_id else S.found)
    _event(
        session,
        f,
        EventKind.merge,
        target,
        merge_record_id=merge_record_id,
        detail={"cause": cause, "rule": rule},
    )
    return target
