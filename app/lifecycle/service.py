"""Lifecycle operations. Every change takes the finding row lock first (ADR-007)."""

import uuid
from collections.abc import Sequence
from datetime import datetime
from typing import Any, Literal

from sqlalchemy import select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.audit import audit
from app.auth import Principal
from app.config import get_settings
from app.db import utcnow
from app.enums import EventKind, IngestStatus, Role, SupersededReason, Validity, VerificationType
from app.errors import AppError
from app.lifecycle.coverage import (
    cited_scans_cover,
    covers_location,
    digest_evidence,
    in_scope,
    presence_after,
    refresh_mark,
)
from app.lifecycle.interfaces import RecomputeCause
from app.lifecycle.sla import due_at
from app.lifecycle.states import OPEN_STATES, TRANSITIONS, Actor, FindingState, Transition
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
from app.triage.feeds import load_feeds
from app.triage.scoring import build_inputs, prioritizer

S = FindingState

MIN_OVERRIDE_JUSTIFICATION = 20
# shortcut: expiry locks up to this many findings per transaction; tune at many thousands.
EXPIRY_BATCH = 500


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


def _rows_for(source: FindingState, target: FindingState, trigger: str) -> list[Transition]:
    return [t for t in TRANSITIONS if (t.source, t.target, t.trigger) == (source, target, trigger)]


def _transition(
    session: Session,
    f: Finding,
    to: FindingState,
    actor: Actor,
    trigger: str,
    kind: EventKind,
    **kw: Any,
) -> LifecycleEvent:
    rows = _rows_for(f.status, to, trigger)
    if not rows:
        raise AppError(409, "invalid_transition", f"cannot {trigger} from {f.status.value}")
    if not any(actor in t.actors for t in rows):
        raise AppError(403, "forbidden", f"{actor.value} may not {trigger}")
    if to == S.reopened:
        _start_sla(session, f, utcnow())
    return _event(session, f, kind, to, **kw)


def _actor(p: Principal) -> Actor:
    return Actor.admin if p.role == Role.admin else Actor.analyst


def _start_sla(session: Session, f: Finding, start: datetime) -> None:
    """Due date from the current inputs, so a new finding is not banded on a zero score."""
    score = prioritizer().score(build_inputs(session, f)).score
    f.sla_due_at = due_at(int(score * 100), start)


def _audit(session: Session, action: str, f: Finding, p: Principal | None, **detail: Any) -> None:
    audit(
        session,
        action,
        "finding",
        f.id,
        user_id=p.user_id if p else None,
        key_id=p.key_id if p else None,
        actor="system" if p is None else p.role.value,
        **detail,
    )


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
    _audit(session, "finding.assign", f, p, assignee_id=assignee_id)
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
    _audit(session, "finding.link_fix", f, p, release_id=release_id, fixed_in_version=version)
    session.commit()
    return f


def withdraw_fix(session: Session, finding_id: uuid.UUID, p: Principal) -> Finding:
    f = lock_live(session, finding_id)
    target = S.assigned if f.assignee_id else S.found
    old = f.fix_release_id
    _transition(
        session,
        f,
        target,
        _actor(p),
        "withdraw_fix",
        EventKind.fix_withdrawn,
        actor_user_id=p.user_id,
        detail={"release_id": str(old) if old else None},
    )
    f.fix_release_id, f.fixed_in_version = None, None
    _audit(session, "finding.withdraw_fix", f, p, release_id=old)
    session.commit()
    return f


def dismiss(
    session: Session,
    finding_id: uuid.UUID,
    state: Literal["wont_fix", "false_positive"],
    reason: str,
    p: Principal,
) -> Finding:
    f = lock_live(session, finding_id)
    _transition(
        session,
        f,
        S(state),
        _actor(p),
        "dismiss",
        EventKind.dismissed,
        actor_user_id=p.user_id,
        detail={"reason": reason},
    )
    _audit(session, "finding.dismiss", f, p, state=state, reason=reason)
    session.commit()
    return f


def accept_risk(
    session: Session, finding_id: uuid.UUID, until: datetime, reason: str, p: Principal
) -> Finding:
    if until <= utcnow():
        raise AppError(422, "invalid_until", "acceptance expiry must be in the future")
    f = lock_live(session, finding_id)
    _transition(
        session,
        f,
        S.risk_accepted,
        _actor(p),
        "accept_risk",
        EventKind.risk_accepted,
        actor_user_id=p.user_id,
        detail={"until": until.isoformat(), "reason": reason},
    )
    f.risk_accepted_until = until
    _audit(session, "finding.accept_risk", f, p, until=until.isoformat(), reason=reason)
    session.commit()
    return f


def revoke(session: Session, finding_id: uuid.UUID, p: Principal) -> Finding:
    """Revoke a dismissal (analyst or admin) or a risk acceptance (admin only)."""
    f = lock_live(session, finding_id)
    was = f.status
    trigger = "revoke_acceptance" if was == S.risk_accepted else "revoke_dismissal"
    _transition(
        session,
        f,
        S.reopened,
        _actor(p),
        trigger,
        EventKind.dismissal_revoked,
        actor_user_id=p.user_id,
        detail={"revoked": was.value},
    )
    f.risk_accepted_until = None
    _audit(session, "finding.revoke", f, p, revoked=was.value)
    session.commit()
    return f


def expire_risk_acceptances(session: Session, now: datetime | None = None) -> list[uuid.UUID]:
    """Move every passed acceptance to reopened. Safe to run concurrently and repeatedly."""
    now = now or utcnow()
    load_feeds()  # file I/O before any finding lock is held
    expired: list[uuid.UUID] = []
    while True:
        q = select(Finding.id).where(
            Finding.status == S.risk_accepted, Finding.risk_accepted_until <= now
        )
        if expired:
            q = q.where(Finding.id.not_in(expired))
        ids = list(session.scalars(q.order_by(Finding.id).limit(EXPIRY_BATCH)))
        if not ids:
            return expired
        for f in lock_findings(session, ids):
            expired.append(f.id)
            # Re-read under the lock: a concurrent run or a revoke may have got here first.
            until = f.risk_accepted_until
            if f.status != S.risk_accepted or until is None or until > now:
                continue
            _transition(
                session,
                f,
                S.reopened,
                Actor.system,
                "risk_expired",
                EventKind.risk_expired,
                detail={"until": until.isoformat()},
            )
            f.risk_accepted_until = None
            _audit(session, "finding.risk_expired", f, None, until=until.isoformat())
        session.commit()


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
    if vtype == VerificationType.admin_override:
        if p.role != Role.admin:
            raise AppError(403, "forbidden", "admin_override needs the admin role")
        if len((justification or "").strip()) < MIN_OVERRIDE_JUSTIFICATION:
            raise AppError(
                422,
                "justification_required",
                f"admin_override needs a justification of {MIN_OVERRIDE_JUSTIFICATION}+ chars",
            )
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
    # Brought current under the lock so evidence that set the current state is visible here.
    refresh_mark(session, f)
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
    if f.status != S.fixed or f.fix_release_id is None:
        raise AppError(409, "invalid_transition", f"cannot verify from {f.status.value}")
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
    record = VerificationRecord(
        finding_id=f.id,
        release_id=release.id,
        artifact_digest=digest,
        verifier_id=p.user_id,
        assignee_id=f.assignee_id,
        verification_type=vtype,
        justification=justification if vtype == VerificationType.admin_override else None,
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
    _audit(
        session,
        "finding.verify",
        f,
        p,
        type=vtype.value,
        digest=digest,
        verifier_id=p.user_id,
        assignee_id=f.assignee_id,
        verification_id=record.id,
        scan_ids=[str(s) for s in ev.scan_ids],
    )
    session.commit()
    return record


def abandon_scan(session: Session, scan_id: uuid.UUID, reason: str, p: Principal) -> Scan:
    """ADR-007 rule 5. Reopens already committed stay, with their events."""
    scan = session.get(Scan, scan_id, with_for_update=True)
    if scan is None:
        raise AppError(404, "not_found", "scan not found")
    if scan.ingest_status not in (IngestStatus.pending, IngestStatus.applying):
        raise AppError(409, "invalid_state", f"scan is {scan.ingest_status.value}")
    was = scan.ingest_status
    scan.ingest_status = IngestStatus.failed
    audit(
        session,
        "scan.abandon",
        "scan",
        scan.id,
        user_id=p.user_id,
        key_id=p.key_id,
        reason=reason,
        was=was.value,
        apply_cursor=str(scan.apply_cursor) if scan.apply_cursor else None,
    )
    session.commit()
    return scan


def mark_scan_applied(session: Session, scan_id: uuid.UUID) -> None:
    """Advance the evidence marks a scan feeds. Called once the scan is applied.

    Finalize runs while the scan is still applying, when its evidence must not count
    yet, so this is the point where the mark can include it.
    """
    scan = session.get_one(Scan, scan_id)
    if scan.ingest_status != IngestStatus.applied:
        return
    ids = session.scalars(
        select(FindingLocation.finding_id)
        .join(LocationPresence, LocationPresence.location_id == FindingLocation.id)
        .where(LocationPresence.scan_id == scan_id)
    )
    for f in lock_findings(session, list(set(ids))):
        refresh_mark(session, f)
    session.commit()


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
    load_feeds()  # file I/O before any finding lock is held
    scan = session.get_one(Scan, scan_id)
    release = session.get_one(Release, scan.release_id)
    for f in lock_findings(session, finding_ids):
        if f.status == S.duplicate:
            continue
        mark = refresh_mark(session, f)
        locations = list(
            session.scalars(select(FindingLocation).where(FindingLocation.finding_id == f.id))
        )
        mine = {
            r.location_id: r.present
            for r in session.scalars(
                select(LocationPresence).where(
                    LocationPresence.scan_id == scan.id,
                    LocationPresence.location_id.in_([loc.id for loc in locations]),
                )
            )
        }
        qualifies = in_scope(scan, f.ecosystem)
        if qualifies:
            # Absence by omission. These rows only count once the scan is applied.
            for loc in locations:
                if loc.id not in mine and covers_location(scan, loc):
                    session.add(
                        LocationPresence(
                            location_id=loc.id,
                            scan_id=scan.id,
                            release_id=release.id,
                            artifact_digest=scan.artifact_digest,
                            present=False,
                        )
                    )
                    mine[loc.id] = False
        _report_conflicts(session, f, scan, locations, mine)
        present = [loc for loc in locations if mine.get(loc.id)]
        _record_new_locations(session, f, scan, present, len(locations))
        if f.sla_due_at is None and f.status in OPEN_STATES:
            _start_sla(session, f, f.first_seen_at)
        fix = session.get(Release, f.fix_release_id) if f.fix_release_id else None
        if (
            present
            and qualifies
            and f.status in (S.fixed, S.verified)
            and fix is not None
            and release.sequence >= fix.sequence
            # A scan of a release below the high-water mark is presence evidence only.
            and (mark is None or release.sequence >= mark.release_sequence)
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
                detail={
                    "release_id": str(release.id),
                    "artifact_digest": scan.artifact_digest,
                    "locations": sorted(loc.location_key for loc in present),
                },
            )
            _audit(session, "finding.reopen", f, None, scan_id=scan.id, release_id=release.id)
    session.commit()


def _report_conflicts(
    session: Session,
    f: Finding,
    scan: Scan,
    locations: Sequence[FindingLocation],
    mine: dict[uuid.UUID, bool],
) -> None:
    """Two scans of one digest disagreeing on a location. Presence wins (ADR-006)."""
    if not mine:
        return
    clashes = [
        (loc_id, other)
        for loc_id, present, other in session.execute(
            select(
                LocationPresence.location_id, LocationPresence.present, LocationPresence.scan_id
            ).where(
                LocationPresence.location_id.in_(list(mine)),
                LocationPresence.artifact_digest == scan.artifact_digest,
                LocationPresence.scan_id != scan.id,
            )
        )
        if present != mine[loc_id]
    ]
    if not clashes or _event_exists(session, scan.id, f.id, EventKind.evidence_conflict):
        return
    keys = {loc.id: loc.location_key for loc in locations}
    _event(
        session,
        f,
        EventKind.evidence_conflict,
        None,
        scan_id=scan.id,
        detail={
            "artifact_digest": scan.artifact_digest,
            "locations": sorted({keys[loc_id] for loc_id, _ in clashes}),
            "other_scan_ids": sorted({str(o) for _, o in clashes}),
            "resolution": "presence_wins",
        },
    )


def _record_new_locations(
    session: Session, f: Finding, scan: Scan, present: Sequence[FindingLocation], known: int
) -> None:
    """Flag copies first seen by this scan on a finding that already had other locations."""
    if not present or known == len(present):
        return
    seen_before = set(
        session.scalars(
            select(LocationPresence.location_id).where(
                LocationPresence.location_id.in_([loc.id for loc in present]),
                LocationPresence.scan_id != scan.id,
            )
        )
    )
    new = sorted(loc.location_key for loc in present if loc.id not in seen_before)
    if new and not _event_exists(session, scan.id, f.id, EventKind.location_added):
        _event(
            session, f, EventKind.location_added, None, scan_id=scan.id, detail={"locations": new}
        )


def _current_verifications(
    session: Session, group: Sequence[dict[str, Any]]
) -> list[VerificationRecord]:
    """The sign-off each verified member stood on. Records from before a reopen are history."""
    out = []
    for g in group:
        if g["status"] != S.verified.value:
            continue
        vid = session.scalars(
            select(LifecycleEvent.verification_id)
            .where(
                LifecycleEvent.finding_id == uuid.UUID(g["id"]),
                LifecycleEvent.kind == EventKind.verified,
            )
            .order_by(LifecycleEvent.id.desc())
            .limit(1)
        ).first()
        rec = session.get(VerificationRecord, vid) if vid else None
        if rec is not None and rec.validity == Validity.valid:
            out.append(rec)
    return out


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
        "id": str(f.id),
        "status": f.status.value,
        "fix_release_id": str(f.fix_release_id) if f.fix_release_id else None,
    }
    group = [
        merges[0].detail["survivor_before"] if merges else now,
        *(m.detail["before"] for m in merges),
    ]
    refresh_mark(session, f)
    states = {g["status"] for g in group}
    rule: str
    target: FindingState
    fix_ids = [g["fix_release_id"] for g in group]
    if len(states) == 1 and next(iter(states)) in ("wont_fix", "false_positive", "risk_accepted"):
        rule, target = "4_same_dismissal", S(next(iter(states)))
        if target == S.risk_accepted:
            untils = [
                u
                for g in group
                if (u := session.get_one(Finding, uuid.UUID(g["id"])).risk_accepted_until)
            ]
            f.risk_accepted_until = min(untils, default=None)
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
            for rec in _current_verifications(session, group):
                rel = session.get_one(Release, rec.release_id)
                reason = None
                if rel.sequence < fix.sequence:
                    reason = SupersededReason.fix_release
                elif not cited_scans_cover(session, f, locations, rec.id):
                    reason = SupersededReason.coverage
                if reason is None:
                    target, rule = S.verified, "3_verification_still_valid"
                    continue
                rec.validity, rec.superseded_reason = Validity.superseded_by_merge, reason
                rec.superseded_at = utcnow()
                _event(
                    session,
                    f,
                    EventKind.verification_superseded,
                    None,
                    verification_id=rec.id,
                    merge_record_id=merge_record_id,
                    detail={"reason": reason.value},
                )
                _audit(
                    session,
                    "verification.superseded",
                    f,
                    None,
                    verification_id=rec.id,
                    reason=reason.value,
                    merge_record_id=merge_record_id,
                )
    else:
        f.fix_release_id = None
        was_fixed = states & {"fixed", "verified"}
        rule = "2_partial_fix_link"
        target = S.reopened if was_fixed else (S.assigned if f.assignee_id else S.found)
    if target != S.risk_accepted:
        f.risk_accepted_until = None
    _event(
        session,
        f,
        EventKind.merge,
        target,
        merge_record_id=merge_record_id,
        detail={"cause": cause, "rule": rule},
    )
    return target
