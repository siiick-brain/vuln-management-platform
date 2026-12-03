"""Release trend report. Open uses OPEN_STATES and verification counts use valid records only.

The whole report runs a fixed number of queries whatever the finding count, so it
stays usable at 500 assets: findings are streamed once and folded per asset.

A finding counts as open in release R when it was first seen at or before R and is
open now, or when it is verified now and its earliest valid verification belongs to
a release after R. Dismissal and acceptance are not tied to a release, so those
findings never count as open. The latest row of an asset therefore equals the API
`status=open` count for that asset.
"""

import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.enums import IngestStatus, Validity, VerificationType
from app.lifecycle.coverage import _coverage
from app.lifecycle.states import ACCEPTED_STATES, OPEN_STATES, FindingState
from app.models import (
    Asset,
    Finding,
    FindingLocation,
    LocationPresence,
    Release,
    Scan,
    VerificationRecord,
)
from app.schemas import ReleaseReportRow


@dataclass
class TrendRow:
    asset_id: uuid.UUID
    asset_name: str
    release_id: uuid.UUID
    release_name: str
    sequence: int
    new: int = 0
    fixed: int = 0
    open: int = 0
    accepted: int = 0
    verification_pending: int = 0
    sla_breaches: int = 0
    verified_independent: int = 0
    verified_admin_override: int = 0
    mttr_hours: float | None = None
    provisional: bool = False
    applying_scans: list[uuid.UUID] = field(default_factory=list)


def applying_scans(session: Session, asset_id: uuid.UUID) -> list[uuid.UUID]:
    return list(
        session.scalars(
            select(Scan.id)
            .where(Scan.asset_id == asset_id, Scan.ingest_status == IngestStatus.applying)
            .order_by(Scan.id)
        )
    )


def pending_finding_ids(session: Session, asset_id: uuid.UUID | None) -> set[uuid.UUID]:
    """Bulk form of coverage.verification_pending for every finding in state fixed.

    Same inputs and the same rule, loaded in five queries instead of per finding.
    """
    fixed = select(Finding).where(
        Finding.status == FindingState.fixed, Finding.fix_release_id.is_not(None)
    )
    if asset_id:
        fixed = fixed.where(Finding.asset_id == asset_id)
    findings = list(session.scalars(fixed))
    if not findings:
        return set()
    ids = fixed.with_only_columns(Finding.id)
    locs: dict[uuid.UUID, list[FindingLocation]] = defaultdict(list)
    for loc in session.scalars(select(FindingLocation).where(FindingLocation.finding_id.in_(ids))):
        locs[loc.finding_id].append(loc)
    present = set(
        session.execute(
            select(LocationPresence.location_id, LocationPresence.artifact_digest)
            .join(FindingLocation, FindingLocation.id == LocationPresence.location_id)
            .where(FindingLocation.finding_id.in_(ids), LocationPresence.present.is_(True))
            .distinct()
        )
    )
    assets = fixed.with_only_columns(Finding.asset_id)
    scans: dict[tuple[uuid.UUID, str], list[Scan]] = defaultdict(list)
    for s in session.scalars(select(Scan).where(Scan.asset_id.in_(assets)).order_by(Scan.id)):
        scans[(s.asset_id, s.artifact_digest)].append(s)
    built: dict[uuid.UUID, list[Release]] = defaultdict(list)
    seq: dict[uuid.UUID, int] = {}
    for r in session.scalars(select(Release).where(Release.asset_id.in_(assets))):
        seq[r.id] = r.sequence
        if r.artifact_digest is not None:
            built[r.asset_id].append(r)
    pending = set()
    for f in findings:
        assert f.fix_release_id is not None
        fl = locs[f.id]
        loc_ids = [loc.id for loc in fl]
        done = False
        for r in built[f.asset_id]:
            if r.sequence < seq[f.fix_release_id]:
                continue
            assert r.artifact_digest is not None
            covered = _coverage(scans[(f.asset_id, r.artifact_digest)], f, fl)[0]
            if covered and not any((i, r.artifact_digest) in present for i in loc_ids):
                done = True
                break
        if not done:
            pending.add(f.id)
    return pending


def _releases(session: Session, asset_id: uuid.UUID | None) -> list[tuple[Release, str]]:
    q = (
        select(Release, Asset.name)
        .join(Asset, Asset.id == Release.asset_id)
        .order_by(Release.asset_id, Release.sequence)
    )
    if asset_id:
        q = q.where(Release.asset_id == asset_id)
    return [(r, name) for r, name in session.execute(q)]


def _findings(
    asset_id: uuid.UUID | None,
) -> Select[uuid.UUID, uuid.UUID, FindingState, uuid.UUID | None, datetime | None, datetime, int]:
    first_seq = func.min(Release.sequence)
    q = (
        select(
            Finding.id,
            Finding.asset_id,
            Finding.status,
            Finding.fix_release_id,
            Finding.sla_due_at,
            Finding.first_seen_at,
            first_seq,
        )
        .join(FindingLocation, FindingLocation.finding_id == Finding.id)
        .join(Release, Release.id == FindingLocation.first_seen_release_id)
        .where(Finding.status != FindingState.duplicate)
        .group_by(
            Finding.id,
            Finding.asset_id,
            Finding.status,
            Finding.fix_release_id,
            Finding.sla_due_at,
            Finding.first_seen_at,
        )
    )
    if asset_id:
        q = q.where(Finding.asset_id == asset_id)
    return q


def trend_rows(
    session: Session, asset_id: uuid.UUID | None = None, now: datetime | None = None
) -> list[TrendRow]:
    now = now or utcnow()
    releases = _releases(session, asset_id)
    rows = [TrendRow(r.asset_id, name, r.id, r.name, r.sequence) for r, name in releases]
    by_asset: dict[uuid.UUID, list[TrendRow]] = defaultdict(list)
    for row in rows:
        by_asset[row.asset_id].append(row)
    index = {
        (row.asset_id, row.sequence): i for rs in by_asset.values() for i, row in enumerate(rs)
    }
    rel_index = {row.release_id: index[(row.asset_id, row.sequence)] for row in rows}
    # A release's period ends when the next release of the asset is created.
    period_end: dict[uuid.UUID, list[datetime]] = {}
    created = {r.id: r.created_at for r, _ in releases}
    for a, rs in by_asset.items():
        period_end[a] = [created[x.release_id] for x in rs[1:]] + [now]

    vq = (
        select(
            VerificationRecord.finding_id,
            VerificationRecord.release_id,
            VerificationRecord.verification_type,
            VerificationRecord.decided_at,
        )
        .join(Finding, Finding.id == VerificationRecord.finding_id)
        .where(VerificationRecord.validity == Validity.valid)
        .order_by(VerificationRecord.decided_at, VerificationRecord.id)
    )
    if asset_id:
        vq = vq.where(Finding.asset_id == asset_id)
    earliest: dict[uuid.UUID, tuple[uuid.UUID, datetime]] = {}
    counts: dict[tuple[uuid.UUID, VerificationType], int] = defaultdict(int)
    for fid, rid, vtype, decided in session.execute(vq):
        counts[(rid, vtype)] += 1
        earliest.setdefault(fid, (rid, decided))

    pending = pending_finding_ids(session, asset_id)
    aq = select(Scan.asset_id, Scan.id).where(Scan.ingest_status == IngestStatus.applying)
    if asset_id:
        aq = aq.where(Scan.asset_id == asset_id)
    applying: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
    for a, sid in session.execute(aq.order_by(Scan.id)):
        applying[a].append(sid)

    open_diff: dict[uuid.UUID, list[int]] = {a: [0] * (len(rs) + 1) for a, rs in by_asset.items()}
    acc_diff: dict[uuid.UUID, list[int]] = {a: [0] * (len(rs) + 1) for a, rs in by_asset.items()}
    repair: dict[uuid.UUID, list[float]] = defaultdict(list)
    stream = session.execute(_findings(asset_id).execution_options(yield_per=5000))
    for fid, aid, status, fix_id, due, first_seen, seq in stream:
        rs = by_asset[aid]
        start = index[(aid, seq)]
        rs[start].new += 1
        if fix_id in rel_index:
            rs[rel_index[fix_id]].fixed += 1
            if status == FindingState.fixed and fid in pending:
                rs[rel_index[fix_id]].verification_pending += 1
        if status in ACCEPTED_STATES:
            acc_diff[aid][start] += 1
        verified_at = earliest.get(fid)
        if verified_at:
            hours = (verified_at[1] - first_seen).total_seconds() / 3600
            repair[verified_at[0]].append(hours)
        if status in OPEN_STATES:
            end = len(rs)
        elif status == FindingState.verified and verified_at:
            end = max(start, rel_index.get(verified_at[0], start))
        else:
            end = start
        open_diff[aid][start] += 1
        open_diff[aid][end] -= 1
        if due is not None:
            for i in range(start, end):
                if due < period_end[aid][i]:
                    rs[i].sla_breaches += 1

    for a, rs in by_asset.items():
        running_open = running_acc = 0
        for i, row in enumerate(rs):
            running_open += open_diff[a][i]
            running_acc += acc_diff[a][i]
            row.open, row.accepted = running_open, running_acc
            row.verified_independent = counts[(row.release_id, VerificationType.independent)]
            row.verified_admin_override = counts[(row.release_id, VerificationType.admin_override)]
            durations = repair.get(row.release_id)
            row.mttr_hours = round(sum(durations) / len(durations), 1) if durations else None
            row.applying_scans = applying.get(a, [])
            row.provisional = bool(row.applying_scans)
    return rows


def release_report(session: Session, asset_id: uuid.UUID | None) -> list[ReleaseReportRow]:
    return to_release_rows(trend_rows(session, asset_id))


def to_release_rows(rows: Sequence[TrendRow]) -> list[ReleaseReportRow]:
    return [
        ReleaseReportRow(
            asset_id=r.asset_id,
            release_id=r.release_id,
            release_name=r.release_name,
            new=r.new,
            fixed=r.fixed,
            open=r.open,
            accepted=r.accepted,
            verification_pending=r.verification_pending,
            verified_independent=r.verified_independent,
            verified_admin_override=r.verified_admin_override,
            provisional=r.provisional,
            applying_scans=r.applying_scans,
        )
        for r in rows
    ]
