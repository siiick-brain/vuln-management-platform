"""Release report. Open uses OPEN_STATES and verification counts use valid records only."""

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.enums import IngestStatus, Validity, VerificationType
from app.lifecycle.coverage import verification_pending
from app.lifecycle.states import ACCEPTED_STATES, OPEN_STATES, FindingState
from app.models import Finding, FindingLocation, Release, Scan, VerificationRecord
from app.schemas import ReleaseReportRow


def applying_scans(session: Session, asset_id: uuid.UUID) -> list[uuid.UUID]:
    return list(
        session.scalars(
            select(Scan.id)
            .where(Scan.asset_id == asset_id, Scan.ingest_status == IngestStatus.applying)
            .order_by(Scan.id)
        )
    )


def release_report(session: Session, asset_id: uuid.UUID | None) -> list[ReleaseReportRow]:
    q = select(Release).order_by(Release.asset_id, Release.sequence)
    if asset_id:
        q = q.where(Release.asset_id == asset_id)
    rows = []
    for rel in session.scalars(q):
        live = select(Finding).where(
            Finding.asset_id == rel.asset_id, Finding.status != FindingState.duplicate
        )
        first_seen = (
            select(FindingLocation.finding_id, func.min(Release.sequence).label("seq"))
            .join(Release, Release.id == FindingLocation.first_seen_release_id)
            .group_by(FindingLocation.finding_id)
            .subquery()
        )
        known = list(
            session.scalars(
                live.join(first_seen, first_seen.c.finding_id == Finding.id).where(
                    first_seen.c.seq <= rel.sequence
                )
            )
        )
        new = sum(
            1
            for f in known
            if session.scalar(select(first_seen.c.seq).where(first_seen.c.finding_id == f.id))
            == rel.sequence
        )
        fixed_here = [f for f in known if f.fix_release_id == rel.id]
        verified = session.execute(
            select(VerificationRecord.verification_type, func.count())
            .where(
                VerificationRecord.release_id == rel.id,
                VerificationRecord.validity == Validity.valid,
            )
            .group_by(VerificationRecord.verification_type)
        ).all()
        counts = {t: n for t, n in verified}
        applying = applying_scans(session, rel.asset_id)
        rows.append(
            ReleaseReportRow(
                asset_id=rel.asset_id,
                release_id=rel.id,
                release_name=rel.name,
                new=new,
                fixed=len(fixed_here),
                open=sum(1 for f in known if f.status in OPEN_STATES),
                accepted=sum(1 for f in known if f.status in ACCEPTED_STATES),
                verification_pending=sum(
                    1
                    for f in fixed_here
                    if f.status == FindingState.fixed and verification_pending(session, f)
                ),
                verified_independent=counts.get(VerificationType.independent, 0),
                verified_admin_override=counts.get(VerificationType.admin_override, 0),
                provisional=bool(applying),
                applying_scans=applying,
            )
        )
    return rows
