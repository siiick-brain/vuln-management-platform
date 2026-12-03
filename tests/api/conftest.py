import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.enums import Criticality, DataSensitivity, Exposure
from app.lifecycle.states import FindingState
from app.models import Asset, AuditLog, Finding

ASSET_BODY = {
    "name": "svc",
    "criticality": "high",
    "exposure": "public",
    "data_sensitivity": "internal",
}


def make_asset(db: Session, name: str = "svc") -> uuid.UUID:
    a = Asset(
        name=name,
        criticality=Criticality.high,
        exposure=Exposure.public,
        data_sensitivity=DataSensitivity.internal,
    )
    db.add(a)
    db.commit()
    return a.id


def make_finding(
    db: Session,
    asset_id: uuid.UUID,
    status: FindingState = FindingState.found,
    merged_into: uuid.UUID | None = None,
) -> uuid.UUID:
    f = Finding(
        asset_id=asset_id,
        purl_identity=f"pkg:npm/left-pad@{uuid.uuid4().hex[:6]}",
        ecosystem="npm",
        status=status,
        merged_into_id=merged_into,
    )
    db.add(f)
    db.commit()
    return f.id


def count(db: Session, model: Any) -> int:
    db.expire_all()
    return db.scalar(select(func.count()).select_from(model)) or 0


def audit_actions(db: Session) -> list[str]:
    db.expire_all()
    return list(db.scalars(select(AuditLog.action).order_by(AuditLog.id)))
