import hashlib
import io
import uuid
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth import Principal, issue_key
from app.enums import Criticality, DataSensitivity, Exposure, Role
from app.ingest.protocol import NormalizedRecord
from app.ingest.service import Format, ingest
from app.lifecycle.states import FindingState
from app.models import Asset, Finding, FindingAlias, LifecycleEvent, ScoreHistory, User
from app.triage.matching import match_record

MERGE_FX = Path("tests/fixtures/merge")
ALPINE_FX = Path("tests/fixtures/alpine")


def digest(n: int) -> str:
    return "sha256:" + f"{n:x}".rjust(64, "0")


def make_asset(
    db: Session,
    name: str = "app",
    *,
    exposure: Exposure = Exposure.internal,
    criticality: Criticality = Criticality.high,
    sensitivity: DataSensitivity = DataSensitivity.internal,
) -> Asset:
    a = Asset(name=name, criticality=criticality, exposure=exposure, data_sensitivity=sensitivity)
    db.add(a)
    db.commit()
    return a


def make_principal(db: Session, name: str = "analyst", role: Role = Role.analyst) -> Principal:
    user = User(name=name, role=role)
    db.add(user)
    db.flush()
    key, _ = issue_key(db, user, role)
    db.commit()
    return Principal(user_id=user.id, key_id=key.id, role=role)


def upload(
    db: Session,
    asset: Asset,
    release: str,
    path: Path,
    fmt: Format,
    dig: str,
    p: Principal,
) -> uuid.UUID:
    data = path.read_bytes()
    scan, _ = ingest(
        db,
        asset_id=asset.id,
        release_name=release,
        fmt=fmt,
        body=io.BytesIO(data),
        size=len(data),
        content_hash=hashlib.sha256(data).hexdigest(),
        digest=dig,
        p=p,
    )
    return scan.id


def record(
    vuln_id: str,
    purl: str,
    *,
    aliases: tuple[str, ...] = (),
    source_name: str | None = None,
    path: str | None = None,
) -> NormalizedRecord:
    return NormalizedRecord(
        vuln_id=vuln_id,
        aliases=tuple(sorted({vuln_id, *aliases})),
        purl=purl,
        ecosystem=None,
        package_name=source_name or purl,
        package_version="",
        source_package_name=source_name,
        path=path,
        layer=None,
        severity="HIGH",
        cvss=None,
        fixed_version=None,
        raw_pointer="/synthetic",
    )


def match(db: Session, asset: Asset, r: NormalizedRecord, source: str = "test") -> uuid.UUID:
    fid = match_record(db, asset.id, r, source)
    db.commit()
    return fid


def live(db: Session, asset: Asset) -> list[Finding]:
    return list(
        db.scalars(
            select(Finding)
            .where(Finding.asset_id == asset.id, Finding.status != FindingState.duplicate)
            .execution_options(populate_existing=True)
        )
    )


def aliases(db: Session, finding_id: uuid.UUID) -> set[str]:
    return set(db.scalars(select(FindingAlias.alias).where(FindingAlias.finding_id == finding_id)))


def count_events(db: Session, finding_id: uuid.UUID, **where: Any) -> int:
    q = (
        select(func.count())
        .select_from(LifecycleEvent)
        .where(LifecycleEvent.finding_id == finding_id)
    )
    for k, v in where.items():
        q = q.where(getattr(LifecycleEvent, k) == v)
    return int(db.scalar(q) or 0)


def history(db: Session, finding_id: uuid.UUID) -> list[ScoreHistory]:
    return list(
        db.scalars(
            select(ScoreHistory)
            .where(ScoreHistory.finding_id == finding_id)
            .order_by(ScoreHistory.id)
        )
    )
