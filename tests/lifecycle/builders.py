"""Small synthetic Trivy reports and setup helpers for lifecycle tests."""

import dataclasses
import hashlib
import io
import json
import threading
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import Any
from unittest import mock

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import Principal
from app.db import get_engine
from app.enums import CompletionStatus, Criticality, DataSensitivity, Exposure, IngestStatus
from app.ingest import service as ingest_service
from app.ingest.protocol import NormalizedRecord, ReportMeta
from app.lifecycle import service as lifecycle
from app.models import (
    ApiKey,
    Asset,
    Finding,
    FindingAlias,
    LifecycleEvent,
    Release,
    Scan,
    User,
)

APP = "/app/node_modules/left-pad/package.json"
WORKER = "/worker/node_modules/left-pad/package.json"
TOOLS = "/tools/node_modules/left-pad/package.json"
CVE = "CVE-2030-0001"


def digest(name: str) -> str:
    return "sha256:" + hashlib.sha256(name.encode()).hexdigest()


def vuln(path: str, vid: str = CVE, pkg: str = "left-pad") -> dict[str, Any]:
    return {
        "VulnerabilityID": vid,
        "PkgID": f"{pkg}@1.0.0",
        "PkgName": pkg,
        "InstalledVersion": "1.0.0",
        "PkgIdentifier": {"PURL": f"pkg:npm/{pkg}@1.0.0"},
        "PkgPath": path,
        "Severity": "HIGH",
    }


def trivy(
    vulns: Sequence[dict[str, Any]] = (),
    *,
    root: str | None = None,
    types: Sequence[str] = ("npm",),
    nonce: str = "",
) -> bytes:
    """A filesystem scan of `root` (partial coverage) or, with root None, a whole image.

    Each type in `types` becomes one Result, which is how Trivy states what it analyzed.
    """
    results = [
        {
            "Target": t,
            "Class": "os-pkgs" if t in ("alpine", "debian") else "lang-pkgs",
            "Type": t,
            "Vulnerabilities": [v for v in vulns if t == "npm"] or None,
        }
        for t in types
    ]
    doc: dict[str, Any] = {
        "SchemaVersion": 2,
        "Trivy": {"Version": "0.77.0"},
        "ArtifactName": root or "registry.test/app",
        "ArtifactType": "filesystem" if root else "container_image",
        "Metadata": {"Nonce": nonce},
        "Results": results,
    }
    return json.dumps(doc).encode()


class _Override:
    """Wraps the real parser to report a completion status Trivy itself never emits."""

    def __init__(self, inner: Any, completion: CompletionStatus) -> None:
        self.inner, self.completion = inner, completion

    def read_meta(self, body: Any) -> ReportMeta:
        meta: ReportMeta = self.inner.read_meta(body)
        return dataclasses.replace(meta, completion_status=self.completion)

    def iter_records(self, body: Any) -> Iterator[NormalizedRecord]:
        records: Iterator[NormalizedRecord] = self.inner.iter_records(body)
        return records


def principal(db: Session, user: User) -> Principal:
    key = db.scalars(select(ApiKey).where(ApiKey.user_id == user.id)).first()
    assert key is not None
    return Principal(user_id=user.id, key_id=key.id, role=user.role)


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


def ingest(
    db: Session,
    p: Principal,
    asset_id: uuid.UUID,
    release: str,
    body: bytes,
    completion: CompletionStatus | None = None,
) -> Scan:
    def parser(fmt: Any) -> Any:
        inner = real(fmt)
        return _Override(inner, completion) if completion else inner

    real = ingest_service._parser
    with mock.patch.object(ingest_service, "_parser", parser):
        scan, _ = ingest_service.ingest(
            db,
            asset_id=asset_id,
            release_name=release,
            fmt="trivy",
            body=io.BytesIO(body),
            size=len(body),
            content_hash=hashlib.sha256(body).hexdigest(),
            digest=digest(f"{asset_id}/{release}"),
            p=p,
        )
    # The ingest pipeline calls this once the scan is applied.
    lifecycle.mark_scan_applied(db, scan.id)
    return scan


def release(db: Session, asset_id: uuid.UUID, name: str) -> Release:
    return db.scalars(
        select(Release).where(Release.asset_id == asset_id, Release.name == name)
    ).one()


def new_release(db: Session, asset_id: uuid.UUID, name: str) -> Release:
    """Registered before its first scan so a fix can link to it; the scan sets the digest."""
    seq = len(list(db.scalars(select(Release.id).where(Release.asset_id == asset_id))))
    r = Release(asset_id=asset_id, name=name, sequence=seq)
    db.add(r)
    db.commit()
    return r


def finding(db: Session, asset_id: uuid.UUID, vid: str = CVE) -> Finding:
    db.expire_all()
    return db.scalars(
        select(Finding)
        .join(FindingAlias, FindingAlias.finding_id == Finding.id)
        .where(Finding.asset_id == asset_id, FindingAlias.alias == vid)
    ).one()


def events(db: Session, finding_id: uuid.UUID) -> list[LifecycleEvent]:
    return list(
        db.scalars(
            select(LifecycleEvent)
            .where(LifecycleEvent.finding_id == finding_id)
            .order_by(LifecycleEvent.id)
        )
    )


@contextmanager
def held_apply(p: Principal, asset_id: uuid.UUID, release: str, body: bytes) -> Iterator[uuid.UUID]:
    """Run a real ingest on another thread and hold it applying until the block exits.

    The hold sits just before finalize, after the batch's evidence committed, which
    is the window ADR-007 readers have to cope with.
    """
    entered, gate = threading.Event(), threading.Event()
    real = ingest_service.finalize_findings
    errors: list[BaseException] = []

    def slow(session: Session, scan_id: uuid.UUID, ids: Sequence[uuid.UUID]) -> None:
        entered.set()
        gate.wait(30)
        real(session, scan_id, ids)

    def run() -> None:
        with Session(get_engine()) as s:
            try:
                ingest(s, p, asset_id, release, body)
            except BaseException as exc:  # noqa: BLE001  re-raised as a failure in the test thread
                errors.append(exc)

    with mock.patch.object(ingest_service, "finalize_findings", slow):
        t = threading.Thread(target=run)
        t.start()
        try:
            assert entered.wait(30), "ingest never reached finalize"
            with Session(get_engine()) as s:
                yield s.scalars(
                    select(Scan.id).where(
                        Scan.asset_id == asset_id, Scan.ingest_status == IngestStatus.applying
                    )
                ).one()
        finally:
            gate.set()
            t.join(60)
    assert not errors, errors
