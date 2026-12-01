"""Test-only scan apply runner with the ADR-007 crash hook, run as a child process.

    python -m tests.lifecycle.apply_driver start <asset> <release> <digest> <report> <user> <key>
    python -m tests.lifecycle.apply_driver resume <scan>

`start` runs the real ingest with INGEST_BATCH_SIZE batches. When
FAULT_CRASH_AFTER_REOPEN_BATCH=1 and APP_ENV is test or demo, the process exits
right after the first batch whose finalize committed a reopen, before the apply
cursor moves, so a resume must replay that batch idempotently. `resume` re-reads
the stored raw report and applies the remaining batches.

shortcut: the gate lives here until the ingest worker ships its own
FAULT_CRASH_AFTER_REOPEN_BATCH check; switch these tests to it then.
"""

import hashlib
import io
import os
import sys
import uuid
from collections.abc import Sequence
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import Principal
from app.config import get_settings
from app.db import get_engine, utcnow
from app.enums import EventKind, IngestStatus, Role
from app.ingest import service
from app.ingest.trivy import TrivyParser
from app.lifecycle import service as lifecycle
from app.models import LifecycleEvent, RawReport, Release, Scan

CRASH_EXIT = 75


def _armed() -> bool:
    if os.environ.get("FAULT_CRASH_AFTER_REOPEN_BATCH") != "1":
        return False
    if get_settings().app_env not in ("test", "demo"):
        raise SystemExit("FAULT_* hooks run only with APP_ENV test or demo")
    return True


def _finalize_then_maybe_crash(
    session: Session, scan_id: uuid.UUID, finding_ids: Sequence[uuid.UUID]
) -> None:
    lifecycle.finalize_findings(session, scan_id, finding_ids)
    reopened = session.scalars(
        select(LifecycleEvent.id).where(
            LifecycleEvent.scan_id == scan_id,
            LifecycleEvent.kind == EventKind.reopened,
            LifecycleEvent.finding_id.in_(list(finding_ids)),
        )
    ).first()
    if reopened is not None and _armed():
        os._exit(CRASH_EXIT)


def start(asset: str, release: str, digest: str, report: str, user: str, key: str) -> None:
    body = Path(report).read_bytes()
    p = Principal(user_id=uuid.UUID(user), key_id=uuid.UUID(key), role=Role.analyst)
    service.finalize_findings = _finalize_then_maybe_crash  # type: ignore[assignment]
    with Session(get_engine()) as s:
        scan, _ = service.ingest(
            s,
            asset_id=uuid.UUID(asset),
            release_name=release,
            fmt="trivy",
            body=io.BytesIO(body),
            size=len(body),
            content_hash=hashlib.sha256(body).hexdigest(),
            digest=digest,
            p=p,
        )
        lifecycle.mark_scan_applied(s, scan.id)


def resume(scan_id: str) -> None:
    with Session(get_engine()) as s:
        scan = s.get_one(Scan, uuid.UUID(scan_id))
        if scan.ingest_status != IngestStatus.applying:
            raise SystemExit(f"scan is {scan.ingest_status.value}, not applying")
        raw = s.get_one(RawReport, scan.id)
        assert raw.content is not None
        s_ = get_settings()
        parser = TrivyParser(s_.upload_max_records, s_.upload_max_depth)
        records = list(parser.iter_records(io.BytesIO(raw.content)))
        service.apply(s, scan, s.get_one(Release, scan.release_id), records)
        scan.ingest_status, scan.applied_at = IngestStatus.applied, utcnow()
        s.commit()
        lifecycle.mark_scan_applied(s, scan.id)


if __name__ == "__main__":
    cmd, *args = sys.argv[1:]
    {"start": start, "resume": resume}[cmd](*args)
