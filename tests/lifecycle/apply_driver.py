"""Scan apply runner for crash tests, run as a child process.

    python -m tests.lifecycle.apply_driver start <asset> <release> <digest> <report> <user> <key>
    python -m tests.lifecycle.apply_driver resume <scan>

`start` runs the real ingest; with FAULT_CRASH_AFTER_REOPEN_BATCH=1 the ingest worker
exits after the first batch that commits a reopen. `resume` is the real worker resume.
"""

import hashlib
import io
import sys
import uuid
from pathlib import Path

from sqlalchemy.orm import Session

from app.auth import Principal
from app.db import get_engine
from app.enums import IngestStatus, Role
from app.ingest import service
from app.ingest.service import FAULT_EXIT_CODE
from app.ingest.worker import main as worker_main

CRASH_EXIT = FAULT_EXIT_CODE


def start(asset: str, release: str, digest: str, report: str, user: str, key: str) -> None:
    body = Path(report).read_bytes()
    p = Principal(user_id=uuid.UUID(user), key_id=uuid.UUID(key), role=Role.analyst)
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
        if scan.ingest_status != IngestStatus.applied:
            raise SystemExit(1)


if __name__ == "__main__":
    cmd, *args = sys.argv[1:]
    if cmd == "resume":
        sys.exit(worker_main(["resume", *args]))
    start(*args)
