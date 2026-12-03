"""Upload a report through the ingest service in a one-off process, for the crash demo.

Runs as a one-off container with APP_ENV=demo, INGEST_BATCH_SIZE=1 and
FAULT_CRASH_AFTER_REOPEN_BATCH=1, so the apply stops right after the batch that
commits a reopen. The scan id is printed before applying starts because the
process does not get to print anything after the fault fires. The uploader's API
key comes from DEMO_API_KEY so it never appears on a command line.
"""

import argparse
import hashlib
import os
import sys
import uuid

from sqlalchemy.orm import Session

from app.auth import authenticate
from app.db import get_engine
from app.ingest.service import accept, apply_scan


def main() -> int:
    cli = argparse.ArgumentParser()
    cli.add_argument("--asset-id", type=uuid.UUID, required=True)
    cli.add_argument("--release", required=True)
    cli.add_argument("--digest", required=True)
    cli.add_argument("report")
    args = cli.parse_args()
    with open(args.report, "rb") as body, Session(get_engine(), expire_on_commit=False) as s:
        data = body.read()
        body.seek(0)
        p = authenticate(s, os.environ.get("DEMO_API_KEY"))
        scan, replay, parser = accept(
            s,
            asset_id=args.asset_id,
            release_name=args.release,
            fmt="trivy",
            body=body,
            size=len(data),
            content_hash=hashlib.sha256(data).hexdigest(),
            digest=args.digest,
            p=p,
        )
        print(f"scan_id={scan.id} replay={replay}", flush=True)
        body.seek(0)
        scan = apply_scan(s, scan.id, parser, body, p)
        print(f"ingest_status={scan.ingest_status.value}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
