"""Apply worker: python -m app.ingest.worker resume <scan_id>."""

import argparse
import sys
import uuid

from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.db import get_engine
from app.enums import IngestStatus
from app.errors import AppError
from app.ingest.service import resume


def main(argv: list[str] | None = None) -> int:
    cli = argparse.ArgumentParser(prog="python -m app.ingest.worker")
    commands = cli.add_subparsers(dest="command", required=True)
    cmd = commands.add_parser("resume", help="finish applying a scan from its stored raw report")
    cmd.add_argument("scan_id", type=uuid.UUID)
    args = cli.parse_args(argv)
    # Loading settings first refuses fault injection outside demo and test.
    get_settings()
    with sessionmaker(get_engine(), expire_on_commit=False)() as session:
        try:
            scan = resume(session, args.scan_id)
        except AppError as exc:
            print(f"{exc.code}: {exc.message}", file=sys.stderr)
            return 1
    print(f"{scan.id} {scan.ingest_status.value}")
    return 0 if scan.ingest_status == IngestStatus.applied else 1


if __name__ == "__main__":
    sys.exit(main())
