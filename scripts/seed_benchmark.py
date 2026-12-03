"""Seed the ADR-005 benchmark dataset: 1M findings across 500 assets.

    DATABASE_URL=postgresql+psycopg://... python -m scripts.seed_benchmark

Every finding gets one location, one alias and one matching observation from
its asset's single applied scan, so joins the API makes see realistic fan-out.
Rows are inserted in batches with multi-row INSERTs; one transaction per batch
keeps WAL and memory flat. The random generator is seeded, so two runs with the
same arguments produce the same scores and status mix.

Refuses to run against a database that already holds findings, so it cannot
mix synthetic rows into real data.
"""

import argparse
import hashlib
import random
import sys
import time
import uuid
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

from sqlalchemy import Engine, func, insert, select, text
from sqlalchemy.orm import Session

from app.db import get_engine, utcnow
from app.enums import (
    CompletionStatus,
    CoverageMode,
    Criticality,
    DataSensitivity,
    Exposure,
    IngestStatus,
)
from app.lifecycle.states import FindingState
from app.models import (
    Asset,
    Finding,
    FindingAlias,
    FindingLocation,
    Observation,
    Release,
    Scan,
)

# Status mix: roughly 60% in OPEN_STATES, the rest resolved, dismissed or accepted.
STATUS_WEIGHTS = {
    FindingState.found: 30,
    FindingState.assigned: 15,
    FindingState.reopened: 5,
    FindingState.fixed: 10,
    FindingState.verified: 25,
    FindingState.false_positive: 7,
    FindingState.wont_fix: 3,
    FindingState.risk_accepted: 5,
}


def _uuid(rng: random.Random) -> uuid.UUID:
    return uuid.UUID(int=rng.getrandbits(128), version=4)


def _assets(rng: random.Random, n: int) -> list[dict[str, Any]]:
    return [
        {
            "id": _uuid(rng),
            "name": f"bench-asset-{i:04d}",
            "criticality": rng.choice(list(Criticality)),
            "exposure": rng.choice(list(Exposure)),
            "data_sensitivity": rng.choice(list(DataSensitivity)),
            "created_at": utcnow(),
        }
        for i in range(n)
    ]


def _rows(
    rng: random.Random, asset: dict[str, Any], release_id: uuid.UUID, scan_id: uuid.UUID, n: int
) -> Iterator[tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]]:
    statuses = list(STATUS_WEIGHTS)
    weights = list(STATUS_WEIGHTS.values())
    now = utcnow()
    for i in range(n):
        fid, lid = _uuid(rng), _uuid(rng)
        cve = f"CVE-2026-{rng.randrange(10000, 99999)}"
        pkg = f"pkg{i % 400}"
        path = f"/app/node_modules/{pkg}/package.json"
        seen = now - timedelta(days=rng.randrange(0, 700))
        finding = {
            "id": fid,
            "asset_id": asset["id"],
            "purl_identity": f"pkg:npm/{pkg}#{cve}#{i}",
            "ecosystem": "npm",
            "status": rng.choices(statuses, weights)[0],
            "score_bp": rng.randrange(0, 10001),
            "score_version": "2026.1",
            "impact_status": "under_investigation",
            "sla_due_at": seen + timedelta(days=rng.choice((7, 30, 90, 180))),
            "first_seen_at": seen,
            "updated_at": now,
        }
        location = {
            "id": lid,
            "finding_id": fid,
            "location_key": f"path={path}|layer=",
            "path": path,
            "first_seen_release_id": release_id,
            "last_seen_release_id": release_id,
            "created_at": now,
        }
        alias = {
            "id": _uuid(rng),
            "finding_id": fid,
            "alias": cve,
            "source": "trivy",
            "first_seen_at": now,
        }
        observation = {
            "id": _uuid(rng),
            "finding_id": fid,
            "scan_id": scan_id,
            "location_id": lid,
            "scanner_name": "trivy",
            "scanner_version": "0.77.0",
            "vuln_id": cve,
            "package_name": pkg,
            "package_version": "1.0.0",
            "purl": f"pkg:npm/{pkg}@1.0.0",
            "severity": rng.choice(("LOW", "MEDIUM", "HIGH", "CRITICAL")),
            "raw_pointer": f"/Results/0/Vulnerabilities/{i}",
            "created_at": now,
        }
        yield finding, location, alias, observation


def seed(engine: Engine, assets: int, findings: int, batch: int, seed_value: int) -> None:
    rng = random.Random(seed_value)  # noqa: S311
    per_asset = findings // assets
    started = time.monotonic()
    with Session(engine) as s:
        if s.scalar(select(func.count()).select_from(Finding)):
            sys.exit("findings table is not empty; seed only an empty benchmark database")
        asset_rows = _assets(rng, assets)
        s.execute(insert(Asset), asset_rows)
        s.commit()
        done = 0
        for a in asset_rows:
            rid, sid = _uuid(rng), _uuid(rng)
            digest = "sha256:" + hashlib.sha256(str(a["id"]).encode()).hexdigest()
            s.execute(
                insert(Release),
                [
                    {
                        "id": rid,
                        "asset_id": a["id"],
                        "name": "1.0.0",
                        "sequence": 0,
                        "artifact_digest": digest,
                        "created_at": utcnow(),
                    }
                ],
            )
            s.execute(
                insert(Scan),
                [
                    {
                        "id": sid,
                        "asset_id": a["id"],
                        "release_id": rid,
                        "artifact_digest": digest,
                        "scanner_name": "trivy",
                        "scanner_version": "0.77.0",
                        "coverage_mode": CoverageMode.whole_artifact,
                        "scope": {"ecosystems": ["npm"], "layers": [], "path_prefixes": []},
                        "scope_hash": hashlib.sha256(b"scope").hexdigest(),
                        "content_hash": hashlib.sha256(digest.encode()).hexdigest(),
                        "completion_status": CompletionStatus.complete,
                        "ingest_status": IngestStatus.applied,
                        "record_count": per_asset,
                        "created_at": utcnow(),
                    }
                ],
            )
            buf: list[tuple[dict[str, Any], ...]] = []
            for row in _rows(rng, a, rid, sid, per_asset):
                buf.append(row)
                if len(buf) == batch:
                    _flush(s, buf)
                    buf.clear()
            if buf:
                _flush(s, buf)
            s.commit()
            done += per_asset
            print(f"{done} findings, {time.monotonic() - started:.0f}s", flush=True)
    with engine.connect() as conn:
        conn.execute(text("ANALYZE"))
        conn.commit()
    print(f"seeded {done} findings across {assets} assets in {time.monotonic() - started:.0f}s")


def _flush(s: Session, buf: list[tuple[dict[str, Any], ...]]) -> None:
    for model, idx in ((Finding, 0), (FindingLocation, 1), (FindingAlias, 2), (Observation, 3)):
        s.execute(insert(model), [r[idx] for r in buf])


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--assets", type=int, default=500)
    p.add_argument("--findings", type=int, default=1_000_000)
    p.add_argument("--batch", type=int, default=5000, help="findings per INSERT batch")
    p.add_argument("--seed", type=int, default=20261203)
    args = p.parse_args(argv)
    seed(get_engine(), args.assets, args.findings, args.batch, args.seed)


if __name__ == "__main__":
    main()
