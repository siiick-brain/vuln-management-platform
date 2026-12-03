"""ADR-005 query benchmark: Q1 and Q2 over HTTP, then their plans.

    DATABASE_URL=postgresql+psycopg://... API_KEY_PEPPER=... \\
        python -m scripts.benchmark --out docs/perf

Q1: GET /findings?limit=50 (default sort, first page, no filters).
Q2: GET /findings?status=open&asset_id=<asset>&min_score=70&sort=-score&limit=50,
    second page by cursor.

The API runs as a separate uvicorn process so client threads do not share its
interpreter. Ten clients send a warmup and then 1000 timed requests per query.
The plans come from the exact SQL the route emits: the request is replayed
in-process with a statement hook, and that statement and its parameters are run
under EXPLAIN (ANALYZE, BUFFERS). The API key for the run is created here, held
in memory and revoked at the end.
"""

import argparse
import json
import os
import platform
import socket
import statistics
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, event, func, select, text
from sqlalchemy.orm import Session

from app.auth import issue_key
from app.db import get_engine, utcnow
from app.enums import Role
from app.lifecycle.states import OPEN_STATES
from app.models import ApiKey, Finding, User

Q2_MIN_SCORE = 70


@contextmanager
def capture_sql(engine: Engine) -> Iterator[list[tuple[str, Any]]]:
    seen: list[tuple[str, Any]] = []

    def hook(conn: Any, cursor: Any, statement: str, params: Any, *rest: Any) -> None:
        seen.append((statement, params))

    event.listen(engine, "before_cursor_execute", hook)
    try:
        yield seen
    finally:
        event.remove(engine, "before_cursor_execute", hook)


def list_findings_sql(client: Any, path: str, headers: dict[str, str]) -> tuple[str, Any]:
    """The keyset query behind GET /findings, as the route actually sends it."""
    with capture_sql(get_engine()) as seen:
        resp = client.get(path, headers=headers)
    if resp.status_code != 200:
        raise RuntimeError(f"{path} returned {resp.status_code}")
    for statement, params in seen:
        flat = " ".join(statement.split())
        if "FROM findings" in flat and "ORDER BY findings.score_bp DESC, findings.id" in flat:
            return statement, params
    raise RuntimeError(f"no keyset query seen for {path}")


def q2_asset(session: Session) -> str:
    """The asset with the most rows Q2 can return, so the second page is a real page."""
    row = session.execute(
        select(Finding.asset_id, func.count())
        .where(Finding.status.in_(sorted(OPEN_STATES)), Finding.score_bp >= Q2_MIN_SCORE * 100)
        .group_by(Finding.asset_id)
        .order_by(func.count().desc(), Finding.asset_id)
        .limit(1)
    ).first()
    if row is None:
        raise RuntimeError("no open finding scores 70 or more; seed the database first")
    return str(row[0])


def q2_path(get: Any, asset_id: str) -> str:
    query = {"status": "open", "asset_id": asset_id, "min_score": Q2_MIN_SCORE, "sort": "-score"}
    first = f"/findings?{urllib.parse.urlencode({**query, 'limit': 50})}"
    cursor = get(first)["next_cursor"]
    if not cursor:
        raise RuntimeError("Q2 asset has a single page; seed more findings")
    return f"/findings?{urllib.parse.urlencode({**query, 'limit': 50, 'cursor': cursor})}"


def environment(session: Session, storage: str | None) -> dict[str, Any]:
    cpu = platform.processor()
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
        mem_kb = next(
            int(line.split()[1])
            for line in Path("/proc/meminfo").read_text().splitlines()
            if line.startswith("MemTotal")
        )
        ram = f"{mem_kb / 1024 / 1024:.1f} GiB"
    except OSError:
        ram = "unknown"
    return {
        "postgresql": session.scalar(text("SELECT version()")),
        "cpu_model": cpu or "unknown",
        "cpu_cores": os.cpu_count(),
        "ram": ram,
        "storage": storage or _storage(),
        "python": platform.python_version(),
        "findings": session.scalar(select(func.count()).select_from(Finding)),
        "note": "client, API and PostgreSQL share this host",
    }


def _storage() -> str:
    """Rotational flag of the block devices; containers and VMs may report the host's."""
    kinds = set()
    for flag in Path("/sys/block").glob("*/queue/rotational"):
        if flag.parent.parent.name.startswith(("loop", "ram", "zram")):
            continue
        kinds.add("hdd" if flag.read_text().strip() == "1" else "ssd")
    return "/".join(sorted(kinds)) or "unknown"


def percentiles(samples: list[float]) -> dict[str, float]:
    cuts = statistics.quantiles(samples, n=100, method="inclusive")
    return {
        "p50_ms": round(cuts[49], 2),
        "p95_ms": round(cuts[94], 2),
        "p99_ms": round(cuts[98], 2),
    }


def load(base: str, path: str, key: str, clients: int, requests: int) -> list[float]:
    def one(_: int) -> float:
        req = urllib.request.Request(base + path, headers={"X-API-Key": key})  # noqa: S310
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            resp.read()
        return (time.perf_counter() - t0) * 1000

    with ThreadPoolExecutor(clients) as pool:
        return list(pool.map(one, range(requests)))


def explain(engine: Engine, statement: str, params: Any) -> str:
    with engine.connect() as conn:
        rows = conn.exec_driver_sql("EXPLAIN (ANALYZE, BUFFERS) " + statement, params).all()
        conn.rollback()
    return "\n".join(r[0] for r in rows) + "\n"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


@contextmanager
def api_server(workers: int) -> Iterator[str]:
    port = _free_port()
    cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--workers",
        str(workers),
        "--log-level",
        "warning",
    ]
    proc = subprocess.Popen(cmd)  # noqa: S603
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 60
        while True:
            try:
                with urllib.request.urlopen(base + "/healthz", timeout=2):  # noqa: S310
                    break
            except OSError:
                if time.monotonic() > deadline or proc.poll() is not None:
                    raise RuntimeError("API did not start") from None
                time.sleep(0.5)
        yield base
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()


def main(argv: list[str] | None = None) -> None:
    from fastapi.testclient import TestClient

    from app.main import create_app

    p = argparse.ArgumentParser(description="ADR-005 Q1 and Q2 benchmark")
    p.add_argument("--out", type=Path, default=Path("docs/perf"))
    p.add_argument("--clients", type=int, default=10)
    p.add_argument("--requests", type=int, default=1000)
    p.add_argument("--warmup", type=int, default=100)
    p.add_argument("--workers", type=int, default=4, help="uvicorn worker processes")
    p.add_argument("--storage", help="storage type when /sys/block cannot tell, e.g. nvme-ssd")
    args = p.parse_args(argv)

    engine = get_engine()
    with Session(engine) as session:
        user = session.scalar(select(User).where(User.name == "benchmark-viewer"))
        if user is None:
            user = User(name="benchmark-viewer", role=Role.viewer)
            session.add(user)
            session.flush()
        key_row, key = issue_key(session, user, Role.viewer)
        key_id = key_row.id
        session.commit()
        env = environment(session, args.storage)
        asset = q2_asset(session)
    headers = {"X-API-Key": key}
    try:
        client = TestClient(create_app())

        def get(path: str) -> Any:
            r = client.get(path, headers=headers)
            r.raise_for_status()
            return r.json()

        paths = {"Q1": "/findings?limit=50", "Q2": q2_path(get, asset)}
        results: dict[str, Any] = {}
        with api_server(args.workers) as base:
            for name, path in paths.items():
                load(base, path, key, args.clients, args.warmup)
                samples = load(base, path, key, args.clients, args.requests)
                results[name] = {"requests": len(samples), **percentiles(samples)}
                print(name, results[name], flush=True)
        args.out.mkdir(parents=True, exist_ok=True)
        for name, path in paths.items():
            statement, params = list_findings_sql(client, path, headers)
            plan = explain(engine, statement, params)
            (args.out / f"{name.lower()}-plan.txt").write_text(f"-- {name}: GET {path}\n{plan}")
    finally:
        with Session(engine) as session:
            row = session.get_one(ApiKey, key_id)
            row.revoked_at = utcnow()
            session.commit()
    report = {
        "measured_at": utcnow().isoformat(),
        "method": {
            "clients": args.clients,
            "warmup_requests": args.warmup,
            "timed_requests": args.requests,
            "api_workers": args.workers,
            "pagination": "keyset on (score, id)",
            "q2_asset_id": asset,
        },
        "environment": env,
        "results": results,
        "target_p95_ms": 300,
    }
    (args.out / "benchmark.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
