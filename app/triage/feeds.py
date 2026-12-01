"""Offline EPSS and KEV snapshots. Scoring never calls the network.

`python -m app.triage.feeds refresh --epss SRC --kev SRC --out DIR` turns a FIRST EPSS
download and a CISA KEV catalog into the snapshot files the loader reads. SRC is an
https URL or a local file. Only the refresh command fetches, so a scoring run depends
on files an operator can inspect and date, never on third-party uptime.
"""

import argparse
import csv
import gzip
import io
import json
import os
import re
import sys
import tempfile
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.config import get_settings
from app.db import utcnow

FETCH_TIMEOUT_S = 30
# The full EPSS CSV is about 15 MB uncompressed and the KEV catalog under 2 MB.
# The caps leave headroom while stopping a hostile or broken mirror from filling memory.
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass(frozen=True)
class Epss:
    score: Decimal
    percentile: Decimal
    date: date


@dataclass(frozen=True)
class Feeds:
    epss: dict[str, Epss]
    kev: dict[str, date]


def load_feeds() -> Feeds:
    base = Path(get_settings().feeds_dir)
    epss_file, kev_file = base / "epss.json", base / "kev.json"
    # Keyed on modification times so a refresh is picked up without a restart.
    return _load(str(epss_file), _mtime(epss_file), str(kev_file), _mtime(kev_file))


def _mtime(path: Path) -> int | None:
    try:
        return path.stat().st_mtime_ns
    except FileNotFoundError:
        return None


@lru_cache(maxsize=4)
def _load(epss_path: str, epss_mtime: int | None, kev_path: str, kev_mtime: int | None) -> Feeds:
    epss: dict[str, Epss] = {}
    kev: dict[str, date] = {}
    if epss_mtime is not None:
        for row in json.loads(Path(epss_path).read_text(encoding="utf-8"))["scores"]:
            epss[row["cve"]] = Epss(
                Decimal(row["epss"]), Decimal(row["percentile"]), date.fromisoformat(row["date"])
            )
    if kev_mtime is not None:
        for row in json.loads(Path(kev_path).read_text(encoding="utf-8"))["vulnerabilities"]:
            kev[row["cveID"]] = date.fromisoformat(row["dateAdded"])
    return Feeds(epss, kev)


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> Any:
        if not newurl.startswith("https://"):
            raise ValueError("refusing a redirect away from https")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def read_source(src: str) -> bytes:
    """Bytes of a local file or an https URL, capped before and after gunzip."""
    if "://" in src:
        if not src.startswith("https://"):
            raise ValueError("only https URLs are fetched")
        # Scheme checked just above, so file: and custom schemes never reach urllib.
        req = urllib.request.Request(src, headers={"User-Agent": "vmp-feed-refresh"})  # noqa: S310
        opener = urllib.request.build_opener(_HttpsOnlyRedirects)
        with opener.open(req, timeout=FETCH_TIMEOUT_S) as resp:
            data: bytes = resp.read(MAX_DOWNLOAD_BYTES + 1)
    else:
        with open(src, "rb") as fh:
            data = fh.read(MAX_DOWNLOAD_BYTES + 1)
    if len(data) > MAX_DOWNLOAD_BYTES:
        raise ValueError(f"{src}: larger than {MAX_DOWNLOAD_BYTES} bytes")
    if data[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            data = gz.read(MAX_DECOMPRESSED_BYTES + 1)
        if len(data) > MAX_DECOMPRESSED_BYTES:
            raise ValueError(f"{src}: decompresses beyond {MAX_DECOMPRESSED_BYTES} bytes")
    return data


def _cve(value: Any) -> str:
    if not isinstance(value, str) or not _CVE.match(value):
        raise ValueError(f"not a CVE id: {str(value)[:40]!r}")
    return value


def _unit(value: Any) -> str:
    try:
        d = Decimal(str(value))
    except InvalidOperation as exc:
        raise ValueError(f"not a number: {str(value)[:40]!r}") from exc
    if not Decimal(0) <= d <= Decimal(1):
        raise ValueError(f"outside [0, 1]: {d}")
    return str(d)


def parse_epss(data: bytes) -> dict[str, Any]:
    """FIRST EPSS as the daily CSV or the API JSON. Any bad row rejects the whole feed.

    A partly parsed feed would silently score some CVEs as missing, which looks the same
    as "no EPSS published" to a reviewer.
    """
    text = data.decode("utf-8-sig")
    rows: list[dict[str, str]] = []
    if text.lstrip().startswith("{"):
        doc = json.loads(text)
        for r in doc.get("data", doc.get("scores", [])):
            rows.append(
                {
                    "cve": _cve(r.get("cve")),
                    "epss": _unit(r.get("epss")),
                    "percentile": _unit(r.get("percentile")),
                    "date": date.fromisoformat(str(r.get("date"))).isoformat(),
                }
            )
    else:
        lines = text.splitlines()
        # First line of the CSV: "#model_version:v2025.03.14,score_date:2026-12-01T00:00:00Z"
        meta = dict(part.split(":", 1) for part in lines[0].lstrip("#").split(",") if ":" in part)
        if "score_date" not in meta:
            raise ValueError("EPSS CSV has no score_date header")
        day = date.fromisoformat(meta["score_date"][:10]).isoformat()
        for r in csv.DictReader(lines[1:]):
            rows.append(
                {
                    "cve": _cve(r.get("cve")),
                    "epss": _unit(r.get("epss")),
                    "percentile": _unit(r.get("percentile")),
                    "date": day,
                }
            )
    if not rows:
        raise ValueError("EPSS feed has no scores")
    rows.sort(key=lambda r: r["cve"])
    return {"source": "https://api.first.org/data/v1/epss", "scores": rows}


def parse_kev(data: bytes) -> dict[str, Any]:
    doc = json.loads(data.decode("utf-8-sig"))
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise ValueError("not a CISA KEV catalog")
    vulns = sorted(
        (
            {
                "cveID": _cve(v.get("cveID")),
                "dateAdded": date.fromisoformat(str(v.get("dateAdded"))).isoformat(),
            }
            for v in doc["vulnerabilities"]
        ),
        key=lambda v: v["cveID"],
    )
    return {
        "source": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "catalogVersion": str(doc.get("catalogVersion", "")),
        "dateReleased": str(doc.get("dateReleased", "")),
        "vulnerabilities": vulns,
    }


def _write_atomic(path: Path, doc: dict[str, Any]) -> None:
    # Readers either see the old snapshot or the new one, never a half-written file.
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=1)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def refresh(epss_src: str, kev_src: str, out: Path) -> tuple[int, int]:
    """Parse both feeds fully before writing either, so a bad feed changes nothing."""
    epss = parse_epss(read_source(epss_src))
    kev = parse_kev(read_source(kev_src))
    epss["retrieved"] = utcnow().date().isoformat()
    out.mkdir(parents=True, exist_ok=True)
    _write_atomic(out / "epss.json", epss)
    _write_atomic(out / "kev.json", kev)
    return len(epss["scores"]), len(kev["vulnerabilities"])


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.triage.feeds")
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("refresh", help="write epss.json and kev.json snapshots")
    r.add_argument("--epss", required=True, help="https URL or file (CSV, CSV.gz or JSON)")
    r.add_argument("--kev", required=True, help="https URL or file (CISA KEV JSON)")
    r.add_argument("--out", required=True, type=Path, help="snapshot directory")
    args = parser.parse_args(argv)
    try:
        n_epss, n_kev = refresh(args.epss, args.kev, args.out)
    except (OSError, ValueError) as exc:
        print(f"refresh failed: {exc}", file=sys.stderr)
        return 1
    print(f"wrote {n_epss} EPSS scores and {n_kev} KEV entries to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
