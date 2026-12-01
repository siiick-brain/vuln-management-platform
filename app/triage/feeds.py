"""Offline EPSS and KEV snapshots. Scoring never calls the network."""

import json
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from functools import lru_cache
from pathlib import Path

from app.config import get_settings


@dataclass(frozen=True)
class Epss:
    score: Decimal
    percentile: Decimal
    date: date


@dataclass(frozen=True)
class Feeds:
    epss: dict[str, Epss]
    kev: dict[str, date]


@lru_cache
def load_feeds() -> Feeds:
    base = Path(get_settings().feeds_dir)
    epss: dict[str, Epss] = {}
    kev: dict[str, date] = {}
    epss_file, kev_file = base / "epss.json", base / "kev.json"
    if epss_file.exists():
        for row in json.loads(epss_file.read_text())["scores"]:
            epss[row["cve"]] = Epss(
                Decimal(row["epss"]), Decimal(row["percentile"]), date.fromisoformat(row["date"])
            )
    if kev_file.exists():
        for row in json.loads(kev_file.read_text())["vulnerabilities"]:
            kev[row["cveID"]] = date.fromisoformat(row["dateAdded"])
    return Feeds(epss, kev)
