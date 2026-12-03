"""JSON, CSV and Markdown exports of the release trend report."""

import csv
import dataclasses
import io
import json
import uuid
from collections.abc import Sequence
from datetime import datetime
from typing import Any, Literal

from sqlalchemy.orm import Session

from app.db import utcnow
from app.reports.trend import TrendRow, trend_rows

ReportFormat = Literal["json", "csv", "md"]

MEDIA_TYPES: dict[str, str] = {
    "json": "application/json",
    "csv": "text/csv; charset=utf-8",
    "md": "text/markdown; charset=utf-8",
}

COLUMNS = [f.name for f in dataclasses.fields(TrendRow)]


def _plain(row: TrendRow) -> dict[str, Any]:
    out = dataclasses.asdict(row)
    out["asset_id"], out["release_id"] = str(row.asset_id), str(row.release_id)
    out["applying_scans"] = [str(s) for s in row.applying_scans]
    return out


def _burndown(rows: Sequence[TrendRow]) -> list[dict[str, Any]]:
    out: dict[uuid.UUID, dict[str, Any]] = {}
    for r in rows:
        entry = out.setdefault(
            r.asset_id, {"asset_id": str(r.asset_id), "asset_name": r.asset_name, "open": []}
        )
        entry["open"].append({"release_name": r.release_name, "open": r.open})
    return list(out.values())


def _csv_cell(value: Any) -> str:
    text = " ".join(str(s) for s in value) if isinstance(value, list) else str(value)
    if value is None:
        text = ""
    # Asset and release names are user input; a leading formula character would
    # execute when an analyst opens the export in a spreadsheet.
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return text


def _md_cell(value: Any) -> str:
    text = " ".join(str(s) for s in value) if isinstance(value, list) else str(value)
    if value is None:
        text = ""
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render(rows: Sequence[TrendRow], fmt: ReportFormat, generated_at: datetime) -> str:
    if fmt == "json":
        doc = {
            "generated_at": generated_at.isoformat(),
            "rows": [_plain(r) for r in rows],
            "burndown": _burndown(rows),
        }
        return json.dumps(doc, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(COLUMNS)
        for r in rows:
            w.writerow([_csv_cell(v) for v in _plain(r).values()])
        return buf.getvalue()
    lines = ["# Release trend report", "", f"Generated at {generated_at.isoformat()}.", ""]
    lines.append("| " + " | ".join(COLUMNS) + " |")
    lines.append("|" + "---|" * len(COLUMNS))
    for r in rows:
        lines.append("| " + " | ".join(_md_cell(v) for v in _plain(r).values()) + " |")
    lines += ["", "## Burndown (open per release, in release order)", ""]
    for b in _burndown(rows):
        trail = ", ".join(f"{_md_cell(x['release_name'])}: {x['open']}" for x in b["open"])
        lines.append(f"- {_md_cell(b['asset_name'])}: {trail}")
    return "\n".join(lines) + "\n"


def render_release_report(
    session: Session,
    asset_id: uuid.UUID | None,
    fmt: ReportFormat,
    now: datetime | None = None,
) -> tuple[str, str]:
    """Body and media type for GET /reports/releases?format=json|csv|md."""
    now = now or utcnow()
    return render(trend_rows(session, asset_id, now), fmt, now), MEDIA_TYPES[fmt]
