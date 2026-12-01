"""A rejected report writes nothing but its audit entry (ADR-007 apply protocol step 1)."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import AuditLog
from tests.ingest.support import DIGEST_B, post_scan, row_counts, trivy_report

FIXTURE = Path("tests/fixtures/alpine/trivy-0.77.0-alpine-3.19.0.json").read_bytes()
_valid = trivy_report([(f"CVE-2026-{i}", f"pkg{i}", "1.0-r0") for i in range(50)])

REPORTS = {
    "empty": b"",
    "malformed": b'{"SchemaVersion": 2, "Results": [}',
    # Cut off in the middle of a record, as an interrupted CI upload would be.
    "partial": FIXTURE[: len(FIXTURE) // 2],
    # What a scanner prints instead of a report when it fails.
    "failed": b"2026-12-01T10:00:00Z FATAL image scan error: unable to inspect the image\n",
    # Valid records first, so a writer that applied as it parsed would leave rows behind.
    "bad_last_record": _valid.replace(b'"VulnerabilityID": "CVE-2026-49"', b'"VulnerabilityID": 7'),
    "bad_purl": _valid.replace(b"pkg:apk/alpine/pkg49@", b"not-a-purl@"),
    "field_too_long": _valid.replace(b'"PkgName": "pkg49"', b'"PkgName": "' + b"x" * 600 + b'"'),
}


@pytest.mark.portable
@pytest.mark.parametrize("name", sorted(REPORTS))
def test_rejected_report_leaves_only_an_audit_entry(
    name: str, client: TestClient, db: Session, analyst: dict[str, str], asset: str
) -> None:
    before = row_counts(db)
    r = post_scan(client, analyst, asset, "B", REPORTS[name], digest=DIGEST_B)
    assert r.status_code == 422, r.text
    assert r.json()["error"] == "invalid_report"
    after = row_counts(db)
    assert after.pop("audit_log") == before.pop("audit_log") + 1
    assert after == before
    entry = db.scalars(select(AuditLog).order_by(AuditLog.id.desc())).first()
    assert entry is not None
    assert (entry.action, entry.outcome) == ("scan.reject", "rejected")
    assert entry.detail["reason"] == "invalid_report"


@pytest.mark.portable
def test_too_many_records_is_rejected(
    client: TestClient,
    db: Session,
    analyst: dict[str, str],
    asset: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(get_settings(), "upload_max_records", 10)
    before = row_counts(db)
    r = post_scan(client, analyst, asset, "B", _valid, digest=DIGEST_B)
    assert r.status_code == 422
    assert "too many records" in r.json()["message"]
    after = row_counts(db)
    assert after.pop("audit_log") == before.pop("audit_log") + 1
    assert after == before
