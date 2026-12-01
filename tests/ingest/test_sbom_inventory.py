"""CycloneDX uploads fill the component inventory, joined to findings by purl identity."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Component, Finding, FindingLocation
from tests.ingest.support import post_scan

FX = Path("tests/fixtures/alpine")
DIGEST_A = "sha256:51b67269f354137895d43f3b3d810bfacd3945438e94dc5ac55fdac340352f48"


@pytest.mark.portable
def test_sbom_components_line_up_with_findings(
    client: TestClient, db: Session, analyst: dict[str, str], asset: str
) -> None:
    for fmt, name in (
        ("trivy", "trivy-0.77.0-alpine-3.19.0.json"),
        ("cyclonedx", "trivy-0.77.0-alpine-3.19.0.cdx.json"),
    ):
        r = post_scan(client, analyst, asset, "3.19.0", (FX / name).read_bytes(), fmt, DIGEST_A)
        assert r.status_code == 202, r.text
    sbom = r.json()
    assert sbom["scope"]["ecosystems"] is None
    assert sbom["record_count"] == 15

    page = client.get(f"/assets/{asset}/components", params={"limit": 50}, headers=analyst).json()
    by_name = {c["name"]: c for c in page["items"]}
    assert len(by_name) == 15
    assert by_name["libcrypto3"]["location_key"] == "path=/lib/apk/db/installed"

    db.rollback()
    # openssl findings (several CVEs) and the two binary packages built from openssl.
    findings = db.scalars(select(Finding.id).where(Finding.purl_identity == "pkg:apk/openssl"))
    ids = list(findings)
    assert ids
    inventory = db.scalars(
        select(Component.name).where(Component.purl_identity == "pkg:apk/openssl")
    ).all()
    assert sorted(inventory) == ["libcrypto3", "libssl3"]
    locations = db.scalars(
        select(FindingLocation.location_key).where(FindingLocation.finding_id.in_(ids))
    ).all()
    assert set(locations) == {by_name["libcrypto3"]["location_key"]}
