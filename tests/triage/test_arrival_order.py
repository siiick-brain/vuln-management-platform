"""Trivy first or OSV first, the same image gives one finding with the same aliases."""

from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ingest.service import Format
from app.models import Observation
from tests.triage.helpers import MERGE_FX, aliases, digest, live, make_asset, make_principal, upload

TRIVY: tuple[Path, Format] = (MERGE_FX / "ubuntu-trivy-openssl.json", "trivy")
OSV: tuple[Path, Format] = (MERGE_FX / "ubuntu-osv-openssl.json", "osv")


@pytest.mark.portable
def test_both_arrival_orders_give_one_finding(db: Session) -> None:
    p = make_principal(db)
    outcomes = []
    for name, order in [("trivy-first", (TRIVY, OSV)), ("osv-first", (OSV, TRIVY))]:
        asset = make_asset(db, name)
        for path, fmt in order:
            upload(db, asset, "1.0", path, fmt, digest(7), p)
        (f,) = live(db, asset)
        scanners = set(
            db.scalars(select(Observation.scanner_name).where(Observation.finding_id == f.id))
        )
        outcomes.append((f.purl_identity, frozenset(aliases(db, f.id)), frozenset(scanners)))
    assert outcomes[0] == outcomes[1]
    assert outcomes[0][0] == "pkg:deb/openssl"
    assert outcomes[0][2] == {"trivy", "osv-scanner"}


@pytest.mark.portable
def test_late_link_merges_in_either_order(db: Session) -> None:
    """The CVE-2024-2222 finding before or after the GHSA one, the end state is one finding."""
    p = make_principal(db)
    ghsa: tuple[str, Format] = ("ghsa-1-osv.json", "osv")
    cve: tuple[str, Format] = ("ghsa-2-trivy.json", "trivy")
    link: tuple[str, Format] = ("ghsa-3-osv.json", "osv")
    ends = []
    for name, order in [("ghsa-first", (ghsa, cve, link)), ("cve-first", (cve, ghsa, link))]:
        asset = make_asset(db, name)
        for fname, fmt in order:
            upload(db, asset, "1", MERGE_FX / fname, fmt, digest(3), p)
        (f,) = live(db, asset)
        ends.append(frozenset(aliases(db, f.id)))
    assert ends[0] == ends[1] == {"GHSA-aaaa-bbbb-cccc", "CVE-2024-1111", "CVE-2024-2222"}
