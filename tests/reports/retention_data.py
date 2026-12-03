"""Old scans with raw reports and normalized evidence, for retention tests."""

from datetime import timedelta

from sqlalchemy.orm import Session

from app.enums import DependencyScope, InstallState
from app.lifecycle.states import FindingState
from app.models import Component, Finding, Observation, RawReport, Scan
from tests.reports import dataset


def evidence(db: Session, w: dataset.World, f: Finding, s: Scan, raw_age_days: int) -> None:
    """One absence row, one observation, one component and a raw blob for scan s."""
    dataset.presence(db, f, s, False)
    db.add(
        Observation(
            finding_id=f.id,
            scan_id=s.id,
            scanner_name=s.scanner_name,
            scanner_version=s.scanner_version,
            vuln_id="CVE-2030-0001",
            package_name="left-pad",
            package_version="1.0.0",
            raw_pointer=f"/Results/0/Vulnerabilities/{s.id}",
        )
    )
    db.add(
        Component(
            asset_id=s.asset_id,
            release_id=s.release_id,
            scan_id=s.id,
            purl="pkg:npm/left-pad@1.0.0",
            purl_identity="pkg:npm/left-pad",
            ecosystem="npm",
            name="left-pad",
            version="1.0.0",
            dependency_scope=DependencyScope.runtime,
            install_state=InstallState.installed,
        )
    )
    db.add(
        RawReport(
            scan_id=s.id,
            media_type="application/json",
            content=b'{"SchemaVersion": 2}',
            size_bytes=20,
            received_at=w.now - timedelta(days=raw_age_days),
        )
    )


def build(db: Session, w: dataset.World) -> Finding:
    a = dataset.asset(db, w, "A", "payments-api")
    r0 = dataset.release(db, w, "r0", a, 0, 900)
    dataset.release(db, w, "r1", a, 1, 800)
    dataset.release(db, w, "r2", a, 2, 10)
    return dataset.finding(db, w, "f", r0, FindingState.verified, seen_days=900)
