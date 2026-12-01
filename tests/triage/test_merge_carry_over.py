"""ADR-001 reconciliation after merge: fix link, dismissals, risk acceptance, assignee, score."""

import uuid
from datetime import timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.enums import (
    CompletionStatus,
    CoverageMode,
    DependencyScope,
    EventKind,
    IngestStatus,
    InstallState,
    Role,
    ScoreReason,
)
from app.lifecycle.states import FindingState
from app.models import Asset, Component, Finding, FindingLocation, Release, Scan, User
from app.triage.scoring import rescore
from tests.triage.helpers import count_events, digest, history, make_asset, match, record

S = FindingState
PURL = "pkg:npm/left-pad@1.0.0"


def two_findings(db: Session, asset: Asset) -> tuple[Finding, Finding]:
    """Two findings on one package with disjoint aliases; the first is older."""
    a = db.get_one(Finding, match(db, asset, record("CVE-2024-1000", PURL)))
    b = db.get_one(Finding, match(db, asset, record("GHSA-1000-0000-0000", PURL)))
    a.first_seen_at = utcnow() - timedelta(hours=1)
    db.commit()
    return a, b


def link(db: Session, asset: Asset) -> uuid.UUID:
    """An advisory naming both ids arrives and folds the two findings."""
    return match(db, asset, record("GHSA-1000-0000-0000", PURL, aliases=("CVE-2024-1000",)))


def release(db: Session, asset: Asset, seq: int) -> Release:
    r = Release(asset_id=asset.id, name=f"r{seq}", sequence=seq, artifact_digest=digest(seq))
    db.add(r)
    db.commit()
    return r


def user(db: Session, name: str) -> User:
    u = User(name=name, role=Role.analyst)
    db.add(u)
    db.commit()
    return u


def reload(db: Session, fid: uuid.UUID) -> Finding:
    db.expire_all()
    return db.get_one(Finding, fid)


@pytest.mark.portable
def test_fix_link_is_latest_when_every_finding_had_one(db: Session) -> None:
    asset = make_asset(db)
    a, b = two_findings(db, asset)
    r1, r2 = release(db, asset, 1), release(db, asset, 2)
    a.status, a.fix_release_id = S.fixed, r2.id
    b.status, b.fix_release_id = S.fixed, r1.id
    db.commit()
    assert link(db, asset) == a.id
    s = reload(db, a.id)
    assert (s.status, s.fix_release_id) == (S.fixed, r2.id)


@pytest.mark.portable
def test_fix_link_dropped_when_one_finding_had_none(db: Session) -> None:
    asset = make_asset(db)
    a, _ = two_findings(db, asset)
    a.status, a.fix_release_id = S.fixed, release(db, asset, 1).id
    db.commit()
    link(db, asset)
    s = reload(db, a.id)
    assert (s.status, s.fix_release_id) == (S.reopened, None)


@pytest.mark.portable
def test_same_dismissal_carries_over(db: Session) -> None:
    asset = make_asset(db)
    a, b = two_findings(db, asset)
    a.status = b.status = S.wont_fix
    db.commit()
    link(db, asset)
    assert reload(db, a.id).status == S.wont_fix


@pytest.mark.portable
def test_different_dismissals_reopen_as_found(db: Session) -> None:
    asset = make_asset(db)
    a, b = two_findings(db, asset)
    a.status, b.status = S.wont_fix, S.false_positive
    db.commit()
    link(db, asset)
    assert reload(db, a.id).status == S.found


@pytest.mark.portable
def test_risk_accepted_keeps_earliest_expiry(db: Session) -> None:
    asset = make_asset(db)
    a, b = two_findings(db, asset)
    soon, later = utcnow() + timedelta(days=10), utcnow() + timedelta(days=90)
    a.status, a.risk_accepted_until = S.risk_accepted, later
    b.status, b.risk_accepted_until = S.risk_accepted, soon
    db.commit()
    link(db, asset)
    s = reload(db, a.id)
    assert s.status == S.risk_accepted
    assert s.risk_accepted_until == soon


@pytest.mark.portable
def test_risk_accepted_on_one_side_only_does_not_survive(db: Session) -> None:
    asset = make_asset(db)
    a, _ = two_findings(db, asset)
    a.status, a.risk_accepted_until = S.risk_accepted, utcnow() + timedelta(days=30)
    db.commit()
    link(db, asset)
    s = reload(db, a.id)
    assert (s.status, s.risk_accepted_until) == (S.found, None)


@pytest.mark.portable
def test_assignee_is_the_survivors(db: Session) -> None:
    asset = make_asset(db)
    a, b = two_findings(db, asset)
    mine, theirs = user(db, "mine"), user(db, "theirs")
    a.status, a.assignee_id = S.assigned, mine.id
    b.status, b.assignee_id = S.assigned, theirs.id
    db.commit()
    link(db, asset)
    s = reload(db, a.id)
    assert (s.status, s.assignee_id) == (S.assigned, mine.id)


@pytest.mark.portable
def test_unassigned_survivor_stays_unassigned(db: Session) -> None:
    asset = make_asset(db)
    a, b = two_findings(db, asset)
    b.status, b.assignee_id = S.assigned, user(db, "theirs").id
    db.commit()
    link(db, asset)
    s = reload(db, a.id)
    assert (s.status, s.assignee_id) == (S.found, None)


@pytest.mark.portable
def test_identical_inputs_write_one_event_and_no_score_row(db: Session) -> None:
    asset = make_asset(db)
    a, b = two_findings(db, asset)
    for f in (a, b):
        rescore(db, f)
    db.commit()
    events_before = count_events(db, a.id)
    rows_before = len(history(db, a.id))
    link(db, asset)
    assert count_events(db, a.id) == events_before + 1
    assert count_events(db, a.id, kind=EventKind.merge) == 1
    assert len(history(db, a.id)) == rows_before == 1


def _locate(
    db: Session, asset: Asset, f: Finding, rel: Release, path: str, scope: DependencyScope
) -> None:
    key = f"path={path}"
    db.add(
        FindingLocation(
            finding_id=f.id,
            location_key=key,
            path=path,
            first_seen_release_id=rel.id,
            last_seen_release_id=rel.id,
        )
    )
    scan = db.scalars(select(Scan).where(Scan.release_id == rel.id)).one()
    db.add(
        Component(
            asset_id=asset.id,
            release_id=rel.id,
            scan_id=scan.id,
            purl=PURL,
            purl_identity=f.purl_identity,
            ecosystem="npm",
            name="left-pad",
            version="1.0.0",
            location_key=key,
            dependency_scope=scope,
            install_state=InstallState.installed,
        )
    )
    db.commit()


@pytest.mark.portable
def test_runtime_copy_joining_dev_only_writes_merge_score_row(db: Session) -> None:
    asset = make_asset(db)
    a, b = two_findings(db, asset)
    rel = release(db, asset, 1)
    db.add(
        Scan(
            asset_id=asset.id,
            release_id=rel.id,
            artifact_digest=digest(1),
            scanner_name="sbom",
            scanner_version="1",
            coverage_mode=CoverageMode.whole_artifact,
            scope={"ecosystems": None},
            scope_hash="0" * 64,
            content_hash="0" * 64,
            completion_status=CompletionStatus.complete,
            ingest_status=IngestStatus.applied,
        )
    )
    db.commit()
    _locate(db, asset, a, rel, "/app/tools/node_modules/left-pad", DependencyScope.dev_only)
    _locate(db, asset, b, rel, "/app/node_modules/left-pad", DependencyScope.runtime)
    for f in (a, b):
        rescore(db, f)
    db.commit()
    (initial,) = history(db, a.id)
    assert initial.inputs["dependency_scope"] == "dev_only"
    link(db, asset)
    rows = history(db, a.id)
    assert [r.reason for r in rows] == [ScoreReason.initial, ScoreReason.merge]
    assert rows[1].changed_fields == ["dependency_scope"]
    assert rows[1].score_bp > rows[0].score_bp
