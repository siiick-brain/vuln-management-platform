"""VEX impact statuses, justifications and triage notes (ADR-004)."""

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import ImpactStatus
from app.errors import AppError
from app.lifecycle.states import FindingState
from app.models import Asset, AuditLog, Finding
from app.triage import impact
from tests.triage.helpers import make_asset, make_principal, match, record


def finding(db: Session) -> Finding:
    asset = make_asset(db)
    return db.get_one(Finding, match(db, asset, record("CVE-2024-0001", "pkg:npm/x@1.0.0")))


@pytest.mark.portable
@pytest.mark.parametrize(
    ("status", "justification"),
    [
        (ImpactStatus.affected, None),
        (ImpactStatus.not_affected, "vulnerable_code_not_present"),
        (ImpactStatus.not_affected, "component_not_present"),
        (ImpactStatus.fixed, None),
        (ImpactStatus.under_investigation, None),
    ],
)
def test_vex_status_is_recorded_and_audited(
    db: Session, status: ImpactStatus, justification: str | None
) -> None:
    f = finding(db)
    p = make_principal(db)
    out = impact.set_impact(db, f.id, status, justification, p)
    assert (out.impact_status, out.impact_justification) == (status, justification)
    # An analyst assertion never moves lifecycle state by itself.
    assert out.status == FindingState.found
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "finding.impact")).one()
    assert entry.actor_user_id == p.user_id
    assert entry.detail["before"] == {"status": "under_investigation", "justification": None}
    assert entry.detail["after"] == {"status": status.value, "justification": justification}


@pytest.mark.portable
@pytest.mark.parametrize(
    ("status", "justification", "code"),
    [
        (ImpactStatus.not_affected, None, "justification_required"),
        (ImpactStatus.not_affected, "it_is_fine", "justification_required"),
        (ImpactStatus.affected, "component_not_present", "justification_not_allowed"),
    ],
)
def test_justification_rules(
    db: Session, status: ImpactStatus, justification: str | None, code: str
) -> None:
    f = finding(db)
    with pytest.raises(AppError) as exc:
        impact.set_impact(db, f.id, status, justification, make_principal(db))
    assert exc.value.code == code
    assert not db.scalars(select(AuditLog).where(AuditLog.action == "finding.impact")).all()


@pytest.mark.portable
def test_merged_finding_rejects_impact_and_notes(db: Session) -> None:
    f = finding(db)
    survivor = db.get_one(
        Finding, match(db, db.get_one(Asset, f.asset_id), record("CVE-2024-0002", "pkg:npm/x"))
    )
    f.status, f.merged_into_id = FindingState.duplicate, survivor.id
    db.commit()
    p = make_principal(db)
    with pytest.raises(AppError) as exc:
        impact.set_impact(db, f.id, ImpactStatus.affected, None, p)
    assert (exc.value.status, exc.value.code) == (409, "finding_merged")
    with pytest.raises(AppError) as exc:
        impact.add_note(db, f.id, "looked at it", p)
    assert exc.value.status == 409


@pytest.mark.portable
def test_notes_are_kept_in_order_and_audited_without_body(db: Session) -> None:
    f = finding(db)
    p = make_principal(db)
    impact.add_note(db, f.id, "  first look: only the CLI links this  ", p)
    impact.add_note(db, f.id, "second", p)
    assert [n.body for n in impact.list_notes(db, f.id)] == [
        "first look: only the CLI links this",
        "second",
    ]
    entries = db.scalars(select(AuditLog).where(AuditLog.action == "finding.note")).all()
    assert len(entries) == 2
    assert all("body" not in e.detail and "CLI" not in str(e.detail) for e in entries)
    with pytest.raises(AppError):
        impact.add_note(db, f.id, "   ", p)
