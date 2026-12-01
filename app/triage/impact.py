"""Analyst impact assertions in VEX terms and triage notes (ADR-004).

Impact status never moves lifecycle state. An analyst who decides a finding is not
affected also dismisses it through the lifecycle transition, so both show in the audit.
"""

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit
from app.auth import Principal
from app.enums import ImpactStatus
from app.errors import AppError
from app.lifecycle.service import lock_live
from app.models import Finding, TriageNote

# CycloneDX and OpenVEX justification codes, mapped to one vocabulary.
JUSTIFICATIONS = frozenset(
    {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    }
)
MAX_NOTE_CHARS = 10_000


def set_impact(
    session: Session,
    finding_id: uuid.UUID,
    status: ImpactStatus,
    justification: str | None,
    p: Principal,
) -> Finding:
    if status == ImpactStatus.not_affected:
        if justification not in JUSTIFICATIONS:
            raise AppError(422, "justification_required", "not_affected needs a VEX justification")
    elif justification is not None:
        raise AppError(422, "justification_not_allowed", "only not_affected takes a justification")
    f = lock_live(session, finding_id)
    before = (f.impact_status.value, f.impact_justification)
    f.impact_status, f.impact_justification = status, justification
    audit(
        session,
        "finding.impact",
        "finding",
        f.id,
        user_id=p.user_id,
        key_id=p.key_id,
        before={"status": before[0], "justification": before[1]},
        after={"status": status.value, "justification": justification},
    )
    session.commit()
    return f


def add_note(session: Session, finding_id: uuid.UUID, body: str, p: Principal) -> TriageNote:
    text = body.strip()
    if not text or len(text) > MAX_NOTE_CHARS:
        raise AppError(422, "invalid_note", f"note must be 1 to {MAX_NOTE_CHARS} characters")
    f = lock_live(session, finding_id)
    note = TriageNote(finding_id=f.id, author_id=p.user_id, body=text)
    session.add(note)
    session.flush()
    # The note body stays out of the audit log: it may quote sensitive detail.
    audit(
        session,
        "finding.note",
        "finding",
        f.id,
        user_id=p.user_id,
        key_id=p.key_id,
        note_id=note.id,
        chars=len(text),
    )
    session.commit()
    return note


def list_notes(session: Session, finding_id: uuid.UUID) -> list[TriageNote]:
    return list(
        session.scalars(
            select(TriageNote)
            .where(TriageNote.finding_id == finding_id)
            .order_by(TriageNote.created_at, TriageNote.id)
        )
    )
