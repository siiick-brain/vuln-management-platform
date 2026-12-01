import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditLog


def audit(
    session: Session,
    action: str,
    target_type: str,
    target_id: object | None,
    *,
    outcome: str = "ok",
    user_id: uuid.UUID | None = None,
    key_id: uuid.UUID | None = None,
    **detail: Any,
) -> None:
    session.add(
        AuditLog(
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            outcome=outcome,
            actor_user_id=user_id,
            actor_key_id=key_id,
            detail={k: (str(v) if isinstance(v, uuid.UUID) else v) for k, v in detail.items()},
        )
    )
