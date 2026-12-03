import hashlib
import hmac
import secrets
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Header, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.ratelimit import Limiters, client_ip
from app.config import get_settings
from app.db import get_session, utcnow
from app.enums import Role
from app.errors import AppError
from app.models import ApiKey, User

_RANK = {Role.viewer: 0, Role.analyst: 1, Role.admin: 2}


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    key_id: uuid.UUID
    role: Role


def _hash(key: str) -> str:
    pepper = get_settings().api_key_pepper.get_secret_value().encode()
    return hmac.new(pepper, key.encode(), hashlib.sha256).hexdigest()


def issue_key(session: Session, user: User, role: Role) -> tuple[ApiKey, str]:
    """Create a key and return the plaintext once. It is never stored or logged."""
    if _RANK[role] > _RANK[user.role]:
        raise AppError(403, "role_exceeds_user", "a key cannot outrank its user")
    prefix = secrets.token_hex(6)
    key = f"vmp_{prefix}_{secrets.token_urlsafe(32)}"
    row = ApiKey(user_id=user.id, prefix=prefix, key_hash=_hash(key), role=role)
    session.add(row)
    session.flush()
    return row, key


_UNAUTHORIZED = AppError(401, "unauthorized", "missing or invalid API key")


def authenticate(session: Session, key: str | None) -> Principal:
    if not key or not key.startswith("vmp_") or key.count("_") < 2:
        raise _UNAUTHORIZED
    prefix = key.split("_", 2)[1]
    row = session.scalars(select(ApiKey).where(ApiKey.prefix == prefix)).one_or_none()
    # Hash even when the prefix is unknown so timing does not reveal which prefixes exist.
    expected = row.key_hash if row else _hash("vmp_unknown_prefix")
    if not hmac.compare_digest(expected, _hash(key)) or row is None:
        raise _UNAUTHORIZED
    now = utcnow()
    if row.revoked_at or (row.expires_at and row.expires_at <= now):
        raise _UNAUTHORIZED
    return Principal(user_id=row.user_id, key_id=row.id, role=row.role)


def require(role: Role) -> Callable[..., Principal]:
    def dep(
        request: Request,
        session: Annotated[Session, Depends(get_session)],
        x_api_key: Annotated[str | None, Header()] = None,
    ) -> Principal:
        limiters: Limiters = request.app.state.limiters
        try:
            p = authenticate(session, x_api_key)
        except AppError:
            # Requests without a key were already charged to the IP by the middleware.
            if x_api_key is not None:
                limiters.by_ip.take(client_ip(request.scope))
            raise
        limiters.by_key.take(str(p.key_id))
        if _RANK[p.role] < _RANK[role]:
            raise AppError(403, "forbidden", f"requires role {role.value}")
        return p

    return dep
