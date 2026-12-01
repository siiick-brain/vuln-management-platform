import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import Engine
from sqlalchemy.exc import StatementError
from sqlalchemy.orm import Session

from app.enums import Role
from app.models import User


@pytest.mark.portable
def test_naive_datetime_rejected(engine: Engine) -> None:
    with Session(engine) as s:
        s.add(User(name=f"u-{uuid.uuid4()}", role=Role.viewer, created_at=datetime(2026, 1, 1)))  # noqa: DTZ001
        with pytest.raises(StatementError):
            s.flush()


@pytest.mark.portable
def test_aware_datetime_round_trips_as_utc(engine: Engine) -> None:
    plus2 = datetime(2026, 1, 1, 12, tzinfo=timezone(timedelta(hours=2)))
    with Session(engine) as s:
        u = User(name=f"u-{uuid.uuid4()}", role=Role.viewer, created_at=plus2)
        s.add(u)
        s.commit()
        s.expire_all()
        assert u.created_at == datetime(2026, 1, 1, 10, tzinfo=UTC)
        assert u.created_at.tzinfo == UTC
