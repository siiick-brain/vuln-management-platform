import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import Engine

from app.db import Base


@pytest.mark.portable
def test_migrations_match_models_and_round_trip(engine: Engine, alembic_cfg: Config) -> None:
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == []
    command.downgrade(alembic_cfg, "base")
    command.upgrade(alembic_cfg, "head")
