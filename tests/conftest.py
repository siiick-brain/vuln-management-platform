import os
from collections.abc import Iterator

import pytest

# Must run before app.config is imported anywhere so the cached settings see it.
os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///./test.sqlite3")
os.environ.setdefault("APP_ENV", "test")

from alembic import command
from alembic.config import Config
from sqlalchemy import Engine

from app.db import get_engine


def is_postgres() -> bool:
    return get_engine().dialect.name == "postgresql"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    skip = pytest.mark.skip(reason="needs PostgreSQL")
    for item in items:
        if "postgres_only" in item.keywords and not is_postgres():
            item.add_marker(skip)


@pytest.fixture(scope="session")
def alembic_cfg() -> Config:
    return Config("alembic.ini")


@pytest.fixture(scope="session")
def engine(alembic_cfg: Config) -> Iterator[Engine]:
    command.downgrade(alembic_cfg, "base")
    command.upgrade(alembic_cfg, "head")
    yield get_engine()
