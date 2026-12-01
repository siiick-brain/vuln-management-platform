import os
from collections.abc import Iterator

import pytest

# Must run before app.config is imported anywhere so the cached settings see it.
os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///./test.sqlite3")
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("FEEDS_DIR", "tests/fixtures/feeds")
os.environ.setdefault("API_KEY_PEPPER", "test-only-pepper-not-a-secret")

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, delete
from sqlalchemy.orm import Session

from app.auth import issue_key
from app.db import Base, get_engine
from app.enums import Role
from app.main import create_app
from app.models import User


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


@pytest.fixture
def db(engine: Engine) -> Iterator[Session]:
    """Empty every table first so each test starts from a known state."""
    with Session(engine) as s:
        for table in reversed(Base.metadata.sorted_tables):
            s.execute(delete(table))
        s.commit()
        yield s


@pytest.fixture
def client(db: Session) -> TestClient:
    return TestClient(create_app())


@pytest.fixture
def make_user(db: Session):  # type: ignore[no-untyped-def]
    def make(name: str, role: Role) -> tuple[User, dict[str, str]]:
        user = User(name=name, role=role)
        db.add(user)
        db.flush()
        _, key = issue_key(db, user, role)
        db.commit()
        return user, {"X-API-Key": key}

    return make
