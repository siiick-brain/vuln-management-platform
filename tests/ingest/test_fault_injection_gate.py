"""A fault hook may only be armed in demo and test (ADR-007)."""

from collections.abc import Iterator

import pytest
from pydantic import ValidationError

from app.config import get_settings
from app.main import create_app


@pytest.fixture
def fresh_settings() -> Iterator[None]:
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.mark.portable
@pytest.mark.parametrize("env", ["prod", "dev"])
def test_refuses_to_start_outside_demo_and_test(
    env: str, fresh_settings: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APP_ENV", env)
    monkeypatch.setenv("FAULT_CRASH_AFTER_REOPEN_BATCH", "1")
    with pytest.raises(ValidationError, match="FAULT_CRASH_AFTER_REOPEN_BATCH"):
        create_app()


@pytest.mark.portable
def test_any_fault_variable_counts(fresh_settings: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "prod")
    monkeypatch.setenv("FAULT_SOMETHING_NEW", "0")
    with pytest.raises(ValidationError):
        create_app()


@pytest.mark.portable
@pytest.mark.parametrize("env", ["demo", "test"])
def test_starts_in_demo_and_test(
    env: str, fresh_settings: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APP_ENV", env)
    monkeypatch.setenv("FAULT_CRASH_AFTER_REOPEN_BATCH", "1")
    create_app()


@pytest.mark.portable
def test_starts_in_prod_without_faults(
    fresh_settings: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APP_ENV", "prod")
    monkeypatch.delenv("FAULT_CRASH_AFTER_REOPEN_BATCH", raising=False)
    create_app()
