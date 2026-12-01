import pytest

from app.lifecycle.states import (
    ACCEPTED_STATES,
    DISMISSED_STATES,
    OPEN_STATES,
    RESOLVED_STATES,
    TRANSITIONS,
    Actor,
    FindingState,
    is_allowed,
)

S = FindingState


@pytest.mark.portable
def test_reporting_buckets_partition_all_states() -> None:
    buckets = [OPEN_STATES, RESOLVED_STATES, DISMISSED_STATES, ACCEPTED_STATES]
    assert sum(len(b) for b in buckets) == len(FindingState)
    assert frozenset().union(*buckets) == frozenset(FindingState)
    assert S.fixed in OPEN_STATES


@pytest.mark.portable
def test_duplicate_is_terminal() -> None:
    assert not [t for t in TRANSITIONS if t.source == S.duplicate]


@pytest.mark.portable
def test_reopen_on_presence_is_system_only() -> None:
    assert is_allowed(S.verified, S.reopened, Actor.system, "presence_scan")
    assert not is_allowed(S.verified, S.reopened, Actor.admin, "presence_scan")
    assert not is_allowed(S.wont_fix, S.reopened, Actor.system, "presence_scan")


@pytest.mark.portable
def test_wont_fix_needs_admin() -> None:
    assert is_allowed(S.found, S.wont_fix, Actor.admin, "dismiss")
    assert not is_allowed(S.found, S.wont_fix, Actor.analyst, "dismiss")
