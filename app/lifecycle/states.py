"""Finding state machine from ADR-003.

The transition table is data so the API, the docs and the tests read the same
source. Anything not listed is forbidden.
"""

from enum import StrEnum
from typing import NamedTuple

from app.enums import Role


class FindingState(StrEnum):
    found = "found"
    assigned = "assigned"
    fixed = "fixed"
    verified = "verified"
    reopened = "reopened"
    wont_fix = "wont_fix"
    false_positive = "false_positive"
    risk_accepted = "risk_accepted"
    duplicate = "duplicate"


S = FindingState

# Fixed stays open until a verification against a fully covered digest exists.
OPEN_STATES: frozenset[FindingState] = frozenset({S.found, S.assigned, S.reopened, S.fixed})
RESOLVED_STATES: frozenset[FindingState] = frozenset({S.verified})
DISMISSED_STATES: frozenset[FindingState] = frozenset({S.wont_fix, S.false_positive, S.duplicate})
ACCEPTED_STATES: frozenset[FindingState] = frozenset({S.risk_accepted})
TERMINAL_STATES: frozenset[FindingState] = frozenset({S.duplicate})


class Actor(StrEnum):
    analyst = Role.analyst.value
    admin = Role.admin.value
    system = "system"


class Transition(NamedTuple):
    source: FindingState
    target: FindingState
    actors: frozenset[Actor]
    trigger: str


_HUMANS = frozenset({Actor.analyst, Actor.admin})
_ADMIN = frozenset({Actor.admin})
_SYSTEM = frozenset({Actor.system})


def _rows(
    sources: set[FindingState], target: FindingState, actors: frozenset[Actor], trigger: str
) -> list[Transition]:
    return [Transition(s, target, actors, trigger) for s in sorted(sources)]


_WORK = {S.found, S.assigned, S.reopened}
_NOT_DUPLICATE = set(FindingState) - {S.duplicate}

TRANSITIONS: tuple[Transition, ...] = tuple(
    _rows({S.found, S.reopened}, S.assigned, _HUMANS, "assign")
    + _rows({S.assigned}, S.assigned, _HUMANS, "reassign")
    + _rows(_WORK, S.fixed, _HUMANS, "link_fix")
    + _rows({S.fixed}, S.assigned, _HUMANS, "withdraw_fix")
    + _rows({S.fixed}, S.found, _HUMANS, "withdraw_fix")
    + _rows({S.fixed}, S.verified, _HUMANS, "verify")
    + _rows({S.fixed, S.verified}, S.reopened, _SYSTEM, "presence_scan")
    + _rows({S.verified}, S.fixed, _SYSTEM, "verification_superseded")
    + _rows(_WORK, S.false_positive, _HUMANS, "dismiss")
    + _rows(_WORK, S.wont_fix, _ADMIN, "dismiss")
    + _rows(_WORK, S.risk_accepted, _ADMIN, "accept_risk")
    + _rows({S.wont_fix, S.false_positive}, S.reopened, _HUMANS, "revoke_dismissal")
    + _rows({S.risk_accepted}, S.reopened, _ADMIN, "revoke_acceptance")
    + _rows({S.risk_accepted}, S.reopened, _SYSTEM, "risk_expired")
    + _rows(_NOT_DUPLICATE, S.duplicate, _SYSTEM, "merge")
    + [
        Transition(s, t, _SYSTEM, "merge_reconcile")
        for s in sorted(_NOT_DUPLICATE)
        for t in sorted(_NOT_DUPLICATE)
    ]
)


def is_allowed(source: FindingState, target: FindingState, actor: Actor, trigger: str) -> bool:
    return any(
        t.source == source and t.target == target and t.trigger == trigger and actor in t.actors
        for t in TRANSITIONS
    )
