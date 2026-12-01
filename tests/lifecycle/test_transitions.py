"""Every ADR-003 transition, allowed and forbidden, driven through the lifecycle functions."""

from collections.abc import Callable
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.auth import Principal
from app.db import utcnow
from app.enums import EventKind, VerificationType
from app.errors import AppError
from app.lifecycle import service as lc
from app.lifecycle.states import Actor, FindingState, is_allowed
from app.models import AuditLog, Finding
from tests.lifecycle import builders as b
from tests.lifecycle.conftest import World

pytestmark = pytest.mark.portable

S = FindingState
REASON = "documented in the triage ticket"
Act = Callable[[World, Finding, Principal], Finding | object]


def _setup(w: World) -> Finding:
    w.scan("A", b.trivy([b.vuln(b.APP)]))
    b.new_release(w.db, w.asset, "B")
    w.scan("B", b.trivy())  # clean and covering, so verify can pass from fixed
    return w.finding()


def _force(w: World, f: Finding, state: FindingState) -> None:
    """Put a finding straight into a state; the transition under test is the next call."""
    f.status = state
    f.assignee_id = w.owner.user_id
    f.fix_release_id = w.release("B").id if state in (S.fixed, S.verified) else None
    f.risk_accepted_until = utcnow() + timedelta(days=1) if state == S.risk_accepted else None
    w.db.commit()


def _verify(w: World, f: Finding, p: Principal) -> object:
    rel = w.release("B")
    assert rel.artifact_digest
    return lc.verify(w.db, f.id, rel.id, rel.artifact_digest, VerificationType.independent, None, p)


# action name -> (call, target, trigger for a given source, principal attribute)
ACTIONS: dict[str, tuple[Act, Callable[[FindingState], tuple[FindingState, str]], str]] = {
    "assign": (
        lambda w, f, p: lc.assign(w.db, f.id, w.owner.user_id, p),
        lambda s: (S.assigned, "reassign" if s == S.assigned else "assign"),
        "reviewer",
    ),
    "link_fix": (
        lambda w, f, p: lc.link_fix(w.db, f.id, w.release("B").id, "1.0.1", p),
        lambda s: (S.fixed, "link_fix"),
        "reviewer",
    ),
    "withdraw_fix": (
        lambda w, f, p: lc.withdraw_fix(w.db, f.id, p),
        lambda s: (S.assigned, "withdraw_fix"),
        "reviewer",
    ),
    "false_positive": (
        lambda w, f, p: lc.dismiss(w.db, f.id, "false_positive", REASON, p),
        lambda s: (S.false_positive, "dismiss"),
        "reviewer",
    ),
    "wont_fix": (
        lambda w, f, p: lc.dismiss(w.db, f.id, "wont_fix", REASON, p),
        lambda s: (S.wont_fix, "dismiss"),
        "admin",
    ),
    "accept_risk": (
        lambda w, f, p: lc.accept_risk(w.db, f.id, utcnow() + timedelta(days=30), REASON, p),
        lambda s: (S.risk_accepted, "accept_risk"),
        "admin",
    ),
    "revoke": (
        lambda w, f, p: lc.revoke(w.db, f.id, p),
        lambda s: (
            S.reopened,
            "revoke_acceptance" if s == S.risk_accepted else "revoke_dismissal",
        ),
        "admin",
    ),
    "verify": (_verify, lambda s: (S.verified, "verify"), "reviewer"),
}


@pytest.mark.parametrize("action", sorted(ACTIONS))
def test_human_transitions_follow_the_table(w: World, action: str) -> None:
    f = _setup(w)
    call, target_of, who = ACTIONS[action]
    p: Principal = getattr(w, who)
    actor = Actor.admin if who == "admin" else Actor.analyst
    for source in FindingState:
        _force(w, f, source)
        target, trigger = target_of(source)
        allowed = is_allowed(source, target, actor, trigger)
        audits = w.db.scalar(select(AuditLog.id).order_by(AuditLog.id.desc()).limit(1))
        if allowed:
            call(w, f, p)
            w.db.refresh(f)
            assert f.status == target, (action, source)
            last = b.events(w.db, f.id)[-1]
            assert (last.from_state, last.to_state) == (source, target)
            newest = w.db.scalar(select(AuditLog.id).order_by(AuditLog.id.desc()).limit(1))
            assert newest != audits, f"{action} from {source} left no audit entry"
        else:
            with pytest.raises(AppError) as err:
                call(w, f, p)
            w.db.rollback()
            expected = "finding_merged" if source == S.duplicate else "invalid_transition"
            assert err.value.code == expected, (action, source)
            w.db.refresh(f)
            assert f.status == source


@pytest.mark.parametrize(
    ("action", "source"),
    [
        ("wont_fix", S.found),
        ("accept_risk", S.assigned),
        ("revoke", S.risk_accepted),
    ],
)
def test_admin_only_transitions_refuse_analysts(
    w: World, action: str, source: FindingState
) -> None:
    f = _setup(w)
    _force(w, f, source)
    with pytest.raises(AppError) as err:
        ACTIONS[action][0](w, f, w.reviewer)
    assert err.value.code == "forbidden"
    w.db.rollback()
    w.db.refresh(f)
    assert f.status == source


def test_withdraw_fix_without_assignee_returns_to_found(w: World) -> None:
    f = _setup(w)
    _force(w, f, S.fixed)
    f.assignee_id = None
    w.db.commit()
    lc.withdraw_fix(w.db, f.id, w.reviewer)
    assert (f.status, f.fix_release_id, f.fixed_in_version) == (S.found, None, None)


@pytest.mark.parametrize("source", list(FindingState))
def test_presence_scan_reopens_only_fixed_and_verified(w: World, source: FindingState) -> None:
    f = _setup(w)
    _force(w, f, source)
    if source == S.duplicate:
        f.merged_into_id = None
        w.db.commit()
    w.scan("B", b.trivy([b.vuln(b.APP)], nonce=source.value))
    w.db.refresh(f)
    expected = (
        S.reopened if is_allowed(source, S.reopened, Actor.system, "presence_scan") else source
    )
    assert f.status == expected


def test_risk_acceptance_expiry_reopens_once(w: World) -> None:
    f = _setup(w)
    until = utcnow() + timedelta(hours=1)
    lc.accept_risk(w.db, f.id, until, REASON, w.admin)
    assert lc.expire_risk_acceptances(w.db, now=until - timedelta(seconds=1)) == []
    assert lc.expire_risk_acceptances(w.db, now=until + timedelta(seconds=1)) == [f.id]
    w.db.refresh(f)
    assert (f.status, f.risk_accepted_until) == (S.reopened, None)
    assert lc.expire_risk_acceptances(w.db, now=until + timedelta(days=1)) == []
    kinds = [e.kind for e in b.events(w.db, f.id)]
    assert kinds.count(EventKind.risk_expired) == 1
    actions = list(w.db.scalars(select(AuditLog.action).where(AuditLog.target_id == str(f.id))))
    assert actions.count("finding.risk_expired") == 1
    assert f.sla_due_at is not None and f.sla_due_at > until


def test_acceptance_must_expire_in_the_future(w: World) -> None:
    f = _setup(w)
    with pytest.raises(AppError, match="invalid_until"):
        lc.accept_risk(w.db, f.id, utcnow() - timedelta(minutes=1), REASON, w.admin)
