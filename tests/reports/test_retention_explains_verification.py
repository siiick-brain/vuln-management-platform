"""Normalized evidence still explains a verification after its raw report expires (ADR-005)."""

import uuid
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.enums import JobStatus, Role, VerificationType
from app.models import AuditLog, Component, Job, LocationPresence, Observation, RawReport, User
from app.reports import retention
from tests.reports import dataset, retention_data


def count(db: Session, model: Any, scan_id: uuid.UUID) -> int:
    return db.scalar(select(func.count()).select_from(model).where(model.scan_id == scan_id)) or 0


@pytest.mark.portable
def test_evidence_explains_verification_after_raw_expiry(db: Session, make_user: Any) -> None:
    user, _ = make_user("admin", Role.admin)
    w = dataset.World(now=utcnow(), user=db.get_one(User, user.id))
    f = retention_data.build(db, w)
    r1 = w.releases["r1"]
    # Cited: older than the evidence window, but its verification was decided inside it.
    cited = dataset.scan(db, w, "cited", r1, age_days=800)
    # Uncited and older than the evidence window: everything but the summary goes.
    stale = dataset.scan(db, w, "stale", w.releases["r0"], age_days=900)
    # Recent: nothing is due.
    fresh = dataset.scan(db, w, "fresh", w.releases["r2"], age_days=10)
    for s, raw_age in ((cited, 800), (stale, 900), (fresh, 10)):
        retention_data.evidence(db, w, f, s, raw_age)
    v = dataset.verification(db, w, f, r1, cited, VerificationType.independent, age_days=700)
    db.commit()
    before = retention.explain_verification(db, v.id)

    job = retention.start_job(db, now=w.now, batch_size=1)
    assert retention.run_worker(db, job.id, "w1") == job.batches_total == 2
    db.expire_all()

    raw = {r.scan_id: r for r in db.scalars(select(RawReport))}
    assert raw[cited.id].content is None and raw[cited.id].purged_at is not None
    assert raw[stale.id].content is None
    assert raw[fresh.id].content is not None
    for model in (Observation, LocationPresence, Component):
        assert count(db, model, cited.id) == 1
        assert count(db, model, fresh.id) == 1
        assert count(db, model, stale.id) == 0

    after = retention.explain_verification(db, v.id)
    assert after == before
    assert after["artifact_digest"] == r1.artifact_digest
    assert after["decision"]["verification_type"] == "independent"
    assert after["decision"]["validity"] == "valid"
    (scan,) = after["scans"]
    assert scan["scan_id"] == str(cited.id)
    assert (scan["scanner"], scan["scanner_version"]) == ("trivy", "0.77.0")
    assert scan["scope"] == dataset.SCOPE and scan["coverage_mode"] == "whole_artifact"
    assert after["locations_covered"] == ["path=/app/f|layer="]

    assert db.get_one(Job, job.id).status == JobStatus.done
    actions = [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.id))]
    assert actions.count("retention.batch") == 2
    assert actions[-1] == "retention.done" and "retention.start" in actions

    # A second run finds nothing left to do and still leaves an audit entry.
    again = retention.start_job(db, now=w.now)
    assert (again.batches_total, again.status) == (0, JobStatus.done)
    assert db.scalars(select(AuditLog.action).order_by(AuditLog.id.desc())).first() == (
        "retention.start"
    )


@pytest.mark.portable
def test_verification_older_than_window_does_not_protect(db: Session, make_user: Any) -> None:
    user, _ = make_user("admin", Role.admin)
    w = dataset.World(now=utcnow(), user=db.get_one(User, user.id))
    f = retention_data.build(db, w)
    old = dataset.scan(db, w, "old", w.releases["r1"], age_days=800)
    retention_data.evidence(db, w, f, old, 800)
    dataset.verification(db, w, f, w.releases["r1"], old, VerificationType.independent, 760)
    db.commit()
    retention.run_worker(db, retention.start_job(db, now=w.now).id, "w1")
    assert count(db, Observation, old.id) == 0
