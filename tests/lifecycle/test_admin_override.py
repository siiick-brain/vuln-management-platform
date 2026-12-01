"""Single-analyst case: the override waives only the verifier rule and keeps its label."""

import pytest
from sqlalchemy import select

from app.enums import VerificationType
from app.errors import AppError
from app.lifecycle import service as lc
from app.models import AuditLog
from tests.lifecycle import builders as b
from tests.lifecycle.conftest import World

pytestmark = pytest.mark.portable

WHY = "sole maintainer on call, reviewed the B scan output by hand"


def _admin_owns_fix(w: World) -> None:
    w.scan("A", b.trivy([b.vuln(b.APP)]))
    b.new_release(w.db, w.asset, "B")
    f = w.finding()
    lc.assign(w.db, f.id, w.admin.user_id, w.admin)
    lc.link_fix(w.db, f.id, w.release("B").id, "1.0.1", w.admin)


def test_override_label_survives_in_api_and_report(w: World) -> None:
    _admin_owns_fix(w)
    f = w.finding()
    w.scan("B", b.trivy(types=("alpine",)))
    # The recheck still runs: the only scan of B never looked at npm.
    r = w.verify_api(f, "B", w.h_admin, verification_type="admin_override", justification=WHY)
    assert r.status_code == 409 and r.json()["error"] == "coverage_incomplete"

    w.scan("B", b.trivy())
    assert w.verify_api(f, "B", w.h_admin).json()["error"] == "verifier_is_assignee"
    r = w.verify_api(f, "B", w.h_admin, verification_type="admin_override", justification=WHY)
    assert r.status_code == 201, r.text
    assert r.json()["verification_type"] == "admin_override"
    listed = w.client.get(f"/findings/{f.id}/verifications", headers=w.h_reviewer).json()
    assert [v["verification_type"] for v in listed] == ["admin_override"]
    (row,) = [x for x in w.report() if x["release_name"] == "B"]
    assert (row["verified_independent"], row["verified_admin_override"]) == (0, 1)
    entry = w.db.scalars(select(AuditLog).where(AuditLog.action == "finding.verify")).one()
    assert entry.detail["verifier_id"] == entry.detail["assignee_id"] == str(w.admin.user_id)


def test_override_needs_admin_and_real_justification(w: World) -> None:
    _admin_owns_fix(w)
    w.scan("B", b.trivy())
    f = w.finding()
    short = w.verify_api(f, "B", w.h_admin, verification_type="admin_override", justification="ok")
    assert short.status_code == 422
    analyst = w.verify_api(f, "B", verification_type="admin_override", justification=WHY)
    assert analyst.status_code == 403
    with pytest.raises(AppError, match="justification_required"):
        lc.verify(
            w.db,
            f.id,
            w.release("B").id,
            w.release("B").artifact_digest or "",
            VerificationType.admin_override,
            " " * 30,
            w.admin,
        )
