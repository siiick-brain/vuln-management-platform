"""One test per cell of the role matrix in docs/rbac.md, read from the document itself."""

import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.enums import Role
from app.lifecycle.states import FindingState
from app.main import create_app
from tests.api.conftest import ASSET_BODY, make_asset, make_finding

ROLES = ("viewer", "analyst", "admin")
ROW = re.compile(r"^\| (GET|POST|PUT|DELETE) \| (\S+) \| (yes|no) \| (yes|no) \| (yes|no) \|$")


def matrix() -> dict[tuple[str, str], dict[str, bool]]:
    out = {}
    for line in Path("docs/rbac.md").read_text().splitlines():
        m = ROW.match(line)
        if m:
            out[(m[1], m[2])] = {r: m[i + 3] == "yes" for i, r in enumerate(ROLES)}
    return out


MATRIX = matrix()
FUTURE = (datetime.now(UTC) + timedelta(days=30)).isoformat()
REASON = "documented reason for the record"
DIGEST = "sha256:" + "b" * 64

# Valid request bodies, so an allowed role reaches the handler instead of failing validation.
BODIES: dict[str, dict[str, Any]] = {
    "POST /assets": ASSET_BODY,
    "POST /assets/{asset_id}/releases": {"name": "r1"},
    "POST /scans/{scan_id}/abandon": {"reason": REASON},
    "POST /findings/{finding_id}/assign": {"assignee_id": str(uuid.uuid4())},
    "POST /findings/{finding_id}/fix": {"release_id": str(uuid.uuid4())},
    "POST /findings/{finding_id}/dismiss": {"state": "false_positive", "reason": REASON},
    "POST /findings/{finding_id}/accept-risk": {"until": FUTURE, "reason": REASON},
    "PUT /findings/{finding_id}/impact": {"status": "affected"},
    "POST /findings/{finding_id}/notes": {"body": "seen in staging"},
    "POST /findings/{finding_id}/verifications": {
        "release_id": str(uuid.uuid4()),
        "artifact_digest": DIGEST,
    },
    "POST /api-keys": {"role": "viewer"},
}


@pytest.mark.portable
def test_matrix_lists_every_route() -> None:
    paths = create_app().openapi()["paths"]
    routes = {(m.upper(), path) for path, ops in paths.items() for m in ops if path != "/healthz"}
    assert routes == set(MATRIX)


def call(client: TestClient, method: str, path: str, h: dict[str, str]) -> int:
    url = re.sub(r"\{\w+\}", str(uuid.uuid4()), path)
    if path == "/scans":
        params = {"asset_id": str(uuid.uuid4()), "release": "1.0", "format": "trivy"}
        r = client.post(
            url, params=params, content=b"{}", headers={**h, "Content-Type": "application/json"}
        )
    else:
        r = client.request(method, url, json=BODIES.get(f"{method} {path}"), headers=h)
    return r.status_code


@pytest.mark.portable
@pytest.mark.parametrize("role", (None, *ROLES), ids=("anonymous", *ROLES))
@pytest.mark.parametrize(("method", "path"), sorted(MATRIX), ids=lambda v: str(v))
def test_route_role_cell(
    client: TestClient, make_user: Any, method: str, path: str, role: str | None
) -> None:
    h = make_user("u", Role(role))[1] if role else {}
    status = call(client, method, path, h)
    if role is None:
        assert status == 401
    elif MATRIX[(method, path)][role]:
        assert status not in (401, 403)
    else:
        assert status == 403


SERVICE_RULES: dict[str, dict[str, bool]] = {
    "dismiss_wont_fix": {"viewer": False, "analyst": False, "admin": True},
    "dismiss_false_positive": {"viewer": False, "analyst": True, "admin": True},
    "revoke_dismissal": {"viewer": False, "analyst": True, "admin": True},
    "revoke_acceptance": {"viewer": False, "analyst": False, "admin": True},
    "verify_admin_override": {"viewer": False, "analyst": False, "admin": True},
}


@pytest.mark.portable
@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("rule", sorted(SERVICE_RULES))
def test_request_dependent_cell(
    db: Session, client: TestClient, make_user: Any, rule: str, role: str
) -> None:
    _, h = make_user("u", Role(role))
    asset = make_asset(db)
    start = {
        "revoke_dismissal": FindingState.false_positive,
        "revoke_acceptance": FindingState.risk_accepted,
    }.get(rule, FindingState.found)
    fid = make_finding(db, asset, start)
    if rule.startswith("dismiss"):
        state = rule.removeprefix("dismiss_")
        r = client.post(
            f"/findings/{fid}/dismiss", json={"state": state, "reason": REASON}, headers=h
        )
    elif rule.startswith("revoke"):
        r = client.post(f"/findings/{fid}/revoke", headers=h)
    else:
        body = {
            "release_id": str(uuid.uuid4()),
            "artifact_digest": DIGEST,
            "verification_type": "admin_override",
            "justification": REASON,
        }
        r = client.post(f"/findings/{fid}/verifications", json=body, headers=h)
    if SERVICE_RULES[rule][role]:
        assert r.status_code not in (401, 403), r.text
    else:
        assert r.status_code == 403, r.text
        assert r.json()["error"] == "forbidden"
