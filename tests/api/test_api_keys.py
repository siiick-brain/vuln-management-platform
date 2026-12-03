import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cli import main as cli_main
from app.enums import Role
from app.models import ApiKey, AuditLog, User
from tests.api.conftest import audit_actions


def stored_values(db: Session) -> list[str]:
    db.expire_all()
    return [
        str(v) for k in db.scalars(select(ApiKey)) for v in (k.prefix, k.key_hash, k.id, k.user_id)
    ]


@pytest.mark.portable
def test_key_shown_once_and_hashed_at_rest(db: Session, client: TestClient, make_user: Any) -> None:
    _, admin = make_user("root", Role.admin)
    r = client.post("/api-keys", json={"role": "analyst"}, headers=admin)
    assert r.status_code == 201
    created = r.json()
    key = created["key"]
    assert key.startswith("vmp_")
    assert all(key not in v for v in stored_values(db))
    row = db.get(ApiKey, uuid.UUID(created["id"]))
    assert row is not None and len(row.key_hash) == 64 and row.key_hash != key

    listed = client.get("/api-keys", headers=admin).json()
    assert created["id"] in [k["id"] for k in listed["items"]]
    assert all("key" not in k for k in listed["items"])
    assert client.get("/findings", headers={"X-API-Key": key}).status_code == 200
    assert audit_actions(db) == ["api_key.create"]


@pytest.mark.portable
def test_key_cannot_outrank_its_user(client: TestClient, make_user: Any, db: Session) -> None:
    user, admin = make_user("root", Role.admin)
    user.role = Role.analyst
    db.commit()
    r = client.post("/api-keys", json={"role": "admin"}, headers=admin)
    assert r.status_code == 403
    assert r.json()["error"] == "role_exceeds_user"


@pytest.mark.portable
def test_revoked_key_rejected(db: Session, client: TestClient, make_user: Any) -> None:
    _, admin = make_user("root", Role.admin)
    created = client.post("/api-keys", json={"role": "viewer"}, headers=admin).json()
    victim = {"X-API-Key": created["key"]}
    assert client.get("/findings", headers=victim).status_code == 200

    assert client.delete(f"/api-keys/{created['id']}", headers=admin).status_code == 204
    r = client.get("/findings", headers=victim)
    assert r.status_code == 401
    assert r.json()["error"] == "unauthorized"
    again = client.delete(f"/api-keys/{created['id']}", headers=admin)
    assert again.status_code == 409
    assert again.json()["error"] == "invalid_state"
    assert audit_actions(db) == ["api_key.create", "api_key.revoke"]

    active = client.get("/api-keys", headers=admin).json()["items"]
    assert created["id"] not in [k["id"] for k in active]
    everything = client.get("/api-keys", params={"include_revoked": True}, headers=admin).json()
    assert created["id"] in [k["id"] for k in everything["items"]]


@pytest.mark.portable
def test_rotation_issues_new_key_and_revokes_old(
    db: Session, client: TestClient, make_user: Any
) -> None:
    _, admin = make_user("root", Role.admin)
    old = client.post("/api-keys", json={"role": "analyst"}, headers=admin).json()
    r = client.post(f"/api-keys/{old['id']}/rotate", headers=admin)
    assert r.status_code == 200
    new = r.json()
    assert new["key"] != old["key"]
    assert (new["role"], new["user_id"], new["rotated_from_id"]) == (
        "analyst",
        old["user_id"],
        old["id"],
    )
    assert client.get("/findings", headers={"X-API-Key": old["key"]}).status_code == 401
    assert client.get("/findings", headers={"X-API-Key": new["key"]}).status_code == 200
    assert client.post(f"/api-keys/{old['id']}/rotate", headers=admin).status_code == 409

    db.expire_all()
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "api_key.rotate")).one()
    assert entry.target_id == new["id"] and entry.detail["rotated_from"] == old["id"]
    assert all(new["key"] not in str(e.detail) for e in db.scalars(select(AuditLog)))


@pytest.mark.portable
def test_unknown_key_operations_are_404(client: TestClient, make_user: Any) -> None:
    _, admin = make_user("root", Role.admin)
    missing = "00000000-0000-4000-8000-000000000000"
    assert client.post(f"/api-keys/{missing}/rotate", headers=admin).status_code == 404
    assert client.delete(f"/api-keys/{missing}", headers=admin).status_code == 404


@pytest.mark.portable
def test_cli_create_user_prints_key_once(
    db: Session, client: TestClient, capsys: pytest.CaptureFixture[str]
) -> None:
    cli_main(["create-user", "demo", "analyst"])
    key = capsys.readouterr().out.strip()
    db.expire_all()
    user = db.scalars(select(User).where(User.name == "demo")).one()
    assert user.role == Role.analyst
    assert all(key not in v for v in stored_values(db))
    assert client.get("/findings", headers={"X-API-Key": key}).status_code == 200
    assert audit_actions(db) == ["user.create", "api_key.create"]
    with pytest.raises(SystemExit):
        cli_main(["create-user", "demo", "analyst"])
