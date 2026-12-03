"""Every failure uses the AppError body, including ones raised by the framework."""

import gzip
import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.enums import Role
from app.lifecycle.states import FindingState
from app.main import create_app
from tests.api.conftest import ASSET_BODY, make_asset, make_finding

ALLOWED_KEYS = {"error", "message", "retryable", "survivor_id", "scan_ids"}


def assert_error(r: Any, status: int, code: str) -> dict[str, Any]:
    assert r.status_code == status, r.text
    body: dict[str, Any] = r.json()
    assert set(body) <= ALLOWED_KEYS
    assert {"error", "message", "retryable"} <= set(body)
    assert body["error"] == code and isinstance(body["message"], str)
    return body


@pytest.mark.portable
def test_error_body_shape_per_status(
    db: Session, client: TestClient, make_user: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, viewer = make_user("v", Role.viewer)
    _, admin = make_user("a", Role.admin)
    asset = make_asset(db)
    up = {"asset_id": str(asset), "release": "1", "format": "trivy"}

    assert_error(client.get("/findings"), 401, "unauthorized")
    assert_error(client.get("/findings", headers={"X-API-Key": "vmp_x_y"}), 401, "unauthorized")
    assert_error(client.post("/assets", json=ASSET_BODY, headers=viewer), 403, "forbidden")
    assert_error(client.get(f"/scans/{uuid.uuid4()}", headers=viewer), 404, "not_found")
    assert_error(client.get("/no-such-route", headers=viewer), 404, "not_found")
    r = client.delete("/assets", headers=admin)
    assert_error(r, 405, "method_not_allowed")
    assert "allow" in r.headers
    assert_error(
        client.post("/assets", json={**ASSET_BODY, "name": "svc"}, headers=admin), 409, "conflict"
    )
    monkeypatch.setattr(get_settings(), "upload_max_bytes", 8)
    assert_error(
        client.post(
            "/scans",
            params=up,
            content=b"{" + b" " * 20 + b"}",
            headers={**admin, "Content-Type": "application/json"},
        ),
        413,
        "payload_too_large",
    )
    assert_error(
        client.post(
            "/scans",
            params=up,
            content=gzip.compress(b"{}"),
            headers={**admin, "Content-Type": "application/json", "Content-Encoding": "gzip"},
        ),
        415,
        "unsupported_media_type",
    )
    body = assert_error(
        client.get("/findings", params={"limit": 0}, headers=viewer), 422, "validation_error"
    )
    assert "limit" in body["message"]
    assert_error(
        client.post(
            "/assets", content=b"{not json", headers={**admin, "Content-Type": "application/json"}
        ),
        422,
        "validation_error",
    )


@pytest.mark.portable
def test_merged_finding_read_redirects_and_write_names_survivor(
    db: Session, client: TestClient, make_user: Any
) -> None:
    _, analyst = make_user("a", Role.analyst)
    asset = make_asset(db)
    survivor = make_finding(db, asset)
    merged = make_finding(db, asset, FindingState.duplicate, merged_into=survivor)

    for suffix in ("", "/observations", "/locations", "/events", "/verifications"):
        r = client.get(f"/findings/{merged}{suffix}", headers=analyst, follow_redirects=False)
        body = assert_error(r, 308, "finding_merged")
        assert r.headers["location"] == f"/findings/{survivor}{suffix}"
        assert body["survivor_id"] == str(survivor)

    for method, path, payload in (
        ("POST", "assign", {"assignee_id": str(uuid.uuid4())}),
        ("PUT", "impact", {"status": "affected"}),
        ("POST", "notes", {"body": "still there"}),
    ):
        r = client.request(method, f"/findings/{merged}/{path}", json=payload, headers=analyst)
        body = assert_error(r, 409, "finding_merged")
        assert body["survivor_id"] == str(survivor)


@pytest.mark.portable
def test_cursor_tampering_rejected(db: Session, client: TestClient, make_user: Any) -> None:
    _, viewer = make_user("v", Role.viewer)
    for name in ("a", "b", "c"):
        make_asset(db, name)
    page = client.get("/assets", params={"limit": 1}, headers=viewer).json()
    cursor = page["next_cursor"]
    assert [a["name"] for a in page["items"]] == ["a"]
    nxt = client.get("/assets", params={"limit": 1, "cursor": cursor}, headers=viewer).json()
    assert [a["name"] for a in nxt["items"]] == ["b"]

    body, sig = cursor.split(".")
    forged = ("f" if body[0] != "f" else "g") + body[1:] + "." + sig
    for bad in (forged, body + "." + sig[::-1], "garbage", "a.b.c"):
        r = client.get("/assets", params={"cursor": bad}, headers=viewer)
        assert_error(r, 400, "invalid_cursor")
    other_filter = {"cursor": cursor, "criticality": "low"}
    assert_error(client.get("/assets", params=other_filter, headers=viewer), 400, "invalid_cursor")


@pytest.mark.portable
def test_key_bucket_returns_429_with_retry_after(
    client: TestClient, make_user: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "rate_limit_burst", 3)
    monkeypatch.setattr(get_settings(), "rate_limit_per_minute", 1)
    limited = TestClient(create_app())
    _, h = make_user("v", Role.viewer)
    _, other = make_user("w", Role.viewer)
    for _ in range(3):
        assert limited.get("/findings", headers=h).status_code == 200
    r = limited.get("/findings", headers=h)
    body = assert_error(r, 429, "rate_limited")
    assert body["retryable"] is True
    assert 1 <= int(r.headers["retry-after"]) <= 60
    assert limited.get("/findings", headers=other).status_code == 200


@pytest.mark.portable
def test_ip_bucket_covers_anonymous_and_bad_keys(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "anon_rate_limit_burst", 3)
    monkeypatch.setattr(get_settings(), "anon_rate_limit_per_minute", 1)
    limited = TestClient(create_app())
    assert limited.get("/healthz").status_code == 200
    assert limited.get("/findings").status_code == 401
    assert limited.get("/findings", headers={"X-API-Key": "vmp_guess_one"}).status_code == 401
    r = limited.get("/findings", headers={"X-API-Key": "vmp_guess_two"})
    assert_error(r, 429, "rate_limited")
    assert "retry-after" in r.headers
    assert_error(limited.get("/healthz"), 429, "rate_limited")


@pytest.mark.portable
def test_empty_pepper_refused_outside_dev() -> None:
    with pytest.raises(ValidationError, match="API_KEY_PEPPER"):
        Settings(app_env="prod", api_key_pepper="")  # type: ignore[arg-type]
    assert Settings(app_env="prod", api_key_pepper="set").app_env == "prod"  # type: ignore[arg-type]
    for env in ("dev", "test", "demo"):
        assert Settings(app_env=env, api_key_pepper="").app_env == env  # type: ignore[arg-type]
