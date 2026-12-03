"""The byte cap holds however the body arrives, and rejected uploads leave no evidence rows."""

import gzip
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlencode

import anyio
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.config import get_settings
from app.enums import Role
from app.main import create_app
from app.models import AuditLog, Finding, Observation, Scan
from tests.api.conftest import count, make_asset

CAP = 1024
DIGEST = "sha256:" + "a" * 64


@pytest.fixture
def small_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "upload_max_bytes", CAP)


def params(asset_id: object) -> dict[str, str]:
    return {
        "asset_id": str(asset_id),
        "release": "1.0",
        "format": "trivy",
        "artifact_digest": DIGEST,
    }


def assert_rejected_cleanly(db: Session, reason: str) -> None:
    assert count(db, Scan) == 0
    assert count(db, Observation) == 0
    assert count(db, Finding) == 0
    assert count(db, AuditLog) == 1
    row = db.query(AuditLog).one()
    assert (row.action, row.outcome, row.detail["reason"]) == ("scan.reject", "rejected", reason)


def raw_post(app: FastAPI, path: str, headers: dict[str, str], chunks: list[bytes]) -> int:
    """Drive the ASGI app directly so no client library adds a Content-Length header."""
    messages: list[dict[str, Any]] = [
        {"type": "http.request", "body": c, "more_body": True} for c in chunks
    ] + [{"type": "http.request", "body": b"", "more_body": False}]
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    target, _, query = path.partition("?")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": target,
        "raw_path": target.encode(),
        "query_string": query.encode(),
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }
    anyio.run(app, scope, receive, send)
    status: int = sent[0]["status"]
    return status


@pytest.mark.portable
def test_declared_content_length_over_cap(
    db: Session, client: TestClient, make_user: Any, small_cap: None
) -> None:
    _, h = make_user("ci", Role.analyst)
    asset = make_asset(db)
    r = client.post(
        "/scans",
        params=params(asset),
        content=b"{" + b" " * CAP + b"}",
        headers={**h, "Content-Type": "application/json"},
    )
    assert r.status_code == 413
    assert r.json()["error"] == "payload_too_large"
    assert_rejected_cleanly(db, "payload_too_large")


@pytest.mark.portable
def test_no_content_length_over_cap(db: Session, make_user: Any, small_cap: None) -> None:
    _, h = make_user("ci", Role.analyst)
    asset = make_asset(db)
    headers = {**h, "Content-Type": "application/json", "Host": "testserver"}
    status = raw_post(
        create_app(), "/scans?" + urlencode(params(asset)), headers, [b" " * 600, b" " * 600]
    )
    assert status == 413
    assert_rejected_cleanly(db, "payload_too_large")


@pytest.mark.portable
def test_understated_content_length_still_capped(
    db: Session, make_user: Any, small_cap: None
) -> None:
    _, h = make_user("ci", Role.analyst)
    asset = make_asset(db)
    headers = {**h, "Content-Type": "application/json", "Content-Length": "10"}
    status = raw_post(create_app(), "/scans?" + urlencode(params(asset)), headers, [b" " * 2000])
    assert status == 413
    assert_rejected_cleanly(db, "payload_too_large")


@pytest.mark.portable
def test_chunked_generator_body_over_cap(
    db: Session, client: TestClient, make_user: Any, small_cap: None
) -> None:
    _, h = make_user("ci", Role.analyst)
    asset = make_asset(db)

    def body() -> Iterator[bytes]:
        for _ in range(8):
            yield b" " * 256

    r = client.post(
        "/scans",
        params=params(asset),
        content=body(),
        headers={**h, "Content-Type": "application/json"},
    )
    assert "content-length" not in {k.lower() for k in r.request.headers}
    assert r.request.headers.get("transfer-encoding") == "chunked"
    assert r.status_code == 413
    assert_rejected_cleanly(db, "payload_too_large")


@pytest.mark.portable
@pytest.mark.parametrize(
    ("headers", "body"),
    [
        ({"Content-Type": "application/json", "Content-Encoding": "gzip"}, gzip.compress(b"{}")),
        ({"Content-Type": "application/json"}, gzip.compress(b"{}")),
        ({"Content-Type": "application/json"}, b"PK\x03\x04rest-of-zip"),
        ({"Content-Type": "text/plain"}, b"{}"),
        ({"Content-Type": "application/x-www-form-urlencoded"}, b"a=b"),
    ],
    ids=["content-encoding-gzip", "gzip-magic", "zip-magic", "text-plain", "form"],
)
def test_compressed_or_unsupported_upload_rejected(
    db: Session, client: TestClient, make_user: Any, headers: dict[str, str], body: bytes
) -> None:
    _, h = make_user("ci", Role.analyst)
    asset = make_asset(db)
    r = client.post("/scans", params=params(asset), content=body, headers={**h, **headers})
    assert r.status_code == 415
    assert r.json()["error"] == "unsupported_media_type"
    assert_rejected_cleanly(db, "unsupported_media_type")
