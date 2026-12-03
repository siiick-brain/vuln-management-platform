"""CI upload gate against a local stub of the platform API."""

import json
import threading
import uuid
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from cli import vmp_upload

KEY = "vmp_test_" + "k" * 40
ASSET = str(uuid.uuid4())
SCAN = {"id": str(uuid.uuid4()), "ingest_status": "applied", "record_count": 3}
HOT = {
    "id": str(uuid.uuid4()),
    "score": "71.50",
    "status": "found",
    "aliases": ["CVE-2024-0727"],
    "purl_identity": "pkg:apk/alpine/openssl",
}


class Stub:
    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], tuple[int, Any]] = {}
        self.seen: list[dict[str, Any]] = []


@pytest.fixture
def stub() -> Iterator[tuple[Stub, str]]:
    state = Stub()

    class Handler(BaseHTTPRequestHandler):
        def _serve(self) -> None:
            parts = urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            state.seen.append(
                {
                    "method": self.command,
                    "path": parts.path,
                    "query": parse_qs(parts.query),
                    "key": self.headers.get("X-API-Key"),
                    "body": self.rfile.read(length),
                }
            )
            status, body = state.routes.get((self.command, parts.path), (404, {"error": "nf"}))
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        do_GET = do_POST = _serve

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        yield state, f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def report(tmp_path: Path) -> Path:
    p = tmp_path / "trivy.json"
    p.write_bytes(b'{"SchemaVersion": 2}')
    return p


def run(url: str, report: Path, *extra: str) -> int:
    args = [str(report), "--url", url, "--asset-id", ASSET, "--release", "1.0", "--format", "trivy"]
    return vmp_upload.main([*args, *extra])


@pytest.mark.portable
def test_passes_when_nothing_reaches_threshold(
    stub: tuple[Stub, str], report: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, url = stub
    monkeypatch.setenv("VMP_API_KEY", KEY)
    state.routes[("POST", "/scans")] = (202, SCAN)
    state.routes[("GET", "/findings")] = (200, {"items": [], "next_cursor": None})
    assert run(url, report, "--threshold", "80") == vmp_upload.EXIT_OK
    upload, query = state.seen
    assert upload["body"] == report.read_bytes() and upload["key"] == KEY
    assert upload["query"]["asset_id"] == [ASSET] and upload["query"]["format"] == ["trivy"]
    assert query["query"]["status"] == ["open"] and query["query"]["min_score"] == ["80.0"]
    assert query["query"]["asset_id"] == [ASSET]


@pytest.mark.portable
def test_fails_on_open_finding_at_threshold_without_printing_key(
    stub: tuple[Stub, str],
    report: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state, url = stub
    monkeypatch.setenv("CI_VMP_KEY", KEY)
    state.routes[("POST", "/scans")] = (202, {**SCAN, "ingest_status": "applying"})
    state.routes[("GET", f"/scans/{SCAN['id']}")] = (200, SCAN)
    state.routes[("GET", "/findings")] = (200, {"items": [HOT], "next_cursor": None})
    monkeypatch.setattr(vmp_upload.time, "sleep", lambda _: None)
    assert run(url, report, "--key-env", "CI_VMP_KEY") == vmp_upload.EXIT_GATE
    out = capsys.readouterr()
    assert "CVE-2024-0727" in out.out
    assert KEY not in out.out + out.err


@pytest.mark.portable
def test_server_error_exits_2_and_hides_key(
    stub: tuple[Stub, str],
    report: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state, url = stub
    monkeypatch.setenv("VMP_API_KEY", KEY)
    state.routes[("POST", "/scans")] = (401, {"error": "unauthorized", "message": "bad key"})
    assert run(url, report) == vmp_upload.EXIT_ERROR
    out = capsys.readouterr()
    assert "HTTP 401 unauthorized: bad key" in out.err
    assert KEY not in out.out + out.err


@pytest.mark.portable
def test_failed_apply_is_an_error_not_a_pass(
    stub: tuple[Stub, str], report: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, url = stub
    monkeypatch.setenv("VMP_API_KEY", KEY)
    state.routes[("POST", "/scans")] = (202, {**SCAN, "ingest_status": "failed"})
    assert run(url, report) == vmp_upload.EXIT_ERROR
    assert [s["path"] for s in state.seen] == ["/scans"]


@pytest.mark.portable
def test_refuses_missing_key_and_cleartext_remote(
    report: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("VMP_API_KEY", raising=False)
    assert run("https://vmp.example.com", report) == vmp_upload.EXIT_ERROR
    monkeypatch.setenv("VMP_API_KEY", KEY)
    assert run("http://vmp.example.com", report) == vmp_upload.EXIT_ERROR
    err = capsys.readouterr().err
    assert "plain http" in err and KEY not in err
