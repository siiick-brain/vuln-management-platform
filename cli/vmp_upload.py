"""Upload a scan report from CI and fail the build on open findings above a score.

    VMP_API_KEY=... python cli/vmp_upload.py --url https://vmp.example.com \\
        --asset-id <uuid> --release 1.4.0 --format trivy \\
        --artifact-digest sha256:<hex> --threshold 70 trivy.json

Exit codes: 0 gate passed, 1 an open finding is at or above the threshold,
2 usage, transport or server error. Standard library only, so the CI image needs
nothing beyond Python.

The API key is read from an environment variable and only ever placed in a
request header. It is never printed, logged or put in a URL. Plain http is
refused for anything but a loopback host, because the key would cross the
network in clear text.
"""

import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

EXIT_OK, EXIT_GATE, EXIT_ERROR = 0, 1, 2
LOOPBACK = {"localhost", "127.0.0.1", "::1"}


class UploadError(Exception):
    pass


class Client:
    def __init__(self, base_url: str, api_key: str, timeout: float) -> None:
        parts = urllib.parse.urlsplit(base_url)
        if parts.scheme not in ("https", "http") or not parts.hostname:
            raise UploadError("--url must be an absolute http(s) URL")
        if parts.scheme == "http" and parts.hostname not in LOOPBACK:
            raise UploadError("refusing to send the API key over plain http to a remote host")
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self._key = api_key
        # Default context: certificate and hostname verification stay on.
        self._tls = ssl.create_default_context()

    def request(
        self, method: str, path: str, query: dict[str, str], body: bytes | None = None
    ) -> Any:
        url = f"{self.base}{path}?{urllib.parse.urlencode(query)}"
        headers = {"X-API-Key": self._key, "Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=body, headers=headers, method=method)  # noqa: S310
        ctx = self._tls if url.startswith("https:") else None
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:  # noqa: S310
                return json.loads(resp.read() or b"null")
        except urllib.error.HTTPError as exc:
            raise UploadError(f"{method} {path} failed: HTTP {exc.code} {_reason(exc)}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise UploadError(f"{method} {path} failed: {reason}") from None
        except json.JSONDecodeError:
            raise UploadError(f"{method} {path} returned a body that is not JSON") from None


def _reason(exc: urllib.error.HTTPError) -> str:
    """The server's error code and message, never the raw body or request headers."""
    try:
        err = json.loads(exc.read(4096))
        return f"{err.get('error', '')}: {err.get('message', '')}".strip(": ")
    except (ValueError, AttributeError, OSError):
        return ""


def wait_applied(client: Client, scan: dict[str, Any], deadline: float) -> dict[str, Any]:
    # Findings read while a scan is applying are provisional (ADR-007), so the gate waits.
    while scan["ingest_status"] in ("pending", "applying"):
        if time.monotonic() > deadline:
            raise UploadError(f"scan {scan['id']} still {scan['ingest_status']} at the deadline")
        time.sleep(2)
        scan = client.request("GET", f"/scans/{scan['id']}", {})
    if scan["ingest_status"] != "applied":
        raise UploadError(f"scan {scan['id']} ended {scan['ingest_status']}")
    return scan


def blocking_findings(
    client: Client, asset_id: str, threshold: float, limit: int
) -> list[dict[str, Any]]:
    query = {
        "status": "open",
        "asset_id": asset_id,
        "min_score": str(threshold),
        "limit": str(limit),
    }
    page = client.request("GET", "/findings", query)
    items: list[dict[str, Any]] = page["items"]
    return items


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Upload a scan report and gate on open findings.")
    p.add_argument("report", help="path to a Trivy, OSV-Scanner or CycloneDX JSON report")
    p.add_argument("--url", default=os.environ.get("VMP_URL"), help="platform base URL")
    p.add_argument("--asset-id", required=True)
    p.add_argument("--release", required=True)
    p.add_argument("--format", required=True, choices=["trivy", "osv", "cyclonedx"])
    p.add_argument("--artifact-digest")
    p.add_argument("--threshold", type=float, default=70.0, help="score 0 to 100 (default 70)")
    p.add_argument("--key-env", default="VMP_API_KEY", help="variable holding the API key")
    p.add_argument("--timeout", type=float, default=30.0, help="seconds per HTTP request")
    p.add_argument("--wait", type=float, default=600.0, help="seconds to wait for the apply")
    args = p.parse_args(argv)
    if not args.url:
        p.error("--url or VMP_URL is required")
    if not 0 <= args.threshold <= 100:
        p.error("--threshold must be between 0 and 100")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    key = os.environ.get(args.key_env, "")
    if not key:
        print(f"error: environment variable {args.key_env} is empty", file=sys.stderr)
        return EXIT_ERROR
    try:
        client = Client(args.url, key, args.timeout)
        with open(args.report, "rb") as fh:
            body = fh.read()
        query = {"asset_id": args.asset_id, "release": args.release, "format": args.format}
        if args.artifact_digest:
            query["artifact_digest"] = args.artifact_digest
        scan = client.request("POST", "/scans", query, body)
        scan = wait_applied(client, scan, time.monotonic() + args.wait)
        print(f"scan {scan['id']} applied, {scan['record_count']} records")
        blocking = blocking_findings(client, args.asset_id, args.threshold, 20)
    except (UploadError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if not blocking:
        print(f"gate passed: no open finding scores {args.threshold:g} or more")
        return EXIT_OK
    print(f"gate failed: open findings scoring {args.threshold:g} or more (first {len(blocking)}):")
    for f in blocking:
        print(f"  {f['score']:>6} {f['status']:<9} {','.join(f['aliases'])} {f['purl_identity']}")
    return EXIT_GATE


if __name__ == "__main__":
    sys.exit(main())
