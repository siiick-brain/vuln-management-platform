"""Drive the running API through the reviewer flow and print what happened.

Standard library only, so any Python 3.10+ on the host can run it. It talks to the
API over HTTP like any client would, and shells out to `docker compose` only for
the steps that need a process inside the api image: seeding users and keys, the
crashing one-off upload and the worker resume. Every claim it prints is read back
from the API; when a response does not match the expected story the run stops
with the reason instead of printing it anyway.
"""

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
BASE = os.environ.get("VMP_URL", "http://127.0.0.1:8000")
ALPINE = ROOT / "tests" / "fixtures" / "alpine"
MERGE = ROOT / "tests" / "fixtures" / "merge"
DIGEST_A = "sha256:51b67269f354137895d43f3b3d810bfacd3945438e94dc5ac55fdac340352f48"
DIGEST_B = "sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b"
# Made up: release C exists only in demo/trivy-release-c.json.
DIGEST_C = "sha256:62b55848269b938418be32433adef709a52f62ec9322bbdea9a9435e7801f44d"
CVE = "CVE-2024-0727"
LATE_ALIAS = "SYNTH-OPENSSL-0001"
FAULT_EXIT_CODE = 70

# What each merge reconciliation rule (ADR-001) means for the sign-off.
MERGE_RULES = {
    "1_presence_after_fix": "a merged copy is present in a release at or after the fix release",
    "2_partial_fix_link": "a merged finding had no fix link, so the survivor lost its fix link",
    "3_no_valid_verification": "no earlier verification covers every location the finding has now",
    "3_verification_still_valid": "the verification's scans still cover every location",
    "4_same_dismissal": "every merged finding carried the same dismissal",
}


class DemoError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A 308 for a merged finding is part of the story, so show it instead of following it.
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def call(
    method: str,
    path: str,
    key: str,
    *,
    params: dict[str, Any] | None = None,
    body: Any = None,
    raw: bytes | None = None,
    expect: tuple[int, ...] = (200,),
) -> tuple[int, Any, dict[str, str]]:
    url = BASE + path + ("?" + urllib.parse.urlencode(params) if params else "")
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(url, data=data, method=method)  # noqa: S310 (fixed local URL)
    req.add_header("X-API-Key", key)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with _OPENER.open(req, timeout=120) as resp:
            status, payload, msg = resp.status, resp.read(), resp.headers
    except urllib.error.HTTPError as err:
        status, payload, msg = err.code, err.read(), err.headers
    parsed = json.loads(payload) if payload else None
    headers = {k.lower(): v for k, v in msg.items()}
    if status == 501:
        raise DemoError(
            f"{method} {path} returned 501: this route is not implemented in this build yet"
        )
    if status not in expect:
        raise DemoError(f"{method} {path} returned {status}, expected {expect}: {parsed}")
    return status, parsed, headers


def get(path: str, key: str, **params: Any) -> Any:
    return call("GET", path, key, params=params or None)[1]


def check(ok: bool, what: str) -> None:
    if not ok:
        raise DemoError(what)


def compose(
    *args: str, stdin: bytes | None = None, env: dict[str, str] | None = None, timeout: int = 300
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603 (fixed argument list, no shell)
        ["docker", "compose", *args],  # noqa: S607
        cwd=ROOT,
        input=stdin,
        env={**os.environ, **(env or {})},
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def say(text: str = "") -> None:
    print(text, flush=True)


def heading(n: int, title: str) -> None:
    say()
    say(f"== Step {n}: {title}")


def wait_healthy(deadline_s: int = 90) -> None:
    end = time.monotonic() + deadline_s
    while time.monotonic() < end:
        try:
            with urllib.request.urlopen(BASE + "/healthz", timeout=3) as r:  # noqa: S310
                if r.status == 200:
                    return
        except OSError:
            pass
        time.sleep(1)
    raise DemoError(f"API at {BASE} did not report healthy within {deadline_s}s")


def seed() -> dict[str, Any]:
    r = compose("exec", "-T", "api", "python", "/srv/demo/seed.py", timeout=120)
    if r.returncode != 0:
        raise DemoError("seeding users failed:\n" + r.stderr.decode(errors="replace")[-2000:])
    users: dict[str, Any] = json.loads(r.stdout)
    return users


def upload(key: str, asset: str, release: str, fmt: str, path: Path, digest: str) -> Any:
    return call(
        "POST",
        "/scans",
        key,
        params={"asset_id": asset, "release": release, "format": fmt, "artifact_digest": digest},
        raw=path.read_bytes(),
        expect=(202,),
    )[1]


def all_findings(key: str, asset: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    params: dict[str, Any] = {"asset_id": asset, "limit": 200}
    while True:
        page = get("/findings", key, **params)
        out += page["items"]
        if not page["next_cursor"]:
            return out
        params["cursor"] = page["next_cursor"]


def one_finding(key: str, asset: str, alias: str) -> dict[str, Any]:
    matches = [f for f in all_findings(key, asset) if alias in f["aliases"]]
    check(len(matches) == 1, f"expected one finding with {alias}, got {len(matches)}")
    return matches[0]


def releases(key: str, asset: str) -> dict[str, dict[str, Any]]:
    return {r["name"]: r for r in get(f"/assets/{asset}/releases", key)["items"]}


def report_rows(key: str, asset: str) -> dict[str, dict[str, Any]]:
    return {r["release_name"]: r for r in get("/reports/releases", key, asset_id=asset)}


def new_asset(key: str, name: str) -> str:
    body = {
        "name": name,
        "criticality": "high",
        "exposure": "public",
        "data_sensitivity": "internal",
    }
    return str(call("POST", "/assets", key, body=body, expect=(201,))[1]["id"])


def short(digest: str) -> str:
    return digest[:19] + "..."


def run() -> None:
    wait_healthy()
    users = seed()
    admin, owner, reviewer = (users[k]["key"] for k in ("admin", "owner", "reviewer"))
    names = {users[k]["user_id"]: users[k]["name"] for k in ("admin", "owner", "reviewer")}
    say(f"Seeded users {', '.join(names.values())} with one API key each.")
    asset = new_asset(admin, f"alpine-{users['run']}")
    scanners: dict[str, str] = {}

    heading(1, "two scanners, one finding")
    trivy_a = upload(
        owner, asset, "3.19.0", "trivy", ALPINE / "trivy-0.77.0-alpine-3.19.0.json", DIGEST_A
    )
    osv_a = upload(owner, asset, "3.19.0", "osv", ALPINE / "osv-2.7.1-alpine-3.19.0.json", DIGEST_A)
    upload(
        owner,
        asset,
        "3.19.0",
        "cyclonedx",
        ALPINE / "trivy-0.77.0-alpine-3.19.0.cdx.json",
        DIGEST_A,
    )
    for s in (trivy_a, osv_a):
        scanners[s["id"]] = f"{s['scanner_name']} {s['scanner_version']}"
    finding = one_finding(owner, asset, CVE)
    fid = finding["id"]
    obs = get(f"/findings/{fid}/observations", owner, limit=200)["items"]
    check(
        {o["scanner_name"] for o in obs} == {"trivy", "osv-scanner"},
        f"expected Trivy and OSV-Scanner observations, got {obs}",
    )
    say(f"Release 3.19.0 ({short(DIGEST_A)}): Trivy, OSV-Scanner and a CycloneDX SBOM uploaded.")
    say(f"Finding {fid} ({finding['purl_identity']}), aliases {', '.join(finding['aliases'])}.")
    say("Original scanner observations, kept as reported:")
    for o in sorted(obs, key=lambda o: (o["scanner_name"], o["package_name"])):
        say(
            f"  {o['scanner_name']:<12} {o['vuln_id']:<21} {o['package_name']} "
            f"{o['package_version']}  at {o['location_key']}"
        )

    heading(2, "the score explains itself")
    score = get(f"/findings/{fid}/score", owner)["current"]
    inputs = score["inputs"]
    say(f"Score {score['score']} (formula {score['score_version']}), the sum of:")
    for c in score["contributions"]:
        flag = "  (missing)" if c["missing"] else ""
        say(
            f"  {c['component']:<18} raw={c['raw']!s:<12} weight {c['weight']:<5} "
            f"-> {c['points']} points{flag}"
        )
    kev = f"listed since {inputs['kev_date_added']}" if inputs.get("kev") else "not listed"
    say(
        f"Dated inputs: EPSS score {float(inputs['epss_score']):.4f}, percentile "
        f"{float(inputs['epss_percentile']):.4f}, from the {inputs['epss_date']} snapshot; "
        f"CISA KEV {kev}; CVSS {inputs['cvss_version']} {inputs['cvss_vector']}."
    )

    heading(3, "fix in B, verified by someone else against B's digest")
    trivy_b = upload(
        owner, asset, "3.19.1", "trivy", ALPINE / "trivy-0.77.0-alpine-3.19.1.json", DIGEST_B
    )
    osv_b = upload(owner, asset, "3.19.1", "osv", ALPINE / "osv-2.7.1-alpine-3.19.1.json", DIGEST_B)
    for s in (trivy_b, osv_b):
        scanners[s["id"]] = f"{s['scanner_name']} {s['scanner_version']}"
    rels = releases(owner, asset)
    rel_b = rels["3.19.1"]
    call("POST", f"/findings/{fid}/assign", owner, body={"assignee_id": users["owner"]["user_id"]})
    fixed = call(
        "POST",
        f"/findings/{fid}/fix",
        owner,
        body={"release_id": rel_b["id"], "fixed_in_version": "3.1.4-r5"},
    )[1]
    check(fixed["status"] == "fixed", f"expected fixed, got {fixed['status']}")
    verify_b = {"release_id": rel_b["id"], "artifact_digest": DIGEST_B}
    _, own, _ = call("POST", f"/findings/{fid}/verifications", owner, body=verify_b, expect=(409,))
    check(own["error"] == "verifier_is_assignee", f"expected verifier_is_assignee, got {own}")
    _, record, _ = call(
        "POST", f"/findings/{fid}/verifications", reviewer, body=verify_b, expect=(201,)
    )
    say(f"{names[users['owner']['user_id']]} owns the finding and linked the fix to 3.19.1.")
    say(f"Self-verification by the assignee: 409 {own['error']}.")
    say(
        f"Verified by {names[record['verifier_id']]}: type {record['verification_type']}, "
        f"artifact {record['artifact_digest']}"
    )
    say(
        "  evidence scans: "
        + ", ".join(f"{scanners.get(s, 'scan')} ({s})" for s in record["scan_ids"])
    )
    locs = get(f"/findings/{fid}/locations", owner)
    for loc in locs:
        seen = sorted(
            {
                ("present" if p["present"] else "absent")
                + " in "
                + next(n for n, r in rels.items() if r["id"] == p["release_id"])
                for p in loc["presence"]
            }
        )
        say(f"  location {loc['path']}: {', '.join(seen)}")

    heading(4, "replays are no-ops, new scans add evidence only")
    before = len(all_findings(owner, asset))
    replay = upload(
        owner, asset, "3.19.0", "trivy", ALPINE / "trivy-0.77.0-alpine-3.19.0.json", DIGEST_A
    )
    check(replay["replay"] is True and replay["id"] == trivy_a["id"], "replay was not detected")
    rescan = upload(
        owner, asset, "3.19.0", "trivy", ALPINE / "trivy-0.70.0-alpine-3.19.0.json", DIGEST_A
    )
    check(rescan["replay"] is False, "Trivy 0.70.0 scan was taken as a replay")
    check(len(all_findings(owner, asset)) == before, "a rescan of A created findings")
    status = get(f"/findings/{fid}", owner)["status"]
    check(status == "verified", f"expected verified after the rescan of A, got {status}")
    row_b = report_rows(owner, asset)["3.19.1"]
    say(f"Same Trivy report again: replay=true, same scan id {replay['id']}.")
    say(
        f"Trivy {rescan['scanner_version']} scan of 3.19.0: new scan, {before} findings before "
        f"and after, finding still {status}."
    )
    say(
        f"Report row 3.19.1: verified_independent={row_b['verified_independent']}, "
        f"provisional={str(row_b['provisional']).lower()}."
    )

    heading(5, "late evidence: an alias arrives that links a second copy")
    upload(owner, asset, "3.19.1", "trivy", MERGE / "late-alias-1-trivy-chroot.json", DIGEST_B)
    chroot = one_finding(owner, asset, LATE_ALIAS)
    # Alias links are global facts, so a database from an earlier run already knows this one.
    check(
        chroot["id"] != fid,
        f"{LATE_ALIAS} matched the verified finding at once because an earlier run already "
        "linked it to the CVE; start from an empty database (make demo-down, then make demo)",
    )
    say(
        f"Trivy scan of /srv/chroot in 3.19.1 reports {LATE_ALIAS}: separate finding "
        f"{chroot['id']} because nothing links it to {CVE} yet."
    )
    upload(owner, asset, "3.19.1", "osv", MERGE / "late-alias-2-osv-advisory.json", DIGEST_B)
    status_code, moved, headers = call("GET", f"/findings/{chroot['id']}", owner, expect=(308,))
    say(
        f"OSV advisory says {LATE_ALIAS} is {CVE}. The chroot finding now answers "
        f"{status_code} {moved['error']}, Location {headers.get('location')}."
    )
    survivor = moved["survivor_id"]
    check(survivor == fid, f"expected {fid} to survive the merge, got {survivor}")
    after = get(f"/findings/{fid}", owner)
    paths = [loc["path"] for loc in get(f"/findings/{fid}/locations", owner)]
    say(f"Survivor {fid} now has {len(paths)} locations: {', '.join(paths)}.")
    merge_events = [e for e in get(f"/findings/{fid}/events", owner) if e["kind"] == "merge"]
    check(bool(merge_events), "no merge event on the survivor")
    rule = str(merge_events[-1]["detail"].get("rule"))
    records = get(f"/findings/{fid}/verifications", owner)
    sign_off = next(r for r in records if r["id"] == record["id"])
    say(
        f"State after merge: {after['status']}, verification_pending="
        f"{str(after['verification_pending']).lower()}, fix link "
        f"{'kept' if after['fix_release_id'] else 'dropped'}."
    )
    say(f"Merge rule {rule}: {MERGE_RULES.get(rule, 'see ADR-001')}.")
    reason = f" ({sign_off['superseded_reason']})" if sign_off["superseded_reason"] else ""
    say(
        f"B's sign-off by {names[sign_off['verifier_id']]}: record validity "
        f"{sign_off['validity']}{reason}."
    )
    if after["status"] == "verified":
        say("Outcome: the sign-off stayed valid; its scans cover the new location.")
    elif after["status"] == "fixed" and after["verification_pending"]:
        say(
            "Outcome: the sign-off no longer holds; the finding is back to fixed, "
            "verification pending."
        )
    else:
        say(
            f"Outcome: the sign-off no longer holds; the finding is {after['status']} and "
            "needs a fix link before anyone can verify it again. The record stays in history."
        )

    heading(6, "a crash in the middle of applying a scan")
    other = new_asset(admin, f"alpine-worker-{users['run']}")
    upload(owner, other, "3.19.0", "trivy", ALPINE / "trivy-0.77.0-alpine-3.19.0.json", DIGEST_A)
    upload(owner, other, "3.19.1", "trivy", ALPINE / "trivy-0.77.0-alpine-3.19.1.json", DIGEST_B)
    other_f = one_finding(owner, other, CVE)
    other_b = releases(owner, other)["3.19.1"]
    call(
        "POST",
        f"/findings/{other_f['id']}/assign",
        owner,
        body={"assignee_id": users["owner"]["user_id"]},
    )
    call("POST", f"/findings/{other_f['id']}/fix", owner, body={"release_id": other_b["id"]})
    relinked = call("POST", f"/findings/{fid}/fix", owner, body={"release_id": rel_b["id"]})[1]
    say(f"Second asset alpine-worker seeded with a fixed {CVE} finding waiting for review.")
    say(
        f"On alpine the owner relinks the fix to 3.19.1: {relinked['status']}, "
        f"verification_pending={str(relinked['verification_pending']).lower()}."
    )
    say(
        "Release 3.19.2 ships openssl 3.1.4-r2 again. Uploading its Trivy report in a "
        "one-off worker with INGEST_BATCH_SIZE=1 and FAULT_CRASH_AFTER_REOPEN_BATCH=1 ..."
    )
    crash = compose(
        "run",
        "--rm",
        "-T",
        "-e",
        "INGEST_BATCH_SIZE=1",
        "-e",
        "FAULT_CRASH_AFTER_REOPEN_BATCH=1",
        "-e",
        "DEMO_API_KEY",
        "api",
        "python",
        "/srv/demo/crash_upload.py",
        "--asset-id",
        asset,
        "--release",
        "3.19.2",
        "--digest",
        DIGEST_C,
        "/srv/demo/trivy-release-c.json",
        env={"DEMO_API_KEY": owner},
    )
    out = crash.stdout.decode(errors="replace")
    scan_line = next((ln for ln in out.splitlines() if ln.startswith("scan_id=")), None)
    if crash.returncode != FAULT_EXIT_CODE or scan_line is None:
        raise DemoError(
            f"expected the worker to stop with exit {FAULT_EXIT_CODE} after the reopen batch, "
            f"got exit {crash.returncode}:\n{out}\n{crash.stderr.decode(errors='replace')[-2000:]}"
        )
    scan_c = scan_line.split()[0].removeprefix("scan_id=")
    say(f"Worker exited with status {crash.returncode} during scan {scan_c}.")
    say("What a reviewer sees while the scan is stranded:")
    mid = get(f"/scans/{scan_c}", owner)
    now = get(f"/findings/{fid}", owner)
    reopens = [
        e
        for e in get(f"/findings/{fid}/events", owner)
        if e["kind"] == "reopened" and e["scan_id"] == scan_c
    ]
    check(mid["ingest_status"] == "applying", f"scan is {mid['ingest_status']}, not applying")
    check(now["status"] == "reopened" and len(reopens) == 1, "the reopen is not visible")
    check(scan_c in now["applying_scans"], "applying_scans does not name the scan")
    say(f"  scan ingest_status: {mid['ingest_status']}")
    say(f"  finding {fid}: {now['status']}, reopen event tagged with scan {reopens[0]['scan_id']}")
    say(f"  finding applying_scans: {now['applying_scans']}")
    rows = report_rows(owner, asset)
    row_c = rows["3.19.2"]
    check(row_c["provisional"] is True, "report row for 3.19.2 is not provisional")
    say(
        f"  report row 3.19.2: provisional={str(row_c['provisional']).lower()}, "
        f"open={row_c['open']}, applying_scans={row_c['applying_scans']}"
    )
    rel_c = releases(owner, asset)["3.19.2"]
    _, busy, _ = call(
        "POST",
        f"/findings/{fid}/verifications",
        reviewer,
        body={"release_id": rel_c["id"], "artifact_digest": DIGEST_C},
        expect=(409,),
    )
    check(busy["error"] == "scan_in_progress", f"expected scan_in_progress, got {busy}")
    say(f"  verify on alpine: 409 {busy['error']} (retryable={str(busy['retryable']).lower()})")
    _, ok, _ = call(
        "POST",
        f"/findings/{other_f['id']}/verifications",
        reviewer,
        body={"release_id": other_b["id"], "artifact_digest": DIGEST_B},
        expect=(201,),
    )
    other_row = report_rows(owner, other)["3.19.1"]
    say(
        f"  verify on alpine-worker: 201, {ok['verification_type']} against "
        f"{short(ok['artifact_digest'])}; its report rows stay "
        f"provisional={str(other_row['provisional']).lower()}"
    )

    say(f"Resuming: python -m app.ingest.worker resume {scan_c}")
    res = compose("exec", "-T", "api", "python", "-m", "app.ingest.worker", "resume", scan_c)
    if res.returncode != 0:
        raise DemoError("resume failed:\n" + res.stderr.decode(errors="replace")[-2000:])
    say(f"  worker: {res.stdout.decode().strip()}")
    done = get(f"/scans/{scan_c}", owner)
    row_c = report_rows(owner, asset)["3.19.2"]
    reopens = [
        e
        for e in get(f"/findings/{fid}/events", owner)
        if e["kind"] == "reopened" and e["scan_id"] == scan_c
    ]
    final = get(f"/findings/{fid}", owner)
    check(done["ingest_status"] == "applied", f"scan is {done['ingest_status']} after resume")
    check(row_c["provisional"] is False, "report row still provisional after resume")
    check(len(reopens) == 1, f"expected exactly one reopen event, found {len(reopens)}")
    say(f"  scan ingest_status: {done['ingest_status']}")
    say(
        f"  report row 3.19.2: provisional={str(row_c['provisional']).lower()}, "
        f"open={row_c['open']}, new={row_c['new']}"
    )
    say(
        f"  finding {fid}: {final['status']}, reopen events for this scan: {len(reopens)}, "
        f"applying_scans: {final['applying_scans']}"
    )


def main() -> int:
    try:
        run()
    except DemoError as err:
        say()
        say(f"DEMO FAILED: {err}")
        return 1
    say()
    say("Demo complete: all six steps matched the expected story.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
