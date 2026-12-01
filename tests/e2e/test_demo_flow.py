"""The four-step reviewer flow on real Trivy, OSV-Scanner and CycloneDX output."""

from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.enums import Role

FX = Path("tests/fixtures/alpine")
DIGEST_A = "sha256:51b67269f354137895d43f3b3d810bfacd3945438e94dc5ac55fdac340352f48"
DIGEST_B = "sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b"
CVE = "CVE-2024-0727"


def upload(
    client: TestClient,
    h: dict[str, str],
    asset: str,
    release: str,
    fmt: str,
    name: str,
    digest: str,
) -> dict[str, Any]:
    r = client.post(
        "/scans",
        params={"asset_id": asset, "release": release, "format": fmt, "artifact_digest": digest},
        content=(FX / name).read_bytes(),
        headers={**h, "Content-Type": "application/json"},
    )
    assert r.status_code == 202, r.text
    body: dict[str, Any] = r.json()
    return body


def findings(client: TestClient, h: dict[str, str], asset: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    cursor = None
    while True:
        params = {"asset_id": asset, "limit": 200, **({"cursor": cursor} if cursor else {})}
        page = client.get("/findings", params=params, headers=h).json()
        out += page["items"]
        cursor = page["next_cursor"]
        if not cursor:
            return out


@pytest.mark.portable
def test_demo_flow(client: TestClient, make_user: Any) -> None:
    _, admin = make_user("admin", Role.admin)
    owner, analyst = make_user("owner", Role.analyst)
    _, reviewer = make_user("reviewer", Role.analyst)
    asset = client.post(
        "/assets",
        json={
            "name": "alpine",
            "criticality": "high",
            "exposure": "public",
            "data_sensitivity": "internal",
        },
        headers=admin,
    ).json()["id"]

    # Step 1: Trivy and OSV-Scanner scans of release A resolve to one finding.
    trivy_a = upload(
        client, analyst, asset, "3.19.0", "trivy", "trivy-0.77.0-alpine-3.19.0.json", DIGEST_A
    )
    upload(client, analyst, asset, "3.19.0", "osv", "osv-2.7.1-alpine-3.19.0.json", DIGEST_A)
    upload(
        client,
        analyst,
        asset,
        "3.19.0",
        "cyclonedx",
        "trivy-0.77.0-alpine-3.19.0.cdx.json",
        DIGEST_A,
    )
    matches = [f for f in findings(client, analyst, asset) if CVE in f["aliases"]]
    assert len(matches) == 1
    finding = matches[0]
    fid = finding["id"]
    assert finding["purl_identity"] == "pkg:apk/openssl"
    assert "ALPINE-CVE-2024-0727" in finding["aliases"]
    obs = client.get(f"/findings/{fid}/observations", headers=analyst).json()["items"]
    assert {o["scanner_name"] for o in obs} == {"trivy", "osv-scanner"}
    assert {
        (o["scanner_name"], o["vuln_id"], o["package_name"], o["package_version"]) for o in obs
    } == {
        ("trivy", CVE, "libcrypto3", "3.1.4-r2"),
        ("trivy", CVE, "libssl3", "3.1.4-r2"),
        ("osv-scanner", "ALPINE-CVE-2024-0727", "libcrypto3", "3.1.4-r2"),
        ("osv-scanner", "ALPINE-CVE-2024-0727", "libssl3", "3.1.4-r2"),
    }

    # Step 2: the score explains itself with asset exposure and dated inputs.
    score = client.get(f"/findings/{fid}/score", headers=analyst).json()["current"]
    parts = {c["component"]: c for c in score["contributions"]}
    assert parts["exposure"]["raw"] == "public"
    assert score["inputs"]["epss_date"] == "2026-12-01"
    assert score["inputs"]["cvss_vector"] == "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"
    assert score["inputs"]["kev"] is False
    assert sum(Decimal(c["points"]) for c in score["contributions"]) == Decimal(score["score"])
    assert Decimal(finding["score"]) == Decimal(score["score"])

    # Step 3: assign, link the fix to B, verify against a complete scan of B.
    trivy_b = upload(
        client, analyst, asset, "3.19.1", "trivy", "trivy-0.77.0-alpine-3.19.1.json", DIGEST_B
    )
    assert trivy_b["scope"]["ecosystems"] == ["apk"]
    assert trivy_b["scope"]["coverage_mode"] == "whole_artifact"
    upload(client, analyst, asset, "3.19.1", "osv", "osv-2.7.1-alpine-3.19.1.json", DIGEST_B)
    releases = {
        r["name"]: r
        for r in client.get(f"/assets/{asset}/releases", headers=analyst).json()["items"]
    }
    rel_a, rel_b = releases["3.19.0"], releases["3.19.1"]
    assert (
        client.post(
            f"/findings/{fid}/assign", json={"assignee_id": str(owner.id)}, headers=analyst
        ).status_code
        == 200
    )
    fixed = client.post(
        f"/findings/{fid}/fix",
        json={"release_id": rel_b["id"], "fixed_in_version": "3.1.4-r5"},
        headers=analyst,
    ).json()
    assert fixed["status"] == "fixed"
    own = client.post(
        f"/findings/{fid}/verifications",
        json={"release_id": rel_b["id"], "artifact_digest": DIGEST_B},
        headers=analyst,
    )
    assert own.status_code == 409 and own.json()["error"] == "verifier_is_assignee"
    v = client.post(
        f"/findings/{fid}/verifications",
        json={"release_id": rel_b["id"], "artifact_digest": DIGEST_B},
        headers=reviewer,
    )
    assert v.status_code == 201, v.text
    record = v.json()
    assert record["artifact_digest"] == DIGEST_B
    assert record["verification_type"] == "independent"
    assert trivy_b["id"] in record["scan_ids"]
    assert client.get(f"/findings/{fid}", headers=analyst).json()["status"] == "verified"
    locs = client.get(f"/findings/{fid}/locations", headers=analyst).json()
    present = {(p["release_id"], p["present"]) for loc in locs for p in loc["presence"]}
    assert (rel_a["id"], True) in present
    assert (rel_b["id"], False) in present
    assert (rel_b["id"], True) not in present

    # Step 4: replay A (no-op), then a previously unseen scan of A (adds evidence only).
    before = len(findings(client, analyst, asset))
    obs_before = len(
        client.get(f"/findings/{fid}/observations", params={"limit": 200}, headers=analyst).json()[
            "items"
        ]
    )
    replay = upload(
        client, analyst, asset, "3.19.0", "trivy", "trivy-0.77.0-alpine-3.19.0.json", DIGEST_A
    )
    assert replay["replay"] is True and replay["id"] == trivy_a["id"]
    assert len(findings(client, analyst, asset)) == before
    rescan = upload(
        client, analyst, asset, "3.19.0", "trivy", "trivy-0.70.0-alpine-3.19.0.json", DIGEST_A
    )
    assert rescan["replay"] is False and rescan["scanner_version"] == "0.70.0"
    assert len(findings(client, analyst, asset)) == before
    obs_after = client.get(
        f"/findings/{fid}/observations", params={"limit": 200}, headers=analyst
    ).json()["items"]
    assert len(obs_after) == obs_before + 2
    assert {o["scan_id"] for o in obs_after} >= {rescan["id"]}
    after = client.get(f"/findings/{fid}", headers=analyst).json()
    assert after["status"] == "verified"
    records = client.get(f"/findings/{fid}/verifications", headers=analyst).json()
    assert [(r["validity"], r["artifact_digest"]) for r in records] == [("valid", DIGEST_B)]
    report = {
        r["release_name"]: r
        for r in client.get("/reports/releases", params={"asset_id": asset}, headers=analyst).json()
    }
    assert report["3.19.1"]["verified_independent"] == 1
    assert report["3.19.1"]["provisional"] is False
