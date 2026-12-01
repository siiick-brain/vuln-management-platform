"""An alias that arrives last links two existing findings without losing either history."""

import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import EventKind, Role
from app.lifecycle.states import FindingState
from app.models import (
    AuditLog,
    Finding,
    FindingLocation,
    LifecycleEvent,
    MergeRecord,
    Observation,
    ScoreHistory,
)
from tests.triage.helpers import (
    ALPINE_FX,
    MERGE_FX,
    aliases,
    digest,
    live,
    make_asset,
    make_principal,
    upload,
)

DIGEST_A = "sha256:51b67269f354137895d43f3b3d810bfacd3945438e94dc5ac55fdac340352f48"
DIGEST_B = "sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b"


@pytest.mark.portable
def test_alias_arriving_last_links_two_findings(
    db: Session, client: TestClient, make_user: Any
) -> None:
    asset = make_asset(db)
    p = make_principal(db)
    upload(db, asset, "1", MERGE_FX / "ghsa-1-osv.json", "osv", digest(1), p)
    upload(db, asset, "1", MERGE_FX / "ghsa-2-trivy.json", "trivy", digest(1), p)
    first, second = sorted(live(db, asset), key=lambda f: f.first_seen_at)
    first_id, second_id = first.id, second.id
    events_before = {
        fid: [
            e.id for e in db.scalars(select(LifecycleEvent).where(LifecycleEvent.finding_id == fid))
        ]
        for fid in (first_id, second_id)
    }
    scores_before = list(
        db.scalars(select(ScoreHistory.id).where(ScoreHistory.finding_id == second_id))
    )
    assert scores_before

    upload(db, asset, "1", MERGE_FX / "ghsa-3-osv.json", "osv", digest(1), p)

    (survivor,) = live(db, asset)
    assert survivor.id == first_id  # earliest first-seen survives, id never changes
    merged = db.get_one(Finding, second_id)
    db.refresh(merged)
    assert merged.status == FindingState.duplicate and merged.merged_into_id == first_id
    record = db.scalars(select(MergeRecord).where(MergeRecord.merged_id == second_id)).one()
    assert record.survivor_id == first_id
    # Both histories are still there, untouched, and the merge is on record.
    for fid, ids in events_before.items():
        now = [
            e.id for e in db.scalars(select(LifecycleEvent).where(LifecycleEvent.finding_id == fid))
        ]
        assert now[: len(ids)] == ids
    assert (
        list(db.scalars(select(ScoreHistory.id).where(ScoreHistory.finding_id == second_id)))
        == scores_before
    )
    assert db.scalars(
        select(AuditLog).where(
            AuditLog.action == "finding.merge", AuditLog.target_id == str(second_id)
        )
    ).one()
    assert {o.finding_id for o in db.scalars(select(Observation))} == {first_id}
    assert aliases(db, first_id) >= {"GHSA-aaaa-bbbb-cccc", "CVE-2024-1111", "CVE-2024-2222"}

    _, h = make_user("reader", Role.analyst)
    r = client.get(f"/findings/{second_id}", headers=h, follow_redirects=False)
    assert r.status_code == 308
    assert r.headers["location"] == f"/findings/{first_id}"
    assert r.json() == {
        "error": "finding_merged",
        "message": r.json()["message"],
        "retryable": False,
        "survivor_id": str(first_id),
    }
    sub = client.get(f"/findings/{second_id}/score", headers=h, follow_redirects=False)
    assert sub.status_code == 308
    write = client.post(
        f"/findings/{second_id}/assign", json={"assignee_id": str(p.user_id)}, headers=h
    )
    assert write.status_code == 409
    assert write.json()["survivor_id"] == str(first_id)


def _verified_alpine_finding(client: TestClient, make_user: Any) -> tuple[str, str, dict[str, str]]:
    """The four-step demo up to verification, through the API."""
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

    def up(release: str, fmt: str, path: Any, dig: str) -> None:
        r = client.post(
            "/scans",
            params={"asset_id": asset, "release": release, "format": fmt, "artifact_digest": dig},
            content=path.read_bytes(),
            headers={**analyst, "Content-Type": "application/json"},
        )
        assert r.status_code == 202, r.text

    up("3.19.0", "trivy", ALPINE_FX / "trivy-0.77.0-alpine-3.19.0.json", DIGEST_A)
    up("3.19.1", "trivy", ALPINE_FX / "trivy-0.77.0-alpine-3.19.1.json", DIGEST_B)
    items = client.get("/findings", params={"asset_id": asset, "limit": 200}, headers=analyst)
    (fid,) = [f["id"] for f in items.json()["items"] if "CVE-2024-0727" in f["aliases"]]
    rel_b = next(
        r["id"]
        for r in client.get(f"/assets/{asset}/releases", headers=analyst).json()["items"]
        if r["name"] == "3.19.1"
    )
    client.post(f"/findings/{fid}/assign", json={"assignee_id": str(owner.id)}, headers=analyst)
    client.post(f"/findings/{fid}/fix", json={"release_id": rel_b}, headers=analyst)
    v = client.post(
        f"/findings/{fid}/verifications",
        json={"release_id": rel_b, "artifact_digest": DIGEST_B},
        headers=reviewer,
    )
    assert v.status_code == 201, v.text
    return asset, fid, analyst


@pytest.mark.portable
def test_late_alias_adds_second_location_to_verified_finding(
    db: Session, client: TestClient, make_user: Any
) -> None:
    asset, fid, h = _verified_alpine_finding(client, make_user)
    fuid = uuid.UUID(fid)

    def up(name: str, fmt: str) -> None:
        r = client.post(
            "/scans",
            params={
                "asset_id": asset,
                "release": "3.19.1",
                "format": fmt,
                "artifact_digest": DIGEST_B,
            },
            content=(MERGE_FX / name).read_bytes(),
            headers={**h, "Content-Type": "application/json"},
        )
        assert r.status_code == 202, r.text

    up("late-alias-1-trivy-chroot.json", "trivy")
    chroot = [
        f.id
        for f in db.scalars(select(Finding).where(Finding.purl_identity == "pkg:apk/openssl"))
        if "SYNTH-OPENSSL-0001" in aliases(db, f.id)
    ]
    assert len(chroot) == 1 and chroot[0] != fuid  # no shared advisory yet: its own finding
    chroot_id = chroot[0]
    assert db.get_one(Finding, chroot_id).status == FindingState.found

    up("late-alias-2-osv-advisory.json", "osv")
    db.expire_all()
    survivor = client.get(f"/findings/{fid}", headers=h).json()
    assert survivor["id"] == fid
    assert {"CVE-2024-0727", "SYNTH-OPENSSL-0001"} <= set(survivor["aliases"])
    paths = set(db.scalars(select(FindingLocation.path).where(FindingLocation.finding_id == fuid)))
    assert paths == {"/lib/apk/db/installed", "/srv/chroot/lib/apk/db/installed"}
    # Rule 2: the chroot copy never had a fix link, so the fix link drops and it reopens.
    assert survivor["status"] == "reopened"
    assert survivor["fix_release_id"] is None
    merge_events = db.scalars(
        select(LifecycleEvent).where(
            LifecycleEvent.finding_id == fuid, LifecycleEvent.kind == EventKind.merge
        )
    ).all()
    assert [e.detail["rule"] for e in merge_events] == ["2_partial_fix_link"]
    r = client.get(f"/findings/{chroot_id}", headers=h, follow_redirects=False)
    assert r.status_code == 308 and r.json()["survivor_id"] == fid
