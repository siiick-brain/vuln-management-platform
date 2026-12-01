import uuid
from dataclasses import dataclass
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.auth import Principal
from app.enums import CompletionStatus, Role
from app.lifecycle import service as lc
from app.models import Finding, Release, Scan
from tests.lifecycle import builders as b


@dataclass
class World:
    db: Session
    client: TestClient
    asset: uuid.UUID
    owner: Principal
    reviewer: Principal
    admin: Principal
    h_owner: dict[str, str]
    h_reviewer: dict[str, str]
    h_admin: dict[str, str]

    def scan(
        self,
        release: str,
        body: bytes,
        completion: CompletionStatus | None = None,
        asset: uuid.UUID | None = None,
    ) -> Scan:
        return b.ingest(self.db, self.owner, asset or self.asset, release, body, completion)

    def release(self, name: str, asset: uuid.UUID | None = None) -> Release:
        return b.release(self.db, asset or self.asset, name)

    def finding(self, vid: str = b.CVE, asset: uuid.UUID | None = None) -> Finding:
        return b.finding(self.db, asset or self.asset, vid)

    def fix(self, f: Finding, release: str, asset: uuid.UUID | None = None) -> Finding:
        """Assign to the owner and link the fix, the usual path to `fixed`."""
        lc.assign(self.db, f.id, self.owner.user_id, self.owner)
        return lc.link_fix(self.db, f.id, self.release(release, asset).id, "1.0.1", self.owner)

    def verify_api(
        self, f: Finding, release: str, h: dict[str, str] | None = None, **body: Any
    ) -> Any:
        rel = self.release(release, f.asset_id)
        return self.client.post(
            f"/findings/{f.id}/verifications",
            json={"release_id": str(rel.id), "artifact_digest": rel.artifact_digest, **body},
            headers=h or self.h_reviewer,
        )

    def get(self, f: Finding) -> dict[str, Any]:
        r = self.client.get(f"/findings/{f.id}", headers=self.h_reviewer)
        assert r.status_code == 200, r.text
        out: dict[str, Any] = r.json()
        return out

    def report(self, asset: uuid.UUID | None = None) -> list[dict[str, Any]]:
        r = self.client.get(
            "/reports/releases",
            params={"asset_id": str(asset or self.asset)},
            headers=self.h_reviewer,
        )
        assert r.status_code == 200, r.text
        rows: list[dict[str, Any]] = r.json()
        return rows


@pytest.fixture
def w(db: Session, client: TestClient, make_user: Any) -> World:
    owner, h_owner = make_user("owner", Role.analyst)
    reviewer, h_reviewer = make_user("reviewer", Role.analyst)
    admin, h_admin = make_user("admin", Role.admin)
    return World(
        db=db,
        client=client,
        asset=b.make_asset(db),
        owner=b.principal(db, owner),
        reviewer=b.principal(db, reviewer),
        admin=b.principal(db, admin),
        h_owner=h_owner,
        h_reviewer=h_reviewer,
        h_admin=h_admin,
    )
