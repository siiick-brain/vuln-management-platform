"""Report builders and request helpers shared by the ingest tests."""

import json
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import Base

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
DIGEST_C = "sha256:" + "c" * 64


def trivy_report(
    vulns: list[tuple[str, str, str]],
    *,
    digest: str | None = None,
    ecosystem_type: str | None = "alpine",
    artifact_type: str = "container_image",
) -> bytes:
    """A Trivy image report with one OS result; vulns are (cve, package, version)."""
    results: list[dict[str, Any]] = []
    if ecosystem_type:
        results.append(
            {
                "Target": "img (alpine 3.19.1)",
                "Class": "os-pkgs",
                "Type": ecosystem_type,
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": cve,
                        "PkgID": f"{pkg}@{ver}",
                        "PkgName": pkg,
                        "PkgIdentifier": {"PURL": f"pkg:apk/alpine/{pkg}@{ver}"},
                        "InstalledVersion": ver,
                        "Severity": "HIGH",
                    }
                    for cve, pkg, ver in vulns
                ],
            }
        )
    doc: dict[str, Any] = {
        "SchemaVersion": 2,
        "Trivy": {"Version": "0.77.0"},
        "ArtifactName": "registry.example/app:1",
        "ArtifactType": artifact_type,
        "Metadata": {"RepoDigests": [f"registry.example/app@{digest}"] if digest else []},
        "Results": results,
    }
    return json.dumps(doc, indent=2).encode()


def row_counts(db: Session) -> dict[str, int]:
    db.rollback()
    return {
        t.name: db.scalar(select(func.count()).select_from(t)) or 0
        for t in Base.metadata.sorted_tables
    }


def post_scan(
    client: TestClient,
    headers: dict[str, str],
    asset: str,
    release: str,
    body: bytes,
    fmt: str = "trivy",
    digest: str | None = None,
) -> Any:
    params = {"asset_id": asset, "release": release, "format": fmt}
    if digest:
        params["artifact_digest"] = digest
    return client.post(
        "/scans",
        params=params,
        content=body,
        headers={**headers, "Content-Type": "application/json"},
    )
