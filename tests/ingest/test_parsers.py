"""Parsers translate one report format each and read it incrementally."""

import io
import json
import time
import tracemalloc
from pathlib import Path
from typing import Any

import pytest

from app.enums import CoverageMode
from app.ingest.cyclonedx import CycloneDxParser
from app.ingest.jsonload import JsonReader
from app.ingest.osv import OsvParser
from app.ingest.protocol import NormalizedRecord, ReportMeta
from app.ingest.trivy import TrivyParser
from tests.ingest.support import DIGEST_B, trivy_report

FX = Path("tests/fixtures/alpine")
LIMITS = {"max_records": 1000, "max_depth": 64}


def parse(
    parser: TrivyParser | OsvParser, data: bytes
) -> tuple[ReportMeta, list[NormalizedRecord]]:
    stream = io.BytesIO(data)
    meta = parser.read_meta(stream)
    return meta, list(parser.iter_records(stream))


@pytest.mark.portable
def test_trivy_image_fixture() -> None:
    meta, records = parse(
        TrivyParser(**LIMITS), (FX / "trivy-0.77.0-alpine-3.19.0.json").read_bytes()
    )
    assert meta.scanner_version == "0.77.0"
    # Scanned from a tarball, so the report has no registry digest.
    assert meta.artifact_digest is None
    assert meta.scope.coverage_mode == CoverageMode.whole_artifact
    assert meta.scope.ecosystems == ("apk",)
    assert len(records) == 48
    ssl = [r for r in records if r.vuln_id == "CVE-2024-0727"]
    assert {r.package_name for r in ssl} == {"libcrypto3", "libssl3"}
    assert {r.source_package_name for r in ssl} == {"openssl"}
    assert {r.path for r in ssl} == {"/lib/apk/db/installed"}
    assert all(r.layer and r.layer.startswith("sha256:") for r in ssl)


@pytest.mark.portable
def test_trivy_digest_comes_from_repo_digests() -> None:
    meta, _ = parse(TrivyParser(**LIMITS), trivy_report([], digest=DIGEST_B))
    assert meta.artifact_digest == DIGEST_B


@pytest.mark.portable
def test_trivy_filesystem_and_config_results() -> None:
    doc = {
        "SchemaVersion": 2,
        "ArtifactName": "/src",
        "ArtifactType": "filesystem",
        "Results": [
            {
                "Target": "app/package-lock.json",
                "Class": "lang-pkgs",
                "Type": "npm",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-1",
                        "PkgName": "lodash",
                        "PkgIdentifier": {"PURL": "pkg:npm/lodash@4.17.20"},
                        "InstalledVersion": "4.17.20",
                    }
                ],
            },
            {
                "Target": "Node.js",
                "Class": "lang-pkgs",
                "Type": "node-pkg",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-2",
                        "PkgName": "minimist",
                        "PkgPath": "node_modules/minimist/package.json",
                        "InstalledVersion": "1.2.5",
                    },
                    {
                        "VulnerabilityID": "CVE-2024-3",
                        "PkgName": "qs",
                        "InstalledVersion": "6.0.0",
                    },
                ],
            },
            {
                "Target": "Dockerfile",
                "Class": "config",
                "Type": "dockerfile",
                "Misconfigurations": [
                    {"ID": "DS002", "Status": "FAIL", "Severity": "HIGH"},
                    {"ID": "DS001", "Status": "PASS", "Severity": "MEDIUM"},
                ],
            },
        ],
    }
    parser = TrivyParser(**LIMITS)
    meta, records = parse(parser, json.dumps(doc).encode())
    assert meta.artifact_digest is None
    assert meta.scope.coverage_mode == CoverageMode.partial
    assert meta.scope.path_prefixes == ("/src",)
    assert meta.scope.ecosystems == ("npm",)
    assert [(r.vuln_id, r.path) for r in records] == [
        ("CVE-2024-1", "/src/app/package-lock.json"),
        ("CVE-2024-2", "/src/node_modules/minimist/package.json"),
        # The Target of an installed-package result is a label, so the location is unknown.
        ("CVE-2024-3", None),
    ]
    assert parser.failed_config_checks == 1


@pytest.mark.portable
def test_config_only_report_has_unknown_ecosystems() -> None:
    doc = {
        "SchemaVersion": 2,
        "ArtifactName": ".",
        "ArtifactType": "filesystem",
        "Results": [
            {
                "Target": "Dockerfile",
                "Class": "config",
                "Type": "dockerfile",
                "Misconfigurations": [{"ID": "DS002", "Status": "FAIL"}],
            }
        ],
    }
    meta, records = parse(TrivyParser(**LIMITS), json.dumps(doc).encode())
    assert meta.scope.ecosystems is None
    assert records == []


@pytest.mark.portable
def test_unnamed_trivy_type_is_not_claimed() -> None:
    meta, _ = parse(TrivyParser(**LIMITS), trivy_report([], ecosystem_type="newdistro"))
    assert meta.scope.ecosystems is None


@pytest.mark.portable
def test_osv_fixture() -> None:
    meta, records = parse(OsvParser(**LIMITS), (FX / "osv-2.7.1-alpine-3.19.0.json").read_bytes())
    assert meta.scanner_name == "osv-scanner"
    assert meta.artifact_digest is None
    assert meta.scope.ecosystems is None
    assert meta.scope.coverage_mode == CoverageMode.whole_artifact
    assert len(records) == 48
    ssl = [r for r in records if r.vuln_id == "ALPINE-CVE-2024-0727"]
    assert {r.package_name for r in ssl} == {"libcrypto3", "libssl3"}
    assert all("CVE-2024-0727" in r.aliases for r in ssl)
    assert {r.path for r in ssl} == {"/lib/apk/db/installed"}
    assert {r.layer for r in ssl} == {
        "sha256:5af4f8f59b764c64c6def53f52ada809fe38d528441d08d01c206dfb3fc3b691"
    }


@pytest.mark.portable
def test_cyclonedx_fixture() -> None:
    parser = CycloneDxParser(**LIMITS)
    stream = io.BytesIO((FX / "trivy-0.77.0-alpine-3.19.0.cdx.json").read_bytes())
    meta = parser.read_meta(stream)
    assert meta.scanner_name == "cyclonedx:trivy"
    assert meta.scope.ecosystems is None
    comps = list(parser.iter_components(stream))
    assert len(comps) == 15
    crypto = next(c for c in comps if c.name == "libcrypto3")
    assert crypto.source_name == "openssl"
    assert crypto.location == "/lib/apk/db/installed"


def _deep(n: int) -> bytes:
    return b'{"SchemaVersion": 2, "Results": [{"Vulnerabilities": [' + b"[" * n + b"]" * n + b"]}]}"


MALFORMED: dict[str, bytes] = {
    "empty": b"",
    "whitespace": b"  \n",
    "empty_object": b"{}",
    "not_json": b"Trivy failed: image not found\n",
    "array": b"[]",
    "truncated": (FX / "trivy-0.77.0-alpine-3.19.0.json").read_bytes()[:120_000],
    "trailing_data": trivy_report([]) + b"{}",
    "nan": b'{"SchemaVersion": 2, "Results": [{"Vulnerabilities": [{"VulnerabilityID": NaN}]}]}',
    "bad_utf8": b'{"SchemaVersion": 2, "ArtifactName": "\xff"}',
    "missing_id": trivy_report([("CVE-1", "musl", "1")]).replace(b"VulnerabilityID", b"Other"),
    "wrong_schema": b'{"SchemaVersion": 1, "Results": []}',
    "results_object": b'{"SchemaVersion": 2, "Results": {}}',
    "deep": _deep(80),
    "very_deep": _deep(100_000),
    "two_digests": json.dumps(
        {
            "SchemaVersion": 2,
            "Metadata": {"RepoDigests": [f"a@{DIGEST_B}", "b@sha256:" + "d" * 64]},
        }
    ).encode(),
    "bad_digest": b'{"SchemaVersion": 2, "Metadata": {"RepoDigests": ["a@sha256:zz"]}}',
}


@pytest.mark.portable
@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_malformed_trivy_is_rejected(name: str) -> None:
    with pytest.raises(ValueError):
        parse(TrivyParser(**LIMITS), MALFORMED[name])


@pytest.mark.portable
@pytest.mark.parametrize(
    "data",
    [b"", b"{}", b'{"results": [', b'{"results": [{"packages": [{"package": 1}]}]}'],
)
def test_malformed_osv_is_rejected(data: bytes) -> None:
    with pytest.raises(ValueError):
        parse(OsvParser(**LIMITS), data)


@pytest.mark.portable
def test_record_limit() -> None:
    data = trivy_report([("CVE-1", "a", "1"), ("CVE-2", "b", "1"), ("CVE-3", "c", "1")])
    with pytest.raises(ValueError, match="too many records"):
        parse(TrivyParser(max_records=2, max_depth=64), data)


@pytest.mark.portable
def test_number_split_across_read_boundary() -> None:
    # The number starts three bytes before the first 64 KiB read ends.
    data = b'{"pad": "' + b"x" * 65516 + b'", "n": 123456789}'
    reader = JsonReader(io.BytesIO(data), 8)
    values = {key: reader.value(2) for key in reader.iter_object(1)}
    reader.end()
    assert values["n"] == 123456789


def _write_large_report(path: Path, n: int) -> None:
    with path.open("w") as f:
        f.write('{"SchemaVersion": 2, "ArtifactType": "container_image", "Results": [')
        f.write('{"Target": "img", "Class": "os-pkgs", "Type": "alpine", "Vulnerabilities": [')
        for i in range(n):
            if i:
                f.write(",\n")
            v: dict[str, Any] = {
                "VulnerabilityID": f"CVE-2026-{i}",
                "PkgName": f"pkg{i % 5000}",
                "PkgIdentifier": {"PURL": f"pkg:apk/alpine/pkg{i % 5000}@1.0-r{i % 7}"},
                "InstalledVersion": f"1.0-r{i % 7}",
                "Severity": "MEDIUM",
                "CVSS": {"nvd": {"V3Vector": "CVSS:3.1/AV:N/AC:L", "V3Score": 5.0}},
            }
            f.write(json.dumps(v))
        f.write("]}]}")


@pytest.mark.portable
def test_large_report_streams_within_memory_bound(tmp_path: Path) -> None:
    """200k records (about 50 MB) parse with a traced peak under 16 MiB."""
    n = 200_000
    path = tmp_path / "large.json"
    _write_large_report(path, n)
    parser = TrivyParser(max_records=n, max_depth=64)
    started = time.monotonic()
    tracemalloc.start()
    try:
        with path.open("rb") as f:
            parser.read_meta(f)
            count = sum(1 for _ in parser.iter_records(f))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert count == n
    assert peak < 16 * 1024 * 1024, f"peak {peak} bytes"
    assert path.stat().st_size > 40 * 1024 * 1024
    assert time.monotonic() - started < 120
