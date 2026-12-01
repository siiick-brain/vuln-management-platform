from collections.abc import Iterator
from typing import Any, BinaryIO

from app.enums import CompletionStatus, CoverageMode
from app.ingest.jsonload import arr, cvss_version, load_bounded, obj, text
from app.ingest.protocol import NormalizedRecord, ReportMeta, ScanScope
from app.triage.purl import OS_DB_PATHS

# Trivy result Type to purl type. A result exists for each package manager Trivy
# analyzed, so this list is the scan's stated ecosystem coverage.
_ECOSYSTEMS = {
    "alpine": "apk",
    "wolfi": "apk",
    "chainguard": "apk",
    "debian": "deb",
    "ubuntu": "deb",
    "redhat": "rpm",
    "centos": "rpm",
    "rocky": "rpm",
    "alma": "rpm",
    "amazon": "rpm",
    "oracle": "rpm",
    "fedora": "rpm",
    "suse linux enterprise server": "rpm",
    "opensuse.leap": "rpm",
    "npm": "npm",
    "yarn": "npm",
    "pnpm": "npm",
    "node-pkg": "npm",
    "pip": "pypi",
    "pipenv": "pypi",
    "poetry": "pypi",
    "uv": "pypi",
    "python-pkg": "pypi",
    "gomod": "golang",
    "gobinary": "golang",
    "jar": "maven",
    "pom": "maven",
    "gradle": "maven",
}


class TrivyParser:
    """Trivy JSON, SchemaVersion 2."""

    format_name = "trivy"

    def __init__(self, max_records: int, max_depth: int) -> None:
        self.max_records = max_records
        self.max_depth = max_depth
        self._doc: dict[str, Any] | None = None

    def _load(self, stream: BinaryIO) -> dict[str, Any]:
        if self._doc is None:
            doc = obj(load_bounded(stream, self.max_depth), "report")
            if doc.get("SchemaVersion") != 2:
                raise ValueError("unsupported Trivy SchemaVersion")
            self._doc = doc
        return self._doc

    def read_meta(self, stream: BinaryIO) -> ReportMeta:
        doc = self._load(stream)
        meta = obj(doc.get("Metadata") or {}, "Metadata")
        digests = arr(meta.get("RepoDigests"), "RepoDigests")
        digest = str(digests[0]).rsplit("@", 1)[-1] if digests else None
        ecosystems: set[str] = set()
        known = True
        for r in arr(doc.get("Results"), "Results"):
            r = obj(r, "Result")
            if r.get("Class") not in ("os-pkgs", "lang-pkgs"):
                continue
            eco = _ECOSYSTEMS.get(str(r.get("Type", "")).lower())
            if eco is None:
                known = False  # an ecosystem we cannot name is not coverage we can claim
            else:
                ecosystems.add(eco)
        image = doc.get("ArtifactType") == "container_image"
        prefixes = () if image else (text(doc.get("ArtifactName"), "ArtifactName") or "",)
        return ReportMeta(
            scanner_name="trivy",
            scanner_version=str(obj(doc.get("Trivy") or {}, "Trivy").get("Version", "unknown")),
            artifact_digest=digest,
            scope=ScanScope(
                coverage_mode=CoverageMode.whole_artifact if image else CoverageMode.partial,
                ecosystems=tuple(sorted(ecosystems)) if ecosystems and known else None,
                path_prefixes=prefixes,
            ),
            completion_status=CompletionStatus.complete,
        )

    def iter_records(self, stream: BinaryIO) -> Iterator[NormalizedRecord]:
        doc = self._load(stream)
        count = 0
        for i, r in enumerate(arr(doc.get("Results"), "Results")):
            r = obj(r, "Result")
            eco = _ECOSYSTEMS.get(str(r.get("Type", "")).lower())
            src_names = {
                p.get("ID"): p.get("SrcName")
                for p in arr(r.get("Packages"), "Packages")
                if isinstance(p, dict)
            }
            for j, v in enumerate(arr(r.get("Vulnerabilities"), "Vulnerabilities")):
                count += 1
                if count > self.max_records:
                    raise ValueError("report has too many records")
                v = obj(v, "Vulnerability")
                vid = text(v.get("VulnerabilityID"), "VulnerabilityID")
                assert vid is not None
                purl = obj(v.get("PkgIdentifier") or {}, "PkgIdentifier").get("PURL")
                path = v.get("PkgPath") or (
                    OS_DB_PATHS.get(eco or "") if r.get("Class") == "os-pkgs" else None
                )
                yield NormalizedRecord(
                    vuln_id=vid,
                    aliases=(vid,),
                    purl=purl if isinstance(purl, str) else None,
                    ecosystem=eco,
                    package_name=text(v.get("PkgName"), "PkgName") or "",
                    package_version=text(v.get("InstalledVersion"), "InstalledVersion") or "",
                    source_package_name=src_names.get(v.get("PkgID")),
                    path=path if isinstance(path, str) else None,
                    layer=obj(v.get("Layer") or {}, "Layer").get("DiffID"),
                    severity=v.get("Severity"),
                    cvss=_cvss(v.get("CVSS")),
                    fixed_version=v.get("FixedVersion"),
                    raw_pointer=f"/Results/{i}/Vulnerabilities/{j}",
                )


def _cvss(value: Any) -> dict[str, object] | None:
    if not isinstance(value, dict) or not value:
        return None
    # Prefer NVD so two Trivy runs pick the same vector when vendors disagree.
    source = "nvd" if "nvd" in value else sorted(value)[0]
    entry = obj(value[source], "CVSS")
    if "V3Score" not in entry:
        return None
    vector = entry.get("V3Vector")
    return {
        "source": source,
        "version": cvss_version(vector),
        "vector": vector,
        "base": entry["V3Score"],
    }
