from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, BinaryIO

from app.enums import CompletionStatus, CoverageMode
from app.ingest.jsonload import JsonReader, arr, cvss_version, digest, obj, text
from app.ingest.protocol import NormalizedRecord, ReportMeta, ScanScope
from app.triage.purl import OS_DB_PATHS

# Trivy result Type to purl type. A result exists for each package manager Trivy
# analyzed, so the named ones are the scan's stated ecosystem coverage. A Type
# missing here is simply not claimed: under-claiming only withholds absence.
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
    "photon": "rpm",
    "cbl-mariner": "rpm",
    "azurelinux": "rpm",
    "suse linux enterprise server": "rpm",
    "opensuse.leap": "rpm",
    "npm": "npm",
    "yarn": "npm",
    "pnpm": "npm",
    "bun": "npm",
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
    "sbt": "maven",
    "cargo": "cargo",
    "rust-binary": "cargo",
    "composer": "composer",
    "composer-vendor": "composer",
    "nuget": "nuget",
    "dotnet-core": "nuget",
    "packages-props": "nuget",
    "bundler": "gem",
    "gemspec": "gem",
}
# For these Types the result Target is a label such as "Node.js", not a file path.
_LABEL_TARGETS = {"node-pkg", "python-pkg", "jar", "gemspec", "conda-pkg"}
_PACKAGE_CLASSES = ("os-pkgs", "lang-pkgs")
_SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


@dataclass
class _Result:
    target: str | None
    cls: str | None
    type: str
    src_names: dict[str, str]

    @property
    def ecosystem(self) -> str | None:
        return _ECOSYSTEMS.get(self.type)


class TrivyParser:
    """Trivy JSON, SchemaVersion 2: image, filesystem, repository and config results.

    Misconfigurations (Class "config") are validated and counted in
    failed_config_checks but never become records. A failed check has no package,
    no version and no fix release, and a check renamed in a later policy bundle
    would look like a fix if it went through absence by omission.
    """

    format_name = "trivy"

    def __init__(self, max_records: int, max_depth: int) -> None:
        self.max_records = max_records
        self.max_depth = max_depth
        self.failed_config_checks = 0
        self._results: list[_Result] | None = None
        self._base = ""

    def read_meta(self, stream: BinaryIO) -> ReportMeta:
        reader = JsonReader(stream, self.max_depth)
        doc: dict[str, Any] = {}
        results: list[_Result] = []
        for key in reader.iter_object(1):
            if key == "Results":
                packages = 0
                for _ in reader.iter_array(2):
                    result, n = self._result_head(reader)
                    results.append(result)
                    packages += n
                    if packages > self.max_records:
                        raise ValueError("report has too many packages")
            elif key in ("SchemaVersion", "ArtifactName", "ArtifactType", "Metadata", "Trivy"):
                doc[key] = reader.value(2)
            else:
                reader.skip(2)
        reader.end()
        if doc.get("SchemaVersion") != 2:
            raise ValueError("unsupported Trivy SchemaVersion")
        meta = obj(doc.get("Metadata") or {}, "Metadata")
        digests = {
            digest(str(d).rsplit("@", 1)[-1]) for d in arr(meta.get("RepoDigests"), "RepoDigests")
        }
        if len(digests) > 1:
            raise ValueError("report names more than one artifact digest")
        name = text(doc.get("ArtifactName"), "ArtifactName", required=False)
        kind = doc.get("ArtifactType")
        prefixes: tuple[str, ...] = ()
        mode: CoverageMode | None
        if kind == "container_image":
            mode = CoverageMode.whole_artifact
        elif kind in ("filesystem", "repository", "rootfs") and name:
            # Paths in a filesystem report are relative to the scanned directory.
            self._base = name.rstrip("/")
            mode, prefixes = CoverageMode.partial, (self._base or "/",)
        else:
            mode = None
        pkg_results = [r for r in results if r.cls in _PACKAGE_CLASSES]
        ecosystems = {r.ecosystem for r in pkg_results if r.ecosystem}
        if any(r.ecosystem is None for r in pkg_results):
            # A package type we cannot name means we cannot say what was examined, so the
            # whole scope is unknown rather than partly claimed.
            ecosystems = set()
        self._results = results
        version = obj(doc.get("Trivy") or {}, "Trivy").get("Version")
        return ReportMeta(
            scanner_name="trivy",
            scanner_version=text(version, "Trivy.Version", required=False) or "unknown",
            artifact_digest=next(iter(digests), None),
            scope=ScanScope(
                coverage_mode=mode,
                # No package result at all means the report never said what it examined.
                ecosystems=tuple(sorted(ecosystems)) if ecosystems else None,
                path_prefixes=prefixes,
            ),
            completion_status=CompletionStatus.complete,
        )

    def _result_head(self, reader: JsonReader) -> tuple[_Result, int]:
        fields: dict[str, Any] = {}
        src_names: dict[str, str] = {}
        packages = 0
        for key in reader.iter_object(3):
            if key in ("Target", "Class", "Type"):
                fields[key] = reader.value(4)
            elif key == "Packages":
                for _ in reader.iter_array(4):
                    packages += 1
                    p = obj(reader.value(5), "Package")
                    if isinstance(p.get("ID"), str) and isinstance(p.get("SrcName"), str):
                        src_names[p["ID"]] = p["SrcName"]
            else:
                reader.skip(4)
        target = text(fields.get("Target"), "Target", required=False)
        cls = text(fields.get("Class"), "Class", required=False)
        rtype = text(fields.get("Type"), "Type", required=False) or ""
        return _Result(target, cls, rtype.lower(), src_names), packages

    def iter_records(self, stream: BinaryIO) -> Iterator[NormalizedRecord]:
        if self._results is None:
            self.read_meta(stream)
        assert self._results is not None
        reader = JsonReader(stream, self.max_depth)
        count = 0
        self.failed_config_checks = 0
        for key in reader.iter_object(1):
            if key != "Results":
                reader.skip(2)
                continue
            for i in reader.iter_array(2):
                result = self._results[i]
                for rkey in reader.iter_object(3):
                    if rkey == "Vulnerabilities":
                        for j in reader.iter_array(4):
                            count += 1
                            if count > self.max_records:
                                raise ValueError("report has too many records")
                            v = obj(reader.value(5), "Vulnerability")
                            yield self._record(result, v, f"/Results/{i}/Vulnerabilities/{j}")
                    elif rkey == "Misconfigurations":
                        for _ in reader.iter_array(4):
                            count += 1
                            if count > self.max_records:
                                raise ValueError("report has too many records")
                            m = obj(reader.value(5), "Misconfiguration")
                            text(m.get("ID"), "Misconfiguration.ID")
                            if m.get("Status") == "FAIL":
                                self.failed_config_checks += 1
                    else:
                        reader.skip(4)
        reader.end()

    def _record(self, result: _Result, v: dict[str, Any], pointer: str) -> NormalizedRecord:
        vid = text(v.get("VulnerabilityID"), "VulnerabilityID")
        assert vid is not None
        purl = obj(v.get("PkgIdentifier") or {}, "PkgIdentifier").get("PURL")
        layer = obj(v.get("Layer") or {}, "Layer").get("DiffID")
        severity = v.get("Severity")
        fixed = v.get("FixedVersion")
        pkg_id = v.get("PkgID")
        return NormalizedRecord(
            vuln_id=vid,
            aliases=(vid,),
            purl=text(purl, "PURL", required=False),
            ecosystem=result.ecosystem,
            package_name=text(v.get("PkgName"), "PkgName") or "",
            package_version=text(v.get("InstalledVersion"), "InstalledVersion") or "",
            source_package_name=result.src_names.get(pkg_id) if isinstance(pkg_id, str) else None,
            path=self._location(result, v.get("PkgPath")),
            layer=layer if isinstance(layer, str) and layer else None,
            severity=severity if severity in _SEVERITIES else None,
            cvss=_cvss(v.get("CVSS")),
            fixed_version=fixed if isinstance(fixed, str) and fixed else None,
            raw_pointer=pointer,
        )

    def _location(self, result: _Result, pkg_path: object) -> str | None:
        """Absolute component path, or None when the report does not say where it is."""
        if isinstance(pkg_path, str) and pkg_path:
            rel = pkg_path
        elif result.cls == "os-pkgs":
            return OS_DB_PATHS.get(result.ecosystem or "")
        elif result.cls == "lang-pkgs" and result.target and result.type not in _LABEL_TARGETS:
            rel = result.target
        else:
            return None
        if len(rel) > 1024:
            raise ValueError("package path is too long")
        return rel if rel.startswith("/") else f"{self._base}/{rel}"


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
