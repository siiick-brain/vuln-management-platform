from collections.abc import Iterator
from typing import Any, BinaryIO

from app.enums import CompletionStatus, CoverageMode
from app.ingest.jsonload import arr, cvss_version, load_bounded, obj, text
from app.ingest.protocol import NormalizedRecord, ReportMeta, ScanScope
from app.triage.purl import OS_DB_PATHS

# OSV ecosystem prefix to purl type.
_ECOSYSTEMS = {
    "alpine": "apk",
    "wolfi": "apk",
    "chainguard": "apk",
    "debian": "deb",
    "ubuntu": "deb",
    "red hat": "rpm",
    "rocky linux": "rpm",
    "almalinux": "rpm",
    "npm": "npm",
    "pypi": "pypi",
    "go": "golang",
    "maven": "maven",
}


def _ecosystem(value: Any) -> str | None:
    return _ECOSYSTEMS.get(str(value or "").split(":", 1)[0].lower())


class OsvParser:
    """OSV-Scanner JSON (v2 output).

    OSV-Scanner lists only packages that have vulnerabilities, so a report never
    states which ecosystems it examined. Ecosystem coverage is therefore unknown and
    an OSV report is presence evidence only.
    """

    format_name = "osv"

    def __init__(self, max_records: int, max_depth: int) -> None:
        self.max_records = max_records
        self.max_depth = max_depth
        self._doc: dict[str, Any] | None = None

    def _load(self, stream: BinaryIO) -> dict[str, Any]:
        if self._doc is None:
            doc = obj(load_bounded(stream, self.max_depth), "report")
            if "results" not in doc:
                raise ValueError("not an OSV-Scanner report")
            self._doc = doc
        return self._doc

    def read_meta(self, stream: BinaryIO) -> ReportMeta:
        doc = self._load(stream)
        image = doc.get("image_metadata") is not None
        return ReportMeta(
            scanner_name="osv-scanner",
            # OSV-Scanner JSON does not carry its own version.
            scanner_version="unknown",
            artifact_digest=None,
            scope=ScanScope(
                coverage_mode=CoverageMode.whole_artifact if image else CoverageMode.partial,
                ecosystems=None,
            ),
            completion_status=CompletionStatus.complete,
        )

    def iter_records(self, stream: BinaryIO) -> Iterator[NormalizedRecord]:
        doc = self._load(stream)
        image = obj(doc.get("image_metadata") or {}, "image_metadata")
        layers = arr(image.get("layer_metadata"), "layer_metadata")
        count = 0
        for i, result in enumerate(arr(doc.get("results"), "results")):
            result = obj(result, "result")
            source = obj(result.get("source") or {}, "source")
            os_pkg = source.get("type") == "os"
            for j, pkg in enumerate(arr(result.get("packages"), "packages")):
                pkg = obj(pkg, "package entry")
                info = obj(pkg.get("package"), "package")
                eco = _ecosystem(info.get("ecosystem"))
                path = OS_DB_PATHS.get(eco or "") if os_pkg else source.get("path")
                layer = None
                origin = obj(info.get("image_origin_details") or {}, "image_origin_details")
                idx = origin.get("index")
                if isinstance(idx, int) and 0 <= idx < len(layers):
                    layer = obj(layers[idx], "layer").get("diff_id") or None
                purl = info.get("purl")
                for k, v in enumerate(arr(pkg.get("vulnerabilities"), "vulnerabilities")):
                    count += 1
                    if count > self.max_records:
                        raise ValueError("report has too many records")
                    v = obj(v, "vulnerability")
                    vid = text(v.get("id"), "id")
                    assert vid is not None
                    aliases = {vid}
                    for field in ("aliases", "upstream"):
                        aliases.update(a for a in arr(v.get(field), field) if isinstance(a, str))
                    yield NormalizedRecord(
                        vuln_id=vid,
                        aliases=tuple(sorted(aliases)),
                        purl=purl if isinstance(purl, str) else None,
                        ecosystem=eco,
                        package_name=str(info.get("os_package_name") or info.get("name") or ""),
                        package_version=text(info.get("version"), "version") or "",
                        source_package_name=str(info["name"])
                        if os_pkg and info.get("name")
                        else None,
                        path=path if isinstance(path, str) else None,
                        layer=layer,
                        severity=None,
                        cvss=_cvss(v.get("severity")),
                        fixed_version=None,
                        raw_pointer=f"/results/{i}/packages/{j}/vulnerabilities/{k}",
                    )


def _cvss(value: Any) -> dict[str, object] | None:
    for s in arr(value, "severity"):
        if isinstance(s, dict) and str(s.get("type", "")).startswith("CVSS_V"):
            vector = s.get("score")
            return {
                "source": "osv",
                "version": cvss_version(vector),
                "vector": vector,
                "base": None,
            }
    return None
