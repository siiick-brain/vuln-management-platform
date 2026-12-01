from collections.abc import Iterator
from typing import Any, BinaryIO

from app.enums import CompletionStatus, CoverageMode
from app.ingest.jsonload import JsonReader, arr, cvss_version, obj, text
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
    "crates.io": "cargo",
    "packagist": "composer",
    "nuget": "nuget",
    "rubygems": "gem",
}


def _ecosystem(value: Any) -> str | None:
    return _ECOSYSTEMS.get(str(value or "").split(":", 1)[0].lower())


class OsvParser:
    """OSV-Scanner JSON (v2 output).

    OSV-Scanner lists only packages that have vulnerabilities, so a report never
    states which ecosystems it examined. Ecosystem coverage is therefore unknown and
    an OSV report is presence evidence only. The report carries neither the scanner
    version nor the image digest.
    """

    format_name = "osv"

    def __init__(self, max_records: int, max_depth: int) -> None:
        self.max_records = max_records
        self.max_depth = max_depth
        self._sources: list[dict[str, Any]] | None = None
        self._layers: list[str | None] = []

    def read_meta(self, stream: BinaryIO) -> ReportMeta:
        reader = JsonReader(stream, self.max_depth)
        sources: list[dict[str, Any]] | None = None
        image: dict[str, Any] | None = None
        for key in reader.iter_object(1):
            if key == "results":
                # Sources are read first so record order inside a result does not matter.
                sources = []
                for _ in reader.iter_array(2):
                    source: dict[str, Any] = {}
                    for rkey in reader.iter_object(3):
                        if rkey == "source":
                            source = obj(reader.value(4) or {}, "source")
                        else:
                            reader.skip(4)
                    sources.append(source)
            elif key == "image_metadata":
                image = obj(reader.value(2) or {}, "image_metadata")
            else:
                reader.skip(2)
        reader.end()
        if sources is None:
            raise ValueError("not an OSV-Scanner report")
        if image is not None:
            self._layers = [
                obj(layer, "layer").get("diff_id") or None
                for layer in arr(image.get("layer_metadata"), "layer_metadata")
            ]
        self._sources = sources
        return ReportMeta(
            scanner_name="osv-scanner",
            scanner_version="unknown",
            artifact_digest=None,
            scope=ScanScope(
                coverage_mode=CoverageMode.whole_artifact if image else CoverageMode.partial,
                ecosystems=None,
            ),
            completion_status=CompletionStatus.complete,
        )

    def iter_records(self, stream: BinaryIO) -> Iterator[NormalizedRecord]:
        if self._sources is None:
            self.read_meta(stream)
        assert self._sources is not None
        reader = JsonReader(stream, self.max_depth)
        count = 0
        for key in reader.iter_object(1):
            if key != "results":
                reader.skip(2)
                continue
            for i in reader.iter_array(2):
                source = self._sources[i]
                for rkey in reader.iter_object(3):
                    if rkey != "packages":
                        reader.skip(4)
                        continue
                    for j in reader.iter_array(4):
                        entry = obj(reader.value(5), "package entry")
                        vulns = arr(entry.get("vulnerabilities"), "vulnerabilities")
                        count += len(vulns)
                        if count > self.max_records:
                            raise ValueError("report has too many records")
                        yield from self._records(source, entry, vulns, f"/results/{i}/packages/{j}")
        reader.end()

    def _records(
        self, source: dict[str, Any], entry: dict[str, Any], vulns: list[Any], pointer: str
    ) -> Iterator[NormalizedRecord]:
        info = obj(entry.get("package"), "package")
        eco = _ecosystem(info.get("ecosystem"))
        os_pkg = source.get("type") == "os"
        path = OS_DB_PATHS.get(eco or "") if os_pkg else source.get("path")
        origin = obj(info.get("image_origin_details") or {}, "image_origin_details")
        idx = origin.get("index")
        layer = self._layers[idx] if isinstance(idx, int) and 0 <= idx < len(self._layers) else None
        purl = text(info.get("purl"), "purl", required=False)
        name = info.get("name")
        for k, v in enumerate(vulns):
            v = obj(v, "vulnerability")
            vid = text(v.get("id"), "id")
            assert vid is not None
            aliases = {vid}
            for field in ("aliases", "upstream"):
                aliases.update(a for a in arr(v.get(field), field) if isinstance(a, str))
            yield NormalizedRecord(
                vuln_id=vid,
                aliases=tuple(sorted(aliases)),
                purl=purl,
                ecosystem=eco,
                package_name=str(info.get("os_package_name") or name or ""),
                package_version=text(info.get("version"), "version") or "",
                source_package_name=name if os_pkg and isinstance(name, str) and name else None,
                path=path if isinstance(path, str) and path else None,
                layer=layer if isinstance(layer, str) else None,
                severity=None,
                cvss=_cvss(v.get("severity")),
                fixed_version=None,
                raw_pointer=f"{pointer}/vulnerabilities/{k}",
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
