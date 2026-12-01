from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, BinaryIO

from app.enums import CompletionStatus, CoverageMode, DependencyScope, InstallState
from app.ingest.jsonload import arr, load_bounded, obj
from app.ingest.protocol import ReportMeta, ScanScope


@dataclass(frozen=True)
class SbomComponent:
    purl: str
    name: str
    version: str | None
    source_name: str | None
    location: str | None
    dependency_scope: DependencyScope
    install_state: InstallState


class CycloneDxParser:
    """CycloneDX JSON 1.4 to 1.6. Produces inventory, never vulnerability records.

    An SBOM lists what exists, not what was checked for vulnerabilities, so its
    scope has unknown ecosystem coverage and it can never serve as absence evidence.
    """

    format_name = "cyclonedx"

    def __init__(self, max_records: int, max_depth: int) -> None:
        self.max_records = max_records
        self.max_depth = max_depth
        self._doc: dict[str, Any] | None = None

    def _load(self, stream: BinaryIO) -> dict[str, Any]:
        if self._doc is None:
            doc = obj(load_bounded(stream, self.max_depth), "report")
            if doc.get("bomFormat") != "CycloneDX":
                raise ValueError("not a CycloneDX document")
            self._doc = doc
        return self._doc

    def read_meta(self, stream: BinaryIO) -> ReportMeta:
        doc = self._load(stream)
        meta = obj(doc.get("metadata") or {}, "metadata")
        tools = meta.get("tools")
        listed = tools.get("components") if isinstance(tools, dict) else tools
        tool_list = arr(listed, "tools")
        tool = obj(tool_list[0], "tool") if tool_list else {}
        digest = None
        component = obj(meta.get("component") or {}, "component")
        for prop in arr(component.get("properties"), "properties"):
            if isinstance(prop, dict) and prop.get("name") == "aquasecurity:trivy:RepoDigest":
                digest = str(prop.get("value", "")).rsplit("@", 1)[-1] or None
        return ReportMeta(
            scanner_name="cyclonedx:" + str(tool.get("name", "unknown")),
            scanner_version=str(tool.get("version", "unknown")),
            artifact_digest=digest,
            scope=ScanScope(coverage_mode=CoverageMode.whole_artifact, ecosystems=None),
            completion_status=CompletionStatus.complete,
        )

    def iter_components(self, stream: BinaryIO) -> Iterator[SbomComponent]:
        doc = self._load(stream)
        for n, c in enumerate(arr(doc.get("components"), "components")):
            if n >= self.max_records:
                raise ValueError("report has too many records")
            c = obj(c, "component")
            purl = c.get("purl")
            if not isinstance(purl, str):
                continue
            props = {
                p.get("name"): p.get("value")
                for p in arr(c.get("properties"), "properties")
                if isinstance(p, dict)
            }
            dev = props.get("aquasecurity:trivy:Dev") == "true" or c.get("scope") == "optional"
            version = c.get("version")
            yield SbomComponent(
                purl=purl,
                name=str(c.get("name", "")),
                version=version if isinstance(version, str) else None,
                source_name=props.get("aquasecurity:trivy:SrcName"),
                location=props.get("aquasecurity:trivy:FilePath"),
                dependency_scope=DependencyScope.dev_only if dev else DependencyScope.unknown,
                install_state=InstallState.unknown,
            )
