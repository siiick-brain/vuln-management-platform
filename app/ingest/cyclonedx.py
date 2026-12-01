from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, BinaryIO

from app.enums import CompletionStatus, CoverageMode, DependencyScope, InstallState
from app.ingest.jsonload import JsonReader, arr, digest, obj, text
from app.ingest.protocol import ReportMeta, ScanScope
from app.triage import purl as purls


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
    """CycloneDX JSON 1.4 to 1.7. Produces inventory, never vulnerability records.

    An SBOM lists what exists, not what was checked for vulnerabilities, so its
    scope has unknown ecosystem coverage and it can never serve as absence evidence.
    """

    format_name = "cyclonedx"

    def __init__(self, max_records: int, max_depth: int) -> None:
        self.max_records = max_records
        self.max_depth = max_depth

    def read_meta(self, stream: BinaryIO) -> ReportMeta:
        reader = JsonReader(stream, self.max_depth)
        doc: dict[str, Any] = {}
        for key in reader.iter_object(1):
            if key in ("bomFormat", "metadata"):
                doc[key] = reader.value(2)
            else:
                reader.skip(2)
        reader.end()
        if doc.get("bomFormat") != "CycloneDX":
            raise ValueError("not a CycloneDX document")
        meta = obj(doc.get("metadata") or {}, "metadata")
        tools = meta.get("tools")
        listed = tools.get("components") if isinstance(tools, dict) else tools
        tool_list = arr(listed, "tools")
        tool = obj(tool_list[0], "tool") if tool_list else {}
        found = None
        component = obj(meta.get("component") or {}, "component")
        for prop in arr(component.get("properties"), "properties"):
            if isinstance(prop, dict) and prop.get("name") == "aquasecurity:trivy:RepoDigest":
                found = digest(str(prop.get("value", "")).rsplit("@", 1)[-1])
        name = text(tool.get("name"), "tool name", required=False) or "unknown"
        return ReportMeta(
            scanner_name="cyclonedx:" + name[:50],
            scanner_version=text(tool.get("version"), "tool version", required=False) or "unknown",
            artifact_digest=found,
            scope=ScanScope(coverage_mode=CoverageMode.whole_artifact, ecosystems=None),
            completion_status=CompletionStatus.complete,
        )

    def iter_components(self, stream: BinaryIO) -> Iterator[SbomComponent]:
        reader = JsonReader(stream, self.max_depth)
        count = 0
        for key in reader.iter_object(1):
            if key != "components":
                reader.skip(2)
                continue
            for _ in reader.iter_array(2):
                # Nested components (an image holding packages) are flattened.
                stack = [obj(reader.value(3), "component")]
                while stack:
                    c = stack.pop()
                    count += 1
                    if count > self.max_records:
                        raise ValueError("report has too many records")
                    stack.extend(
                        obj(n, "component") for n in arr(c.get("components"), "components")
                    )
                    found = _component(c)
                    if found is not None:
                        yield found
        reader.end()


def _component(c: dict[str, Any]) -> SbomComponent | None:
    purl = c.get("purl")
    if not isinstance(purl, str):
        return None
    p = purls.parse(purl)
    props = {
        prop.get("name"): prop.get("value")
        for prop in arr(c.get("properties"), "properties")
        if isinstance(prop, dict)
    }
    dev = props.get("aquasecurity:trivy:Dev") == "true" or c.get("scope") == "optional"
    version = c.get("version")
    source = props.get("aquasecurity:trivy:SrcName")
    location = props.get("aquasecurity:trivy:FilePath")
    if isinstance(location, str) and location and not location.startswith("/"):
        location = "/" + location
    elif not location:
        # Same location an OS package gets from a vulnerability scan, so the two line up.
        location = purls.OS_DB_PATHS.get(p.type)
    return SbomComponent(
        purl=purl,
        name=text(c.get("name"), "component name") or "",
        version=version if isinstance(version, str) else None,
        source_name=source if isinstance(source, str) and source else None,
        location=location if isinstance(location, str) else None,
        dependency_scope=DependencyScope.dev_only if dev else DependencyScope.unknown,
        install_state=InstallState.unknown,
    )
