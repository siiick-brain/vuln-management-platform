from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import BinaryIO, Protocol

from app.enums import CompletionStatus, CoverageMode


@dataclass(frozen=True)
class ScanScope:
    coverage_mode: CoverageMode | None
    # None means the report did not state its ecosystems: unknown coverage (ADR-006).
    ecosystems: tuple[str, ...] | None
    layers: tuple[str, ...] = ()
    path_prefixes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReportMeta:
    scanner_name: str
    scanner_version: str
    artifact_digest: str | None
    scope: ScanScope
    completion_status: CompletionStatus


@dataclass(frozen=True)
class NormalizedRecord:
    vuln_id: str
    aliases: tuple[str, ...]
    purl: str | None
    ecosystem: str | None
    package_name: str
    package_version: str
    source_package_name: str | None
    path: str | None
    layer: str | None
    severity: str | None
    cvss: dict[str, object] | None
    fixed_version: str | None
    raw_pointer: str
    extra: dict[str, object] = field(default_factory=dict)


class ScannerParser(Protocol):
    """A pure format translator for one report format version.

    It does not merge reports, does not deduplicate and does not assign risk.
    Identity and merge live in triage only. It extracts component location, scan
    scope, ecosystem coverage and artifact digest when the report provides them
    and marks them unknown (None) when it does not. It reads from a bounded
    stream and yields records one at a time, so a large report is never held in
    memory, and it raises ValueError on malformed input or when record count or
    nesting depth exceed the limits it was built with.
    """

    format_name: str

    def read_meta(self, stream: BinaryIO) -> ReportMeta: ...

    def iter_records(self, stream: BinaryIO) -> Iterator[NormalizedRecord]: ...
