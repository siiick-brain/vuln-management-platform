# ADR-006: Scan identity, scope and digest-specific verification

Status: accepted (adr-v1)

## Context

A clean scan proves absence only for what it examined. A Trivy OS-package scan says nothing about npm packages under `/app`, and a clean scan of one image says nothing about another image that carries the same tag. Verification has to be tied to an exact digest and to what each scan covered.

## Decision

### Release identity

- Each asset release has exactly one artifact digest in v1. It is set by release registration or by the first scan of that release.
- A scan naming a different digest for an existing release is rejected with 409 `digest_mismatch` and audited. A moved tag must not inherit earlier evidence.
- Multi-arch manifests (one release, several digests) are future work.
- Releases are ordered per asset by an integer `sequence`. Registration may supply it; otherwise the server assigns `max(sequence) + 1` for the asset. Sequence is unique per asset and never changes.

### Scan record

Asset, release, artifact digest, scanner name and version, scanner scope, start and completion time, completion status (`complete`, `partial` or `failed`), `ingest_status` (`pending`, `applying`, `applied` or `failed`, ADR-007) and content hash (SHA-256 of the received bytes).

Scanner scope:

- `coverage_mode`: `whole_artifact` or `partial`;
- `ecosystems`: an explicit list (for example `["deb", "npm"]`). A scan that does not state its ecosystems has `ecosystems = null`, which means unknown and counts as insufficient for absence;
- `layers` and `path_prefixes` examined (meaningful for `partial`).

`scope_hash` is SHA-256 over the canonical JSON of the scope.

Only `applied` scans count as evidence for absence, coverage, verification and the evidence high-water mark. The single exception is a reopen caused by presence, which ADR-007 allows while a scan is applying.

### Scan identity

Two uploads are the same scan only when `(asset, release, artifact digest, scanner name, scope hash, content hash)` all match. Identical bytes for different releases are different scans; two byte-identical empty reports for releases B and C give each release its own evidence.

A unique constraint enforces it. Insert uses `INSERT ... ON CONFLICT DO NOTHING RETURNING id`, followed by a select of the existing row when nothing returned. Concurrent duplicate uploads produce exactly one scan record. A retry returns the existing scan id with `replay: true` and writes no observations.

### Absence rule (per known location, per digest)

Absence at location L on digest D counts only when a scan S of D is:

1. `complete` and `applied`;
2. covering the finding's ecosystem in `S.ecosystems` (always required, also for `whole_artifact`);
3. covering L: `S.coverage_mode = whole_artifact`, or L's path starts with one of `S.path_prefixes` on a path boundary, or L's layer is in `S.layers`.

Several scans of D, from different scanners or times, may together cover all locations. Each location needs at least one qualifying scan of D. A component with no known location needs a complete `whole_artifact` scan of D that covers its ecosystem. A complete scan that covers another directory or another ecosystem leaves the fix at `verification_pending`.

Path boundary: `/app` covers `/app/node_modules/x` but not `/application/x`.

### Digest verification rule

A finding can be verified against digest D (release R, R at or after the fix release) only when qualifying absence evidence on D exists for every known location and no scan of D shows presence at any known location. When scans of D conflict, presence wins and the conflict is reported on the finding (`evidence_conflicts`). Evidence from any other digest never counts toward D, whether that release is earlier or later.

Example: B clean under `/app` and C clean under `/worker` verifies neither B nor C.

### Reopen rule

A `complete`, in-scope scan showing presence at any known location, or at a new location, in a release at or after the fix release reopens the finding and records the location. In-scope means its ecosystems include the finding's ecosystem. The reopen is written as the finding is finalized: after the scan is applied, or earlier under the ADR-007 visibility rule. `partial` and `failed` scans add observations but never verify and never reopen.

### Evidence high-water mark

Each finding has an `evidence_marks` row: the highest release sequence with applied qualifying evidence and the scan that set it. It is updated on every applied qualifying scan, whether or not the lifecycle state changes. The per-location presence and absence for that scan are in `location_presence`. A scan of a release below the mark is stored as presence evidence only and never changes state. The ADR-003 decision-time recheck reads the mark and presence rows under the finding lock, so evidence that confirmed the current state is never invisible to a verifier.

### Presence record

`location_presence` holds one row per (location, scan) with release, digest and `present` true or false. False rows are written only for locations a qualifying scan covered (absence by omission, ADR-007). The vulnerable release stays identifiable from these rows after the finding is fixed.

## Alternatives rejected

- Release identity by tag: tags move, and a moved tag would inherit verification from a different image.
- Treat `whole_artifact` as covering every ecosystem: OS-only scanners commonly report whole-image scope and skip language packages, so an npm fix would be verified by a scan that never looked.
- Combine evidence across digests: lets two half-scans of two images add up to a full verification of neither.
- Latest scan wins on conflict: a later clean scan from a weaker scanner would hide a confirmed presence.
- Release order by semver: tags are not always semver (hotfix branches, date tags). An explicit sequence is simple and stable.

## Ambiguities resolved

- Release ordering. Explicit per-asset sequence, assigned at registration. Rejected: semver parsing and registration timestamp (backfilled releases would sort wrong with no way to fix them).
- What "in-scope" means for reopen. Ecosystem coverage only, not location coverage: a scan that finds the package at a new path is evidence even if the path was outside its declared prefixes. Rejected: requiring location coverage, which would ignore real presence.
- Path prefix matching is on path boundaries. Rejected: plain string prefix, where `/app` would cover `/application`.

## Evidence

- `tests/ingest/test_scan_identity.py` (identical bytes for B and C, replay)
- `tests/ingest/test_concurrent_upload.py` (postgres_only, one scan record)
- `tests/ingest/test_digest_mismatch.py` (409 and audit)
- `tests/lifecycle/test_absence_rules.py` (directory, ecosystem, unknown coverage, split digests, two-scan coverage, conflict)
- `tests/lifecycle/test_reopen_rules.py` (later release, partial and failed scans, delayed clean scan)
