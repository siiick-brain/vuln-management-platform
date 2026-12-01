# ADR-001: Finding identity, aliases, locations and merge

Status: accepted (adr-v1)

## Context

Trivy, OSV-Scanner and CycloneDX SBOMs describe the same vulnerable component in different ways. Trivy names a Debian binary package and its full distro version. OSV may name the source package and an upstream version. Advisory ids differ too: one scanner reports a GHSA id, another the CVE it aliases, and alias data keeps changing after first ingest. If identity were derived from any of these strings, one real problem would show up as several findings, or a finding id would change under the people triaging it.

## Decision

### Identity

1. Every finding has an immutable UUID created when it is first seen. It is never recomputed and never derived from aliases, package names or versions.
2. Advisory aliases (CVE, GHSA, OSV and scanner-native ids) live in `finding_aliases` with the alias, its source and its first-seen time. Known equivalences between advisory ids (for example a GHSA record that lists a CVE) live in `alias_links` with the source that asserted them.
3. Every scanner entry is stored as an `observations` row: scan id, scanner name and version, the original package name and version strings exactly as reported, the component location and a reference to the raw evidence (raw report blob id plus a JSON pointer). The original evidence from each scanner stays visible through the API.
4. A finding covers every vulnerable copy of the same component on the same asset. Each distinct location (file path or image layer) is a `finding_locations` row with first-seen release, last-seen release and a per-release presence record (ADR-006).

### Matching at ingest

For each normalized record:

1. Normalize the purl to its identity (policy table below).
2. Expand the record's aliases through `alias_links`, transitively, to a closed set.
3. Find findings on the same asset with the same purl identity whose alias set intersects that closed set. Findings in state `duplicate` are skipped; their aliases were moved to the survivor.
4. Zero matches: create a finding. One match: attach the observation, any new aliases and any new location. Two or more matches: merge them (below), then attach.

Version is an attribute and never part of identity. openssl 3.0.2 at `/usr/lib` and openssl 3.0.7 vendored under `/opt/app` on the same asset, both vulnerable to the same CVE, are one finding with two locations. Remediation is tracked per asset and advisory, and each copy still has its own presence record.

### PURL qualifier policy

| Field | Role | Notes |
|---|---|---|
| type | identity | lowercased |
| namespace | identity, except deb, rpm and apk (see below) | |
| name | identity | ecosystem normalization below |
| version | attribute | normalized per ecosystem for ordering and display |
| qualifiers: arch, distro, repository_url, epoch | attribute | `epoch` folds into the normalized version |
| subpath | attribute | becomes part of the location when no path is reported |

Per ecosystem adjustments:

| Ecosystem | Identity | Name normalization | Version normalization |
|---|---|---|---|
| deb | type + name | lowercase; source package name when the scanner reports it | `epoch:upstream-revision`, missing epoch becomes `0` |
| rpm | type + name | case kept (RPM names are case sensitive); source RPM name when reported | `epoch:version-release`, missing epoch becomes `0` |
| pypi | type + name | PEP 503: lowercase, runs of `-`, `_` and `.` become `-` | PEP 440 normal form |
| npm | type + namespace + name | lowercase; scope kept as namespace with the `@` | semver, leading `v` and `=` stripped |
| golang | type + namespace + name | case kept (module paths are case sensitive) | leading `v` added when missing; `+incompatible` kept |
| maven | type + namespace + name | case kept (groupId and artifactId are case sensitive) | string kept; classifier and type qualifiers are attributes |

Why deb, rpm and apk drop the namespace from identity: within one artifact there is one OS vendor, so the namespace adds no distinguishing power, and tools disagree on emitting it. Trivy writes `pkg:deb/ubuntu/...`, several SBOM generators write `pkg:deb/...` and OSV puts the vendor in its ecosystem string instead. Keeping it would split one package into two findings. The namespace is still stored on the observation. The rejected risk: a host image carrying two distro roots (a chroot) could fold two different vendors' packages into one finding. That case is rare and the locations still separate the copies.

Why deb and rpm use the source package name: advisories are filed against source packages (`openssl`), while installed binaries have other names (`libssl3`). Trivy reports both (`PkgName`, `SrcName`); the parser records both and identity uses the source name. Without a source name, identity falls back to the binary name, and that record will not match a finding keyed on the source name. Parsers must therefore emit the source name whenever the report has it.

### Worked examples

All examples assume one asset and an alias overlap.

- deb: `pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10?arch=amd64&distro=jammy` and `pkg:deb/openssl@3.0.2-0ubuntu1.10`. Identity of both is `pkg:deb/openssl`. Normalized version of both is `0:3.0.2-0ubuntu1.10`. Arch and distro are attributes. Same finding.
- rpm: `pkg:rpm/redhat/openssl-libs@1:3.0.7-24.el9?arch=x86_64` reported with source RPM `openssl`, and `pkg:rpm/openssl@3.0.7-24.el9?epoch=1`. Identity `pkg:rpm/openssl`, version `1:3.0.7-24.el9` for both. Same finding. A third record `pkg:rpm/openssl@3.0.7-24.el9` with no epoch normalizes to `0:3.0.7-24.el9`. It is still the same finding (version is an attribute), but the observation shows a different normalized version and ordering treats epoch 1 as newer.
- pypi: `pkg:pypi/Django@4.2.0` and `pkg:pypi/django@4.2`. Identity `pkg:pypi/django`, versions `4.2.0` and `4.2` are equal under PEP 440. Same finding. `pkg:pypi/zope.interface` and `pkg:pypi/zope-interface` share identity `pkg:pypi/zope-interface`.
- npm: `pkg:npm/%40babel/traverse@7.22.0` and `pkg:npm/@babel/traverse@v7.22.0`. Identity `pkg:npm/@babel/traverse` after percent-decoding, version `7.22.0`. Same finding. `pkg:npm/traverse` is a different package.
- golang: `pkg:golang/golang.org/x/net@v0.17.0` and `pkg:golang/golang.org/x/net@0.17.0`. Identity `pkg:golang/golang.org/x/net`, version `v0.17.0`. Same finding. `pkg:golang/github.com/Sirupsen/logrus` and `github.com/sirupsen/logrus` are different identities because Go module paths are case sensitive.
- maven: `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1` and the same with `?type=jar&classifier=sources`. Identity `pkg:maven/org.apache.logging.log4j/log4j-core`. Same finding, the classifier is recorded on the observation.

Trivy and OSV disagreeing on version: Trivy reports `openssl 3.0.2-0ubuntu1.10` (source name, full distro version) and OSV reports `openssl@3.0.2` for the same image. Both normalize to identity `pkg:deb/openssl`. Versions differ (`0:3.0.2-0ubuntu1.10` against `0:3.0.2`) but version is not identity, and both cite CVE-2023-0464, so they attach to one finding as two observations. Each keeps its original string. If they cited no common advisory, they would be two findings, because a shared package alone does not prove a shared vulnerability.

The same package seen three ways:

- A Trivy image scan and a CycloneDX SBOM of the same image digest belong to one container asset. The SBOM produces inventory components, not observations, because it carries no advisory. The component links to the finding through purl identity.
- A host scan of the machine that runs the image is a different asset and produces its own finding. Merging across assets would let a fix on one asset close the other.

Alias that changes over time: GHSA-aaaa-bbbb-cccc is ingested and lists CVE-2024-1111. The finding holds both aliases. Later the GHSA record adds CVE-2024-2222 and a new `alias_links` row records it. On the next ingest, closure of the GHSA now contains both CVEs. If another finding on the same asset and purl identity already held CVE-2024-2222, the two now intersect and merge. Otherwise the new alias is simply added. The finding id never changes in either case.

### Merge

The finding with the earliest `first_seen_at` survives (ties broken by smaller UUID). The others get status `duplicate` and `merged_into` pointing at the survivor. Observations, locations, presence records, lifecycle history, score history, verification records and audit entries are kept and re-pointed at the survivor through a `merge_records` row. Nothing is deleted. Merges are audited.

Merge follows the ADR-007 lock protocol: lock every involved finding in ascending id order, re-read state, then apply.

#### Requests for a merged id

- `GET /findings/{merged_id}` (and its sub-resources) returns `308 Permanent Redirect` with `Location: /findings/{survivor_id}` and body `{"error": "finding_merged", "survivor_id": "..."}`.
- Any state-changing request on a merged id (triage, assignment, fix link, verification) returns `409 Conflict` with the same body and changes nothing.

Why: a read can safely follow the pointer, and 308 tells caches and clients that the move is permanent. A write must not be replayed against a different finding without the client reading the survivor's current state first, because the survivor may have another assignee, fix release or verification. 308 on a POST would replay it, so writes get 409.

Rejected: `200` with the survivor's body (clients keep using the dead id and never notice), `404` or `410` (they lose the pointer a reviewer needs).

#### Reconciliation after merge

After moving the records, triage calls `lifecycle.recompute_state(survivor_id, cause=merge)`. Recompute uses applied evidence only (ADR-007), even when the merge fires during a scan apply. Neither "open wins" nor "latest state wins" is used.

1. Presence records from merged findings carry over with their release and digest. Presence at any location in a release at or after the survivor's fix release reopens the survivor. Presence only in earlier releases does not.
2. The survivor's fix link is the latest fix release (by release sequence) among merged findings, and only when every merged finding had a fix linked. Otherwise the survivor has no fix link, and is recomputed as `reopened` if any merged finding was `fixed` or `verified`, else `assigned` when the survivor has an assignee, else `found`.
3. An existing verification record stays `valid` only when its release is at or after the survivor's fix release and the scans it cites covered every location the survivor now has, on its digest, under ADR-006. Otherwise it becomes `superseded_by_merge` with `superseded_reason` `fix_release` or `coverage` (fix_release is checked first). The finding returns to `fixed` with `verification_pending` when a fix link exists, and a new verification needs evidence on a digest at or after the fix release. The original sign-off stays in history either way.
4. `wont_fix`, `false_positive` and `risk_accepted` carry over only when every merged finding has the same one (for `risk_accepted`, the earliest expiry is kept). Otherwise the survivor is recomputed as open by rules 1 and 2.
5. The assignee is the survivor's.
6. The score is recomputed from current inputs. A merge always writes a lifecycle event and an audit entry. It writes a score history entry with reason `merge` only when `(score_version, inputs_hash)` changes (ADR-002). Merged findings' score histories are linked to the survivor unchanged.

Every outcome writes a lifecycle event of kind `merge` naming the merge record and the rule that decided the state.

#### Tradeoffs

- Earliest first-seen survives, so SLA clocks are never reset by a merge. The cost is that a newer finding with more triage work may become the duplicate. Its history is linked, not lost.
- Requiring every merged finding to carry a fix link before the survivor keeps one is conservative. A merge of a fixed finding and an unfixed one returns work to the queue. We accept extra triage over silently closing an unfixed copy.
- Rejected "open wins": it ignores release order, so a copy only present in an old release would reopen a fixed finding.
- Rejected "latest state wins": it depends on update timing, which is not evidence.
- Rejected recomputing identity from a canonical alias (for example "the CVE"): ids would change whenever alias data changes, which breaks links, audit trails and tickets.

## Ambiguities resolved

- The task lists deb, rpm, pypi, npm, golang and maven qualifiers as attributes and namespace as identity. Namespace is moved to an attribute for deb, rpm and apk (justified above). The rejected alternative was keeping it as identity, which splits the ubuntu-namespaced and bare deb purls in the required example.
- Version is never identity, so several versions of one package on one asset form one finding with several locations. Rejected: version in identity, which would create a new finding on every upgrade that does not fix the CVE.
- Matching skips `duplicate` findings. Rejected: matching them and redirecting, which would make merge order affect results.

## Evidence

- `tests/triage/test_identity_examples.py` (each worked example)
- `tests/triage/test_arrival_order.py` (Trivy first and OSV first give one finding)
- `tests/triage/test_late_alias_merge.py` (alias arriving last links two findings, old id resolves)
- `tests/triage/test_merge_carry_over.py` (fix link, dismissals, risk_accepted, assignee)
- `tests/lifecycle/test_merge_verification.py` (rule 3)
- `tests/api/test_merged_id_responses.py` (308 and 409)

## Amendment (contracts-v2): location of OS packages

Trivy and OSV-Scanner report no file path for OS packages, only the image layer. Layer digests change in every release, so a layer-keyed location would make the same installed package look like a new copy in each release. That would break release-over-release presence tracking and turn every rebuild into a "new location" reopen.

For deb, rpm and apk packages, the location path is the package manager database (`/var/lib/dpkg/status`, `/var/lib/rpm`, `/lib/apk/db/installed`). Both scanners agree on it, and it stays the same across releases. The layer is still kept on the location row. Language packages keep the path the scanner reports. A record with neither path nor layer gets the empty location, which only a complete `whole_artifact` scan can cover (ADR-006).

Rejected: keying OS package locations by layer, for the reason above. Rejected: one location per binary package (`libssl3` and `libcrypto3`), because both come from one source package and are fixed together.
