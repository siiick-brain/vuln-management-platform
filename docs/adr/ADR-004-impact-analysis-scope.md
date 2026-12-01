# ADR-004: Impact analysis scope

Status: accepted (adr-v1)

## Context

"Is this CVE a problem for us?" depends on more than CVSS. The platform has data that bears on it: exploit intelligence, how the asset is exposed, what data it holds and what the SBOM says about the package. It does not have call graphs. Claiming more than the data supports would mislead triage.

## Decision

Contextual impact analysis in v1 is made of four parts, each shown with its source and date:

1. Exploitability: EPSS score and percentile with date, CISA KEV listing with date added, and a public exploit flag when a loaded snapshot provides one. Feeds are loaded from offline snapshot files with a refresh command. Tests never touch the network.
2. Exposure, an asset field: `public` (internet-facing, no auth), `public_authenticated` (internet-facing behind authentication) or `internal`.
3. Data sensitivity, an asset field: `public`, `internal`, `confidential` or `restricted`.
4. Package evidence from the CycloneDX SBOM: dependency scope (`runtime`, `dev_only` or `unknown`) and install state (`installed` or `declared_not_installed`). Unknown never lowers priority (ADR-002).

Triage records an impact status in VEX terms: `affected`, `not_affected` (with a CycloneDX/OpenVEX justification such as `vulnerable_code_not_present` or `component_not_present`), `fixed` or `under_investigation`, plus free-text triage notes. Impact status is an analyst assertion. It does not change lifecycle state by itself; an analyst who decides a finding is not affected also marks it `false_positive` through the normal transition, so the audit trail shows both.

Out of scope for v1, listed as future work: call-graph analysis of whether vulnerable functions are invoked. The word "reachability" is not used for anything shipped, in code, API fields or docs, because it would suggest a call-graph guarantee we do not provide.

## Alternatives rejected

- Ship a heuristic "reachable" flag from import statements: it misses dynamic loading and transitive calls and would be read as a guarantee.
- Fetch EPSS and KEV live per request: makes scoring depend on third-party uptime and makes tests non-deterministic. Dated snapshots also explain why a score was what it was on a given day.
- Let `not_affected` close findings automatically: one analyst's assertion would remove a finding from open counts with no state transition to audit.

## Ambiguities resolved

- "Auth required" is folded into exposure as `public_authenticated` instead of a separate boolean, since auth only matters for internet-facing assets in this model. Rejected: a separate flag, which allows the meaningless pair internal plus auth required to carry weight.
- Public exploit flag: stored when a snapshot provides it, null otherwise, and not weighted in score_version 2026.1 because no offline feed for it is committed yet.

## Evidence

- `tests/triage/test_feeds_offline.py` (EPSS and KEV snapshot load, no network)
- `tests/triage/test_impact_status.py` (VEX statuses and justifications)
- `tests/test_no_reachability_term.py` (the word does not appear in app code or API schema)
