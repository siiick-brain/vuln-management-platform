# Architecture

One FastAPI process, one PostgreSQL database and two command line workers that run from
the same image. No queue, cache or external call at request time. The ADRs in
`docs/adr/` hold the reasoning; this file says where each decision lives in the code and
how the parts fit.

## Decision index

| Question a reviewer asks | Decision | Code | Proof |
|---|---|---|---|
| What makes two scanner entries the same finding? | Immutable UUID; match on asset + purl identity + alias closure; version is an attribute | `app/triage/matching.py`, `app/triage/purl.py` | ADR-001, `tests/triage/test_identity_examples.py` |
| What happens when an alias links two findings later? | Earliest first seen survives; others become `duplicate`; state is recomputed by five rules | `matching.merge`, `lifecycle.service.recompute_state` | ADR-001, `tests/triage/test_late_alias_merge.py` |
| What does a merged id return? | `308` with `Location` for reads, `409 finding_merged` for writes | `app/api/views.py` `get_readable`, `lifecycle.service.lock_live` | ADR-001 |
| Why does a finding have this score? | Additive weighted sum, rounded per component, inputs dated and hashed | `app/triage/scoring.py` | ADR-002, `tests/triage/test_scoring.py` |
| When is a score history row written? | Only when `(score_version, inputs_hash)` differs from the latest row | `scoring.rescore` | ADR-002, `tests/triage/test_score_history.py` |
| What counts as open? | `OPEN_STATES = {found, assigned, reopened, fixed}`, one constant for API, reports and indexes | `app/lifecycle/states.py` | ADR-003, `tests/test_open_states_index.py` |
| Who may verify, and against what? | Not the assignee unless `admin_override` with justification; one digest; rechecked under the finding lock at submit | `lifecycle.service.verify` | ADR-003, `tests/lifecycle/test_decision_recheck.py` |
| Does a clean scan prove absence? | Only if complete, applied, covering the ecosystem and the location, on the same digest | `app/lifecycle/coverage.py` | ADR-006, `tests/lifecycle/test_absence_rules.py` |
| How is a 50k-finding scan applied safely? | Validate fully, then per-batch transactions in finding id order, resumable from `apply_cursor` | `app/ingest/service.py` | ADR-007, `tests/ingest/test_apply_resume.py` |
| What do readers see mid-apply? | Reopens only, tagged with the scan; absence waits for `applied`; `applying_scans` and `provisional` flags | `lifecycle.service.finalize_findings`, `app/reports.py` | ADR-007, `tests/lifecycle/test_visibility_during_apply.py` |
| How are concurrent writers ordered? | Finding row lock first, ascending id order, `lock_timeout` returns 503 retryable | `lifecycle.service.lock_findings` | ADR-007, `tests/lifecycle/test_concurrency.py` |
| How are uploads bounded? | Byte counter while streaming, 413 at the cap, 415 for compressed bodies, record and depth caps | `app/api/routes.py` `upload_scan`, `app/ingest/jsonload.py` | ADR-007, `tests/ingest/test_upload_rejects.py` |
| How do pages stay fast at 1M findings? | Keyset pagination on `(score, id)` with signed cursors, two indexes | `app/api/views.py`, migrations | ADR-005, `docs/performance.md` |
| What does "impact" mean here? | EPSS, KEV, exposure, data sensitivity, SBOM scope; VEX status as an analyst assertion | `app/triage/impact.py`, `app/triage/feeds.py` | ADR-004, `tests/triage/test_impact_status.py` |

## Components

```mermaid
flowchart LR
    CI["CI pipeline<br/>Trivy, OSV-Scanner, SBOM"] -->|"POST /scans<br/>X-API-Key"| API
    Analyst["Analysts and reviewers"] -->|"HTTPS via reverse proxy"| API
    subgraph Image["API image (one codebase)"]
        API["app/api<br/>routes, auth, views"]
        Ingest["app/ingest<br/>parsers, streaming JSON, apply"]
        Triage["app/triage<br/>identity, merge, scoring, feeds"]
        Life["app/lifecycle<br/>states, coverage, verification"]
        Reports["app/reports.py"]
        Worker["python -m app.ingest.worker<br/>resume a stranded apply"]
        Feeds["python -m app.triage.feeds<br/>refresh EPSS and KEV snapshots"]
    end
    API --> Ingest --> Triage
    Ingest --> Life
    API --> Life
    API --> Reports
    Worker --> Ingest
    Triage -->|reads| Snap[("EPSS and KEV<br/>snapshot files")]
    Feeds -->|writes| Snap
    API --> DB[("PostgreSQL<br/>findings, evidence, audit_log")]
    Ingest --> DB
    Life --> DB
    Worker --> DB
```

Boundaries that matter:

- Parsers (`app/ingest/trivy.py`, `osv.py`, `cyclonedx.py`) only turn bytes into
  `NormalizedRecord` values. They never touch the database.
- Identity is decided in `app/triage/matching.py` and nowhere else.
- State changes go through `app/lifecycle/service.py`, which takes the finding lock and
  writes the lifecycle event and the audit row in the same transaction.
- `app/audit.py` writes `audit_log` rows; rejected uploads commit their audit row on its
  own so it survives the rollback.

## Ingestion and apply

```mermaid
sequenceDiagram
    participant CI
    participant API as POST /scans
    participant Svc as ingest.service
    participant Match as triage.matching
    participant Life as lifecycle.finalize_findings
    participant DB as PostgreSQL
    CI->>API: report bytes, asset, release, digest
    API->>API: count bytes (413 at cap), reject compressed (415), SHA-256 while streaming
    API->>Svc: spooled body
    Svc->>Svc: parse the whole report once, write nothing (422 if invalid)
    Svc->>DB: release (409 digest_mismatch if the tag moved), scan via INSERT ON CONFLICT DO NOTHING
    alt same identity already stored
        Svc-->>API: existing scan, replay=true, no observations
    else new scan
        Svc->>DB: raw report, ingest_status pending then applying
        loop each chunk of records
            Svc->>Match: identity locks in sorted order, match or create or merge
        end
        loop each batch of INGEST_BATCH_SIZE finding ids, ascending
            Svc->>DB: observations, locations, presence (commit)
            Svc->>Life: finalize batch
            Life->>DB: lock findings in id order, absence by omission, reopen if present after fix (commit)
            Svc->>DB: rescore, apply_cursor = last id (commit)
        end
        Svc->>DB: ingest_status applied, then advance evidence marks
    end
    API-->>CI: 202 with scan id, scope, ingest_status
```

A crash between batches leaves `ingest_status = applying` with `apply_cursor` set. A
session advisory lock keyed on the scan id marks who is applying; PostgreSQL drops it
with the dead connection, so `python -m app.ingest.worker resume <scan_id>` can claim the
scan at once and continue from the cursor using the stored raw report. Finalize events
have a unique key `(scan_id, finding_id, kind)`, so a resumed run writes each transition
once. An admin can abandon the apply instead (`POST /scans/{id}/abandon`); committed
reopens stay.

## Verification decision

```mermaid
flowchart TD
    Start["POST /findings/{id}/verifications<br/>release_id, artifact_digest, type"] --> Role{"admin_override?"}
    Role -->|"yes, not admin or justification under 20 chars"| E403["403 / 422"]
    Role -->|"no, or valid override"| Lock["lock finding row (503 lock_timeout on wait)"]
    Lock --> Merged{"finding merged?"}
    Merged -->|yes| M409["409 finding_merged + survivor_id"]
    Merged -->|no| Apply{"relevant scan applying?<br/>same asset and same digest or later release"}
    Apply -->|yes| S409["409 scan_in_progress, retryable"]
    Apply -->|no| Pres{"any scan of this digest<br/>shows presence?"}
    Pres -->|yes| P409["409 presence_on_digest"]
    Pres -->|no| Later{"qualifying later release<br/>shows presence?"}
    Later -->|yes| L409["409 presence_in_later_release"]
    Later -->|no| Cov{"applied complete scans of this digest<br/>cover every known location and ecosystem?"}
    Cov -->|no| C409["409 coverage_incomplete"]
    Cov -->|yes| Rel{"release at or after fix<br/>and digest belongs to release?"}
    Rel -->|no| R409["409 release_not_eligible"]
    Rel -->|yes| Self{"independent and verifier is assignee?"}
    Self -->|yes| V409["409 verifier_is_assignee"]
    Self -->|no| Rec["verification record with digest and scan ids,<br/>state verified, lifecycle event, audit row"]
```

The finding must also be `fixed`; any other state returns `409 invalid_transition`.
Every check reads the database under the finding lock at submit time, so evidence that
went stale after the reviewer opened the page does not count.

## Lifecycle

```mermaid
stateDiagram-v2
    [*] --> found
    found --> assigned: assign
    reopened --> assigned: assign
    assigned --> assigned: reassign
    found --> fixed: link fix
    assigned --> fixed: link fix
    reopened --> fixed: link fix
    fixed --> assigned: withdraw fix (has assignee)
    fixed --> found: withdraw fix (no assignee)
    fixed --> verified: verification
    fixed --> reopened: presence at or after fix (system)
    verified --> reopened: presence at or after fix (system)
    verified --> fixed: verification superseded by merge (system)
    found --> false_positive: dismiss
    assigned --> false_positive: dismiss
    reopened --> false_positive: dismiss
    found --> wont_fix: dismiss (admin)
    assigned --> wont_fix: dismiss (admin)
    reopened --> wont_fix: dismiss (admin)
    found --> risk_accepted: accept with expiry (admin)
    assigned --> risk_accepted: accept with expiry (admin)
    reopened --> risk_accepted: accept with expiry (admin)
    false_positive --> reopened: revoke
    wont_fix --> reopened: revoke
    risk_accepted --> reopened: revoke (admin) or expiry (system)
    duplicate --> [*]
```

Any non-duplicate state can become `duplicate` through a merge, and merge reconciliation
may set the survivor to any non-duplicate state; those edges are left out of the diagram
for readability. `fixed` is open until verified, and `fixed` carries the derived
`verification_pending` flag.

## Data kept per finding

- `observations`: each scanner entry as reported, with scanner version, original
  package strings and a JSON pointer into the raw report.
- `finding_locations` and `location_presence`: one presence or absence row per location
  per scan, with release and digest.
- `evidence_marks`: highest release with applied qualifying evidence.
- `lifecycle_events`, `verification_records` with `verification_scans`, `score_history`,
  `merge_records` and `audit_log`. Nothing is deleted on merge.

## Threat model (STRIDE)

Assets worth protecting: the integrity of finding state and verification records, since
a false "verified" is the core failure; API keys; the availability of ingest and
verification; raw reports, which describe internal software.

Trust boundaries: CI and users to the reverse proxy; the proxy to the API; the API and
workers to PostgreSQL; snapshot files on disk to the feed loader.

| Threat | Example | Mitigation | Residual risk |
|---|---|---|---|
| Spoofing | A stolen or guessed API key used from CI or a laptop | 256-bit random keys, peppered HMAC-SHA256 at rest, constant-time compare, prefix lookup hashes even unknown prefixes, expiry and revocation checked per request | No mTLS or IP binding; a leaked key works until revoked |
| Spoofing | A report claims a digest it was not built from | Digest pinned per release; a different digest for an existing release is `409 digest_mismatch` and audited; report digest must agree with the request | The platform trusts the uploader's word for the first digest of a release |
| Tampering | Self-sign-off on one's own fix | Verifier must differ from assignee; `admin_override` needs a justification and is labelled everywhere | An admin can still override; the label and audit row are the control |
| Tampering | A clean scan of the wrong directory or ecosystem used as proof | ADR-006 coverage: complete, applied, ecosystem and location covered, same digest | A scanner that lies about its own scope is believed |
| Tampering | Verifying against evidence a running scan is about to contradict | Decision-time recheck under the finding lock; `scan_in_progress` for relevant applying scans | None known within one database |
| Tampering | Cursor edited to skip filters | Cursors are HMAC-signed with a key derived from the pepper and bound to the filter set | Rotating the pepper invalidates open cursors and every API key |
| Repudiation | "I never verified that" | Every state change and key operation writes `audit_log` with user and key id in the same transaction; rejected uploads are audited too | Audit rows live in the same database an admin with SQL access can edit |
| Information disclosure | Raw reports reveal internal package inventory | Every route requires a key; viewers read, only analysts upload; errors use fixed codes and safe messages | No per-asset access control; any viewer reads every asset |
| Information disclosure | Keys leaking through logs or URLs | Keys travel in a header only, plaintext is returned once at creation and never logged | Reverse proxy logs must not record request headers |
| Denial of service | Huge, compressed or deeply nested uploads | Streaming byte cap with 413, 415 for compressed bodies, record and depth caps, reverse proxy body limit | No rate limiting in the application |
| Denial of service | A long ingest blocking verifications | Per-batch transactions; locks are held per batch, never across I/O; other assets are never blocked | A very large scan keeps its own asset provisional until applied |
| Elevation of privilege | An analyst setting `wont_fix` or accepting risk | Role checks per route; transition table names the role per edge; a key cannot outrank its user | Roles are global, not per asset |
| Elevation of privilege | The crash hook enabled in production | Settings refuse to load with any `FAULT_*` variable unless `APP_ENV` is `demo` or `test`; the image defaults to `prod` | Someone who controls the environment controls `APP_ENV` too |
