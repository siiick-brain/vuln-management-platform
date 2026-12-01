# ADR-007: Concurrency, ingestion safety and visibility

Status: accepted (adr-v1)

## Context

Scans arrive concurrently from CI, analysts verify while scans apply, merges touch several findings at once and background jobs recompute scores. A 50k-finding scan cannot sensibly run in one transaction. Without a single lock order and a single visibility rule, a verifier could sign off on evidence that a half-applied scan is about to contradict.

## Decision

### Lock protocol

- Any transaction that changes a finding's locations, presence, evidence mark, lifecycle state or verification takes that finding's row lock first: `SELECT ... FROM findings WHERE id = :id FOR UPDATE`.
- Scan finalize, verification, reopen, risk_accepted expiry, merge and score recompute all follow it.
- Multi-finding operations lock in ascending finding id order. A merge locks every involved finding in that order and re-reads their state after it holds the locks.
- No transaction holds a finding lock while waiting on anything outside the database (HTTP, file I/O, feed loads).
- `lock_timeout` is set per transaction (default 5000 ms). A timeout rolls back and returns 503 `lock_timeout` with `retryable: true` and no partial state.

### Apply protocol for scans

1. The upload is streamed to a bounded spool and fully validated (format, limits, parse) before anything is written. A rejected upload writes only an audit entry.
2. The scan record is created with `ingest_status = pending`, then set to `applying`.
3. Matching (ADR-001) resolves each record to a finding id. Observations and presence are written in batches of `INGEST_BATCH_SIZE` findings (default 1000, the demo uses 1) sorted by finding id, each batch in its own transaction.
4. After each batch, ingestion calls `lifecycle.finalize_findings(scan_id, finding_ids)` with that batch's ids in ascending order. Finalize locks each finding, evaluates presence and absence by omission for in-scope locations and writes transitions.
5. The scan becomes `applied` only after the last batch is finalized. `scans.apply_cursor` holds the last finalized finding id, so a failed apply resumes after it.

Tradeoff: a crash leaves a partially applied scan that must be resumed or abandoned, and readers need a visibility rule (below). In exchange no transaction holds thousands of row locks for minutes, and verifications on other findings keep working during a large ingest.

Rejected: one transaction per scan. It holds every touched finding's lock for the whole ingest, blocks verifications and merges on those findings, bloats WAL and makes a late failure throw away all work.

### Visibility during apply

One rule decides what readers see while a scan is applying. Everything below is scoped to the asset of the applying scan and never affects other assets.

1. Only conservative transitions are written before the scan is applied: a reopen caused by presence. Each is tagged with the scan id and is visible to every reader as soon as its batch commits.
2. Everything that depends on absence or completeness (coverage, verification eligibility, `verification_pending`, the evidence high-water mark) is computed from applied scans only and appears when the scan becomes applied. Absence rows written by earlier batches are ignored by those computations until then, because they filter on `scans.ingest_status = 'applied'`.
3. While a scan is applying, finding responses for that asset carry `applying_scans` (list of scan ids), report rows for that asset carry `provisional: true` with the scan ids, and a verification on that asset returns 409 `scan_in_progress` when the scan is relevant under ADR-003. A scan applying on one asset never blocks a verification on another asset and never marks another asset's findings or rows provisional.
4. Finalize events are idempotent through a unique key `(scan_id, finding_id, kind)` on `lifecycle_events`. A resumed apply skips what is already written, so each transition appears once and the final state equals an uninterrupted run.
5. An admin may abandon an apply. The scan becomes `ingest_status = failed`, reopens already committed stay with their events and an audit entry records who abandoned it and why.

Tradeoff: readers can briefly see a reopen whose sibling transitions are not yet written. That error is always toward caution: something looks open that might be open, never something looks fixed that might not be.

Rejected: staging every transition and publishing atomically at the end. It needs either one long transaction (the problem above) or a staging table and swap, which doubles writes and still needs a lock across the swap.

### Worker claims

Recompute and retention workers claim batches with `SELECT ... FOR UPDATE SKIP LOCKED` on their batch tables, setting `claimed_by` and `claim_expires_at`. Skipped items stay pending for a later claim. A claim whose expiry has passed is claimable again, so a crashed worker strands nothing. Finishing a batch is idempotent.

### Fault injection

`FAULT_CRASH_AFTER_REOPEN_BATCH=1` makes the apply worker exit immediately after the first batch that commits a reopen. The application refuses to start when any `FAULT_*` variable is set and `APP_ENV` is not `demo` or `test`. The hook exists only for the demo and tests and is listed in `SECURITY.md`.

### Upload limits

- Size cap enforced on bytes actually received while streaming: a counter aborts the request with 413 at the cap. This holds for requests with no Content-Length and for chunked requests. A declared Content-Length above the cap is rejected before reading.
- The reverse proxy limit is documented in `SECURITY.md` as defense in depth.
- v1 accepts uncompressed JSON only: Trivy JSON, OSV-Scanner JSON and CycloneDX JSON. Compressed bodies (`Content-Encoding` set, or gzip/zip magic bytes) are rejected with 415.
- Parsers read a bounded stream and iterate records without loading the whole report into memory, with caps on record count and nesting depth.
- The content hash is computed while streaming.
- A rejected or failed upload writes nothing except an audit entry.

## Ambiguities resolved

- "Batches of 1000 findings sorted by id" when new findings have no id yet. Matching runs first and creates finding rows (with their own short transactions and the ADR-001 lock order), then batching sorts by the resolved ids. Rejected: batching by report order, which breaks the ascending lock order and makes resume positions unstable.
- Lock timeout response code. 503 with `retryable: true`. Rejected: 409, which clients treat as a business conflict and do not retry.

## Evidence

- `tests/e2e/test_partial_finalize.py` (about 3500 findings, crash after first reopen batch, resume)
- `tests/lifecycle/test_visibility_during_apply.py` (postgres_only, crash and abandon)
- `tests/lifecycle/test_concurrency.py` (postgres_only, verification against apply, merge and finalize races)
- `tests/ingest/test_fault_injection_gate.py` (refuses to start outside demo and test)
- `tests/api/test_upload_limits.py` (Content-Length, none, chunked, compressed)
