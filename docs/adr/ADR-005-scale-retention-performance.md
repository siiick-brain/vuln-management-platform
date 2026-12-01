# ADR-005: Scale, retention and performance

Status: accepted (adr-v1)

## Context

The platform must hold a year or two of release history for hundreds of assets, and a verification decision must stay explainable long after the raw scanner output is gone. Page loads for the finding queue must stay fast at that size.

## Decision

### Scale targets

500 assets, 50k findings per scan with bulk upsert at ingestion, 1M finding rows.

### Retention

| Data | Default | Config key |
|---|---|---|
| findings, normalized evidence, score history, lifecycle history, verification records | 24 months | `RETENTION_EVIDENCE_DAYS=730` |
| raw scan report blobs | 90 days | `RETENTION_RAW_DAYS=90` |

Normalized evidence is the scan summary (scan id, release, artifact digest, scanner and version, scope, completion status, content hash and counts), the observations and the per-location presence records. After a raw report expires, a reviewer can still answer, for any verification inside its 24 months: which digest, which scanner and version, which scope, which locations were covered, which scan ids and what decision. If storage later forces a rollup of old observations, the rollup must keep those fields. Retention workers claim batches with `SKIP LOCKED` (ADR-007) and audit each run.

A verification record keeps the evidence it cites alive: scans referenced by a valid verification record inside 24 months are not purged with their findings' observations, only their raw blob.

### Queries that define the target

Q1: `GET /findings?limit=50`, default sort (score descending, id ascending), first page, no filters.

Q2: `GET /findings?status=open&asset_id=<one asset>&min_score=70&sort=-score&limit=50`, second page by cursor, open meaning `OPEN_STATES`.

Both use keyset pagination on `(score, id)`. OFFSET is never used. The cursor is an opaque, HMAC-signed encoding of the last row's score and id plus the filter set, so a client cannot splice a cursor from one query into another.

Load: 10 concurrent clients, 1000 requests per query after a warmup, over a seeded dataset of 1M findings across 500 assets with matching observations. Target: p95 under 300 ms for both. The benchmark records PostgreSQL version, CPU model, core count, RAM and storage type, and `docs/performance.md` publishes p50, p95, p99 and the `EXPLAIN (ANALYZE, BUFFERS)` output for both queries.

### Indexes

Indexes are chosen from measured Q1, Q2 and retention-job workloads and justified in `docs/performance.md`. The contract migration ships only:

- unique constraints the data model needs (scan identity, finalize event key, alias uniqueness);
- `ix_findings_score_id` on `(score DESC, id)` for Q1;
- `ix_findings_open_asset_score` on `(asset_id, score DESC, id) WHERE status IN (OPEN_STATES)` for Q2.

The Q2 index is partial because the status filter is a set: an index led by status cannot return rows from four statuses in score order without a Sort. If `OPEN_STATES` ever changes, the migration that changes it must rebuild this index; a test compares the index predicate with the constant. BRIN is considered only if measurements show the indexed values correlate with physical row order.

### Plan evidence

1. The 1M-row benchmark runs in a scheduled or manually triggered workflow, commits its saved plans and is the only place the planner's real choices are judged.
2. The pull request check runs on a small fixture with `enable_seqscan = off` and asserts only that the intended index can serve each query with keyset ordering and no Sort node. It never asserts "no sequential scan", because on a small table the planner rightly prefers one. This tests the index design, not the planner.

## Alternatives rejected

- OFFSET pagination: cost grows with page depth and results shift under concurrent inserts.
- Speculative indexes on every foreign key: slows the 50k-row bulk upsert for queries nobody has measured.
- Keeping raw reports for the full 24 months: they are the largest data by far, and the normalized evidence already answers the audit questions.
- Asserting "no seq scan" in PR CI: flaky on small data and tests the planner rather than the schema.

## Ambiguities resolved

- Whether retention may purge scans a valid verification cites. It may not purge their normalized evidence inside 24 months. Rejected: purging by scan age alone, which would orphan live verification records.
- Cursor integrity: signed. Rejected: plain base64, which lets a client craft a cursor that skips filters.

## Evidence

- `tests/reports/test_retention_explains_verification.py` (evidence explains a verification after raw expiry)
- `tests/perf/test_index_usability.py` (PR check, enable_seqscan off, no Sort node)
- `tests/test_open_states_index.py` (partial index predicate matches OPEN_STATES)
- `scripts/benchmark.py`, `.github/workflows/benchmark.yml`, `docs/performance.md`
