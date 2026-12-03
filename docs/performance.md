# Performance

How the ADR-005 targets are measured and where the evidence lives.

## Targets

| Query | Request | Target |
|---|---|---|
| Q1 | `GET /findings?limit=50`, default sort (score descending, id ascending), first page, no filters | p95 under 300 ms |
| Q2 | `GET /findings?status=open&asset_id=<one asset>&min_score=70&sort=-score&limit=50`, second page by cursor | p95 under 300 ms |

Open means `OPEN_STATES`. Both queries use keyset pagination on `(score, id)`; OFFSET is never used.

## Dataset

`scripts/seed_benchmark.py` writes 1,000,000 findings across 500 assets (2,000 per asset). Every finding gets one location, one alias and one observation from its asset's single applied scan. Scores are uniform over 0 to 100 and the status mix puts about 60% of findings in `OPEN_STATES`. The generator is seeded, so reruns produce the same data. Rows go in through multi-row INSERT batches of 5,000 findings, one transaction per batch, followed by `ANALYZE`. The script refuses to run against a database that already holds findings.

## Method

`scripts/benchmark.py`:

1. Records the PostgreSQL version, CPU model, core count, RAM and storage type of the host. In CI the client, the API and PostgreSQL share one GitHub hosted runner, which the report states.
2. Creates a viewer API key for the run, keeps it in memory and revokes it at the end.
3. Picks the Q2 asset as the one with the most open findings scoring 70 or more, fetches page one and keeps its cursor, so every timed Q2 request asks for page two.
4. Starts the API as a separate uvicorn process (4 workers) and drives it over HTTP with 10 concurrent clients: 100 warmup requests, then 1,000 timed requests per query.
5. Writes p50, p95 and p99 in milliseconds to `benchmark.json`.
6. Replays each request in process with a statement hook, takes the exact keyset SQL and parameters the route sent and saves `EXPLAIN (ANALYZE, BUFFERS)` output as `q1-plan.txt` and `q2-plan.txt`.

`.github/workflows/benchmark.yml` runs this weekly and on demand and commits the files to `docs/perf/` on the `benchmark-results` branch. That run is the only place the planner's real choices are judged.

## Indexes

| Index | Serves | Why |
|---|---|---|
| `ix_findings_score_id` on `(score_bp DESC, id)` | Q1 | Matches the default order exactly, so the first page is the first 51 index entries. |
| `ix_findings_open_asset_score` on `(asset_id, score_bp DESC, id) WHERE status IN (OPEN_STATES)` | Q2 | Equality on the asset, then index order. The status filter is a set of four values, so an index led by status could not return score order without a Sort; the partial predicate removes it from the key instead. |

`tests/perf/test_index_usability.py` checks on every pull request that each index can serve its query in keyset order with no Sort node. It uses a small fixture with sequential and bitmap scans disabled and never asserts the absence of a sequential scan, since on a small table the planner rightly prefers one. `tests/test_open_states_index.py` keeps the partial predicate equal to `OPEN_STATES`.

No index beyond these is added until a measured Q1, Q2 or retention workload asks for it.

## Results

Not yet measured. The first scheduled or manual benchmark run will publish the numbers and plans on the `benchmark-results` branch, and this section will then quote them with the hardware details from `benchmark.json`.

| Query | p50 | p95 | p99 |
|---|---|---|---|
| Q1 | not yet measured | not yet measured | not yet measured |
| Q2 | not yet measured | not yet measured | not yet measured |

## Release trend report

`GET /reports/releases` runs a fixed number of queries whatever the finding count and folds findings per asset in one streamed pass. A test pins the query count; its runtime at 1M findings is not yet measured.
