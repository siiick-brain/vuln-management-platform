# ADR-002: Risk scoring

Status: accepted (adr-v1)

## Context

Analysts need a ranked queue and a reason for each rank. A score that moves without a recorded cause is useless in a review, and a history that records every recompute buries the real changes. The formula will change, and inputs (EPSS, KEV, asset context) change on their own schedule. Those two kinds of change must be told apart.

## Decision

### Formula (score_version `2026.1`)

Each input is normalized to `v` in [0, 1]:

| Component | Source | Normalization |
|---|---|---|
| severity | CVSS base score (v4.0 preferred, then v3.1, then v3.0) | `base / 10`. No CVSS: scanner severity mapped critical 0.95, high 0.8, medium 0.55, low 0.25, unknown 0.5 |
| epss | EPSS percentile for the newest alias that has one | percentile as given. Missing: 0, flagged `missing` in the breakdown |
| kev | CISA KEV listing for any alias | 1 if listed, else 0 |
| asset_criticality | asset field | low 0.25, medium 0.5, high 0.75, critical 1.0 |
| exposure | asset field (ADR-004) | public 1.0, public_authenticated 0.7, internal 0.4 |
| data_sensitivity | asset field (ADR-004) | public 0.0, internal 0.4, confidential 0.7, restricted 1.0 |

The package context from the SBOM (ADR-004) is a multiplier `m`: runtime or unknown 1.0, dev_only 0.6, declared_not_installed 0.5. Unknown counts as runtime, so missing inventory never lowers a score.

```
contribution_i = round_half_even(100 * w_i * v_i * m, 2)
score          = sum(contribution_i)
```

Default weights: severity 0.35, epss 0.20, kev 0.15, asset_criticality 0.15, exposure 0.10, data_sensitivity 0.05. Weights live in config and must sum to 1.0 within 1e-9, checked at startup. Contributions are rounded first and the score is their sum, so the breakdown always adds up to the score exactly (Decimal arithmetic, no float drift).

EPSS percentile rather than raw probability: most CVEs sit below 0.1 probability, so the raw value would compress almost everything near zero and the component would barely rank. The percentile spreads them. The cost is that a percentile is relative to the day's population, so the EPSS date is stored with every snapshot.

Ordering is score descending, then finding id ascending. The id tiebreak makes the order total, which keyset pagination needs (ADR-005).

### Formula version and inputs are separate

- `score_version` names the formula and its weights. A `score_versions` table stores each version with its weights and created time. Startup refuses to run if the configured weights differ from the stored weights for the configured version. Changing a weight therefore requires a new version, which triggers a recorded bulk recompute. No silent drift.
- `inputs_hash` is SHA-256 over the canonical JSON (sorted keys, no whitespace) of the input snapshot.

### Score history

A chronological log of real changes. Each `score_history` row stores `effective_at`, the input snapshot (CVSS vector and version, EPSS value, percentile and date, KEV flag and date added, asset criticality, exposure, data sensitivity, package context), `inputs_hash`, per-component contributions, the final score, `score_version` and a reason: `initial`, `formula_change`, `input_change` (with the list of changed fields) or `merge`.

A row is written only when `(score_version, inputs_hash)` differs from the latest row for that finding. Consequences:

- exposure internal, then public, then internal: three rows.
- replaying identical inputs: no row.
- merging findings with identical scoring inputs: no row. A merge never writes a score row by itself (ADR-001 rule 6). It writes one with reason `merge` only when the union changes the inputs, for example a runtime copy joining a dev-only finding.

### Retry detection is separate from history

A recompute job has a `job_id`. As it completes each finding it inserts `(job_id, finding_id)` into `recompute_job_progress` in the same transaction as any history row. A retried job skips findings already recorded. Even without that table, a retry cannot duplicate history because the `(score_version, inputs_hash)` check would find an equal latest row. The progress table exists so a retry does not redo work and so progress can be reported.

### Bulk recompute

A formula or weight change creates a `recompute_jobs` row and splits the findings into batches of 5000 by id range (`recompute_batches`). Workers claim batches with `SELECT ... FOR UPDATE SKIP LOCKED` and a claim expiry (ADR-007), lock findings in ascending id order inside the batch, write history and progress, and commit per batch. No table-wide lock is taken. Progress (`batches_done / batches_total`, `findings_done`) is exposed on `GET /score-jobs/{id}`. A failed or crashed worker leaves its batch claim to expire and the batch is picked up again.

### API

`GET /findings/{id}/score` returns the current breakdown: score, score_version, each component with its raw input, normalized value, weight and contribution, and the dated inputs (EPSS date, KEV date added). `?history=true` adds the full history, oldest first.

## Alternatives rejected

- Store a row per recompute: buries real changes and grows without bound during bulk jobs.
- Hash the score instead of the inputs: two different input sets can produce the same score, so an input change would go unrecorded.
- Multiplicative formula (severity times exploitability times context): explains poorly, because one zero input hides the rest. The additive form shows each component's share.
- Use one dedup key for history and retries: a retry and a real flip back to old inputs look the same to a hash check against an older row. Comparing with the latest row handles flips, and the progress table handles retries.

## Ambiguities resolved

- The brief lists five components but puts data sensitivity in the snapshot. Data sensitivity is a sixth weighted component (weight 0.05). Rejected: recording it without weight, which would write history rows whose score never moves.
- How dev-only package evidence affects the score. It is a multiplier, since it changes how likely the code runs at all rather than adding risk. Rejected: a weighted additive term, which would let a dev-only critical outrank a runtime high only by a few points.
- Missing EPSS counts as zero, shown as missing. Rejected: imputing a median, which invents data that a reviewer cannot trace.

## Evidence

- `tests/triage/test_scoring.py` (breakdown sums to score, normalization, tie order)
- `tests/triage/test_score_history.py` (replay no row, input change one row, internal to public to internal three rows, merge rows)
- `tests/triage/test_recompute_job.py` (retry no fourth row, resume after failure)
- `tests/triage/test_recompute_claims.py` (postgres_only, two workers never share a batch)
