# Vulnerability Management Platform

Tracks what CI security scanners found across releases of an artifact, who fixed it, who
checked the fix and against which exact image digest.

## The demo

One command runs the whole reviewer story against a real API, a real PostgreSQL and
real Trivy, OSV-Scanner and CycloneDX output of two public `alpine` images:

```
make demo
```

It needs Docker with Compose v2, GNU make and any Python 3.10 or later on the host (the
driver script uses the standard library only). It builds the image, starts PostgreSQL
and the API on `127.0.0.1` as a separate Compose project called `vmp-demo`, starts from
an empty database, seeds three users with one API key each and then drives the API over
HTTP. `make demo-down` removes the stack and its data.

What it proves, one step each:

1. Trivy and OSV-Scanner describe the same openssl problem with different advisory ids
   and binary package names. They become one finding, and the four original
   observations stay visible as each scanner reported them.
2. The score is a sum of named contributions with the raw input behind each one and
   the date of the EPSS snapshot it used.
3. The owner of a finding cannot verify their own fix. A second analyst verifies it
   against release B's digest, and the record names the scans that proved absence.
4. Uploading the same report again is a no-op. A different scanner version scanning the
   old release adds evidence and changes nothing else.
5. A late advisory reveals that a second copy of openssl in B (a chroot) is the same
   vulnerability. The copies merge, the old id redirects to the survivor and the demo
   reports what happened to B's sign-off, read from the verification records and
   lifecycle events.
6. A worker applying release C's scan is killed on purpose right after it commits a
   reopen. Readers see the reopen with its scan id, the asset's report rows marked
   provisional and verifications on that asset refused with `scan_in_progress`, while a
   verification on another asset goes through. `python -m app.ingest.worker resume`
   finishes the scan with exactly one reopen event.

The script checks every claim it prints and stops with the reason when the API answers
differently. Output observed on 2026-12-03 (Compose build lines left out):

```
Seeded users demo-admin-a376d0, demo-owner-a376d0, demo-reviewer-a376d0 with one API key each.

== Step 1: two scanners, one finding
Release 3.19.0 (sha256:51b67269f354...): Trivy, OSV-Scanner and a CycloneDX SBOM uploaded.
Finding 3f0929d4-3971-4e02-a15c-6a9d5ebb0eca (pkg:apk/openssl), aliases ALPINE-CVE-2024-0727, CVE-2024-0727.
Original scanner observations, kept as reported:
  osv-scanner  ALPINE-CVE-2024-0727  libcrypto3 3.1.4-r2  at path=/lib/apk/db/installed
  osv-scanner  ALPINE-CVE-2024-0727  libssl3 3.1.4-r2  at path=/lib/apk/db/installed
  trivy        CVE-2024-0727         libcrypto3 3.1.4-r2  at path=/lib/apk/db/installed
  trivy        CVE-2024-0727         libssl3 3.1.4-r2  at path=/lib/apk/db/installed

== Step 2: the score explains itself
Score 60.18 (formula 2026.1), the sum of:
  severity           raw=CVSS 5.5     weight 0.35  -> 19.25 points
  epss               raw=0.884200000  weight 0.2   -> 17.68 points
  kev                raw=false        weight 0.15  -> 0.00 points
  asset_criticality  raw=high         weight 0.15  -> 11.25 points
  exposure           raw=public       weight 0.1   -> 10.00 points
  data_sensitivity   raw=internal     weight 0.05  -> 2.00 points
Dated inputs: EPSS score 0.0319, percentile 0.8842, from the 2026-12-01 snapshot; CISA KEV not listed; CVSS 3.1 CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H.

== Step 3: fix in B, verified by someone else against B's digest
demo-owner-a376d0 owns the finding and linked the fix to 3.19.1.
Self-verification by the assignee: 409 verifier_is_assignee.
Verified by demo-reviewer-a376d0: type independent, artifact sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b
  evidence scans: trivy 0.77.0 (5fcd3f34-ec3b-4677-b9f6-02436d45a45d)
  location /lib/apk/db/installed: absent in 3.19.1, present in 3.19.0

== Step 4: replays are no-ops, new scans add evidence only
Same Trivy report again: replay=true, same scan id d0d3d771-cf5c-4058-a8b7-15faabf7b0f9.
Trivy 0.70.0 scan of 3.19.0: new scan, 21 findings before and after, finding still verified.
Report row 3.19.1: verified_independent=1, provisional=false.

== Step 5: late evidence: an alias arrives that links a second copy
Trivy scan of /srv/chroot in 3.19.1 reports SYNTH-OPENSSL-0001: separate finding e3a7d298-b4e2-42b8-8ff8-b7232ed2000f because nothing links it to CVE-2024-0727 yet.
OSV advisory says SYNTH-OPENSSL-0001 is CVE-2024-0727. The chroot finding now answers 308 finding_merged, Location /findings/3f0929d4-3971-4e02-a15c-6a9d5ebb0eca.
Survivor 3f0929d4-3971-4e02-a15c-6a9d5ebb0eca now has 2 locations: /lib/apk/db/installed, /srv/chroot/lib/apk/db/installed.
State after merge: reopened, verification_pending=false, fix link dropped.
Merge rule 2_partial_fix_link: a merged finding had no fix link, so the survivor lost its fix link.
B's sign-off by demo-reviewer-a376d0: record validity valid.
Outcome: the sign-off no longer holds; the finding is reopened and needs a fix link before anyone can verify it again. The record stays in history.

== Step 6: a crash in the middle of applying a scan
Second asset alpine-worker seeded with a fixed CVE-2024-0727 finding waiting for review.
On alpine the owner relinks the fix to 3.19.1: fixed, verification_pending=true.
Release 3.19.2 ships openssl 3.1.4-r2 again. Uploading its Trivy report in a one-off worker with INGEST_BATCH_SIZE=1 and FAULT_CRASH_AFTER_REOPEN_BATCH=1 ...
Worker exited with status 70 during scan 9f38585c-5680-4ebb-8954-89acabbe00cc.
What a reviewer sees while the scan is stranded:
  scan ingest_status: applying
  finding 3f0929d4-3971-4e02-a15c-6a9d5ebb0eca: reopened, reopen event tagged with scan 9f38585c-5680-4ebb-8954-89acabbe00cc
  finding applying_scans: ['9f38585c-5680-4ebb-8954-89acabbe00cc']
  report row 3.19.2: provisional=true, open=21, applying_scans=['9f38585c-5680-4ebb-8954-89acabbe00cc']
  verify on alpine: 409 scan_in_progress (retryable=true)
  verify on alpine-worker: 201, independent against sha256:c5b1261d6d3e...; its report rows stay provisional=false
Resuming: python -m app.ingest.worker resume 9f38585c-5680-4ebb-8954-89acabbe00cc
  worker: 9f38585c-5680-4ebb-8954-89acabbe00cc applied
  scan ingest_status: applied
  report row 3.19.2: provisional=false, open=21, new=0
  finding 3f0929d4-3971-4e02-a15c-6a9d5ebb0eca: reopened, reopen events for this scan: 1, applying_scans: []

Demo complete: all six steps matched the expected story.
```

Reading step 5: the chroot finding never had a fix link, so the merged finding cannot
keep one (ADR-001 rule 2) and returns to `reopened`. The reviewer's record keeps
`validity: valid` because it was true for what it covered; the lifecycle event says
why the finding is open again. In step 6 the owner links the fix to B once more, and
`verification_pending` stays true because B still carries the chroot copy.

Inputs: the alpine reports in `tests/fixtures/alpine` are real scanner output (see
`tests/fixtures/README.md`). The chroot pair in `tests/fixtures/merge` and the release C
report in `demo/trivy-release-c.json` are hand-written; release C copies four entries of
the 3.19.0 Trivy report and uses a made-up digest.

## What it is and is not

The platform records what CI security checks found. Pipelines run Trivy, OSV-Scanner or
an SBOM generator and upload the JSON report for an asset, a release and the artifact
digest that was scanned. The platform turns those reports into findings with a stable
identity, a ranked score, a lifecycle and verification records tied to a digest.

It does not run scanners, build images, gate pipelines or fetch anything from the
network at request time. EPSS and CISA KEV come from dated snapshot files loaded with a
refresh command. Whether a vulnerable function is actually called is out of scope
(ADR-004).

## Quick start

```
make up                                              # PostgreSQL and the API on 127.0.0.1
docker compose exec api python /srv/demo/seed.py     # prints three users and their API keys
curl -s -H "X-API-Key: <admin key>" http://127.0.0.1:8000/findings
```

The API listens on `http://127.0.0.1:8000`, with the OpenAPI document at `/openapi.json`
and a snapshot in `docs/openapi.json`. `make down` stops the stack.

Create an asset as an admin, then upload a report as the raw request body with an
analyst key:

```
curl -s -X POST -H "X-API-Key: <admin key>" -H "Content-Type: application/json" \
  -d '{"name": "alpine", "criticality": "high", "exposure": "public", "data_sensitivity": "internal"}' \
  http://127.0.0.1:8000/assets

curl -s -X POST -H "X-API-Key: <analyst key>" -H "Content-Type: application/json" \
  --data-binary @tests/fixtures/alpine/trivy-0.77.0-alpine-3.19.0.json \
  "http://127.0.0.1:8000/scans?asset_id=<asset id>&release=3.19.0&format=trivy&artifact_digest=sha256:51b67269f354137895d43f3b3d810bfacd3945438e94dc5ac55fdac340352f48"
```

For local development without Docker, copy `.env.example` to `.env`, install with
`pip install -e ".[dev]"` on Python 3.12 and run `alembic upgrade head` and
`uvicorn app.main:app`.

## API overview

Every request carries `X-API-Key`. Roles are `viewer`, `analyst` and `admin`; the
route matrix is in `docs/rbac.md`. Errors share one body:
`{"error": "<code>", "message": "...", "retryable": false}`.

| Area | Routes |
|---|---|
| Assets and releases | `POST /assets`, `GET /assets`, `GET /assets/{id}/releases`, `POST /assets/{id}/releases`, `GET /assets/{id}/components` |
| Scans | `POST /scans` (Trivy, OSV-Scanner or CycloneDX JSON), `GET /scans/{id}`, `POST /scans/{id}/abandon` |
| Findings | `GET /findings` (keyset pages, `status=open`, `asset_id`, `min_score`), `GET /findings/{id}` and its `/observations`, `/locations`, `/score`, `/events` |
| Triage | `/assign`, `/fix`, `/dismiss`, `/accept-risk`, `/revoke`, `/impact`, `/notes` under `/findings/{id}` |
| Verification | `POST /findings/{id}/verifications`, `GET /findings/{id}/verifications` |
| Scoring | `POST /score-jobs`, `GET /score-jobs/{id}` |
| Reports | `GET /reports/releases` |
| Keys | `POST /api-keys`, `GET /api-keys`, `POST /api-keys/{id}/rotate`, `DELETE /api-keys/{id}` |

Responses that matter for review:

- A merged finding id answers reads with `308` and the survivor in `Location`, and
  writes with `409 finding_merged`.
- A verification is refused with `409` and one code: `scan_in_progress`,
  `presence_on_digest`, `presence_in_later_release`, `coverage_incomplete`,
  `release_not_eligible` or `verifier_is_assignee`.
- While a scan applies, findings of that asset carry `applying_scans` and its report
  rows carry `provisional: true`.
- A lock timeout returns `503 lock_timeout` with `retryable: true`.

## Documents

- `ARCHITECTURE.md`: components, data flows, the decision index and the threat model
- `SECURITY.md`: reporting, defaults, deployment notes and known limitations
- `docs/adr/`: the seven decisions the code implements
- `docs/rbac.md` and `docs/performance.md`: role matrix and benchmark results

## Testing

Tests carry one marker each: `portable` runs on SQLite and PostgreSQL, `postgres_only`
needs PostgreSQL row locks, `SKIP LOCKED` or real concurrency.

```
make lint       # ruff check and ruff format --check
make type       # mypy app, strict
make test       # portable tests on DATABASE_URL (SQLite by default)
make test-pg    # every test; point DATABASE_URL at PostgreSQL
```

Tests reset the database they point at. `tests/e2e/test_demo_flow.py` is the first four
demo steps as a test. CI runs lint and types, the portable set on SQLite and PostgreSQL
and the PostgreSQL-only set.
