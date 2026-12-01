# ADR-003: Lifecycle, open definition and verification

Status: accepted (adr-v1)

## Context

A finding marked fixed by the person who fixed it, on the strength of a scan that never looked at the vulnerable path, is the failure this platform exists to prevent. Reports also drift when each one has its own idea of "open". This ADR fixes the state machine, one definition of open and the rules a verification must pass.

## Decision

### States

`found`, `assigned`, `fixed`, `verified`, `reopened`, `wont_fix`, `false_positive`, `risk_accepted` (with `risk_accepted_until`) and `duplicate`. Only `duplicate` is terminal. `verified` can still reopen on new evidence.

`fixed` carries a derived flag `verification_pending`: true while no digest at or after the fix release is fully covered by qualifying absence evidence (ADR-006).

### Transitions

Roles are viewer, analyst and admin; the full route matrix lives in `docs/rbac.md`. `system` means the platform itself, triggered by scan finalize, merge or expiry. Viewers cannot change state.

| From | To | Actor | Trigger |
|---|---|---|---|
| found, reopened | assigned | analyst, admin | assign |
| assigned | assigned | analyst, admin | reassign |
| found, assigned, reopened | fixed | analyst, admin | link fix release |
| fixed | assigned | analyst, admin | withdraw fix link (finding has assignee) |
| fixed | found | analyst, admin | withdraw fix link (no assignee) |
| fixed | verified | analyst, admin (verifier is not the assignee) | verification, independent |
| fixed | verified | admin | verification, admin_override |
| fixed, verified | reopened | system | qualifying presence scan (ADR-006) |
| verified | fixed | system | verification superseded by merge (ADR-001 rule 3) |
| found, assigned, reopened | false_positive | analyst, admin | dismiss |
| found, assigned, reopened | wont_fix | admin | dismiss |
| found, assigned, reopened | risk_accepted | admin | accept with expiry |
| wont_fix, false_positive | reopened | analyst, admin | revoke dismissal |
| risk_accepted | reopened | admin | revoke acceptance |
| risk_accepted | reopened | system | expiry passed |
| any except duplicate | duplicate | system | merge |
| any except duplicate | any non-duplicate | system | merge reconciliation (`recompute_state`) |

Everything else is forbidden and returns 409 `invalid_transition`. Dismissed and accepted findings do not reopen on new presence; that is what dismissal means. New presence is still recorded.

### Open

One constant, `OPEN_STATES = {found, assigned, reopened, fixed}`, in `app/lifecycle/states.py`. It is used by the `status=open` API filter, every report and the benchmark.

- open: found, assigned, reopened, fixed (a fixed finding is open until verified)
- resolved: verified
- dismissed: wont_fix, false_positive, duplicate
- accepted: risk_accepted, reported separately and excluded from open. When its expiry passes, an event moves it to reopened.

Test: on the same dataset the API open count equals the release report open count.

### Verification

Needs scan evidence under ADR-006 and a verifier. The verifier must be a different user than the assignee.

Every verification is a `verification_records` row: finding, release, artifact digest, the scan ids that supplied the evidence (`verification_scans`), verifier, `verification_type` (`independent` or `admin_override`), `validity` (`valid` or `superseded_by_merge`), `superseded_reason` (`fix_release`, `coverage` or null), justification (override only) and `decided_at`. The API and reports show the digest. Reports count only valid records.

### Relevant scan scope

One definition, used here and in ADR-007. A scan is relevant to a verification when all hold:

1. its `ingest_status` is `applying`;
2. it belongs to the same asset as the finding;
3. it has the same artifact digest as the verification, or a release with a higher sequence than the verification's release.

Scans applying on other assets are never relevant.

### Decision-time recheck

The request names the release and artifact digest it relies on. On submit, inside one transaction the platform takes the finding lock (ADR-007), then re-evaluates ADR-006 coverage for that digest using the locations known at that moment. It rejects with 409 and leaves the finding unchanged when:

| Condition | Error code |
|---|---|
| the finding id was merged | `finding_merged`, body names `survivor_id` |
| a relevant scan is applying | `scan_in_progress` (retryable) |
| any scan of that digest shows presence at a known location | `presence_on_digest` |
| any qualifying scan of a higher release shows presence at a known location | `presence_in_later_release` |
| qualifying scans of that digest no longer cover every known location, including locations added after the verifier opened the page | `coverage_incomplete` |
| the release is before the fix release, or the digest does not belong to the release | `release_not_eligible` |
| the verifier is the assignee and the type is independent | `verifier_is_assignee` |

Checks run in that order so the most actionable reason is returned. Evidence that was valid when the page opened does not count if it is stale at submission.

### Single-analyst case

An admin may record an `admin_override` verification with a mandatory justification (at least 20 characters). The audit event stores the verifier's and the assignee's user ids, which may be the same. The override waives the verifier rule only. Scan evidence and the decision-time recheck still apply. Reports and the API label the outcome `admin_override` and never count it as independently verified. Self-verification by the assignee is never recorded as `independent`.

Tradeoff: small teams can close work, and the label keeps auditors from mistaking it for four-eyes review. Rejected: blocking self-verification outright (small teams would stop recording fixes or share accounts, which is worse for audit) and auto-escalating to another reviewer (a one-person team has nobody to escalate to, so findings stall).

### Reopen

A finding in `fixed` or `verified` that appears in a qualifying scan (ADR-006) reverts to `reopened` with an event. A `verified` finding's record stays valid in history; the reopen event records why it no longer holds.

## Ambiguities resolved

- Whether `verified` is terminal. It is not, because reintroduction in a later release must reopen it. Rejected: terminal verified plus a new finding on reintroduction, which loses the link to the original fix.
- Which role may set `wont_fix`. Admin only, since it is a standing decision to carry risk; analysts may mark `false_positive`, which is a factual claim reviewed through audit. Rejected: analyst for both.
- Order of 409 checks. Fixed above. Rejected: returning all failed checks, which leaks no extra value and complicates clients.
- Minimum override justification length of 20 characters, so "ok" is not a justification.

## Evidence

- `tests/lifecycle/test_transitions.py` (each allowed and forbidden transition)
- `tests/lifecycle/test_open_states.py` (API open count equals report open count)
- `tests/lifecycle/test_admin_override.py` (label kept, recheck enforced)
- `tests/lifecycle/test_decision_recheck.py` (each 409 case)
- `tests/lifecycle/test_scan_scope.py` (postgres_only, other assets unaffected)
