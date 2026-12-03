# Roles and route access

Three roles, ordered: viewer < analyst < admin. A key carries one role and can never outrank the user it belongs to. Every route below needs a valid `X-API-Key`; a missing, unknown, expired or revoked key gets 401 before any role check. A role below the minimum gets 403 `forbidden`. `/healthz` and the OpenAPI documents are public.

`tests/api/test_rbac_matrix.py` reads the table below and checks every cell against the running app, and fails when a route exists that the table does not list.

Legend: `yes` allowed, `no` 403.

| Method | Route | viewer | analyst | admin |
|---|---|---|---|---|
| GET | /assets | yes | yes | yes |
| POST | /assets | no | no | yes |
| GET | /assets/{asset_id}/components | yes | yes | yes |
| POST | /assets/{asset_id}/releases | no | yes | yes |
| GET | /assets/{asset_id}/releases | yes | yes | yes |
| POST | /scans | no | yes | yes |
| GET | /scans/{scan_id} | yes | yes | yes |
| POST | /scans/{scan_id}/abandon | no | no | yes |
| GET | /findings | yes | yes | yes |
| GET | /findings/{finding_id} | yes | yes | yes |
| GET | /findings/{finding_id}/observations | yes | yes | yes |
| GET | /findings/{finding_id}/locations | yes | yes | yes |
| GET | /findings/{finding_id}/score | yes | yes | yes |
| GET | /findings/{finding_id}/events | yes | yes | yes |
| POST | /findings/{finding_id}/assign | no | yes | yes |
| POST | /findings/{finding_id}/fix | no | yes | yes |
| DELETE | /findings/{finding_id}/fix | no | yes | yes |
| POST | /findings/{finding_id}/dismiss | no | yes | yes |
| POST | /findings/{finding_id}/accept-risk | no | no | yes |
| POST | /findings/{finding_id}/revoke | no | yes | yes |
| PUT | /findings/{finding_id}/impact | no | yes | yes |
| POST | /findings/{finding_id}/notes | no | yes | yes |
| POST | /findings/{finding_id}/verifications | no | yes | yes |
| GET | /findings/{finding_id}/verifications | yes | yes | yes |
| POST | /score-jobs | no | no | yes |
| GET | /score-jobs/{job_id} | yes | yes | yes |
| GET | /reports/releases | yes | yes | yes |
| POST | /api-keys | no | no | yes |
| GET | /api-keys | no | no | yes |
| POST | /api-keys/{key_id}/rotate | no | no | yes |
| DELETE | /api-keys/{key_id} | no | no | yes |

## Rules that depend on the request, not only the route

The lifecycle service enforces these after the route check, from the ADR-003 transition table. They return 403 `forbidden` too.

| Action | viewer | analyst | admin |
|---|---|---|---|
| dismiss as `false_positive` | no | yes | yes |
| dismiss as `wont_fix` | no | no | yes |
| revoke a dismissal | no | yes | yes |
| revoke a risk acceptance | no | no | yes |
| verify as `independent` | no | yes | yes |
| verify as `admin_override` | no | no | yes |

## Keys

- `POST /api-keys` issues a key for the calling admin's own user. Other users and their first key come from `python -m app.cli create-user NAME ROLE`.
- The plaintext key appears once, in the create or rotate response. Only an HMAC of it under `API_KEY_PEPPER` is stored.
- Rotation issues a new key with the same owner, role and expiry and revokes the old one in the same transaction.
- Create, rotate and revoke each write an audit entry naming the acting key.
