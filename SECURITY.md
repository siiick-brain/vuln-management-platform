# Security

## Reporting a vulnerability

Report privately through GitHub's private vulnerability reporting on this repository
(Security tab, "Report a vulnerability"). Do not open a public issue. Include the
version or commit, the request that shows the problem and what you expected. Only the
latest commit on `main` receives fixes.

## Security defaults

- Every API route requires an `X-API-Key`. Only `/healthz` and the generated OpenAPI
  document and docs pages are open; the proxy can block the latter two if the schema
  should stay private. Roles are `viewer`, `analyst`
  and `admin`, checked per route; the matrix is in `docs/rbac.md`.
- Every state change and key operation writes an `audit_log` row with the user and key
  id. Rejected uploads write an audit row and nothing else.
- Database access goes through the SQLAlchemy ORM or bound parameters. Subprocess calls
  use argument lists with timeouts, never a shell.
- Error bodies carry a fixed code and a message written for the caller. Stack traces
  and SQL never reach a response.
- Timestamps are timezone-aware UTC; naive datetimes are rejected on write.
- Pagination cursors are HMAC-signed and bound to their filter set, so a client cannot
  splice a cursor into another query.
- Dependencies in `pyproject.toml` are pinned exactly. The container base image is
  pinned by digest, runs as an unprivileged user (uid 10001) and has no pip or compiler.
- EPSS and KEV are read from dated snapshot files. No request triggers an outbound call.

## Upload limits

The application enforces these on bytes it actually receives, so a missing or false
`Content-Length` and chunked bodies are all caught:

| Limit | Default | Setting | Response |
|---|---|---|---|
| Body size | 50 MiB | `UPLOAD_MAX_BYTES` | 413 `payload_too_large` |
| Records per report | 200 000 | `UPLOAD_MAX_RECORDS` | 422 `invalid_report` |
| JSON nesting depth | 64 | `UPLOAD_MAX_DEPTH` | 422 `invalid_report` |
| Compression | not accepted | none | 415 `unsupported_media_type` |

A report is parsed completely before anything is stored, so an invalid upload leaves
no partial scan behind.

### Reverse proxy limit (defense in depth)

Run the API behind a TLS-terminating reverse proxy and give it the same body limit, so
an oversized upload is refused before it reaches a Python worker. For nginx:

```nginx
limit_req_zone $binary_remote_addr zone=vmp_api:10m rate=10r/s;

server {
    # Keep in step with UPLOAD_MAX_BYTES.
    client_max_body_size 50m;
    client_body_timeout 60s;

    location / {
        limit_req zone=vmp_api burst=40 nodelay;
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

The proxy must not log request headers, since `X-API-Key` travels in one.

## Rate limiting

Each API key gets a token bucket (`RATE_LIMIT_PER_MINUTE`, default 600, burst
`RATE_LIMIT_BURST` 120). Requests that carry no key are limited per client address
(`ANON_RATE_LIMIT_PER_MINUTE` 60, burst 20) before they reach a route. A request whose
key fails the check is charged to that same address bucket, so key guessing is
throttled too. Over the limit the API answers 429 with `Retry-After`.

The buckets live in process memory. Each instance enforces its own limit, so N
instances allow N times the configured rate. Keep the reverse proxy `limit_req` lines
above as the shared limit when you run more than one instance.

## API keys

- A key is `vmp_<prefix>_<secret>` with 256 bits of randomness in the secret. The
  plaintext is returned once at creation and is never stored or logged.
- The database stores HMAC-SHA256 of the key under `API_KEY_PEPPER`. A stolen database
  dump cannot be checked against guessed keys without the pepper, which lives in the
  environment and never in the database.
- Lookup is by prefix; the hash is computed even for unknown prefixes and compared in
  constant time, so timing does not reveal which prefixes exist.
- A key carries a role no higher than its user's. Expired and revoked keys are refused
  on every request.
- Set `API_KEY_PEPPER` to at least 32 random bytes from a secret store. Changing it
  invalidates every key and every open pagination cursor.

## Fault-injection hook

`FAULT_CRASH_AFTER_REOPEN_BATCH=1` makes the scan apply worker exit with status 70
right after the first batch that commits a reopen. It exists so the demo and the tests
can show what readers see during a stranded apply and that a resume finishes it
cleanly.

The hook is gated at startup: settings refuse to load when any `FAULT_*` variable is
set and `APP_ENV` is not `demo` or `test`. This covers the API, the worker and every
script that reads settings. The container image sets `APP_ENV=prod`, so a stray
variable stops the process instead of arming the hook. Never set `APP_ENV` to `demo` or
`test` in a deployment.

## Local stack

`docker-compose.yml` is for a laptop. Its database password and pepper are public in
the file, `APP_ENV` is `demo` and every port is bound to `127.0.0.1`. Do not expose it
on a network or reuse its values.

## Known limitations

- Roles are global. Any viewer can read every asset, including raw evidence pointers.
- Rate limits are per process (see above).
- `pip-audit` on the pinned dependencies reports no known vulnerabilities in the
  application's packages. Its only findings are in `pip` itself, which the runtime image
  uninstalls. CI and local test environments still use the base image's pip.
- Transitive Python dependencies are resolved at image build time; only direct
  dependencies are pinned.
- The first digest uploaded for a release becomes that release's identity. The
  platform cannot tell whether the uploader scanned the image it named.
- A scanner's stated scope is trusted. A scanner that reports a scope wider than what it
  examined can make absence look proven.
- `admin_override` lets an admin verify their own fix. It is labelled in the API and
  reports and audited with both user ids, but it is not blocked.
- Audit rows live in the application database, so someone with direct SQL access can
  alter them. Ship the table to append-only storage if that matters.
- Raw scan reports are kept in PostgreSQL. Encrypt the volume and backups at rest.
