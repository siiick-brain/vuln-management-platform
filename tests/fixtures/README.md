# Test fixtures

Real scanner output, committed byte for byte. Tests hash these files, so they are marked `-text` in `.gitattributes` and must never be reformatted.

## alpine/

Two releases of the public `alpine` image, linux/amd64, saved with `docker save` and scanned from the tarball.

| Release | Image | Registry digest |
|---|---|---|
| A | alpine:3.19.0 | `sha256:51b67269f354137895d43f3b3d810bfacd3945438e94dc5ac55fdac340352f48` |
| B | alpine:3.19.1 | `sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b` |

Reports scanned from a tarball carry no registry digest, so tests pass the digest at upload.

| File | Command |
|---|---|
| `trivy-0.77.0-alpine-3.19.0.json` | `trivy image --input alpine-3.19.0.tar --format json --list-all-pkgs` |
| `trivy-0.77.0-alpine-3.19.1.json` | same, release B |
| `trivy-0.70.0-alpine-3.19.0.json` | Trivy 0.70.0 with `--skip-db-update` against the same database, release A. A second, distinct scan of A |
| `osv-2.7.1-alpine-3.19.0.json` | `osv-scanner scan image --archive alpine-3.19.0.tar --format json` |
| `osv-2.7.1-alpine-3.19.1.json` | same, release B |
| `trivy-0.77.0-alpine-3.19.0.cdx.json` | `trivy image --input alpine-3.19.0.tar --format cyclonedx` |

All scans ran on 2026-12-01. The end-to-end test follows CVE-2024-0727 in openssl (`libcrypto3` and `libssl3`): present in A at 3.1.4-r2, fixed in B at 3.1.4-r5.

## feeds/

`epss.json` holds the FIRST EPSS scores retrieved on 2026-12-01 for every CVE in the Trivy fixtures. `kev.json` is the CISA KEV catalog version 2026.11.30 filtered to the same CVEs; none of them is listed.
