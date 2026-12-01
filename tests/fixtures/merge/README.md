# Merge fixtures (synthetic)

Every file here is hand-written. None of it is real scanner output, and the package
names, advisory ids, paths and digests are made up unless stated below. Each file keeps
only the fields the Trivy and OSV-Scanner parsers read. Tests ingest them through the
normal upload path to exercise identity, alias closure and merge (ADR-001).

| File | Format | What it shows |
|---|---|---|
| `ubuntu-trivy-openssl.json` | Trivy image | `pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10`, CVE-2023-0464 |
| `ubuntu-osv-openssl.json` | OSV image | `pkg:deb/openssl@3.0.2`, UBUNTU-CVE-2023-0464 with upstream CVE-2023-0464. With the Trivy file it forms the ADR-001 version-disagreement example; either arrival order gives one finding |
| `ghsa-1-osv.json` | OSV lockfile | GHSA-aaaa-bbbb-cccc listing CVE-2024-1111 for `example-lib` |
| `ghsa-2-trivy.json` | Trivy filesystem | CVE-2024-2222 for the same package, no shared alias yet, so a second finding |
| `ghsa-3-osv.json` | OSV lockfile | the GHSA now also lists CVE-2024-2222; the two findings merge |
| `two-copies-trivy.json` | Trivy filesystem | two copies of `example-lib` (1.0 and 1.2.0) at two paths, one advisory: one finding, two locations |
| `late-alias-1-trivy-chroot.json` | Trivy filesystem of `/srv/chroot` | the alpine openssl package in a chroot, reported under SYNTH-OPENSSL-0001, which nothing links to a CVE yet |
| `late-alias-2-osv-advisory.json` | OSV lockfile | SYNTH-OPENSSL-0001 now names CVE-2024-0727 |

## Late alias pair for the alpine demo

Upload both files after the four-step flow in `tests/e2e/test_demo_flow.py`, against
release `3.19.1` with digest
`sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b`, first the
Trivy file and then the OSV file. The first creates a separate finding for the chroot
copy. The second links SYNTH-OPENSSL-0001 to CVE-2024-0727, so the verified openssl
finding and the chroot finding merge. The verified finding survives (earliest first
seen) and gains a second location, `/srv/chroot/lib/apk/db/installed`. Because the
chroot finding has no fix link, ADR-001 rule 2 drops the survivor's fix link and the
finding returns to `reopened`. The chroot finding's id answers 308 with the survivor id.

The real alpine 3.19.1 image has no `/srv/chroot`; the pair pretends it does.
