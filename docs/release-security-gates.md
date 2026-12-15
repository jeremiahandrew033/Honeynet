# Security release gates

Status: pending execution. Do not treat this checklist as a completed audit.

| Control | Required evidence |
|---|---|
| Authentication | All operational roles require verified MFA; recovery revokes old sessions; replay rejected |
| Authorization | Viewer aggregate-only access; analyst cannot administer accounts; direct API negative tests |
| Session security | CSRF, cookie flags, session rotation, expiry and revocation tests |
| Telemetry | Redaction, malformed records, ingestion deduplication and checkpoint recovery tests |
| Model integrity | Tampered artifact, signature, metadata and revoked trust rejected even with warm cache |
| Concurrency | Competing monitor processes on same local DB cannot overlap; interruption releases lock |
| Supply chain | CI dependency, secret, image and SBOM checks reviewed |
| Containers | Non-root, read-only filesystem, dropped capabilities, loopback bindings and separate auth store verified |

Run full pytest, frontend lint and both builds. Review CI results for the exact release SHA. Use isolated disposable databases for recovery and concurrency tests. Monitor lock uses an adjacent SQLite file; directory must be writable and trusted. Do not delete or replace the lock file while monitors run. Direct ingestion or reconstruction scripts are not covered by the monitor lock. No network filesystem support is asserted.

Record each result with date, SHA, evidence and unresolved findings. Do not merge or tag until failures and material security findings are resolved.
