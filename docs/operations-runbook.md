# Honeynet operations runbook

## Deployment preflight

Record exact commit and review release security gates. Use a trusted local host. Run `docker compose config --quiet`, `docker compose build`, and `docker compose up -d`. Inspect `docker compose ps` and `docker compose logs --tail=100 api monitor frontend`. API and frontend are loopback-bound by default; do not publish them without a reviewed TLS and access-control deployment. Check `/api/health` database_online and authenticated system-health. API health is not proof of monitor freshness or model availability.

## Backup and recovery

Stop all Honeynet writers, including local launchers, monitor and API, before copying data. Preserve the complete telemetry and identity directories/volumes separately, including SQLite WAL/SHM if present, HMAC and authentication encryption keys, configuration and verified model artifacts. Never copy only the main SQLite file while writers are active. Encrypt backups, restrict access, keep off-host copies, and never commit them. Do not include signing private keys in deployed containers. Record hashes and timestamp. Test restore into isolated directories with separate ports and no live sensor. Run SQLite integrity_check on restored databases, verify MFA and role isolation, and confirm telemetry counts. Never overwrite the live store until restore is verified and explicitly approved. Preserve the original for rollback.

## Incident response

For unhealthy API, inspect database permissions and volume mounts; do not disable MFA or change database ownership blindly. For stalled ingestion, inspect sensor log availability and monitor logs. For model integrity failure, preserve evidence and restore a trusted signed artifact; do not bypass verification. For suspected credential compromise, revoke sessions and rotate credentials using approved recovery procedures.

## Release evidence

Run full pytest, frontend lint/build/build:public, Compose configuration validation and isolated lab acceptance. Review CI for exact SHA, dependency and secret scans, and backup/restore drill. Record actual outcomes. No production release until all required checks pass. This runbook is not a completed deployment or recovery test.
