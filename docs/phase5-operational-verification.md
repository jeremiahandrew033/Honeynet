# Phase 5 — Operational verification runbook

Status: prepared, not executed. Scope: authorized local isolated lab and disposable copies only. Record candidate commit, date, operator, environment, pass/fail, sanitized evidence reference and rollback outcome for each gate. Stop on failures. Do not run CI cleanup commands against operational volumes.

## Gate 1 — Local preflight (read-only)

Confirm working branch and clean/dirty state with git status, git branch --show-current, git rev-parse HEAD and git fetch origin. Preserve any local changes; do not reset or discard. Confirm Docker Desktop status and exact Compose project/volume names using docker compose ls, docker compose ps and docker volume ls. Review docker compose config --quiet. Do not start new containers against existing volumes before Gate 2. Confirm disk capacity and no public port forwarding.

## Gate 2 — Protected backup and restoration

Schedule authorized downtime. Stop all writers and sensor. Preserve both identity and telemetry volumes including SQLite sidecars, matching HMAC/TOTP keys, model verification material and raw logs in separate access-controlled backups. Record private checksums; never publish keys/checksums or actual log contents. Verify restores on disposable copies, including SQLite integrity_check, account and session counts, event counts, matching keys, ingestion offset and deduplication. Use reviewed local backup tooling; do not copy live SQLite files without a consistent snapshot. Follow phase4d-container-security.md for explicitly authorized ownership migration on copies only. Windows NTFS ACLs must restrict key access to authorized identities. No automatic rotation or deletion. Do not use down --volumes or volume prune.

## Gate 3 — Fresh isolated candidate

Use a distinct disposable workspace, separate named volumes and synthetic log fixture; never mount operational logs or keys. Verify all published ports are loopback only and avoid collisions with running local services. Build pinned images and review digests. Run backend unittest suite, npm ci, lint, build and build:public. Verify non-root UID, read-only root, zero effective capabilities, no-new-privileges, CPU/RAM/PID limits, protected identity mount isolation, login/logout, RBAC and HMAC permissions. CI smoke script is CI-only and uses fixed ports/project; do not bypass its guard on the operational machine.

## Gate 4 — Restored-copy upgrade rehearsal

Only after backup validation, follow the offline volume ownership procedure on restored copies. Confirm key bytes and preserved database rows are unchanged except for reviewed migration effects. Validate password/MFA, recovery, revocation, role boundaries, session evidence and HMAC replay deduplication. Verify application restart and rollback against compatible copies. Stop if existing keys fail permission checks; correct permissions only with operator approval.

## Gate 5 — Sensor containment

Review official Cowrie image and digest separately; do not use the placeholder CI digest. Deploy only in an authorized isolated lab, no published sensor ports or production credentials. Verify heartbeat, intended listeners, lack of host/LAN/Internet egress, filesystem and resource limits, and separation from identity/application networks. Use benign synthetic events; never execute captured commands/files. Record aggregate observations only.

## Gate 6 — HTTPS, workload and usability

Verify trusted HTTPS staging, secure cookies, CSRF/origin behavior and rejection of unauthorized users; keep local legacy console private. Verify public-only site contains no API proxy, identity or telemetry assets. Test ordinary and oversized synthetic records, batch continuation, log rotation and interruption recovery; measure latency, memory and CPU under authorized representative load. Review real-device accessibility and performance; only approve sanitized synthetic screenshots. Review model evidence without claiming real-world accuracy from synthetic data.

## Gate 7 — Release decision

Recheck all current SHA CI jobs and audit/SBOM/scan artifacts; complete release-blockers.md with sanitized evidence. Record independent review and maintainer approval or keep release blocked. No merge, tag, deployment or data cleanup is performed by this runbook. Rehearsal failures require rollback on copies and documented remediation before production approval.
