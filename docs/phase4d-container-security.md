# Phase 4D: container security and offline volume upgrade

The backend image runs as UID/GID 10001; the combined Nginx image uses its non-root nginx account on container port 8080. Host bindings remain 127.0.0.1:8000, :5173 and optional :8501. API, monitor, dashboard and test services drop all capabilities, prohibit new privileges, use a read-only root filesystem, private bounded /tmp and explicit CPU, memory and PID budgets. The frontend applies analogous controls. The sensor and public-only image are unchanged; they already have separate security controls.

Fresh named volumes populate from image-owned seed directories. Existing named volumes are retained, not automatically changed, deleted, or recreated. The empty /app/auth seed directory in the image does not mount identity data into the monitor. Its smoke check verifies the mount boundary and absence of the identity database.

## Existing volume upgrade (operator-controlled, offline)

1. Stop application writers and the sensor. Identify the exact Compose project and existing data/auth named volumes with Docker inspection. Never use down --volumes, volume prune, or a fresh project name to upgrade operational data.
2. Make protected, consistent backups of BOTH volumes, including SQLite WAL files if present and existing HMAC/TOTP keys. Verify recoverability on disposable copies. Keep identity backups separate from telemetry.
3. Inspect existing file ownership, mode and links using trusted local tooling. If files were created by root, migrate only the reviewed data/auth volume contents to UID/GID 10001 in an explicitly authorized offline maintenance operation, not at container startup. Refuse unexpected symlinks or non-regular files; do not recursively change bind-mounted logs, model keys, host directories or other volumes. Ensure database directories and journal files are writable by the runtime account; restrict private key files to 0600 and private directories to 0700. Do not regenerate or rotate existing keys merely to fix permissions.
4. Verify the migrated copies with the new image, including database integrity, existing user login/MFA, ingestion offset and HMAC deduplication. Confirm the raw Cowrie log and approved model/public verification files are readable by the new service account without making sensitive material publicly readable. Windows Docker Desktop bind mount behavior must be checked locally.
5. Only then schedule an approved operational upgrade using the original Compose project and volumes. If ownership or backup verification fails, stop; do not force startup as root.

The previous image can only be used for a controlled rollback against compatible data and permissions. Preserve backups and document the exact rollback procedure before upgrading. No live data migration was performed by the source patch.

## Verification

The existing disposable GitHub Actions Compose smoke checks actual runtime UID, effective capabilities, no-new-privileges, read-only root and resource settings for API/frontend, validates monitor isolation and HMAC key ownership/mode, and exercises normal cookie login/logout. CI uses fresh volumes; it does not establish compatibility with existing user volumes. Resource budgets (1 GiB/2 CPUs/256 PIDs for normal Python services, 128 MiB/0.5 CPU/64 PIDs for frontend) are conservative lab defaults requiring workload measurement. External HTTPS and approved Cowrie sensor containment remain separate release gates.
