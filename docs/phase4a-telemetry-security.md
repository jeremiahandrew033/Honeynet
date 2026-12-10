# Phase 4A: ingestion credential and HMAC key hardening

- Credential field matching now ignores case and separators and uses explicit aliases. Nested JSON objects and lists are covered; unrelated telemetry fields remain intact. Free-text commands, URLs and arbitrary embedded secrets are **not** comprehensively sanitized by this change. Previously stored records and raw log files are not rewritten.
- New HMAC key files request POSIX mode 0600; existing files must be regular, owned by the runtime user and inaccessible to group/other users on POSIX. Unsafe files fail closed, and symbolic links/reparse points are rejected where detectable. Existing keys are never automatically chmodded, rotated, regenerated or removed.
- Upgrade: stop ingestion; make a private backup of the existing key and evidence. On POSIX verify ownership and set the existing key to 0600 using an authorized account (do not replace it). On Windows use NTFS permissions to restrict the containing directory and key file to the runtime user and authorized administrators; POSIX mode-bit validation is not an ACL check. Verify startup and replay/deduplication using a disposable copy before operating on real telemetry.
- Raw tracked logs and legacy model artifacts remain unchanged pending owner-approved private backup and repository tracking review. No Git history rewrite is performed.
- Run `python -m unittest tests.test_ingestion -v` and the full CI suite. Run Windows ACL checks and operational backup verification separately.

This is a targeted source-level remediation, not a complete secret scan, forensic-data sanitization or release approval.
