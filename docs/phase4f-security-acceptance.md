# Honeynet V3 — Phase 4F security acceptance report

Date: 2026-12-10. Scope: integration/v3-consolidation, PR #2. Evidence baseline d6d973a0f3581185bef682ae202212596e8789e8. This is an engineering acceptance record, not certification, independent penetration testing, or permission to merge.

## Verified baseline

| Evidence | Result | Reference |
| --- | --- | --- |
| SOC CI | 7/7 successful | [48565514775](https://github.com/jeremiahandrew033/Honeynet/actions/runs/48565514775) |
| Supply-chain audit | 3/3 successful | [48565514559](https://github.com/jeremiahandrew033/Honeynet/actions/runs/48565514559) |
| Backend suite | 171 tests, OK, 25.639 s | [job 149219073687](https://github.com/jeremiahandrew033/Honeynet/actions/runs/48565514775/job/149219073687) |
| Python inventory | 57 components, CycloneDX 1.4, zero reported vulnerabilities | artifact 16414911695 |
| NPM inventory | 135 components, CycloneDX 1.5, zero reported vulnerabilities | artifact 16415780642 |
| Redacted scan | 819 reachable objects, 469 blobs, zero pattern matches, zero oversized blobs, zero new sensitive paths, three legacy tracked artifacts | artifact 16413987643 |

Artifact contents were inspected; no matched secret values reproduced. Scan verdict: passed-with-legacy-review. Historical artifact identifiers are evidence locators, not guarantees of perpetual availability. No independent operational environment was accessed. An additional CodeRabbit check was observed skipped; it is not independent review evidence.

## Finding disposition

| Finding | Status |
| --- | --- |
| HN-SEC-001 raw telemetry | Open, high |
| HN-SEC-002 redaction coverage | Structured aliases verified; free text open, high |
| HN-SEC-003 HMAC permissions | Code and CI verified; Windows ACL and actual key migration open |
| HN-SEC-004 least privilege | Fresh-volume CI verified; existing volume migration open |
| HN-SEC-005 legacy model artifacts | Open, medium |
| HN-SEC-006 process-local auth controls | Single-process restriction; distributed use prohibited pending review |
| HN-SEC-007 reproducibility | Version lock verified; new pinning and SBOM enrichment require fresh CI; distribution hashes and OS audit open |
| HN-SEC-008 resource limits | Regression suite verified; operational load and rotation remain open |
| HN-SEC-009 HTTPS | Open, medium |

## Phase 4F changes and decision

Pin application image digests and official GitHub Actions commits from successful baseline runner logs. Pin observed browser-test versions; give the main CI workflow read-only contents permissions. Verify exact Python inventory equality and enrich package URLs without changing component identifiers. Fresh CI is required. Image digest pinning is not an OS vulnerability audit or signature attestation. See [blocker register](release-blockers.md) and [operational runbook](phase5-operational-verification.md).

**Decision: release BLOCKED.** Automated baseline is green; Phase 4F implementation is not final acceptance. Maintainer approval, current candidate CI and all applicable blocker evidence must be recorded before any merge/tag/publication. Do not auto-merge. No telemetry deletion, key changes, or history rewrite authorized. PR #2 was observed open, ready for review, and not merged at the start of this phase; ready-for-review is not release approval.
