# Honeynet V3 — Release blocker register

Updated 2026-12-10. All rows remain open unless evidence is recorded and reviewed. Owner assignments are proposed responsibilities, not commitments by named individuals. No release exception is granted.

| ID | Priority | Blocker / risk | Proposed owner | Required closure evidence |
| --- | --- | --- | --- | --- |
| RB-01 | High | Tracked raw telemetry and historical exposure | Maintainer | Private verified backup; authorized exposure review; separately approve untracking and credential rotation if required |
| RB-02 | High | Free-text secrets and retention | Security reviewer | Synthetic redaction regression coverage or documented field restrictions; private raw evidence policy |
| RB-03 | High | Existing-volume migration and key ACLs | Operator | Verified restores of telemetry/identity stores and matching keys; unchanged key hashes privately checked; Windows ACL and UID 10001 rehearsal |
| RB-04 | High | Actual Cowrie isolation | Operator | Approved image digest, boot and heartbeat; isolated authorized lab containment and denied external egress; resource limits verified |
| RB-05 | High | Production transport and access boundary | Maintainer | HTTPS staging, certificate/origin/cookie tests, loopback-only local API and legacy fallback, public-only site separation |
| RB-06 | Medium | ML legacy artifacts and model claims | ML reviewer | Provenance review, signature validation, private archival decision; representative holdout and leakage review before performance claims |
| RB-07 | Medium | Reproducibility and dependency provenance | Maintainer | Fresh pinned-image/action CI; reviewed distribution hashes across supported platforms, audit tooling lock, image OS inventories and vulnerability review |
| RB-08 | Medium | Process-local auth and cross-store transactions | Security reviewer | Enforce single-process local deployment; no multi-worker or remote operational release without additional design and tests |
| RB-09 | Medium | Operational load, rotation and recovery | Operator | Bounded ingestion/load measurements, log rotation/replacement tests, interruption recovery and rollback rehearsal |
| RB-10 | Medium | Website quality, privacy and license | Maintainer | Approved synthetic-only media, accessibility/performance checks on real devices, verified license/ownership, public build inspection |
| RB-11 | High | Final candidate acceptance | Maintainer | Current SHA CI, artifact review, independent security review, recorded disposition of every blocker, explicit approval; no automatic merge |

CI success is evidence, not closure of operational blockers. The historical scanner accepted three unchanged legacy artifacts for review only. Preserve them pending separately authorized remediation. No secrets or private evidence in public issues, reports, logs or screenshots.
