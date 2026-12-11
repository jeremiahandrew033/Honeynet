# Honeynet V3 release candidate — acceptance checklist

This is a release candidate checklist, not a claim of certification or production readiness. Do not merge, tag or publish automatically.

## Current security acceptance
See [Phase 4F acceptance report](phase4f-security-acceptance.md), [release blocker register](release-blockers.md), and [operational verification runbook](phase5-operational-verification.md). The report records a historical baseline, not approval of this or any subsequent commit.

## Evidence already available
The preceding ML V2 commit 2eb6f193094446b60d6061ef4a0e85a671e7a821 passed the seven configured CI jobs. Its screenshot archives are available in [Actions run 47842117606](https://github.com/jeremiahandrew033/Honeynet/actions/runs/47842117606). Re-run checks on the final candidate SHA; do not transfer prior green status to later commits.

## Public-only deployment
- [ ] Run npm ci and build:public in frontend. The build checks file allowlist, SHA-256 inventory, total static bytes and compressed JS budgets. No workspace HTML, source maps or arbitrary runtime files should be released.
- [ ] Build frontend/Dockerfile.public; run as non-root, read-only, no capabilities, on a separate origin with no backend/API proxy or volume mounts.
- [ ] Configure an HTTPS edge, review host security headers and certificate renewal, confirm HTTPS-only transport before enabling HSTS. Never expose the combined local Docker application publicly.
- [ ] Review all desktop/tablet/mobile screenshot artifacts and keyboard/focus, screen-reader behavior, contrast, zoom and reduced motion. Measure real loading performance using Lighthouse or equivalent on a deployed HTTPS staging origin. Budget checks are not Core Web Vitals measurements.
- [ ] Supply and approve synthetic-demo BLACKGRID screenshot(s), walkthrough and optional hero video. Strip metadata and verify no credentials, production addresses or telemetry. A visible placeholder is acceptable for local development, not evidence of product quality. Review optional video playback and pause with actual media, data saver and motion preferences.
- [ ] Set a verified HTTPS sign-in destination if appropriate. A standalone public build without one deliberately has no operational login link.

- [ ] Review all three BLACKGRID showcase captures (Threat Monitoring, Investigations and ML Classifier), strip metadata, check privacy and verify local-only image configuration. If screenshots are missing, placeholders must remain explicitly labeled. Check the actual screenshot load/failure behavior and desktop perspective effects.

## Operational acceptance
- [ ] Stop services; secure backup and verify restoration of identity DB, telemetry DB and associated keys before migrating. Run database split, TOTP migration if needed, trusted model training, infrastructure checks, then Windows launcher smoke locally. Do not run destructive migrations or retention against evidence without authorization.
- [ ] Verify actual approved Cowrie image boot, isolated lab network, host/LAN/Internet egress denial, filesystem restrictions and resource limits. CI tests configuration and API/monitor containers; it does not run Cowrie.
- [ ] Review authentication, role privileges, replay/recovery, session expiry and SOC workflows; test HTTPS cookies and proxy origin configuration. Process-local throttling and step-up are not suitable for unreviewed multi-worker deployment.
- [ ] Review synthetic ML evaluation and uncertainty flags. Independent representative labels, leakage audit and real-world performance evaluation remain unverified. No automatic retraining.
- [ ] Run dependency audit workflow, inspect findings and fix or document accepted risks. Python dependencies use the Phase 4E version lock; distribution hashes, provenance and full container OS audit remain open. Audit coverage is limited to known advisories.
- [ ] Run authorized redacted secret scan across repository history and local runtime. Existing tracked logs/cowrie.json and legacy model files must be reviewed; do not publish operational logs. Preserve a secure local backup before any untracking and coordinate history cleanup separately. Public artifact allowlisting does not sanitize Git history.
- [ ] Review repository visibility, ownership and licensing before calling this an open-source release. No license is asserted here.
- [ ] Confirm final CI on candidate SHA, review all release blockers, obtain maintainer approval, then decide on merge/tag/release. Main remains unchanged.

## Motion Experience V1 final acceptance
- [ ] Verify final CI, including normal-motion touch emulation, reduced motion, keyboard navigation, viewport transitions and public-only asset budgets.
- [ ] Measure animation frame timing, CPU and memory on actual low-end mobile and desktop devices. Check scroll/layout stability and Core Web Vitals on HTTPS staging. Browser smoke tests are not performance benchmarks.
- [ ] If optional video is supplied, verify pause/resume, off-screen/hidden-tab suspension, manual pause retention and reduced-motion/data-saver behavior using the actual media. Approve synthetic-only screenshots separately.

### Screenshot review evidence (December 8, 2026)
- Prior motion candidate `e9e9c58` passed all seven jobs in [run 48013558390](https://github.com/jeremiahandrew033/Honeynet/actions/runs/48013558390). The public screenshot archive was inspected for desktop hero, platform, pipeline, demo and showcase and selected mobile hero/research views. These reduced-motion static captures do not establish animation smoothness.
- [ ] Re-check the follow-up desktop two-line headline at all desktop sizes and confirm updated interactive-demo CTA. Review complete mobile captures, keyboard focus, real motion and approved screenshots before release.

- [ ] Inspect the `blackgrid-showcase-candidates` artifact and manifest. Confirm the DEMO MODE banner, documentation-only addresses, no secrets/identifying telemetry, truthful model availability and suitable visual composition. Copy only reviewed captures to the explicit public image allowlist. Rebuild and verify all three images load; do not treat automated checks as approval.
