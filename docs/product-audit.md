# Phase 21A · Honeynet workflow audit

Audited the 25 December 2026 checkpoint `235a5e4` using isolated databases, Chromium, synthetic demo sessions and an external Cowrie log fixture. The work covers the path from telemetry to investigation and export. It does not certify a live deployment.

## What changed

| Workflow | Reproduced problem | Repair and verification |
| --- | --- | --- |
| Technical Workspace | Nine requests per second while idle, alongside a separate event stream. An unavailable classifier endpoint hid otherwise healthy session data. | The classifier loads when opened or refreshed. Panels retain successful results and name any unavailable datasets. A failed origins request left all 12 demo sessions visible. Retry restored the missing data. |
| Live events | Incoming stream events advanced the snapshot clock. A late response could overwrite the feed. | Snapshot time advances on a successful or partial poll only. Stream and snapshot rows merge by immutable ID, with a 500-event cap. Unit tests exercise overlap and late arrivals. |
| Investigations | Replay repeatedly notified the parent during rendering. The parent recreated the callback, triggering an update loop. The smoke test also matched a hidden filter option. | One selected event drives replay and the timeline. Keyboard stepping keeps focus on the slider. The browser test checks the visible timeline and filter selection. |
| Security Alerts | The content area overflowed by 379 px at 390 px and 17 px at 768 px. | The queue scrolls within its own panel. All 11 analyst views fit the page and content container at widths of 390, 768, 1366 and 1920 px in the layout sweep. |
| Reports | A 2020 period counted a 2026 session. Global totals also appeared in targeted reports. The browser sent a request that returned HTTP 422. | Metrics and findings use the selected window or target. Custom dates are editable. Requests specify JSON and downloads use the authenticated environment. Browser coverage generates and reads an empty-period JSON report. |
| Copilot | Requests carrying JSON omitted the media type. | The demo returned a conversation and streamed a deterministic summary with local AI disabled. |
| Launcher | The readiness check inherited a normal-mode log path as an external Cowrie source. POSIX port checks rejected sockets in TIME_WAIT. | The check isolates its environment. External file validation remains enforced. The launcher exercises combined, normal, managed-log and external-log modes. An active listener still blocks startup. |

## Measurement and interpretation

During 10 seconds of idle Technical Workspace observation after sign-in, regular snapshot requests fell from 90 to 16 in the demo. Count only the polling endpoints, excluding authentication, health discovery, development reloads and the event stream. This measures request volume. Frame rate, production latency and the impact on the operator's laptop remain unmeasured.

The regular workspace polls every five seconds. Live Lab polls every three seconds and other standard pages every eight seconds. The event stream remains separate. Classifier drift data refreshes when opening ML Classifier or using Sync. A slow endpoint can still delay the snapshot until the existing request timeout.

## Report semantics

- Daily and weekly default to rolling 24-hour and seven-day windows. Custom periods use UTC, include the start and exclude the end.
- Count session starts by start time, events by event time and alerts by alert time. Activity from an earlier session can appear with zero new session starts. Active means still open when queried.
- Incident counts refer to the chosen alert and its session. Source reports group by observed IP. Proxy or bridge addresses can represent many devices.
- Regenerate previously exported reports before relying on their scope. Existing exports and checksums were left untouched.

## Evidence and remaining checks

Run `python scripts/verify_launcher.py` and `python scripts/verify_browser.py` from the repository root after installing project dependencies, Chromium and building the workspace. The browser flow uses disposable accounts and synthetic telemetry. Frontend regressions run with `node --test tests/*.test.mjs` inside `frontend`.

- Local verification covered 87 focused Python tests, 12 frontend tests, workspace and public builds, and the public bundle check. Lint retained existing React warnings and the workspace bundle still exceeds the build size advisory.
- The next design pass should make the latest evidence and investigation action clear on first load. Separate a missing log, a quiet sensor and an unavailable service. Keep synthetic data visibly separate from live data.
- A real second-device VPN session, laptop performance, the operator's current log path and pinned Ollama inference still need host verification. The demo fallback provides no evidence of model inference.
