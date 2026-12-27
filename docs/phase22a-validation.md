# Phase 22A — Data Reliability & Functional Correctness Validation

**Branch:** `feature/phase-22a-data-reliability`  
**Base Commit:** `407f5ca18fa633d25c493c886f61d75af80c20fd`

---

## 1. Root Causes Identified & Resolved

1. **Dashboard Time-Bucket & Sub-Second Boundary Mismatch (`src/dashboard_data.py`, `frontend/src/BlackgridWorkspace.tsx`)**
   - *Root Cause:* `BlackgridWorkspace.tsx` previously joined `summary.time_buckets` against `get_sessions_timeline(30)`, which aggregated sessions by hour (`substr(start_time, 1, 13) || ':00'`) and truncated to the oldest 30 buckets (`ORDER BY time_bucket ASC LIMIT 30`). Sub-hour windows (`15m`, `1h`, `6h`) missed sessions whose truncated hour fell before `window_start` (e.g., `12:41 UTC` truncated to `12:00` fell outside `[12:30, 12:45)`), and SQLite `datetime()` dropped fractional milliseconds.
   - *Fix:* `get_dashboard_summary` now normalizes timestamps via `strftime('%Y-%m-%dT%H:%M:%fZ', ...)` (preserving millisecond `[start, end)` boundaries and UTC timezone conversion) and populates authoritative `session_count`, `malicious_count`, `suspicious_count`, `benign_count`, and `unclassified_count` directly on each bucket. `BlackgridWorkspace.tsx` maps `summary.time_buckets` directly via `summaryBucketsToTimeline`.

2. **KPI Cross-Page Time-Window & Server-Side Pagination (`src/dashboard_data.py`, `src/soc_operations.py`, `src/api.py`, `frontend/src/App.tsx`, `SessionsTableView.tsx`, `LiveEventsView.tsx`, `AlertWorkspace.tsx`, `AttackersTableView.tsx`)**
   - *Root Cause:* KPI clicks dropped the selected dashboard time range and filtered only the client-side `100`-row buffer; `Observed Sources` counted distinct IPs from `raw_events` while `Threat Origins` queried `sessions`; `Security Alerts` filtered `created_at` instead of `COALESCE(NULLIF(timestamp, ''), created_at)`.
   - *Fix:* Added server-side `[date_from, date_to)` filtering and total counts (`total` in `/api/events`, `X-Total-Count` in `/api/sessions`, `date_from`/`date_to` in `/api/soc/alerts`, `/api/alerts`, and `/api/attackers`), aligned `observed_sources` with `sessions`, preserved `activeTimeWindow` across rolling-window KPI clicks with removable `Window: <range>` chips, and kept `Active Sessions` explicitly point-in-time.

3. **Session Replay Pagination & Recorded Timestamp Timing (`src/dashboard_data.py`, `src/api.py`, `frontend/src/SessionReplay.tsx`, `frontend/src/SessionInspector.tsx`, `frontend/src/telemetryMetrics.ts`)**
   - *Root Cause:* `/api/sessions/{id}` truncated at `200` events with no pagination endpoint, and `SessionReplay.tsx` used fixed `650ms`/`1200ms` delays instead of recorded event timestamps.
   - *Fix:* Added `total_events` and `has_more` to `/api/sessions/{id}`, added `GET /api/sessions/{id}/events?limit=...&offset=...`, added bounded `Load next 200` / `Load remaining (up to 2000)` controls in `SessionInspector.tsx`, and implemented `computeReplayDelayMs` using recorded timestamp deltas, `1500ms` idle capping when `Skip idle` is enabled, and `0.5x`–`8x` speed scaling.

4. **Local AI Copilot Stream Completion & Error Handling (`src/copilot.py`, `src/api.py`, `frontend/src/api.ts`, `frontend/src/HoneynetCopilot.tsx`)**
   - *Root Cause:* `stream_copilot_reply` treated EOF without `"done": true`, empty `"response"` strings, and Ollama stream error payloads as `ai_status: "ok"`, and persisted unlabelled partial text on mid-stream errors.
   - *Fix:* Required an explicit `"done": true` frame and non-empty content before emitting `ai_status: "ok"`; mid-stream interruptions/timeouts/malformed JSON/errors emit `ai_status: "incomplete"` with explicit UI badges, retry controls, and `[Incomplete response — local AI stream interrupted]` persistence markers, while pre-token failures emit clearly labeled `[Deterministic fallback — ...]` summaries.

5. **Live Events-Per-Minute Rate & Command Activity Standardization (`src/dashboard_data.py`, `frontend/src/LiveEventsView.tsx`, `frontend/src/telemetryMetrics.ts`)**
   - *Root Cause:* `LiveEventsView.tsx` computed `eventsPerMinute` relative to the newest event timestamp in the buffer rather than current UTC wall-clock time (never decaying to `0`), and `get_dashboard_summary` counted only `cowrie.command.input` while Control Center, Session Builder, Threat Monitoring, and Reports counted `('cowrie.command.input', 'cowrie.command.failed')`.
   - *Fix:* Standardized command activity to `('cowrie.command.input', 'cowrie.command.failed')` (`COMMAND_ACTIVITY` filter) across Dashboard, Threat Monitoring, Control Center, and Reports, and updated `LiveEventsView.tsx` to compute `computeEventsPerMinute(events, wallNowMs)` on a wall-clock UTC timer (reaching `0` after 60s of inactivity and showing `Rate paused` when paused).

---

## 2. Verification Summary

- **Reproducing Regression Suite (`tests/test_phase22a_reliability.py`):**
  - *Before fixes:* `Ran 5 tests — FAILED (failures=1, errors=4)`
  - *After fixes:* `Ran 5 tests — OK`
- **Full Backend Unittest Discovery (`python -m unittest discover -s tests -v`):** `Ran 292 tests in 76.897s — OK (skipped=2)`
- **Full Pytest Suite (`python -m pytest -q`):** `290 passed, 2 skipped, 494 subtests passed in 77.24s` (exit code `0`)
- **Frontend Unit Tests (`node --test tests/*.test.mjs`):** `16 passed, 0 failed` (`195.48 ms`)
- **Frontend Lint (`npm.cmd run lint`):** `0 errors`, `5` pre-existing warnings (exit code `0`)
- **Production & Public Builds (`npm.cmd run build` & `npm.cmd run build:public`):** Exit code `0`
- **Browser Smoke (`python scripts/verify_browser.py`):** Exit code `0`
- **Launcher Smoke (`python scripts/verify_launcher.py`):** Exit code `0`
- **Repository Secret Scan (`scripts/scan_repository_secrets.py --report`):** `passed-with-legacy-review` (`pattern_findings: 0`, `unscanned_blobs: 0`, `new_sensitive_paths: 0`, `legacy_tracked_artifacts: 3`)

---

## 3. Performance Impact (5-Run SQLite Benchmark)

| Dataset Size (`raw_events`) | `get_dashboard_summary("24h")` Median / Max | `get_overview_metrics()` Median / Max | `get_sessions(limit=100)` Median / Max |
|---|---|---|---|
| **0** | 13.49 ms / 18.97 ms | 8.54 ms / 9.09 ms | 7.97 ms / 9.20 ms |
| **100** | 15.69 ms / 20.74 ms | 7.51 ms / 9.65 ms | 7.06 ms / 10.24 ms |
| **1,000** | 28.98 ms / 29.60 ms | 8.73 ms / 10.81 ms | 9.27 ms / 10.57 ms |
| **10,000** | 127.92 ms / 133.01 ms | 8.41 ms / 9.48 ms | 8.96 ms / 10.95 ms |

*Note:* `strftime('%Y-%m-%dT%H:%M:%fZ', ...)` normalizes mixed ISO-8601 timezone offsets and subsecond strings on the fly (`~128 ms` median at `10,000` events); storing a canonical UTC millisecond column/expression index would reduce `10,000+` row scans further if needed.
