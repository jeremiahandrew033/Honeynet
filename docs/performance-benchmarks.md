# Performance Benchmarks — Honeynet (Phase 21G)

**Environment:** Windows 11, Python 3.12.10, SQLite (WAL mode), isolated temporary databases (`tempfile.TemporaryDirectory`), 5 runs per dataset size (`N` raw events).

| Dataset Size (`raw_events`) | `get_dashboard_summary("24h")` Median / Max | `get_overview_metrics()` Median / Max | `get_sessions(limit=100)` Median / Max |
|---|---|---|---|
| **0** | 8.67 ms / 10.06 ms | 4.60 ms / 5.46 ms | 3.89 ms / 6.50 ms |
| **100** | 8.00 ms / 9.18 ms | 3.77 ms / 4.68 ms | 3.67 ms / 4.95 ms |
| **1,000** | 10.70 ms / 11.72 ms | 4.14 ms / 4.63 ms | 4.69 ms / 5.58 ms |
| **10,000** | 33.54 ms / 36.28 ms | 4.78 ms / 5.98 ms | 4.30 ms / 5.55 ms |

## Optimizations Applied
- Added SQLite indexes `idx_sessions_start_time`, `idx_sessions_status`, and `idx_alerts_created_at` in `database.py` to support rolling-window aggregations and active-session queries.
- Replaced client-side slicing of 100 loaded events with `GET /api/dashboard/summary` SQLite aggregation.

## Remaining Bottleneck
- `get_dashboard_summary` uses `datetime(timestamp)` in SQLite to handle mixed ISO-8601 `Z` and `+00:00` suffixes, which scans `raw_events` inside the window (`33.54 ms` median at `10,000` rows). Normalizing stored timestamps to canonical UTC `Z` on ingestion would enable direct index range scans if event volume grows beyond `100,000` rows.
