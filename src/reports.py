"""Phase 18/19 — Automated Security Reports (PDF, CSV, JSON), Scheduling & Annotations."""

from __future__ import annotations

from contextlib import closing
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import secrets
from typing import Any, Dict, List, Optional, Tuple, Union

from config import DB_PATH, DEMO_MODE
from database import get_connection, init_db
from src.copilot import analyze_incident
from src.export_security import spreadsheet_safe
from src.historical_correlation import get_source_intelligence_profile

REPORT_TYPES = ("session", "incident", "source", "daily", "weekly", "custom")
REPORT_FORMATS = ("pdf", "csv", "json")


def _reports_dir(db_path: Path) -> Path:
    d = db_path.parent / "reports"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def _pdf_escape(text: str) -> str:
    ascii_safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_pdf_bytes(payload: Dict[str, Any]) -> bytes:
    """Pure-Python A4 (595x842) printer-friendly light-theme PDF 1.4 generator."""
    lines: List[Tuple[str, int, str]] = []
    lines.append(("B", 15, f"HONEYNET SECURITY REPORT - {payload['title']}"))
    lines.append(("R", 9, f"Report ID: {payload['report_id']}  |  Generated: {payload['generated_at']}  |  TZ: {payload['timezone']}"))
    lines.append(("R", 9, f"Type: {payload['report_type'].upper()}  |  Period: {payload.get('date_from') or 'All'} to {payload.get('date_to') or 'Now'}"))
    if payload.get("target_id"):
        lines.append(("R", 9, f"Target: {payload['target_id']}"))
    lines.append(("R", 9, "-" * 92))
    lines.append(("B", 11, "1. Executive Summary"))
    for wrap_line in _wrap(payload.get("executive_summary", ""), 92):
        lines.append(("R", 9, wrap_line))
    lines.append(("B", 11, "2. Deterministic Metrics"))
    for k, v in (payload.get("metrics") or {}).items():
        lines.append(("R", 9, f"  {k}: {v}"))
    if payload.get("findings"):
        lines.append(("B", 11, "3. Behavioral & Rule Findings"))
        for f in payload["findings"][:25]:
            for wl in _wrap(f"  - {f}", 92):
                lines.append(("R", 9, wl))
    if payload.get("ai_summary"):
        lines.append(("B", 11, "4. AI-Assisted Interpretation (Advisory)"))
        for wl in _wrap(str(payload["ai_summary"]), 92):
            lines.append(("R", 9, wl))
    lines.append(("B", 11, "5. Known Limitations & Integrity"))
    lines.append(("R", 9, "  SHA-256 checksums verify file consistency only, not independent evidence authenticity."))
    lines.append(("R", 9, "  Proxy/NAT addresses behind Tailscale/Docker do not establish individual identity."))

    # Paginate (~48 lines per A4 page)
    pages: List[List[Tuple[str, int, str]]] = []
    per_page = 46
    for i in range(0, len(lines), per_page):
        pages.append(lines[i : i + per_page])
    if not pages:
        pages = [[("R", 10, "Empty report")]]

    objects: List[bytes] = []
    # 1: Catalog, 2: Pages, 3: Font Regular, 4: Font Bold
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    page_ids: List[int] = []
    next_id = 5
    page_objs: List[bytes] = []
    total_pages = len(pages)
    for idx, page_lines in enumerate(pages, 1):
        pid = next_id
        cid = next_id + 1
        next_id += 2
        page_ids.append(pid)
        stream_cmds = ["BT"]
        y = 795
        for style, size, txt in page_lines:
            font = "/F2" if style == "B" else "/F1"
            stream_cmds.append(f"{font} {size} Tf 48 {y} Td ({_pdf_escape(txt)}) Tj 0 0 Td")
            stream_cmds.append(f"1 0 0 1 0 0 Tm")
            y -= size + 5
        stream_cmds.append(f"/F1 8 Tf 48 28 Td (Honeynet SOC Confidential | Page {idx} of {total_pages}) Tj ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1", errors="replace")
        page_objs.append(
            f"{pid} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {cid} 0 R >>\nendobj\n".encode("ascii")
        )
        page_objs.append(
            f"{cid} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")
    objects.extend(page_objs)

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.write(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return buf.getvalue()


def _wrap(text: str, width: int) -> List[str]:
    words = text.split()
    if not words:
        return [""]
    out: List[str] = []
    cur = words[0]
    for w in words[1:]:
        if len(cur) + 1 + len(w) <= width:
            cur += " " + w
        else:
            out.append(cur)
            cur = w
    out.append(cur)
    return out


def render_csv_bytes(payload: Dict[str, Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["section", "key", "value"])
    writer.writerow(["meta", "report_id", spreadsheet_safe(payload["report_id"])])
    writer.writerow(["meta", "generated_at", spreadsheet_safe(payload["generated_at"])])
    writer.writerow(["meta", "report_type", spreadsheet_safe(payload["report_type"])])
    for field in ("date_from", "date_to", "target_id"):
        if payload.get(field):
            writer.writerow(["meta", field, spreadsheet_safe(payload[field])])
    for k, v in (payload.get("metrics") or {}).items():
        writer.writerow(["metrics", spreadsheet_safe(k), spreadsheet_safe(v)])
    for f in payload.get("findings") or []:
        writer.writerow(["finding", "detail", spreadsheet_safe(f)])
    return buf.getvalue().encode("utf-8")


def render_json_bytes(payload: Dict[str, Any]) -> bytes:
    return (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")


class ReportScopeError(ValueError):
    """Invalid range or unavailable report subject."""


def _utc(value: str) -> datetime:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise ReportScopeError("Use ISO dates for report boundaries.") from exc


def _report_metrics(db, *, start=None, end=None, session=None, source=None, alert=None):
    """Read one SQLite snapshot. Count session starts and timestamped activity independently."""
    params = dict(start=start, end=end, session=session, source=source, alert=alert)
    scope = """
        (:session IS NULL OR session_id = :session)
        AND (:source IS NULL OR source_ip = :source)
    """
    period = """
        AND (:start IS NULL OR julianday(timestamp) >= julianday(:start))
        AND (:end IS NULL OR julianday(timestamp) < julianday(:end))
    """
    alerts = scope + period + " AND (:alert IS NULL OR id = :alert)"
    with closing(get_connection(db)) as conn:
        conn.execute("BEGIN")
        sessions = conn.execute("""
            SELECT count(*) total_sessions, count(*) FILTER (WHERE status='active') active_sessions,
                   count(DISTINCT nullif(source_ip, '')) unique_observed_ips
            FROM sessions WHERE """ + scope + period.replace("timestamp", "start_time"), params).fetchone()
        events = conn.execute("""
            SELECT count(*) FILTER (WHERE event_type='cowrie.login.failed') failed_logins,
                   count(*) FILTER (WHERE event_type IN ('cowrie.command.input','cowrie.command.failed')) command_activity,
                   count(*) FILTER (WHERE event_type IN ('cowrie.session.file_download',
                       'cowrie.session.file_download.failed','cowrie.session.file_upload')) file_transfers
            FROM raw_events WHERE """ + scope + period, params).fetchone()
        total = conn.execute("SELECT count(*) FROM alerts WHERE " + alerts, params).fetchone()[0]
        recent = conn.execute(
            "SELECT id, alert_type, severity, session_id FROM alerts WHERE " + alerts
            + " ORDER BY julianday(timestamp) DESC, id DESC LIMIT 10", params,
        ).fetchall()
    return {**dict(sessions), **dict(events), "total_alerts": total}, recent


def build_report_payload(
    db_path: Optional[Union[str, Path]],
    *,
    report_type: str,
    target_id: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    tz_name: str = "UTC",
    use_ai: bool = False,
    ai_config: Optional[Tuple[str, str, str, str]] = None,
) -> Dict[str, Any]:
    target_db = Path(db_path) if db_path is not None else DB_PATH
    now = datetime.now(timezone.utc)
    now_utc = now.isoformat().replace("+00:00", "Z")
    report_id = f"rep-{now:%Y%m%d%H%M%S}-{secrets.token_hex(4)}"
    ai_summary = None
    if report_type in ("daily", "weekly", "custom"):
        if target_id:
            raise ReportScopeError("Choose a time period or an investigation target.")
        if report_type == "custom" and not (date_from and date_to):
            raise ReportScopeError("A custom report requires both dates.")
        end = _utc(date_to) if date_to else now
        try:
            start = _utc(date_from) if date_from else end - timedelta(days=7 if report_type == "weekly" else 1)
        except OverflowError as exc:
            raise ReportScopeError("Date outside supported range.") from exc
        if start >= end:
            raise ReportScopeError("The end time must follow the start.")
        date_from = start.isoformat().replace("+00:00", "Z")
        date_to = end.isoformat().replace("+00:00", "Z")
        metrics, alerts = _report_metrics(target_db, start=date_from, end=date_to)
        findings = [f"Alert #{a['id']}: {a['alert_type']} ({a['severity']}) session={a['session_id']}" for a in alerts]
    else:
        if not target_id or date_from or date_to:
            raise ReportScopeError("Choose an investigation target without a date range.")
        if report_type == "source":
            metrics, _ = _report_metrics(target_db, source=target_id)
            if not metrics["total_sessions"]:
                raise ReportScopeError("No sessions for this source.")
            findings = [f"Observed source {target_id} across {metrics['total_sessions']} sessions."]
            prof = get_source_intelligence_profile(target_db, target_id)
            if prof:
                findings.append(f"Techniques in the latest {prof['session_count']} sessions: {list(prof['techniques'])}")
        else:
            incident = report_type == "incident"
            inc = analyze_incident(target_db, "alert" if incident else "session", target_id, ai_config if use_ai else None)
            if not inc:
                raise ReportScopeError("No matching session or incident.")
            metrics, _ = _report_metrics(target_db, session=inc["session_id"], alert=target_id if incident else None)
            findings = inc["rule_findings"] + inc["verified_observations"]
            ai_summary = inc.get("ai_interpretation")

    return {
        "report_id": report_id,
        "title": f"{report_type.capitalize()} Security Report",
        "report_type": report_type,
        "target_id": target_id,
        "date_from": date_from,
        "date_to": date_to,
        "timezone": "UTC",
        "generated_at": now_utc,
        "executive_summary": (
            f"{metrics['total_sessions']} session starts ({metrics['active_sessions']} still active), "
            f"{metrics['failed_logins']} failed logins, {metrics['command_activity']} commands, "
            f"{metrics['total_alerts']} alerts."
        ),
        "metrics": metrics,
        "findings": findings,
        "ai_summary": ai_summary if ai_summary else ("Local AI unavailable or disabled" if use_ai else None),
    }


def generate_and_store_report(
    db_path: Optional[Union[str, Path]],
    operator_id: int,
    *,
    report_type: str,
    fmt: str,
    target_id: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    tz_name: str = "UTC",
    use_ai: bool = False,
    ai_config: Optional[Tuple[str, str, str, str]] = None,
) -> Dict[str, Any]:
    if report_type not in REPORT_TYPES:
        raise ValueError("Unsupported report_type")
    if fmt not in REPORT_FORMATS:
        raise ValueError("Unsupported format")
    target_db = Path(db_path) if db_path is not None else DB_PATH
    init_db(target_db)
    payload = build_report_payload(
        target_db,
        report_type=report_type,
        target_id=target_id,
        date_from=date_from,
        date_to=date_to,
        tz_name=tz_name,
        use_ai=use_ai,
        ai_config=ai_config,
    )
    raw = render_pdf_bytes(payload) if fmt == "pdf" else render_csv_bytes(payload) if fmt == "csv" else render_json_bytes(payload)
    digest = hashlib.sha256(raw).hexdigest()
    out_dir = _reports_dir(target_db)
    out_file = out_dir / f"{payload['report_id']}.{fmt}"
    out_file.write_bytes(raw)

    with closing(get_connection(target_db)) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO generated_reports(
                    id, operator_id, report_type, format, title, date_from, date_to,
                    timezone, target_id, sha256, file_path, size_bytes, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ready');
                """,
                (
                    payload["report_id"],
                    int(operator_id),
                    report_type,
                    fmt,
                    payload["title"],
                    payload["date_from"],
                    payload["date_to"],
                    payload["timezone"],
                    target_id,
                    digest,
                    out_file.name,
                    len(raw),
                ),
            )
            row = conn.execute("SELECT * FROM generated_reports WHERE id = ?;", (payload["report_id"],)).fetchone()
    return dict(row)


def list_reports(db_path: Optional[Union[str, Path]], operator_id: int, role: str) -> List[Dict[str, Any]]:
    target_db = Path(db_path) if db_path is not None else DB_PATH
    init_db(target_db)
    with closing(get_connection(target_db)) as conn:
        if role == "admin":
            rows = conn.execute("SELECT * FROM generated_reports ORDER BY created_at DESC LIMIT 100;").fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM generated_reports WHERE operator_id = ? ORDER BY created_at DESC LIMIT 100;",
                (int(operator_id),),
            ).fetchall()
    return [dict(r) for r in rows]


def get_report_file(db_path: Optional[Union[str, Path]], report_id: str, operator_id: int, role: str) -> Optional[Tuple[Dict[str, Any], Path]]:
    target_db = Path(db_path) if db_path is not None else DB_PATH
    with closing(get_connection(target_db)) as conn:
        row = conn.execute("SELECT * FROM generated_reports WHERE id = ?;", (report_id,)).fetchone()
        if row is None:
            return None
        if role != "admin" and int(row["operator_id"]) != int(operator_id):
            return None
        safe_name = Path(row["file_path"]).name
        full_path = (_reports_dir(target_db) / safe_name).resolve()
        if full_path.parent != _reports_dir(target_db).resolve() or not full_path.is_file():
            return None
        return dict(row), full_path


def delete_report(db_path: Optional[Union[str, Path]], report_id: str, operator_id: int, role: str) -> bool:
    target_db = Path(db_path) if db_path is not None else DB_PATH
    found = get_report_file(target_db, report_id, operator_id, role)
    if not found:
        return False
    _, full_path = found
    full_path.unlink(missing_ok=True)
    with closing(get_connection(target_db)) as conn:
        with conn:
            conn.execute("DELETE FROM generated_reports WHERE id = ?;", (report_id,))
    return True
