"""Phase 18/19 & Phase 23F — Automated Security Reports (PDF, CSV, JSON), Preview & Evidence Integrity."""

from __future__ import annotations

from contextlib import closing
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from config import DB_PATH, DEMO_MODE
from database import get_connection, init_db
from src.attack_mapping import evaluate_attack_candidates, session_attack_mapping
from src.copilot import analyze_incident
from src.export_security import spreadsheet_safe
from src.historical_correlation import get_source_intelligence_profile
from src.private_vpn_health import classify_source_ip

REPORT_TYPES = ("session", "incident", "source", "daily", "weekly", "custom")
REPORT_FORMATS = ("pdf", "csv", "json")
ALL_REPORT_SECTIONS = (
    "executive_summary",
    "incident_overview",
    "activity_timeline",
    "detection_findings",
    "mitre_attack",
    "historical_correlation",
    "local_ai",
    "recommendations",
    "evidence_integrity",
)

REPORT_TYPE_TITLES = {
    "session": "Session Security Report",
    "incident": "Incident Security Report",
    "source": "Source Security Report",
    "daily": "Daily Security Report",
    "weekly": "Weekly Security Report",
    "custom": "Custom Security Report",
}


def _reports_dir(db_path: Path) -> Path:
    d = db_path.parent / "reports"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


_PDF_UNICODE_MAP = str.maketrans({
    "\u2014": "-",
    "\u2013": "-",
    "\u2212": "-",
    "\u00b7": "|",
    "\u2022": "*",
    "\u2018": "'",
    "\u2019": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\u2026": "...",
    "\u2192": "->",
})


def _pdf_escape(text: str) -> str:
    normalized = str(text).translate(_PDF_UNICODE_MAP)
    cleaned = "".join(ch if (ch == "\t" or ord(ch) >= 32) else " " for ch in normalized)
    ascii_safe = cleaned.encode("cp1252", errors="replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(text: str, width: int) -> List[str]:
    words = str(text or "").split()
    if not words:
        return [""]
    out: List[str] = []
    cur = ""
    for w in words:
        while len(w) > width:
            if cur:
                out.append(cur)
                cur = ""
            out.append(w[:width])
            w = w[width:]
        if not cur:
            cur = w
        elif len(cur) + 1 + len(w) <= width:
            cur += " " + w
        else:
            out.append(cur)
            cur = w
    if cur:
        out.append(cur)
    return out or [""]


def _event_category(event_type: str) -> str:
    et = (event_type or "").lower()
    if "login" in et or "auth" in et:
        return "Authentication"
    if "command" in et:
        return "Command"
    if "file_" in et or "download" in et or "upload" in et:
        return "File Activity"
    if "connect" in et or "closed" in et or "version" in et or "kex" in et:
        return "Session Lifecycle"
    return "Telemetry"


def _normalize_sections(sections: Optional[Sequence[str]]) -> List[str]:
    if not sections:
        return list(ALL_REPORT_SECTIONS)
    valid = [s for s in ALL_REPORT_SECTIONS if s in set(sections)]
    return valid or list(ALL_REPORT_SECTIONS)


class _PdfBuilder:
    """Pure-Python A4 (595x842 pt) print-friendly white-background vector PDF 1.4 layout engine."""

    PAGE_W = 595
    PAGE_H = 842
    LEFT = 44
    RIGHT = 551
    WIDTH = RIGHT - LEFT  # 507 pt
    TOP = 786
    BOTTOM = 56

    def __init__(self, report_id: str, title: str, confidentiality: str) -> None:
        self.report_id = report_id
        self.title = title
        self.confidentiality = confidentiality
        self.pages: List[List[str]] = [[]]
        self.y = self.TOP

    @property
    def cmds(self) -> List[str]:
        return self.pages[-1]

    def new_page(self, *, continuation_note: Optional[str] = None) -> None:
        self.pages.append([])
        self.y = self.TOP
        # Subtle running header on continuation pages
        self.rect(self.LEFT, self.y - 16, self.WIDTH, 18, fill=(0.965, 0.972, 0.980), stroke=(0.875, 0.895, 0.922))
        self.text(
            self.LEFT + 8,
            self.y - 11,
            f"HONEYNET SECURITY REPORT  |  {self.report_id}",
            bold=True,
            size=7.5,
            color=(0.18, 0.21, 0.26),
        )
        if continuation_note:
            self.text(self.RIGHT - 150, self.y - 11, continuation_note[:34], bold=False, size=7.5, color=(0.42, 0.46, 0.53))
        self.y -= 28

    def ensure_space(self, needed: float) -> bool:
        if self.y - needed < self.BOTTOM:
            self.new_page()
            return True
        return False

    def text(
        self,
        x: float,
        y: float,
        txt: str,
        *,
        bold: bool = False,
        mono: bool = False,
        size: float = 9.0,
        color: Tuple[float, float, float] = (0.12, 0.14, 0.18),
    ) -> None:
        font = "/F3" if mono else ("/F2" if bold else "/F1")
        r, g, b = color
        self.cmds.append(
            f"BT {r:.3f} {g:.3f} {b:.3f} rg {font} {size:.1f} Tf 1 0 0 1 {x:.1f} {y:.1f} Tm ({_pdf_escape(txt)}) Tj ET"
        )

    def line(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        *,
        width: float = 0.6,
        color: Tuple[float, float, float] = (0.86, 0.88, 0.91),
    ) -> None:
        r, g, b = color
        self.cmds.append(f"{width:.2f} w {r:.3f} {g:.3f} {b:.3f} RG {x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S")

    def rect(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        *,
        fill: Optional[Tuple[float, float, float]] = None,
        stroke: Optional[Tuple[float, float, float]] = None,
        line_width: float = 0.6,
    ) -> None:
        if fill and stroke:
            fr, fg, fb = fill
            sr, sg, sb = stroke
            self.cmds.append(
                f"{line_width:.2f} w {fr:.3f} {fg:.3f} {fb:.3f} rg {sr:.3f} {sg:.3f} {sb:.3f} RG {x:.1f} {y:.1f} {w:.1f} {h:.1f} re B"
            )
        elif fill:
            fr, fg, fb = fill
            self.cmds.append(f"{fr:.3f} {fg:.3f} {fb:.3f} rg {x:.1f} {y:.1f} {w:.1f} {h:.1f} re f")
        elif stroke:
            sr, sg, sb = stroke
            self.cmds.append(f"{line_width:.2f} w {sr:.3f} {sg:.3f} {sb:.3f} RG {x:.1f} {y:.1f} {w:.1f} {h:.1f} re S")

    def draw_hexagon_logo(self, cx: float, cy: float, r: float) -> None:
        import math

        pts = []
        for i in range(6):
            ang = math.radians(30 + i * 60)
            pts.append((cx + r * math.cos(ang), cy + r * math.sin(ang)))
        # Outer graphite hex badge
        path = f"1.40 w 0.85 0.51 0.00 RG 0.99 0.96 0.90 rg {pts[0][0]:.1f} {pts[0][1]:.1f} m " + " ".join(
            f"{px:.1f} {py:.1f} l" for px, py in pts[1:]
        ) + " h B"
        self.cmds.append(path)
        # Inner core hex
        ir = r * 0.48
        ipts = [
            (cx + ir * math.cos(math.radians(30 + i * 60)), cy + ir * math.sin(math.radians(30 + i * 60)))
            for i in range(6)
        ]
        ipath = f"0.95 w 0.14 0.16 0.20 RG {ipts[0][0]:.1f} {ipts[0][1]:.1f} m " + " ".join(
            f"{px:.1f} {py:.1f} l" for px, py in ipts[1:]
        ) + " h S"
        self.cmds.append(ipath)

    def section_heading(self, num: int, title: str, *, min_body_space: float = 44.0) -> None:
        self.ensure_space(24.0 + min_body_space)
        self.y -= 6
        # Restrained amber left accent bar + clean graphite section header
        self.rect(self.LEFT, self.y - 14, 3.2, 14, fill=(0.88, 0.53, 0.00))
        self.text(self.LEFT + 10, self.y - 11, f"SECTION {num}  —  {title.upper()}", bold=True, size=9.8, color=(0.10, 0.12, 0.15))
        self.line(self.LEFT, self.y - 17, self.RIGHT, self.y - 17, width=0.6, color=(0.85, 0.88, 0.91))
        self.y -= 25

    def paragraph(
        self,
        txt: str,
        *,
        indent: float = 0.0,
        size: float = 8.8,
        bold: bool = False,
        color: Tuple[float, float, float] = (0.22, 0.25, 0.30),
        wrap_cols: int = 92,
    ) -> None:
        for wl in _wrap(txt, wrap_cols):
            self.ensure_space(size + 5)
            self.text(self.LEFT + indent, self.y - size, wl, bold=bold, size=size, color=color)
            self.y -= size + 4.2

    def kv_grid(self, pairs: Sequence[Tuple[str, str]]) -> None:
        col_w = (self.WIDTH - 10) / 2.0
        rows = [pairs[i : i + 2] for i in range(0, len(pairs), 2)]
        for row in rows:
            max_lines = 1
            wrapped_cells: List[Tuple[str, List[str]]] = []
            for label, val in row:
                wlines = _wrap(str(val if val not in (None, "") else "—"), 40)
                max_lines = max(max_lines, len(wlines))
                wrapped_cells.append((label, wlines))
            row_h = 16 + max_lines * 11
            self.ensure_space(row_h + 4)
            for c_idx, (label, wlines) in enumerate(wrapped_cells):
                cx = self.LEFT + c_idx * (col_w + 10)
                self.rect(cx, self.y - row_h, col_w, row_h, fill=(0.976, 0.980, 0.986), stroke=(0.88, 0.90, 0.93))
                self.text(cx + 8, self.y - 11, label.upper(), bold=True, size=6.8, color=(0.43, 0.47, 0.54))
                ty = self.y - 22
                for wl in wlines:
                    self.text(cx + 8, ty, wl, mono=True, size=8.0, color=(0.12, 0.14, 0.18))
                    ty -= 10.5
            self.y -= row_h + 5

    def table(
        self,
        columns: Sequence[Tuple[str, float, int, bool]],
        rows: Sequence[Sequence[str]],
        *,
        section_label: str = "Continued",
    ) -> None:
        """Draw bordered table with automatic repeating column headers across page breaks.

        columns: [(header_label, width_pt, wrap_chars, is_mono), ...]
        """
        header_h = 18.0

        def draw_header() -> None:
            self.rect(self.LEFT, self.y - header_h, self.WIDTH, header_h, fill=(0.945, 0.953, 0.965), stroke=(0.83, 0.86, 0.90))
            cx = self.LEFT
            for h_label, w_pt, _, _ in columns:
                self.text(cx + 5, self.y - 12, h_label.upper(), bold=True, size=7.0, color=(0.25, 0.29, 0.35))
                cx += w_pt
            self.y -= header_h

        self.ensure_space(header_h + 22.0)
        draw_header()

        for r_idx, row in enumerate(rows):
            wrapped_cols: List[List[str]] = []
            max_lines = 1
            for c_idx, (_, _, wrap_chars, _) in enumerate(columns):
                cell_val = str(row[c_idx]) if c_idx < len(row) else ""
                wlines = _wrap(cell_val, wrap_chars)
                max_lines = max(max_lines, len(wlines))
                wrapped_cols.append(wlines)
            row_h = 7.0 + max_lines * 10.2
            if self.y - row_h < self.BOTTOM:
                self.new_page(continuation_note=section_label)
                draw_header()
            bg = (1.0, 1.0, 1.0) if r_idx % 2 == 0 else (0.984, 0.987, 0.992)
            self.rect(self.LEFT, self.y - row_h, self.WIDTH, row_h, fill=bg, stroke=(0.89, 0.91, 0.94))
            cx = self.LEFT
            for c_idx, (_, w_pt, _, is_mono) in enumerate(columns):
                ty = self.y - 10.5
                for wl in wrapped_cols[c_idx]:
                    self.text(cx + 5, ty, wl, mono=is_mono, size=7.6 if is_mono else 7.9, color=(0.14, 0.17, 0.21))
                    ty -= 10.0
                cx += w_pt
            self.y -= row_h
        self.y -= 6

    def build(self) -> bytes:
        total_pages = len(self.pages)
        objects: List[bytes] = []
        # 1: Catalog, 2: Pages, 3: Helvetica, 4: Helvetica-Bold, 5: Courier
        objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
        page_ids: List[int] = []
        next_id = 6
        page_objs: List[bytes] = []

        for idx, page_cmds in enumerate(self.pages, 1):
            pid = next_id
            cid = next_id + 1
            next_id += 2
            page_ids.append(pid)
            footer_cmds = [
                f"0.50 w 0.85 0.88 0.91 RG {self.LEFT:.1f} 42.0 m {self.RIGHT:.1f} 42.0 l S",
                f"BT 0.42 0.46 0.53 rg /F1 7.5 Tf 1 0 0 1 {self.LEFT:.1f} 30.0 Tm ({_pdf_escape(self.confidentiality)}) Tj ET",
                f"BT 0.30 0.34 0.40 rg /F2 7.5 Tf 1 0 0 1 {self.RIGHT - 62:.1f} 30.0 Tm (Page {idx} of {total_pages}) Tj ET",
            ]
            stream_bytes = "\n".join([*page_cmds, *footer_cmds]).encode("latin-1", errors="replace")
            page_objs.append(
                f"{pid} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.PAGE_W} {self.PAGE_H}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {cid} 0 R >>\nendobj\n".encode("ascii")
            )
            page_objs.append(
                f"{cid} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
                + stream_bytes
                + b"\nendstream\nendobj\n"
            )

        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>\nendobj\n".encode("ascii"))
        objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n")
        objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n")
        objects.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>\nendobj\n")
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


def render_pdf_bytes(payload: Dict[str, Any]) -> bytes:
    """Render a print-friendly white-background A4 cybersecurity report with graphite typography and amber accents."""
    confidentiality = str(payload.get("confidentiality") or "Honeynet SOC Confidential — Authorized Defensive Research Only")
    pdf = _PdfBuilder(str(payload["report_id"]), str(payload["title"]), confidentiality)
    sections = set(_normalize_sections(payload.get("included_sections")))

    # --- COVER HEADER BLOCK ---
    pdf.rect(pdf.LEFT, pdf.y - 62, pdf.WIDTH, 62, fill=(0.980, 0.984, 0.990), stroke=(0.85, 0.88, 0.92))
    pdf.rect(pdf.LEFT, pdf.y - 3.0, pdf.WIDTH, 3.0, fill=(0.90, 0.54, 0.00))
    pdf.draw_hexagon_logo(pdf.LEFT + 24, pdf.y - 32, 13.0)
    pdf.text(pdf.LEFT + 46, pdf.y - 21, f"HONEYNET SECURITY REPORT - {payload['title']}", bold=True, size=12.5, color=(0.08, 0.10, 0.13))
    pdf.text(
        pdf.LEFT + 46,
        pdf.y - 35,
        "Intelligent Honeypot Telemetry, Behavioral Analysis & Evidence Integrity Record",
        size=8.3,
        color=(0.35, 0.39, 0.46),
    )
    pdf.text(pdf.LEFT + 46, pdf.y - 49, confidentiality.upper(), bold=True, size=7.0, color=(0.72, 0.43, 0.00))
    pdf.y -= 72

    period_label = (
        f"{payload.get('date_from')} to {payload.get('date_to')}"
        if payload.get("date_from") or payload.get("date_to")
        else f"Scoped Target ({payload.get('target_id') or payload['report_type']})"
    )
    pdf.kv_grid(
        [
            ("Report Identifier", str(payload["report_id"])),
            ("Generated Timestamp (UTC)", f"{payload['generated_at']} ({payload.get('timezone', 'UTC')})"),
            ("Report Category & Scope", f"{str(payload['report_type']).upper()}  |  {payload.get('target_id') or 'Time-Window Aggregate'}"),
            ("Reporting Period (UTC)", period_label),
            ("Environment", str(payload.get("environment") or "OPERATIONAL WORKSPACE")),
            ("Active Filters", str(payload.get("filter_summary") or "Unfiltered scope")),
        ]
    )

    sec_num = 1
    metrics = payload.get("metrics") or {}
    dist = payload.get("classification_distribution") or {}

    # SECTION 1 — EXECUTIVE SUMMARY
    if "executive_summary" in sections:
        pdf.section_heading(sec_num, "Executive Summary", min_body_space=68)
        sec_num += 1
        kpi_items = [
            ("Observed Sessions", f"{metrics.get('total_sessions', 0)} ({metrics.get('active_sessions', 0)} active)"),
            ("Command Activity", f"{metrics.get('command_activity', 0)} ({metrics.get('file_transfers', 0)} file xfer)"),
            ("Failed Logins", str(metrics.get("failed_logins", 0))),
            ("Security Alerts", str(metrics.get("total_alerts", 0))),
        ]
        box_w = (pdf.WIDTH - 24) / 4.0
        pdf.ensure_space(42)
        for idx, (k_label, k_val) in enumerate(kpi_items):
            bx = pdf.LEFT + idx * (box_w + 8)
            pdf.rect(bx, pdf.y - 36, box_w, 36, fill=(0.972, 0.976, 0.984), stroke=(0.86, 0.89, 0.92))
            pdf.text(bx + 7, pdf.y - 12, k_label.upper(), bold=True, size=6.6, color=(0.42, 0.46, 0.53))
            pdf.text(bx + 7, pdf.y - 27, k_val, bold=True, mono=True, size=9.4, color=(0.10, 0.12, 0.16))
        pdf.y -= 44
        pdf.paragraph(str(payload.get("executive_summary") or "No activity recorded in the selected scope."))
        if dist:
            dist_line = (
                f"Classification Distribution — Malicious: {dist.get('MALICIOUS', 0)}  |  "
                f"Suspicious: {dist.get('SUSPICIOUS', 0)}  |  Benign: {dist.get('BENIGN', 0)}  |  "
                f"Unclassified: {dist.get('UNCLASSIFIED', 0)}"
            )
            pdf.paragraph(dist_line, bold=True, size=8.3, color=(0.18, 0.21, 0.26))

    # SECTION 2 — INCIDENT OVERVIEW
    if "incident_overview" in sections:
        pdf.section_heading(sec_num, "Incident & Scope Overview", min_body_space=56)
        sec_num += 1
        ov = payload.get("incident_overview") or {}
        if ov.get("session_id"):
            dur = f"{ov.get('duration_sec', 0):.1f}s" if isinstance(ov.get("duration_sec"), (int, float)) else str(ov.get("duration_sec") or "0s")
            pdf.kv_grid(
                [
                    ("Session Identifier", str(ov.get("session_id"))),
                    ("Session Lifecycle Status", str(ov.get("status") or "unknown").upper()),
                    ("Observed Source Address", f"{ov.get('observed_source') or '—'} ({ov.get('source_attribution') or 'unverified'})"),
                    ("Protocol & Sensor", f"{str(ov.get('protocol') or 'ssh').upper()}  |  {ov.get('sensor') or 'default'}"),
                    ("Start Time (UTC)", str(ov.get("start_time") or "—")),
                    ("End Time & Duration", f"{ov.get('end_time') or 'Active / Open'}  ({dur})"),
                ]
            )
        else:
            pdf.kv_grid(
                [
                    ("Scope Mode", str(ov.get("scope_mode") or payload["report_type"]).upper()),
                    ("Unique Observed Sources", str(metrics.get("unique_observed_ips", 0))),
                    ("Observed Sensors", ", ".join(ov.get("observed_sensors") or []) or "None in window"),
                    ("Recorded Raw Events", str(ov.get("total_events", 0))),
                ]
            )
            top_sessions = ov.get("top_sessions") or []
            if top_sessions:
                pdf.table(
                    [
                        ("Session ID", 132, 22, True),
                        ("Observed Source", 100, 17, True),
                        ("Start (UTC)", 125, 22, True),
                        ("Class", 75, 12, False),
                        ("Cmd / Auth", 75, 12, True),
                    ],
                    [
                        [
                            str(s.get("session_id") or "—"),
                            str(s.get("source_ip") or "—"),
                            str(s.get("start_time") or "—"),
                            str(s.get("predicted_label") or "UNCLASSIFIED"),
                            f"{s.get('commands_count', 0)} / {s.get('login_attempts', 0)}",
                        ]
                        for s in top_sessions[:12]
                    ],
                    section_label="Incident Overview",
                )

    # SECTION 3 — ACTIVITY TIMELINE
    if "activity_timeline" in sections:
        pdf.section_heading(sec_num, "Activity Timeline", min_body_space=52)
        sec_num += 1
        timeline = payload.get("activity_timeline") or []
        total_tl = int(payload.get("activity_timeline_total") or len(timeline))
        if not timeline:
            pdf.paragraph(
                "No timestamped raw telemetry events were recorded within the selected report scope (sparse or empty period)."
            )
        else:
            if total_tl > len(timeline):
                pdf.paragraph(
                    f"Showing {len(timeline)} chronological evidence events out of {total_tl} recorded in scope (redacted metadata only; raw payloads excluded).",
                    size=8.1,
                    color=(0.38, 0.42, 0.49),
                )
            single_session = payload.get("report_type") in ("session", "incident")
            pdf.table(
                [
                    ("Event #", 46, 8, True),
                    ("Timestamp (UTC)", 122, 22, True),
                    ("Category", 84, 15, False),
                    ("Cowrie Event Type", 150, 30, True),
                    ("Sensor" if single_session else "Session / Sensor", 105, 21, True),
                ],
                [
                    [
                        f"#{ev.get('event_id')}",
                        str(ev.get("timestamp") or "-"),
                        str(ev.get("category") or "Telemetry"),
                        str(ev.get("event_type") or "-"),
                        str(ev.get("sensor") or "lab")
                        if single_session
                        else f"{str(ev.get('session_id') or '-')[:12]} | {ev.get('sensor') or 'lab'}",
                    ]
                    for ev in timeline
                ],
                section_label="Activity Timeline",
            )

    # SECTION 4 — DETECTION FINDINGS
    if "detection_findings" in sections:
        pdf.section_heading(sec_num, "Detection Findings", min_body_space=50)
        sec_num += 1
        ml = payload.get("ml_assessment")
        if ml:
            score_str = f"{ml['score']:.4f}" if isinstance(ml.get("score"), (int, float)) else "Unscored"
            rev_str = "Required" if ml.get("review_required") else "Not flagged"
            pdf.kv_grid(
                [
                    ("ML Predicted Classification", str(ml.get("label") or "UNCLASSIFIED")),
                    ("Uncalibrated Tree-Vote Support", f"{score_str}  |  Analyst Review: {rev_str}"),
                ]
            )
            pdf.paragraph(f"Calibration Note: {ml.get('limitation') or 'Uncalibrated Random Forest vote ratio, not a probability.'}", size=8.1)
        findings = payload.get("findings") or []
        if findings:
            for item in findings[:30]:
                pdf.paragraph(f"- {item}", indent=6, size=8.4)
        else:
            pdf.paragraph("No rule-based alert triggers or behavioral anomalies were recorded in this scope.")

    # SECTION 5 — MITRE ATT&CK
    if "mitre_attack" in sections:
        pdf.section_heading(sec_num, "MITRE ATT&CK Behavioral Candidates", min_body_space=52)
        sec_num += 1
        pdf.paragraph(
            "Uncertainty Notice: Technique mappings below represent rule-matched behavioral CANDIDATES observed in an emulated Cowrie shell, NOT confirmed host compromise or verified adversary execution.",
            size=8.1,
            color=(0.38, 0.42, 0.49),
        )
        candidates = payload.get("mitre_candidates") or []
        if not candidates:
            pdf.paragraph("No MITRE ATT&CK technique candidates met deterministic evidence thresholds for this scope.")
        else:
            pdf.table(
                [
                    ("Technique", 68, 11, True),
                    ("Name & Tactic", 150, 26, False),
                    ("Status", 95, 16, False),
                    ("Supporting Evidence", 194, 33, True),
                ],
                [
                    [
                        str(c.get("technique_id") or "—"),
                        f"{c.get('technique_name') or '—'} ({c.get('tactic') or c.get('tactic_id') or '—'})",
                        "CANDIDATE (Unconfirmed)",
                        str(c.get("evidence_summary") or c.get("observation") or "Rule threshold matched"),
                    ]
                    for c in candidates
                ],
                section_label="MITRE ATT&CK Candidates",
            )

    # SECTION 6 — HISTORICAL CORRELATION
    if "historical_correlation" in sections:
        pdf.section_heading(sec_num, "Historical Correlation & Attribution Limits", min_body_space=48)
        sec_num += 1
        matches = payload.get("historical_matches") or []
        if not matches:
            pdf.paragraph("No correlated historical sessions met behavioral similarity thresholds for this scope.")
        else:
            pdf.table(
                [
                    ("Related Session", 118, 20, True),
                    ("Similarity", 62, 10, True),
                    ("Started (UTC)", 122, 21, True),
                    ("Shared Traits / Differences", 205, 35, False),
                ],
                [
                    [
                        str(hm.get("session_id") or "—"),
                        f"{hm.get('similarity_score', 0)}/100",
                        str(hm.get("start_time") or "N/A"),
                        "Shared: "
                        + (", ".join((hm.get("matching_features") or [])[:3]) or "behavioral profile")
                        + (
                            f" | Diff: {', '.join((hm.get('differences') or [])[:2])}"
                            if hm.get("differences")
                            else ""
                        ),
                    ]
                    for hm in matches[:8]
                ],
                section_label="Historical Correlation",
            )
        pdf.paragraph(
            "Attribution Limitation: Observed loopback, Docker bridge, Tailscale Serve proxy, or NAT peer IP addresses never establish individual identity or single-actor continuity.",
            size=8.1,
            color=(0.38, 0.42, 0.49),
        )

    # SECTION 7 — LOCAL AI ASSESSMENT
    if "local_ai" in sections:
        pdf.section_heading(sec_num, "Local AI Assessment (Advisory)", min_body_space=46)
        sec_num += 1
        ai_info = payload.get("ai_assessment") or {}
        if ai_info.get("included") and payload.get("ai_summary"):
            pdf.paragraph(
                "[AI-GENERATED ADVISORY INTERPRETATION — EXISTING AUTHORIZED REVIEW]",
                bold=True,
                size=8.2,
                color=(0.72, 0.43, 0.00),
            )
            pdf.paragraph(str(payload["ai_summary"]), indent=6, size=8.5)
        else:
            pdf.paragraph(
                str(
                    ai_info.get("note")
                    or "No existing authorized Local AI review was included for this export. Local Ollama is never invoked automatically during report generation, and no AI findings are fabricated when unavailable."
                ),
                size=8.3,
                color=(0.35, 0.39, 0.46),
            )

    # Annotations if present
    if payload.get("annotations"):
        pdf.section_heading(sec_num, "Analyst Annotations & Bookmarks", min_body_space=44)
        sec_num += 1
        for ann in payload["annotations"][:20]:
            ev_ref = f" (Event #{ann['event_id']})" if ann.get("event_id") else ""
            pdf.paragraph(
                f"[{ann.get('created_at')}] {ann.get('operator_name')} [{ann.get('kind')}{ev_ref}]: {ann.get('body')}",
                indent=6,
                size=8.3,
            )

    # SECTION 8 — DEFENSIVE RECOMMENDATIONS
    if "recommendations" in sections:
        pdf.section_heading(sec_num, "Defensive Recommendations", min_body_space=46)
        sec_num += 1
        for act in payload.get("recommended_actions") or [
            "Verify chronological raw_events and MITRE ATT&CK candidate evidence in Session Inspector.",
            "Maintain container isolation, loopback/Tailscale private bindings, and credential redaction.",
        ]:
            pdf.paragraph(f"- {act}", indent=6, size=8.5)

    # SECTION 9 — EVIDENCE INTEGRITY
    if "evidence_integrity" in sections:
        pdf.section_heading(sec_num, "Evidence Integrity & Collection Boundaries", min_body_space=64)
        sec_num += 1
        integ = payload.get("evidence_integrity") or {}
        pdf.kv_grid(
            [
                ("Export Scope Fingerprint (SHA-256)", str(integ.get("payload_sha256") or "Computed at storage")),
                ("Verification Algorithm", "SHA-256 (Verify downloaded file hash in Reports table)"),
                ("Scoped Evidence Volume", f"{integ.get('session_count', metrics.get('total_sessions', 0))} sessions  |  {integ.get('event_count', 0)} events"),
                ("Evidence Event ID Range", str(integ.get("event_id_range") or "No events in scope")),
            ]
        )
        pdf.paragraph(
            "Redaction & Security Guarantee: Passwords, session tokens, MFA secrets, recovery codes, HMAC keys, and raw untrusted event payloads are excluded from report exports.",
            size=8.1,
        )
        pdf.paragraph(
            "Integrity Limitation: SHA-256 checksums verify exported file consistency against post-export modification, not independent cryptographic non-repudiation of upstream sensor logs.",
            size=8.1,
            color=(0.38, 0.42, 0.49),
        )

    return pdf.build()


def render_csv_bytes(payload: Dict[str, Any]) -> bytes:
    sections = set(_normalize_sections(payload.get("included_sections")))
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["section", "key", "value"])
    writer.writerow(["meta", "report_id", spreadsheet_safe(payload["report_id"])])
    writer.writerow(["meta", "title", spreadsheet_safe(payload["title"])])
    writer.writerow(["meta", "generated_at", spreadsheet_safe(payload["generated_at"])])
    writer.writerow(["meta", "report_type", spreadsheet_safe(payload["report_type"])])
    writer.writerow(["meta", "environment", spreadsheet_safe(payload.get("environment", ""))])
    for field in ("date_from", "date_to", "target_id", "filter_summary"):
        if payload.get(field):
            writer.writerow(["meta", field, spreadsheet_safe(payload[field])])
    if "executive_summary" in sections:
        for k, v in (payload.get("metrics") or {}).items():
            writer.writerow(["metrics", spreadsheet_safe(k), spreadsheet_safe(v)])
        for k, v in (payload.get("classification_distribution") or {}).items():
            writer.writerow(["classification_distribution", spreadsheet_safe(k), spreadsheet_safe(v)])
    if "detection_findings" in sections:
        for f in payload.get("findings") or []:
            writer.writerow(["finding", "detail", spreadsheet_safe(f)])
    if "mitre_attack" in sections:
        for c in payload.get("mitre_candidates") or []:
            writer.writerow([
                "mitre_candidate",
                spreadsheet_safe(c.get("technique_id", "")),
                spreadsheet_safe(f"{c.get('technique_name', '')} [CANDIDATE] {c.get('evidence_summary', '')}"),
            ])
    if "activity_timeline" in sections:
        for ev in payload.get("activity_timeline") or []:
            writer.writerow([
                "timeline_event",
                spreadsheet_safe(f"#{ev.get('event_id')}@{ev.get('timestamp')}"),
                spreadsheet_safe(f"{ev.get('event_type')} session={ev.get('session_id')} sensor={ev.get('sensor')}"),
            ])
    for ann in payload.get("annotations") or []:
        writer.writerow([
            "annotation",
            spreadsheet_safe(f"{ann.get('operator_name')}:{ann.get('kind')}"),
            spreadsheet_safe(ann.get("body", "")),
        ])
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


def _lookup_existing_authorized_ai_review(
    db_path: Path,
    *,
    session_id: Optional[str],
    operator_id: Optional[int],
    owner_token_hash: Optional[str],
) -> Optional[Dict[str, str]]:
    """Return ONLY an existing authorized AI review result without ever invoking Ollama."""
    if DEMO_MODE or not session_id:
        return None
    # 1. Check in-memory operator-bound local ATT&CK review job cache
    try:
        from src import dashboard_review as review

        cached = review.reviews.latest_for_session(owner_token_hash, session_id)
        if cached:
            selected = cached.get("selected") or []
            status = cached.get("status", "validated")
            summary = (
                f"Existing authorized local model review ({status}): validated ATT&CK technique candidates "
                + (", ".join(selected) if selected else "none selected (model abstained)")
                + "."
            )
            return {"source": "local_attack_review", "summary": summary}
    except Exception:
        pass

    # 2. Check persisted operator-owned Copilot messages explicitly citing this session
    if operator_id is not None:
        try:
            with closing(get_connection(db_path)) as conn:
                rows = conn.execute(
                    """
                    SELECT m.content, m.citations_json, m.created_at
                    FROM copilot_messages m
                    JOIN copilot_conversations c ON c.id = m.conversation_id
                    WHERE c.operator_id = ? AND m.role = 'assistant'
                    ORDER BY m.id DESC
                    LIMIT 30;
                    """,
                    (int(operator_id),),
                ).fetchall()
            for r in rows:
                content = str(r["content"] or "").strip()
                if not content or content.startswith("[Deterministic fallback"):
                    continue
                try:
                    cites = json.loads(r["citations_json"] or "{}")
                except ValueError:
                    cites = {}
                if session_id in (cites.get("sessions") or []):
                    return {
                        "source": "copilot_conversation",
                        "summary": f"Recorded Copilot note ({r['created_at']} UTC): {content[:480]}",
                    }
        except Exception:
            pass
    return None


def _report_metrics(
    db: Path,
    *,
    start: Optional[str] = None,
    end: Optional[str] = None,
    session: Optional[str] = None,
    source: Optional[str] = None,
    alert: Optional[str] = None,
    classification_filter: Optional[str] = None,
    severity_filter: Optional[str] = None,
    sensor_filter: Optional[str] = None,
) -> Dict[str, Any]:
    """Read one SQLite snapshot. Count session starts, classifications, timeline events, and alerts."""
    from database import coarse_iso_bounds, datetime_to_epoch_us

    start_dt = _utc(start) if start else None
    end_dt = _utc(end) if end else None
    start_us = datetime_to_epoch_us(start_dt) if start_dt is not None else None
    end_us = datetime_to_epoch_us(end_dt) if end_dt is not None else None
    coarse_low, coarse_high = coarse_iso_bounds(start_dt, end_dt)

    cls_norm = (classification_filter or "ALL").upper()
    if cls_norm not in ("ALL", "MALICIOUS", "SUSPICIOUS", "BENIGN", "FLAGGED"):
        cls_norm = "ALL"
    sev_norm = (severity_filter or "ALL").upper()
    if sev_norm not in ("ALL", "CRITICAL", "HIGH", "WARNING", "INFO"):
        sev_norm = "ALL"
    sens_norm = (sensor_filter or "").strip()
    if not sens_norm or sens_norm.upper() == "ALL":
        sens_norm = None

    params: Dict[str, Any] = dict(
        start_us=start_us,
        end_us=end_us,
        coarse_low=coarse_low,
        coarse_high=coarse_high,
        session=session,
        source=source,
        alert=alert,
        sensor=sens_norm,
        cls=cls_norm,
        sev=sev_norm,
    )
    base_scope = """
        (:session IS NULL OR session_id = :session)
        AND (:source IS NULL OR source_ip = :source)
        AND (:sensor IS NULL OR sensor = :sensor)
    """
    cls_clause = """
        AND (
            :cls = 'ALL'
            OR (:cls = 'FLAGGED' AND predicted_label IN ('MALICIOUS', 'SUSPICIOUS'))
            OR (:cls IN ('MALICIOUS', 'SUSPICIOUS', 'BENIGN') AND predicted_label = :cls)
        )
    """
    sess_where = (
        base_scope
        + cls_clause
        + """
        AND (:coarse_low IS NULL OR start_time >= :coarse_low)
        AND (:coarse_high IS NULL OR start_time < :coarse_high)
        AND (:start_us IS NULL OR ts_us(start_time) >= :start_us)
        AND (:end_us IS NULL OR ts_us(start_time) < :end_us)
    """
    )
    ev_session_subquery = (
        " AND session_id IN (SELECT session_id FROM sessions WHERE 1=1 " + cls_clause + ")"
        if cls_norm != "ALL"
        else ""
    )
    ev_where = (
        base_scope
        + ev_session_subquery
        + """
        AND (:coarse_low IS NULL OR timestamp >= :coarse_low)
        AND (:coarse_high IS NULL OR timestamp < :coarse_high)
        AND (:start_us IS NULL OR ts_us(timestamp) >= :start_us)
        AND (:end_us IS NULL OR ts_us(timestamp) < :end_us)
    """
    )
    alert_where = (
        """
        (:session IS NULL OR session_id = :session)
        AND (:source IS NULL OR source_ip = :source)
        AND (:alert IS NULL OR id = :alert)
        AND (:sev = 'ALL' OR severity = :sev)
        AND (:start_us IS NULL OR ts_us(COALESCE(NULLIF(timestamp, ''), created_at)) >= :start_us)
        AND (:end_us IS NULL OR ts_us(COALESCE(NULLIF(timestamp, ''), created_at)) < :end_us)
    """
        + (
            " AND (:sensor IS NULL OR session_id IN (SELECT session_id FROM sessions WHERE sensor = :sensor))"
            if sens_norm
            else ""
        )
        + ev_session_subquery
    )

    with closing(get_connection(db)) as conn:
        conn.execute("BEGIN")
        sessions = conn.execute(
            """
            SELECT count(*) total_sessions,
                   count(*) FILTER (WHERE status='active') active_sessions,
                   count(DISTINCT nullif(source_ip, '')) unique_observed_ips,
                   count(*) FILTER (WHERE predicted_label='MALICIOUS') malicious_count,
                   count(*) FILTER (WHERE predicted_label='SUSPICIOUS') suspicious_count,
                   count(*) FILTER (WHERE predicted_label='BENIGN') benign_count,
                   count(*) FILTER (WHERE predicted_label IS NULL OR predicted_label NOT IN ('MALICIOUS','SUSPICIOUS','BENIGN')) unclassified_count
            FROM sessions WHERE """
            + sess_where,
            params,
        ).fetchone()
        top_sessions = conn.execute(
            """
            SELECT session_id, source_ip, protocol, sensor, start_time, end_time, status,
                   duration_sec, login_attempts, login_successes, commands_count, downloads_count,
                   predicted_label, ml_score
            FROM sessions WHERE """
            + sess_where
            + " ORDER BY ts_us(start_time) DESC, session_id DESC LIMIT 12",
            params,
        ).fetchall()
        events = conn.execute(
            """
            SELECT count(*) total_events,
                   MIN(id) min_event_id,
                   MAX(id) max_event_id,
                   count(*) FILTER (WHERE event_type='cowrie.login.failed') failed_logins,
                   count(*) FILTER (WHERE event_type='cowrie.command.input') command_attempts,
                   count(*) FILTER (WHERE event_type='cowrie.command.failed') command_failures,
                   count(*) FILTER (WHERE event_type IN ('cowrie.session.file_download',
                       'cowrie.session.file_download.failed','cowrie.session.file_upload')) file_transfers
            FROM raw_events WHERE """
            + ev_where,
            params,
        ).fetchone()
        timeline_rows = conn.execute(
            """
            SELECT id, timestamp, event_type, session_id, source_ip, sensor
            FROM raw_events WHERE """
            + ev_where
            + " ORDER BY ts_us(timestamp) ASC, id ASC LIMIT 80",
            params,
        ).fetchall()
        sensor_rows = conn.execute(
            "SELECT DISTINCT sensor FROM raw_events WHERE sensor IS NOT NULL AND sensor != '' AND " + ev_where + " ORDER BY sensor ASC LIMIT 12",
            params,
        ).fetchall()
        total_alerts = conn.execute("SELECT count(*) FROM alerts WHERE " + alert_where, params).fetchone()[0]
        recent_alerts = conn.execute(
            "SELECT id, alert_type, severity, session_id, timestamp FROM alerts WHERE "
            + alert_where
            + " ORDER BY ts_us(COALESCE(NULLIF(timestamp, ''), created_at)) DESC, id DESC LIMIT 15",
            params,
        ).fetchall()

        mitre_by_tid: Dict[str, Dict[str, Any]] = {}
        for s_row in top_sessions[:8]:
            for cand in evaluate_attack_candidates(conn, s_row["session_id"]):
                tid = cand["technique_id"]
                ev_ids = [f"#{e['raw_event_id']}" for e in (cand.get("evidence") or [])[:4]]
                if tid not in mitre_by_tid:
                    mitre_by_tid[tid] = {
                        "technique_id": tid,
                        "technique_name": cand["technique_name"],
                        "tactic": cand["tactic"],
                        "tactic_id": cand["tactic_id"],
                        "mapping_status": "candidate",
                        "observation": cand["observation"],
                        "evidence_refs": list(ev_ids),
                        "session_count": 1,
                    }
                else:
                    mitre_by_tid[tid]["session_count"] += 1
                    for er in ev_ids:
                        if er not in mitre_by_tid[tid]["evidence_refs"] and len(mitre_by_tid[tid]["evidence_refs"]) < 6:
                            mitre_by_tid[tid]["evidence_refs"].append(er)

    sess_dict = dict(sessions)
    dist = {
        "MALICIOUS": int(sess_dict.pop("malicious_count") or 0),
        "SUSPICIOUS": int(sess_dict.pop("suspicious_count") or 0),
        "BENIGN": int(sess_dict.pop("benign_count") or 0),
        "UNCLASSIFIED": int(sess_dict.pop("unclassified_count") or 0),
    }
    ev_dict = dict(events)
    total_events = int(ev_dict.pop("total_events") or 0)
    min_eid = ev_dict.pop("min_event_id")
    max_eid = ev_dict.pop("max_event_id")
    cmd_attempts = int(ev_dict.pop("command_attempts") or 0)
    cmd_failures = int(ev_dict.pop("command_failures") or 0)
    ev_dict["command_activity"] = cmd_attempts if cmd_attempts > 0 else cmd_failures
    ev_dict["command_failures"] = cmd_failures

    mitre_list = []
    for item in mitre_by_tid.values():
        refs = ", ".join(item["evidence_refs"]) if item["evidence_refs"] else "rule threshold"
        item["evidence_summary"] = f"{item['observation']} (Events: {refs}; Sessions: {item['session_count']})"
        mitre_list.append(item)

    return {
        "metrics": {**sess_dict, **ev_dict, "total_alerts": int(total_alerts or 0)},
        "classification_distribution": dist,
        "alerts": [dict(r) for r in recent_alerts],
        "top_sessions": [dict(r) for r in top_sessions],
        "timeline": [
            {
                "event_id": int(r["id"]),
                "timestamp": r["timestamp"],
                "category": _event_category(r["event_type"]),
                "event_type": r["event_type"],
                "session_id": r["session_id"],
                "observed_source": r["source_ip"] or "",
                "sensor": r["sensor"] or "default",
            }
            for r in timeline_rows
        ],
        "total_events": total_events,
        "event_id_range": f"#{min_eid} .. #{max_eid}" if min_eid is not None and max_eid is not None else "No events in scope",
        "observed_sensors": [r["sensor"] for r in sensor_rows],
        "mitre_candidates": mitre_list,
    }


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
    classification_filter: Optional[str] = None,
    severity_filter: Optional[str] = None,
    sensor_filter: Optional[str] = None,
    included_sections: Optional[Sequence[str]] = None,
    operator_id: Optional[int] = None,
    owner_token_hash: Optional[str] = None,
) -> Dict[str, Any]:
    del ai_config  # Local AI is never invoked automatically during export.
    if report_type not in REPORT_TYPES:
        raise ReportScopeError("Unsupported report type.")
    target_db = Path(db_path) if db_path is not None else DB_PATH
    now = datetime.now(timezone.utc)
    now_utc = now.isoformat().replace("+00:00", "Z")
    report_id = f"rep-{now:%Y%m%d%H%M%S}-{secrets.token_hex(4)}"
    sections = _normalize_sections(included_sections)
    environment = (
        "DEMO MODE (Synthetic Telemetry)"
        if DEMO_MODE
        else "LIVE LAB (Authorized Honeypot Telemetry)"
        if os.getenv("HONEYNET_LAB_RUN")
        else "OPERATIONAL WORKSPACE"
    )
    confidentiality = "Honeynet SOC Confidential — Authorized Defensive Research Only"

    active_filters: List[str] = []
    if classification_filter and classification_filter.upper() != "ALL":
        active_filters.append(f"Class={classification_filter.upper()}")
    if severity_filter and severity_filter.upper() != "ALL":
        active_filters.append(f"Severity={severity_filter.upper()}")
    if sensor_filter and sensor_filter.strip() and sensor_filter.strip().upper() != "ALL":
        active_filters.append(f"Sensor={sensor_filter.strip()}")
    filter_summary = ", ".join(active_filters) if active_filters else "All classifications, severities, and sensors"

    ai_summary: Optional[str] = None
    ai_assessment: Dict[str, Any] = {
        "included": False,
        "status": "not_requested" if not use_ai else "no_existing_review",
        "note": (
            "Local AI interpretation not requested for this export."
            if not use_ai
            else "No existing authorized Local AI review was recorded for this target. Ollama is never invoked automatically during export."
        ),
    }
    ml_assessment: Optional[Dict[str, Any]] = None
    historical_matches: List[Dict[str, Any]] = []
    annotations: List[Dict[str, Any]] = []
    incident_overview: Dict[str, Any] = {}
    mitre_candidates: List[Dict[str, Any]] = []
    recommended_actions: List[str] = [
        "Inspect chronological event IDs and MITRE ATT&CK candidate evidence in Session Inspector.",
        "Preserve strict container isolation and private loopback/Tailscale listener boundaries.",
        "Verify SHA-256 checksums when archiving exported reports for research review.",
    ]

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
        snap = _report_metrics(
            target_db,
            start=date_from,
            end=date_to,
            classification_filter=classification_filter,
            severity_filter=severity_filter,
            sensor_filter=sensor_filter,
        )
        metrics = snap["metrics"]
        alerts = snap["alerts"]
        findings = [f"Alert #{a['id']}: {a['alert_type']} ({a['severity']}) session={a['session_id']}" for a in alerts]
        mitre_candidates = snap["mitre_candidates"]
        incident_overview = {
            "scope_mode": f"{report_type}_window",
            "observed_sensors": snap["observed_sensors"],
            "total_events": snap["total_events"],
            "top_sessions": snap["top_sessions"],
        }
    else:
        if not target_id or date_from or date_to:
            raise ReportScopeError("Choose an investigation target without a date range.")
        if report_type == "source":
            snap = _report_metrics(
                target_db,
                source=target_id,
                classification_filter=classification_filter,
                severity_filter=severity_filter,
                sensor_filter=sensor_filter,
            )
            metrics = snap["metrics"]
            if not metrics["total_sessions"]:
                raise ReportScopeError("No sessions for this source.")
            attr = classify_source_ip(target_id)
            findings = [f"Observed source {target_id} ({attr['attribution']}) across {metrics['total_sessions']} sessions."]
            prof = get_source_intelligence_profile(target_db, target_id)
            if prof:
                findings.append(f"Techniques in the latest {prof['session_count']} sessions: {list(prof['techniques'])}")
                if prof.get("attribution", {}).get("note"):
                    findings.append(f"Source attribution caveat: {prof['attribution']['note']}")
            mitre_candidates = snap["mitre_candidates"]
            incident_overview = {
                "scope_mode": "observed_source",
                "observed_source": target_id,
                "source_attribution": attr["attribution"],
                "observed_sensors": snap["observed_sensors"],
                "total_events": snap["total_events"],
                "top_sessions": snap["top_sessions"],
            }
        else:
            incident = report_type == "incident"
            # Pass config=None so analyze_incident NEVER invokes Ollama automatically during export.
            inc = analyze_incident(target_db, "alert" if incident else "session", target_id, None)
            if not inc:
                raise ReportScopeError("No matching session or incident.")
            scoped_session_id = inc["session_id"]
            snap = _report_metrics(
                target_db,
                session=scoped_session_id,
                alert=target_id if incident else None,
                severity_filter=severity_filter,
                sensor_filter=sensor_filter,
            )
            metrics = snap["metrics"]
            findings = inc["rule_findings"] + inc["verified_observations"]
            ml_assessment = inc.get("ml_prediction")
            historical_matches = inc.get("historical_matches") or []
            recommended_actions = inc.get("recommended_steps") or recommended_actions

            s_row = snap["top_sessions"][0] if snap["top_sessions"] else {}
            attr = classify_source_ip(s_row.get("source_ip"))
            incident_overview = {
                "scope_mode": report_type,
                "session_id": scoped_session_id,
                "observed_source": s_row.get("source_ip") or "unknown",
                "source_attribution": attr["attribution"],
                "protocol": s_row.get("protocol") or "ssh",
                "sensor": s_row.get("sensor") or "default",
                "start_time": s_row.get("start_time"),
                "end_time": s_row.get("end_time"),
                "duration_sec": s_row.get("duration_sec") or 0,
                "status": s_row.get("status") or "closed",
                "total_events": snap["total_events"],
            }
            mapping = session_attack_mapping(target_db, scoped_session_id)
            mitre_candidates = [
                {
                    "technique_id": c["technique_id"],
                    "technique_name": c["technique_name"],
                    "tactic": c["tactic"],
                    "tactic_id": c["tactic_id"],
                    "mapping_status": "candidate",
                    "observation": c["observation"],
                    "evidence_refs": [f"#{e['raw_event_id']}" for e in (c.get("evidence") or [])[:5]],
                    "evidence_summary": f"{c['observation']} (Events: {', '.join('#' + str(e['raw_event_id']) for e in (c.get('evidence') or [])[:5]) or 'rule match'})",
                }
                for c in (mapping.get("candidates") or [])
            ]

            if use_ai:
                existing_ai = _lookup_existing_authorized_ai_review(
                    target_db,
                    session_id=scoped_session_id,
                    operator_id=operator_id,
                    owner_token_hash=owner_token_hash,
                )
                if existing_ai:
                    ai_summary = existing_ai["summary"]
                    ai_assessment = {
                        "included": True,
                        "status": "existing_authorized_review",
                        "source": existing_ai["source"],
                        "summary": existing_ai["summary"],
                    }

            with closing(get_connection(target_db)) as conn:
                ann_rows = conn.execute(
                    "SELECT id, operator_name, kind, event_id, body, created_at FROM session_annotations WHERE session_id = ? ORDER BY id ASC LIMIT 50;",
                    (scoped_session_id,),
                ).fetchall()
                annotations = [dict(r) for r in ann_rows]

    scope_fingerprint_input = json.dumps(
        {
            "report_type": report_type,
            "target_id": target_id,
            "date_from": date_from,
            "date_to": date_to,
            "metrics": metrics,
            "event_id_range": snap["event_id_range"],
        },
        sort_keys=True,
    ).encode("utf-8")
    payload_sha256 = hashlib.sha256(scope_fingerprint_input).hexdigest()

    return {
        "report_id": report_id,
        "title": REPORT_TYPE_TITLES.get(report_type, f"{report_type.capitalize()} Security Report"),
        "report_type": report_type,
        "target_id": target_id,
        "date_from": date_from,
        "date_to": date_to,
        "timezone": "UTC",
        "generated_at": now_utc,
        "environment": environment,
        "confidentiality": confidentiality,
        "filter_summary": filter_summary,
        "included_sections": sections,
        "executive_summary": (
            f"{metrics['total_sessions']} session starts ({metrics['active_sessions']} still active), "
            f"{metrics['failed_logins']} failed logins, {metrics['command_activity']} commands, "
            f"{metrics['total_alerts']} alerts across { snap['total_events'] } recorded telemetry events."
        ),
        "metrics": metrics,
        "classification_distribution": snap["classification_distribution"],
        "incident_overview": incident_overview,
        "activity_timeline": snap["timeline"],
        "activity_timeline_total": snap["total_events"],
        "findings": findings,
        "ml_assessment": ml_assessment,
        "mitre_candidates": mitre_candidates,
        "historical_matches": historical_matches,
        "annotations": annotations,
        "recommended_actions": recommended_actions,
        "ai_assessment": ai_assessment,
        "ai_summary": ai_summary,
        "evidence_integrity": {
            "export_scope": period_label
            if (period_label := (f"{date_from} .. {date_to}" if date_from or date_to else f"{report_type}:{target_id}"))
            else report_type,
            "generated_at": now_utc,
            "session_count": metrics["total_sessions"],
            "event_count": snap["total_events"],
            "event_id_range": snap["event_id_range"],
            "payload_sha256": payload_sha256,
            "redaction_applied": True,
        },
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
    classification_filter: Optional[str] = None,
    severity_filter: Optional[str] = None,
    sensor_filter: Optional[str] = None,
    included_sections: Optional[Sequence[str]] = None,
    owner_token_hash: Optional[str] = None,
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
        classification_filter=classification_filter,
        severity_filter=severity_filter,
        sensor_filter=sensor_filter,
        included_sections=included_sections,
        operator_id=operator_id,
        owner_token_hash=owner_token_hash,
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
