"""Streamlit & Plotly Dashboard for Intelligent Honeypot System.

Security Operations Center (SOC) Console:
  - Dark navy/charcoal aesthetic with restrained teal/blue accents.
  - Strict read-only operations (no ingestion, classification, or alerts from UI).
  - Credentials and raw_payload strictly excluded.
  - All ML metrics labeled as synthetic benchmarks; scores labeled as uncalibrated.
  - Bound strictly to local host (127.0.0.1).

Pages:
  1. Overview
  2. Live Monitoring
  3. Threat Detection
  4. Attacker Analysis
  5. Attack Analytics
  6. Security Alerts
  7. ML Performance
  8. System Health
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time
from typing import Any, Dict, List, Optional

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# Ensure project root is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import (
    ALERT_COMMANDS_THRESHOLD,
    ALERT_DOWNLOADS_THRESHOLD,
    ALERT_LOGIN_ATTEMPTS_THRESHOLD,
    ALERT_ML_MALICIOUS_THRESHOLD,
    ALERT_ML_SUSPICIOUS_MIN_THRESHOLD,
    DB_PATH,
    MODEL_PATH,
)
from src.dashboard_data import (
    check_database_status,
    get_alerts,
    get_attacker_summary,
    get_event_type_distribution,
    get_live_events,
    get_overview_metrics,
    get_session_detail,
    get_session_events,
    get_sessions,
    get_sessions_timeline,
    get_system_health,
)
from src.ml.classifier import get_model_metadata_path
from src.ml.artifact_security import verified_model_bytes
from src.render_security import html_text, chart_text

# ---------------------------------------------------------------------------
# Streamlit Page Configuration
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="HONEYNET // SOC Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# SOC Design System & CSS
# ---------------------------------------------------------------------------
SOC_CSS = """
<style>
/* Modern SOC Theme Typography & Colors */
:root {
    --soc-bg-dark: #070B13;
    --soc-bg-card: #0F172A;
    --soc-bg-card-alt: #162035;
    --soc-border: rgba(255, 255, 255, 0.08);
    --soc-border-accent: rgba(14, 165, 233, 0.3);
    --soc-text: #F8FAFC;
    --soc-text-dim: #94A3B8;
    --soc-text-muted: #64748B;
    --soc-cyan: #06B6D4;
    --soc-blue: #0EA5E9;
    --soc-green: #10B981;
    --soc-amber: #F59E0B;
    --soc-orange: #F97316;
    --soc-red: #EF4444;
}

/* Eliminate large default top gap from Streamlit block container */
.block-container {
    padding-top: 1rem !important;
    padding-bottom: 2rem !important;
    padding-left: 2rem !important;
    padding-right: 2rem !important;
    max-width: 100% !important;
}

/* Main background & base fonts */
.stApp {
    background-color: var(--soc-bg-dark);
    color: var(--soc-text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}

/* Sidebar refined styling */
[data-testid="stSidebar"] {
    background-color: #0E131F !important;
    border-right: 1px solid var(--soc-border);
}

/* Branded Top Header */
.soc-header-container {
    display: flex;
    justify-content: space-between;
    align-items: center;
    background: linear-gradient(180deg, #131B2E 0%, #0F172A 100%);
    border: 1px solid var(--soc-border);
    border-radius: 8px;
    padding: 12px 20px;
    margin-bottom: 22px;
}
.soc-header-left {
    display: flex;
    align-items: center;
    gap: 12px;
}
.soc-header-badge {
    background: rgba(14, 165, 233, 0.15);
    border: 1px solid rgba(14, 165, 233, 0.4);
    color: #38BDF8;
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.08em;
    padding: 3px 8px;
    border-radius: 4px;
    font-family: monospace;
}
.soc-header-title {
    font-size: 1.15rem;
    font-weight: 700;
    letter-spacing: 0.04em;
    color: #F8FAFC;
}
.soc-header-right {
    display: flex;
    align-items: center;
    gap: 16px;
    font-size: 0.78rem;
    color: var(--soc-text-dim);
    font-family: monospace;
}

/* Status Pills */
.soc-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 2px 10px;
    border-radius: 12px;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.03em;
    font-family: monospace;
}
.soc-pill-green {
    background: rgba(16, 185, 129, 0.12);
    color: #34D399;
    border: 1px solid rgba(16, 185, 129, 0.3);
}
.soc-pill-amber {
    background: rgba(245, 158, 11, 0.12);
    color: #FBBF24;
    border: 1px solid rgba(245, 158, 11, 0.3);
}
.soc-pill-red {
    background: rgba(239, 68, 68, 0.12);
    color: #F87171;
    border: 1px solid rgba(239, 68, 68, 0.3);
}
.soc-pill-blue {
    background: rgba(14, 165, 233, 0.12);
    color: #38BDF8;
    border: 1px solid rgba(14, 165, 233, 0.3);
}

/* Page Section Titles */
.soc-page-title {
    font-size: 1.45rem;
    font-weight: 700;
    letter-spacing: 0.02em;
    color: #F8FAFC;
    margin-bottom: 2px;
}
.soc-page-subtitle {
    font-size: 0.85rem;
    color: var(--soc-text-dim);
    margin-bottom: 18px;
}

/* KPI Cards Grid */
.soc-kpi-card {
    background: #0F172A;
    border: 1px solid var(--soc-border);
    border-radius: 8px;
    padding: 12px 16px;
    position: relative;
    overflow: hidden;
    height: 100%;
    transition: border-color 0.15s ease-in-out;
}
.soc-kpi-card:hover {
    border-color: rgba(14, 165, 233, 0.4);
}
.soc-kpi-card::before {
    content: "";
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 2px;
}
.soc-kpi-cyan::before { background: var(--soc-cyan); }
.soc-kpi-blue::before { background: var(--soc-blue); }
.soc-kpi-green::before { background: var(--soc-green); }
.soc-kpi-amber::before { background: var(--soc-amber); }
.soc-kpi-red::before { background: var(--soc-red); }

.soc-kpi-label {
    font-size: 0.68rem;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--soc-text-muted);
    margin-bottom: 2px;
}
.soc-kpi-number {
    font-size: 1.65rem;
    font-weight: 700;
    font-family: monospace;
    color: #F8FAFC;
    line-height: 1.15;
    margin-bottom: 2px;
}
.soc-kpi-foot {
    font-size: 0.72rem;
    color: var(--soc-text-dim);
}

/* Content Container Card */
.soc-card {
    background: #0F172A;
    border: 1px solid var(--soc-border);
    border-radius: 8px;
    padding: 14px 16px;
    margin-bottom: 14px;
}
.soc-card-header {
    font-size: 0.88rem;
    font-weight: 600;
    color: #F1F5F9;
    letter-spacing: 0.02em;
    margin-bottom: 10px;
    display: flex;
    align-items: center;
    justify-content: space-between;
}

/* Empty State Box */
.soc-empty-box {
    text-align: center;
    padding: 36px 20px;
    background: #111827;
    border: 1px dashed rgba(255, 255, 255, 0.12);
    border-radius: 8px;
    margin: 12px 0;
}
.soc-empty-title {
    font-size: 0.92rem;
    font-weight: 600;
    color: var(--soc-text-dim);
    margin-bottom: 4px;
}
.soc-empty-text {
    font-size: 0.78rem;
    color: var(--soc-text-muted);
}

/* Disclaimer Banner */
.soc-disclaimer-banner {
    background: rgba(245, 158, 11, 0.08);
    border: 1px solid rgba(245, 158, 11, 0.25);
    border-radius: 8px;
    padding: 12px 16px;
    margin-bottom: 18px;
    display: flex;
    align-items: flex-start;
    gap: 12px;
}
.soc-disclaimer-title {
    font-size: 0.82rem;
    font-weight: 700;
    color: #FBBF24;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin-bottom: 2px;
}
.soc-disclaimer-body {
    font-size: 0.78rem;
    color: #E2E8F0;
    line-height: 1.4;
}

/* Score Bar */
.soc-score-track {
    background: #1E293B;
    border-radius: 4px;
    height: 8px;
    width: 100%;
    overflow: hidden;
    margin-top: 4px;
}
.soc-score-fill {
    height: 100%;
    border-radius: 4px;
}
</style>
"""
st.markdown(SOC_CSS, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Plotly SOC Theme Helper
# ---------------------------------------------------------------------------
def apply_soc_theme(
    fig: go.Figure,
    title: Optional[str] = None,
    height: int = 320,
) -> go.Figure:
    """Apply consistent SOC dark graphite styling to Plotly figures."""
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(15, 23, 42, 0.35)",
        font={
            "family": "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
            "color": "#94A3B8",
            "size": 11,
        },
        title={
            "text": title,
            "font": {"color": "#F1F5F9", "size": 13, "weight": 600},
            "x": 0.02,
            "y": 0.95,
        } if title else None,
        height=height,
        margin={"l": 35, "r": 20, "t": 40 if title else 20, "b": 35},
        xaxis={
            "gridcolor": "#1E293B",
            "zerolinecolor": "#334155",
            "tickfont": {"color": "#64748B", "size": 10},
            "title": {"font": {"color": "#94A3B8", "size": 11}},
        },
        yaxis={
            "gridcolor": "#1E293B",
            "zerolinecolor": "#334155",
            "tickfont": {"color": "#64748B", "size": 10},
            "title": {"font": {"color": "#94A3B8", "size": 11}},
        },
        legend={
            "font": {"color": "#94A3B8", "size": 10},
            "bgcolor": "rgba(17, 24, 39, 0.7)",
            "bordercolor": "rgba(255, 255, 255, 0.08)",
            "borderwidth": 1,
        },
        hoverlabel={
            "bgcolor": "#0F172A",
            "font_color": "#F8FAFC",
            "font_size": 11,
            "font_family": "monospace",
            "bordercolor": "#334155",
        },
    )
    return fig


# ---------------------------------------------------------------------------
# Branded Header Component
# ---------------------------------------------------------------------------
def render_header() -> None:
    """Render a compact, high-density SOC top status bar."""
    is_online, status_msg = check_database_status(DB_PATH)
    status_pill = (
        '<span class="soc-pill soc-pill-green">● DB ONLINE</span>'
        if is_online
        else '<span class="soc-pill soc-pill-amber">▲ DB OFFLINE</span>'
    )
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    st.markdown(
        f"""
        <div class="soc-header-container">
            <div class="soc-header-left">
                <span class="soc-header-badge">SOC CORE</span>
                <span class="soc-header-title">INTELLIGENT HONEYPOT CONSOLE</span>
                {status_pill}
                <span class="soc-pill soc-pill-blue">READ-ONLY</span>
            </div>
            <div class="soc-header-right">
                <span>HOST: 127.0.0.1</span>
                <span>SYNC: {now_utc}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# Sidebar Component
# ---------------------------------------------------------------------------
def render_sidebar() -> str:
    """Render refined SOC sidebar with navigation, auto-refresh, and system state."""
    st.sidebar.markdown(
        """
        <div style="padding: 10px 0 16px 0;">
            <div style="font-size: 0.75rem; font-weight: 700; color: #0EA5E9; letter-spacing: 0.1em; text-transform: uppercase;">Security Operations</div>
            <div style="font-size: 1.1rem; font-weight: 700; color: #F8FAFC; letter-spacing: 0.02em;">HONEYNET CONSOLE</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    nav_pages = [
        "Overview",
        "Live Monitoring",
        "Threat Detection",
        "Attacker Analysis",
        "Attack Analytics",
        "Security Alerts",
        "ML Performance",
        "System Health",
    ]
    selected_page = st.sidebar.radio("Console Navigation", nav_pages, label_visibility="collapsed")

    st.sidebar.markdown("---")

    # Refresh Controls
    col_ref1, col_ref2 = st.sidebar.columns([1, 1])
    with col_ref1:
        if st.button("⟳ Refresh", use_container_width=True):
            st.rerun()
    with col_ref2:
        auto_ref = st.checkbox("Auto (15s)", value=False)

    # System Status Summary Card in Sidebar
    is_online, _ = check_database_status(DB_PATH)
    st.sidebar.markdown(
        f"""
        <div style="background: #111827; border: 1px solid rgba(255,255,255,0.08); border-radius: 6px; padding: 12px; margin-top: 14px; font-size: 0.72rem; color: #94A3B8;">
            <div style="font-weight: 600; color: #F8FAFC; margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.05em;">Console Telemetry</div>
            <div style="display: flex; justify-content: space-between; margin-bottom: 4px;">
                <span>Database:</span>
                <span style="font-family: monospace; color: {'#34D399' if is_online else '#F87171'};">{'ACTIVE' if is_online else 'DISCONNECTED'}</span>
            </div>
            <div style="display: flex; justify-content: space-between; margin-bottom: 4px;">
                <span>Binding:</span>
                <span style="font-family: monospace; color: #F8FAFC;">127.0.0.1</span>
            </div>
            <div style="display: flex; justify-content: space-between; margin-bottom: 4px;">
                <span>Engine:</span>
                <span style="font-family: monospace; color: #38BDF8;">Hybrid ML+Rules</span>
            </div>
            <div style="display: flex; justify-content: space-between;">
                <span>State:</span>
                <span style="font-family: monospace; color: #F8FAFC;">Read-Only View</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.sidebar.caption("Pure read-only. Never modifies database.")

    # Execute auto-refresh sleep if toggled on
    if auto_ref:
        time.sleep(15)
        st.rerun()

    return selected_page


# ---------------------------------------------------------------------------
# Empty State Helper
# ---------------------------------------------------------------------------
def render_empty_state(title: str, message: str) -> None:
    """Render clean, styled empty state component without inventing data."""
    st.markdown(
        f"""
        <div class="soc-empty-box">
            <div class="soc-empty-title">{html_text(title)}</div>
            <div class="soc-empty-text">{html_text(message)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# PAGE 1: Overview
# ---------------------------------------------------------------------------
def render_overview() -> None:
    """Render high-level operational metrics, activity over time, and threat posture."""
    st.markdown('<div class="soc-page-title">Operational Overview</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="soc-page-subtitle">Real-time threat intelligence and sensor telemetry aggregated from the active database</div>',
        unsafe_allow_html=True,
    )

    metrics = get_overview_metrics(DB_PATH)
    attackers = get_attacker_summary(db_path=DB_PATH)
    unique_attackers = len(attackers)

    # Top KPI Metrics Row (5 Cards)
    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        st.markdown(
            f"""
            <div class="soc-kpi-card soc-kpi-cyan">
                <div class="soc-kpi-label">Ingested Events</div>
                <div class="soc-kpi-number">{metrics['total_events']:,}</div>
                <div class="soc-kpi-foot">Verified Cowrie events</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            f"""
            <div class="soc-kpi-card soc-kpi-blue">
                <div class="soc-kpi-label">Total Sessions</div>
                <div class="soc-kpi-number">{metrics['total_sessions']:,}</div>
                <div class="soc-kpi-foot"><span style="color: #38BDF8;">{metrics['active_sessions']} active</span> • {metrics['total_sessions'] - metrics['active_sessions']} closed</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c3:
        st.markdown(
            f"""
            <div class="soc-kpi-card {'soc-kpi-red' if metrics['critical_alerts'] > 0 else 'soc-kpi-amber'}">
                <div class="soc-kpi-label">Security Alerts</div>
                <div class="soc-kpi-number">{metrics['total_alerts']:,}</div>
                <div class="soc-kpi-foot"><span style="color: #F87171;">{metrics['critical_alerts']} critical</span> alerts generated</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c4:
        st.markdown(
            f"""
            <div class="soc-kpi-card {'soc-kpi-red' if metrics['malicious_sessions'] > 0 else 'soc-kpi-green'}">
                <div class="soc-kpi-label">Flagged Threats</div>
                <div class="soc-kpi-number">{metrics['malicious_sessions']:,}</div>
                <div class="soc-kpi-foot"><span style="color: #FBBF24;">{metrics['suspicious_sessions']} suspicious</span> sessions</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c5:
        st.markdown(
            f"""
            <div class="soc-kpi-card soc-kpi-cyan">
                <div class="soc-kpi-label">Threat Origins</div>
                <div class="soc-kpi-number">{unique_attackers:,}</div>
                <div class="soc-kpi-foot">Distinct attacking IPs</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)

    # Primary Operational Visuals (Row 2: 60% Activity Timeline, 40% Threat Posture & Counts)
    g1, g2 = st.columns([3, 2])

    with g1:
        st.markdown(
            """
            <div class="soc-card">
                <div class="soc-card-header">
                    <span>Session Activity Over Time</span>
                    <span style="font-size: 0.72rem; color: #64748B; font-weight: normal; font-family: monospace;">UTC HOURLY BUCKETS</span>
                </div>
            """,
            unsafe_allow_html=True,
        )
        timeline_data = get_sessions_timeline(limit=30, db_path=DB_PATH)
        if timeline_data:
            df_time = pd.DataFrame(timeline_data)
            fig_timeline = px.bar(
                df_time,
                x="time_bucket",
                y="session_count",
                labels={"time_bucket": "Time Window", "session_count": "Sessions"},
                color_discrete_sequence=["#0EA5E9"],
            )
            fig_timeline = apply_soc_theme(fig_timeline, height=210)
            st.plotly_chart(fig_timeline, use_container_width=True)
            if len(df_time) < 3:
                st.caption(f"Showing {len(df_time)} active observation period(s). Activity will continuously populate as Cowrie sessions are reconstructed.")
        else:
            render_empty_state("No Activity Data", "Timestamped session records will render here once sessions are reconstructed.")
        st.markdown("</div>", unsafe_allow_html=True)

    with g2:
        st.markdown(
            """
            <div class="soc-card">
                <div class="soc-card-header">
                    <span>Threat Posture Breakdown</span>
                    <span style="font-size: 0.72rem; color: #64748B; font-weight: normal; font-family: monospace;">ML CLASSIFICATION</span>
                </div>
            """,
            unsafe_allow_html=True,
        )
        sessions = get_sessions(limit=500, db_path=DB_PATH)
        classified_sessions = [s for s in sessions if s.get("predicted_label")]
        if classified_sessions:
            df_s = pd.DataFrame(classified_sessions)
            label_counts = df_s["predicted_label"].value_counts().to_dict()
            benign_cnt = label_counts.get("BENIGN", 0)
            susp_cnt = label_counts.get("SUSPICIOUS", 0)
            mal_cnt = label_counts.get("MALICIOUS", 0)
            total_cls = max(len(classified_sessions), 1)

            st.markdown(
                f"""
                <div style="display: flex; flex-direction: column; gap: 10px; padding: 4px 0 10px 0;">
                    <div>
                        <div style="display: flex; justify-content: space-between; font-size: 0.78rem; margin-bottom: 2px;">
                            <span style="color: #34D399; font-weight: 600;">BENIGN</span>
                            <span style="font-family: monospace; color: #F8FAFC;">{benign_cnt} ({benign_cnt/total_cls*100:.1f}%)</span>
                        </div>
                        <div class="soc-score-track">
                            <div class="soc-score-fill" style="width: {max(benign_cnt/total_cls*100, 2)}%; background: #10B981;"></div>
                        </div>
                    </div>
                    <div>
                        <div style="display: flex; justify-content: space-between; font-size: 0.78rem; margin-bottom: 2px;">
                            <span style="color: #FBBF24; font-weight: 600;">SUSPICIOUS</span>
                            <span style="font-family: monospace; color: #F8FAFC;">{susp_cnt} ({susp_cnt/total_cls*100:.1f}%)</span>
                        </div>
                        <div class="soc-score-track">
                            <div class="soc-score-fill" style="width: {max(susp_cnt/total_cls*100, 2 if susp_cnt > 0 else 0)}%; background: #F59E0B;"></div>
                        </div>
                    </div>
                    <div>
                        <div style="display: flex; justify-content: space-between; font-size: 0.78rem; margin-bottom: 2px;">
                            <span style="color: #F87171; font-weight: 600;">MALICIOUS</span>
                            <span style="font-family: monospace; color: #F8FAFC;">{mal_cnt} ({mal_cnt/total_cls*100:.1f}%)</span>
                        </div>
                        <div class="soc-score-track">
                            <div class="soc-score-fill" style="width: {max(mal_cnt/total_cls*100, 2 if mal_cnt > 0 else 0)}%; background: #EF4444;"></div>
                        </div>
                    </div>
                </div>
                <div style="font-size: 0.73rem; color: #64748B; border-top: 1px solid rgba(255,255,255,0.06); padding-top: 8px; margin-top: 4px;">
                    Total classified sessions: <strong style="color: #F8FAFC;">{len(classified_sessions)}</strong> • Scores represent uncalibrated Random Forest tree votes.
                </div>
                """,
                unsafe_allow_html=True,
            )
        else:
            render_empty_state("No Classifications Yet", "Classifications will appear once the ML pipeline processes active sessions.")
        st.markdown("</div>", unsafe_allow_html=True)

    # Bottom Operational Feeds Grid (Row 3: Reconstructed Sessions & Alert Feed)
    b1, b2 = st.columns(2)

    with b1:
        st.markdown(
            """
            <div class="soc-card">
                <div class="soc-card-header">
                    <span>Recent Reconstructed Sessions</span>
                    <span style="font-size: 0.72rem; color: #64748B; font-weight: normal; font-family: monospace;">LATEST 5 ENTRIES</span>
                </div>
            """,
            unsafe_allow_html=True,
        )
        recent_sessions = get_sessions(limit=5, db_path=DB_PATH)
        if recent_sessions:
            df_rec = pd.DataFrame(recent_sessions)[
                ["session_id", "source_ip", "status", "commands_count", "predicted_label", "ml_score"]
            ].copy()
            df_rec.rename(
                columns={
                    "session_id": "Session",
                    "source_ip": "Source IP",
                    "status": "Status",
                    "commands_count": "Commands",
                    "predicted_label": "Label",
                    "ml_score": "Score (Uncalibrated)",
                },
                inplace=True,
            )
            st.dataframe(df_rec, use_container_width=True, hide_index=True)
        else:
            render_empty_state("No Sessions Found", "No session entries present in the database.")
        st.markdown("</div>", unsafe_allow_html=True)

    with b2:
        st.markdown(
            """
            <div class="soc-card">
                <div class="soc-card-header">
                    <span>Critical & High Priority Alerts</span>
                    <span style="font-size: 0.72rem; color: #64748B; font-weight: normal; font-family: monospace;">ACTIVE QUEUE</span>
                </div>
            """,
            unsafe_allow_html=True,
        )
        recent_alerts = get_alerts(limit=5, db_path=DB_PATH)
        if recent_alerts:
            df_alt = pd.DataFrame(recent_alerts)[
                ["alert_type", "severity", "session_id", "source_ip", "timestamp"]
            ].copy()
            df_alt.rename(
                columns={
                    "alert_type": "Rule Type",
                    "severity": "Severity",
                    "session_id": "Session",
                    "source_ip": "Source IP",
                    "timestamp": "Timestamp",
                },
                inplace=True,
            )
            st.dataframe(df_alt, use_container_width=True, hide_index=True)
        else:
            render_empty_state("Zero Security Alerts", "No critical or high severity alerts currently recorded in the database.")
        st.markdown("</div>", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# PAGE 2: Live Monitoring
# ---------------------------------------------------------------------------
def render_live_monitoring() -> None:
    """Render live ingested events log with search, auto-refresh, and security filtering."""
    st.markdown('<div class="soc-page-title">Live Sensor Monitoring</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="soc-page-subtitle">Chronological Cowrie event log • Raw payloads and credential fields strictly excluded</div>',
        unsafe_allow_html=True,
    )

    limit_choice = st.selectbox("Record Fetch Limit", [50, 100, 250, 500], index=1)
    events = get_live_events(limit=limit_choice, db_path=DB_PATH)

    if not events:
        render_empty_state("No Ingested Events", "The raw_events table is currently empty. Run the monitor to ingest logs.")
        return

    df = pd.DataFrame(events)

    # Filter Toolbar
    f1, f2, f3 = st.columns([1, 1, 1])
    with f1:
        event_types = ["ALL"] + sorted(list(df["event_type"].dropna().unique()))
        selected_type = st.selectbox("Event Type Filter", event_types)
    with f2:
        search_ip = st.text_input("Filter Source IP", "").strip()
    with f3:
        search_session = st.text_input("Filter Session ID", "").strip()

    filtered_df = df
    if selected_type != "ALL":
        filtered_df = filtered_df[filtered_df["event_type"] == selected_type]
    if search_ip:
        filtered_df = filtered_df[filtered_df["source_ip"].astype(str).str.contains(search_ip, na=False, regex=False)]
    if search_session:
        filtered_df = filtered_df[filtered_df["session_id"].astype(str).str.contains(search_session, na=False, regex=False)]

    display_cols = ["id", "event_id", "session_id", "timestamp", "event_type", "source_ip", "source_port", "sensor"]
    existing_cols = [c for c in display_cols if c in filtered_df.columns]

    st.markdown(
        f"""
        <div style="font-size: 0.78rem; color: #94A3B8; margin-bottom: 8px;">
            Showing <strong style="color: #F8FAFC;">{len(filtered_df)}</strong> matching events of {len(df)} fetched
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.dataframe(filtered_df[existing_cols], use_container_width=True, hide_index=True)


# ---------------------------------------------------------------------------
# PAGE 3: Threat Detection
# ---------------------------------------------------------------------------
def render_threat_detection() -> None:
    """Render session classification, 8-feature inspection, and score analysis."""
    st.markdown('<div class="soc-page-title">Threat Detection & Session Drill-Down</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="soc-page-subtitle">Behavioral session reconstruction, 8-feature ML feature vector, and decision thresholds</div>',
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <div class="soc-disclaimer-banner">
            <div>
                <div class="soc-disclaimer-title">Model Decision Score Notice</div>
                <div class="soc-disclaimer-body">
                    Machine learning scores represent Random Forest tree vote ratios (uncalibrated decision scores),
                    NOT calibrated real-world probabilities. Alert thresholds: Suspicious &ge; 0.40, Malicious &ge; 0.75.
                    <strong>Notice:</strong> Rule severity labels (CRITICAL / HIGH / WARNING) operate independently from ML class labels.
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    sessions = get_sessions(limit=200, db_path=DB_PATH)
    if not sessions:
        render_empty_state("No Sessions Available", "No reconstructed sessions found in the database.")
        return

    df = pd.DataFrame(sessions)

    # Filter controls
    c1, c2, c3 = st.columns([1, 1, 1])
    with c1:
        labels = ["ALL"] + sorted([str(x) for x in df["predicted_label"].dropna().unique()])
        sel_label = st.selectbox("Filter Label", labels)
    with c2:
        status_filter = st.selectbox("Session State", ["ALL", "active", "closed"])
    with c3:
        min_score = st.slider("Min Uncalibrated Score", 0.0, 1.0, 0.0, 0.05)

    filtered = df.copy()
    if sel_label != "ALL":
        filtered = filtered[filtered["predicted_label"] == sel_label]
    if status_filter != "ALL":
        filtered = filtered[filtered["status"] == status_filter]
    if min_score > 0.0:
        filtered = filtered[filtered["ml_score"].fillna(0.0) >= min_score]

    # Display sessions table
    show_cols = [
        "session_id", "source_ip", "status", "duration_sec", "login_attempts",
        "commands_count", "downloads_count", "has_suspicious_tool",
        "has_root_attempt", "has_recon_command", "predicted_label", "ml_score"
    ]
    renamed = filtered.rename(columns={"ml_score": "uncalibrated_score"})
    st.dataframe(
        renamed[[c if c != "ml_score" else "uncalibrated_score" for c in show_cols if c in renamed.columns]],
        use_container_width=True,
        hide_index=True,
    )

    # Session Deep Drill-Down Inspector
    st.markdown("---")
    st.markdown('<div class="soc-card-header">Session Deep Inspector</div>', unsafe_allow_html=True)

    session_ids = list(df["session_id"].dropna().unique())
    selected_sess_id = st.selectbox("Select Session for Feature & Event Inspection", session_ids)

    if selected_sess_id:
        sess_data = get_session_detail(selected_sess_id, db_path=DB_PATH)
        if sess_data:
            # Score bar display
            score = float(sess_data.get("ml_score") or 0.0)
            label = str(sess_data.get("predicted_label") or "UNCLASSIFIED")
            score_color = "#EF4444" if score >= ALERT_ML_MALICIOUS_THRESHOLD else (
                "#F59E0B" if score >= ALERT_ML_SUSPICIOUS_MIN_THRESHOLD else "#10B981"
            )

            d1, d2 = st.columns([1, 1])
            with d1:
                st.markdown(
                    f"""
                    <div class="soc-card">
                        <div class="soc-card-header">Classification Telemetry</div>
                        <div style="font-size: 0.8rem; margin-bottom: 6px;">
                            <strong>Predicted Class:</strong>
                            <span class="soc-pill {'soc-pill-red' if label=='MALICIOUS' else ('soc-pill-amber' if label=='SUSPICIOUS' else 'soc-pill-green')}">{html_text(label)}</span>
                        </div>
                        <div style="font-size: 0.8rem; margin-bottom: 4px;">
                            <strong>Uncalibrated ML Score:</strong>
                            <span style="font-family: monospace; color: {score_color}; font-weight: 700;">{score:.4f}</span>
                        </div>
                        <div class="soc-score-track">
                            <div class="soc-score-fill" style="width: {min(max(score*100, 2), 100)}%; background: {score_color};"></div>
                        </div>
                        <div style="font-size: 0.7rem; color: #64748B; margin-top: 4px; display: flex; justify-content: space-between;">
                            <span>0.0 Benign</span>
                            <span>0.40 Warn</span>
                            <span>0.75 Crit</span>
                            <span>1.0</span>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            with d2:
                st.markdown(
                    f"""
                    <div class="soc-card">
                        <div class="soc-card-header">Session Metadata</div>
                        <div style="font-size: 0.78rem; color: #94A3B8; line-height: 1.6;">
                            <div><strong>Source IP:</strong> <span style="font-family: monospace; color: #F8FAFC;">{html_text(sess_data.get('source_ip'))}</span></div>
                            <div><strong>Duration:</strong> <span style="font-family: monospace; color: #F8FAFC;">{sess_data.get('duration_sec', 0.0):.2f}s</span></div>
                            <div><strong>State:</strong> <span style="font-family: monospace; color: #F8FAFC;">{html_text(sess_data.get('status'))}</span></div>
                            <div><strong>Sensor:</strong> <span style="font-family: monospace; color: #F8FAFC;">{html_text(sess_data.get('sensor'))}</span></div>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            # 8 Features Exact Grid
            st.markdown('<div style="font-size: 0.85rem; font-weight: 600; color: #94A3B8; margin-bottom: 8px;">EXACT 8 ML FEATURES SEQUENCE</div>', unsafe_allow_html=True)
            col_f1, col_f2, col_f3, col_f4 = st.columns(4)
            col_f1.metric("duration_sec", f"{sess_data.get('duration_sec', 0.0):.1f}")
            col_f2.metric("login_attempts", f"{sess_data.get('login_attempts', 0)}")
            col_f3.metric("login_successes", f"{sess_data.get('login_successes', 0)}")
            col_f4.metric("commands_count", f"{sess_data.get('commands_count', 0)}")

            col_f5, col_f6, col_f7, col_f8 = st.columns(4)
            col_f5.metric("downloads_count", f"{sess_data.get('downloads_count', 0)}")
            col_f6.metric("has_suspicious_tool", "TRUE" if sess_data.get('has_suspicious_tool') else "FALSE")
            col_f7.metric("has_root_attempt", "TRUE" if sess_data.get('has_root_attempt') else "FALSE")
            col_f8.metric("has_recon_command", "TRUE" if sess_data.get('has_recon_command') else "FALSE")

            # Session Events Timeline
            st.markdown('<div style="font-size: 0.85rem; font-weight: 600; color: #94A3B8; margin: 14px 0 8px 0;">CHRONOLOGICAL SESSION EVENT LOG</div>', unsafe_allow_html=True)
            sess_events = get_session_events(selected_sess_id, db_path=DB_PATH)
            if sess_events:
                df_se = pd.DataFrame(sess_events)[["id", "timestamp", "event_type", "source_ip", "source_port", "sensor"]]
                st.dataframe(df_se, use_container_width=True, hide_index=True)
            else:
                render_empty_state("No Events Found for Session", "No events linked to this session ID.")


# ---------------------------------------------------------------------------
# PAGE 4: Attacker Analysis
# ---------------------------------------------------------------------------
def render_attacker_analysis() -> None:
    """Render threat actor origin aggregation and per-IP intensity metrics."""
    st.markdown('<div class="soc-page-title">Attacker Analysis & Threat Origins</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="soc-page-subtitle">Aggregated threat activity grouped by origin IP address</div>',
        unsafe_allow_html=True,
    )

    attackers = get_attacker_summary(db_path=DB_PATH)
    if not attackers:
        render_empty_state("No Threat Origins Recorded", "No attacker sessions have been reconstructed in the database.")
        return

    df = pd.DataFrame(attackers)

    # Top metrics
    m1, m2, m3 = st.columns(3)
    m1.metric("Unique Threat Origins", f"{len(df):,}")
    m2.metric("Total Attacker Sessions", f"{df['session_count'].sum():,}")
    m3.metric("Total Attack Commands", f"{df['total_commands'].sum():,}")

    col_chart, col_table = st.columns([1, 1])

    with col_chart:
        st.markdown('<div class="soc-card"><div class="soc-card-header">Top Attackers by Session Count</div>', unsafe_allow_html=True)
        top10 = df.head(10).copy()
        top10["source_ip"] = top10["source_ip"].map(chart_text)
        fig_att = px.bar(
            top10,
            x="session_count",
            y="source_ip",
            orientation="h",
            color="total_login_attempts",
            color_continuous_scale="Viridis",
            labels={"session_count": "Sessions", "source_ip": "Attacker IP", "total_login_attempts": "Logins"},
        )
        fig_att = apply_soc_theme(fig_att, height=320)
        fig_att.update_layout(yaxis={"autorange": "reversed"})
        st.plotly_chart(fig_att, use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with col_table:
        st.markdown('<div class="soc-card"><div class="soc-card-header">Attacker Profiles</div>', unsafe_allow_html=True)
        st.dataframe(
            df[["source_ip", "session_count", "total_login_attempts", "total_commands", "total_downloads", "has_malicious", "max_ml_score"]],
            use_container_width=True,
            hide_index=True,
        )
        st.markdown("</div>", unsafe_allow_html=True)

    # Attacker Drill-Down
    st.markdown("---")
    st.markdown('<div class="soc-card-header">Attacker Profile Drill-Down</div>', unsafe_allow_html=True)
    att_ips = list(df["source_ip"].unique())
    sel_ip = st.selectbox("Select Attacker IP for Profile Inspection", att_ips)

    if sel_ip:
        sel_row = df[df["source_ip"] == sel_ip].iloc[0]
        c_p1, c_p2, c_p3 = st.columns(3)
        c_p1.metric("Session Count", int(sel_row["session_count"]))
        c_p2.metric("Total Login Probes", int(sel_row["total_login_attempts"]))
        c_p3.metric("Max Uncalibrated ML Score", f"{float(sel_row.get('max_ml_score') or 0.0):.4f}")

        # Fetch sessions associated with this IP
        all_s = get_sessions(limit=200, db_path=DB_PATH)
        ip_sessions = [s for s in all_s if s.get("source_ip") == sel_ip]
        if ip_sessions:
            st.markdown(f'<div style="font-size: 0.85rem; font-weight: 600; color: #94A3B8; margin: 10px 0;">Sessions from {html_text(sel_ip)}</div>', unsafe_allow_html=True)
            df_ip_s = pd.DataFrame(ip_sessions)[["session_id", "status", "duration_sec", "commands_count", "downloads_count", "predicted_label", "ml_score"]]
            st.dataframe(df_ip_s, use_container_width=True, hide_index=True)


# ---------------------------------------------------------------------------
# PAGE 5: Attack Analytics
# ---------------------------------------------------------------------------
def render_attack_analytics() -> None:
    """Render graphical behavioral distributions and feature correlations."""
    st.markdown('<div class="soc-page-title">Attack Behavioral Analytics</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="soc-page-subtitle">Behavioral indicator distribution and session feature correlations</div>',
        unsafe_allow_html=True,
    )

    sessions = get_sessions(limit=500, db_path=DB_PATH)
    if not sessions:
        render_empty_state("No Analytics Data", "No session records present to compute behavioral analytics.")
        return

    df = pd.DataFrame(sessions)

    c1, c2 = st.columns(2)

    with c1:
        st.markdown('<div class="soc-card"><div class="soc-card-header">High-Risk Behavioral Flags</div>', unsafe_allow_html=True)
        flags = {
            "Suspicious Tool": int(df.get("has_suspicious_tool", pd.Series([0])).sum()),
            "Root Probe Attempt": int(df.get("has_root_attempt", pd.Series([0])).sum()),
            "Reconnaissance Command": int(df.get("has_recon_command", pd.Series([0])).sum()),
            "File Download Attempt": int((df.get("downloads_count", pd.Series([0])) > 0).sum()),
        }
        df_flags = pd.DataFrame(list(flags.items()), columns=["Indicator", "Flagged Sessions"])
        fig_flags = px.bar(
            df_flags,
            x="Indicator",
            y="Flagged Sessions",
            color="Indicator",
            color_discrete_sequence=["#EF4444", "#F97316", "#F59E0B", "#06B6D4"],
        )
        fig_flags = apply_soc_theme(fig_flags, height=280)
        fig_flags.update_layout(showlegend=False)
        st.plotly_chart(fig_flags, use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with c2:
        st.markdown('<div class="soc-card"><div class="soc-card-header">Session Duration vs Login Attempts</div>', unsafe_allow_html=True)
        chart_df = df.copy()
        for column in ("session_id", "source_ip", "predicted_label"):
            chart_df[column] = chart_df[column].map(chart_text)
        fig_scatter = px.scatter(
            chart_df,
            x="duration_sec",
            y="login_attempts",
            color="predicted_label",
            size="commands_count",
            hover_data=["session_id", "source_ip"],
            color_discrete_map={"BENIGN": "#10B981", "SUSPICIOUS": "#F59E0B", "MALICIOUS": "#EF4444"},
            labels={"duration_sec": "Duration (sec)", "login_attempts": "Login Attempts", "predicted_label": "Class"},
        )
        fig_scatter = apply_soc_theme(fig_scatter, height=280)
        st.plotly_chart(fig_scatter, use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# PAGE 6: Security Alerts
# ---------------------------------------------------------------------------
def render_security_alerts() -> None:
    """Render deduplicated alerts table with severity breakdown and details."""
    st.markdown('<div class="soc-page-title">Security Alerts Log</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="soc-page-subtitle">Deduplicated alerts generated by configurable heuristic rules and ML classifications</div>',
        unsafe_allow_html=True,
    )

    alerts = get_alerts(limit=250, db_path=DB_PATH)
    if not alerts:
        render_empty_state("Zero Security Alerts", "No alerts have been generated in the system. The alerts table is empty.")
        return

    df = pd.DataFrame(alerts)

    # Top metrics
    c1, c2, c3, c4 = st.columns(4)
    total_a = len(df)
    crit_a = int((df["severity"] == "CRITICAL").sum())
    high_a = int((df["severity"] == "HIGH").sum())
    warn_a = int((df["severity"] == "WARNING").sum())

    c1.metric("Total Alerts", f"{total_a:,}")
    c2.metric("Critical Severity", f"{crit_a:,}")
    c3.metric("High Severity", f"{high_a:,}")
    c4.metric("Warning Severity", f"{warn_a:,}")

    # Charts and filters
    col_chart, col_table = st.columns([1, 2])

    with col_chart:
        st.markdown('<div class="soc-card"><div class="soc-card-header">Severity Breakdown</div>', unsafe_allow_html=True)
        sev_counts = df["severity"].value_counts().reset_index()
        sev_counts.columns = ["Severity", "Count"]
        sev_counts["Severity"] = sev_counts["Severity"].map(chart_text)
        fig_sev = px.bar(
            sev_counts,
            x="Severity",
            y="Count",
            color="Severity",
            color_discrete_map={
                "CRITICAL": "#EF4444",
                "HIGH": "#F97316",
                "WARNING": "#F59E0B",
                "INFO": "#0EA5E9",
            },
        )
        fig_sev = apply_soc_theme(fig_sev, height=280)
        fig_sev.update_layout(showlegend=False)
        st.plotly_chart(fig_sev, use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with col_table:
        st.markdown('<div class="soc-card"><div class="soc-card-header">Alert Feed</div>', unsafe_allow_html=True)
        st.dataframe(
            df[["id", "alert_type", "severity", "session_id", "source_ip", "timestamp"]],
            use_container_width=True,
            hide_index=True,
        )
        st.markdown("</div>", unsafe_allow_html=True)

    # Alert Inspector
    st.markdown('<div class="soc-card-header">Alert Detail Inspector</div>', unsafe_allow_html=True)
    alert_ids = list(df["id"].unique())
    sel_alert_id = st.selectbox("Inspect Alert Details by ID", alert_ids)
    if sel_alert_id:
        target_alert = df[df["id"] == sel_alert_id].iloc[0]
        st.json(
            {
                "id": int(target_alert["id"]),
                "alert_type": target_alert["alert_type"],
                "severity": target_alert["severity"],
                "session_id": target_alert["session_id"],
                "source_ip": target_alert["source_ip"],
                "fingerprint": target_alert.get("fingerprint"),
                "details": target_alert.get("details"),
                "timestamp": target_alert.get("timestamp"),
            }
        )


# ---------------------------------------------------------------------------
# PAGE 7: ML Performance
# ---------------------------------------------------------------------------
def render_ml_performance() -> None:
    """Render machine learning model specifications and synthetic benchmark results."""
    st.markdown('<div class="soc-page-title">Machine Learning Architecture & Benchmark</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="soc-page-subtitle">Model architecture specifications, exact 8-feature vector sequence, and synthetic evaluation metrics</div>',
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <div class="soc-disclaimer-banner">
            <div>
                <div class="soc-disclaimer-title">SYNTHETIC BENCHMARK DISCLAIMER</div>
                <div class="soc-disclaimer-body">
                    All metrics displayed on this page are generated from simulated / synthetic distributions (Step 4 specification).
                    They <strong>MUST NOT</strong> be cited or interpreted as real-world detection efficacy or operational security guarantees.
                    Model predictions represent uncalibrated heuristic scores (tree vote ratios).
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    meta_path = get_model_metadata_path(MODEL_PATH)
    if not meta_path.exists():
        render_empty_state(
            "Model Metadata Unavailable",
            f"No saved model metadata found at {meta_path}. Run 'python -m src.ml.classifier' to train and save the synthetic benchmark model.",
        )
        return

    try:
        _, metadata = verified_model_bytes(MODEL_PATH)
        meta = json.loads(metadata)
    except Exception:
        st.error("Model or metadata is unverified. Retrain in a trusted environment.")
        return

    c1, c2 = st.columns(2)

    with c1:
        st.markdown('<div class="soc-card"><div class="soc-card-header">Model Hyperparameters</div>', unsafe_allow_html=True)
        st.json(meta.get("hyperparameters", {}))
        st.markdown("</div>", unsafe_allow_html=True)

    with c2:
        st.markdown('<div class="soc-card"><div class="soc-card-header">Exact Feature Sequence (8 Features)</div>', unsafe_allow_html=True)
        features = meta.get("feature_names", [])
        df_feat = pd.DataFrame(
            [{"Index": idx, "Feature Name": name} for idx, name in enumerate(features, start=1)]
        )
        st.dataframe(df_feat, use_container_width=True, hide_index=True)
        st.markdown("</div>", unsafe_allow_html=True)

    # Classification Metrics Table
    st.markdown('<div class="soc-card"><div class="soc-card-header">Synthetic Benchmark Classification Report</div>', unsafe_allow_html=True)
    rep = meta.get("classification_report", {})
    if rep:
        rows = []
        for class_name in ["BENIGN", "SUSPICIOUS", "MALICIOUS"]:
            if class_name in rep:
                c_data = rep[class_name]
                rows.append({
                    "Class": class_name,
                    "Precision": round(c_data.get("precision", 0.0), 3),
                    "Recall": round(c_data.get("recall", 0.0), 3),
                    "F1-Score": round(c_data.get("f1-score", 0.0), 3),
                    "Support": c_data.get("support", 0),
                })
        if rows:
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
        else:
            st.json(rep)
    else:
        st.info("Synthetic classification report metrics not recorded in metadata. Run training pipeline to regenerate benchmark.")
    st.markdown("</div>", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# PAGE 8: System Health
# ---------------------------------------------------------------------------
def render_system_health() -> None:
    """Render component status and safe operational diagnostics without exposing secrets."""
    st.markdown('<div class="soc-page-title">System Health & Telemetry Diagnostics</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="soc-page-subtitle">Safe diagnostic inspection of storage, security key availability, model files, and ingestion state</div>',
        unsafe_allow_html=True,
    )

    health = get_system_health(db_path=DB_PATH)

    # Diagnostics Grid (4 Cards)
    h1, h2, h3, h4 = st.columns(4)

    # 1. Database Health
    db_stat = health["database"]["status"]
    with h1:
        st.markdown(
            f"""
            <div class="soc-kpi-card {'soc-kpi-green' if db_stat=='Available' else 'soc-kpi-red'}">
                <div class="soc-kpi-label">Database Store</div>
                <div class="soc-kpi-number" style="font-size: 1.3rem;">{html_text(db_stat.upper())}</div>
                <div class="soc-kpi-foot">SQLite relational storage</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # 2. HMAC Key Health
    key_stat = health["hmac_key"]["status"]
    with h2:
        st.markdown(
            f"""
            <div class="soc-kpi-card {'soc-kpi-green' if key_stat=='Available' else 'soc-kpi-red'}">
                <div class="soc-kpi-label">Security Key</div>
                <div class="soc-kpi-number" style="font-size: 1.3rem;">{html_text(key_stat.upper())}</div>
                <div class="soc-kpi-foot">HMAC secret key status</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # 3. Model Health
    model_stat = health["ml_model"]["status"]
    with h3:
        st.markdown(
            f"""
            <div class="soc-kpi-card {'soc-kpi-green' if model_stat=='Available' else 'soc-kpi-amber'}">
                <div class="soc-kpi-label">Classifier Artifact</div>
                <div class="soc-kpi-number" style="font-size: 1.3rem;">{html_text(model_stat.upper())}</div>
                <div class="soc-kpi-foot">Random Forest model file</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # 4. Ingestion Health
    ing_stat = health["ingestion"]["status"]
    with h4:
        st.markdown(
            f"""
            <div class="soc-kpi-card {'soc-kpi-green' if ing_stat=='Available' else 'soc-kpi-amber'}">
                <div class="soc-kpi-label">Log Ingestion Source</div>
                <div class="soc-kpi-number" style="font-size: 1.3rem;">{'ONLINE' if ing_stat=='Available' else 'OFFLINE'}</div>
                <div class="soc-kpi-foot">Cowrie JSON event log</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("<div style='height: 14px;'></div>", unsafe_allow_html=True)

    # Detailed Health Breakdown Cards
    c_left, c_right = st.columns(2)

    with c_left:
        st.markdown('<div class="soc-card"><div class="soc-card-header">Database Storage Metrics</div>', unsafe_allow_html=True)
        db_details = health["database"].get("details", {})
        if db_stat == "Available" and db_details:
            rows = [
                {"Table": "raw_events (Ingested Cowrie Events)", "Row Count": f"{db_details.get('raw_events_count', 0):,}"},
                {"Table": "sessions (Reconstructed Attacker Sessions)", "Row Count": f"{db_details.get('sessions_count', 0):,}"},
                {"Table": "alerts (Deduplicated Security Alerts)", "Row Count": f"{db_details.get('alerts_count', 0):,}"},
                {"Table": "system_state (Operational Watermarks)", "Row Count": f"{db_details.get('system_state_count', 0):,}"},
            ]
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
        else:
            st.warning("Database unavailable.")
            st.text(str(db_details.get("error", "Unknown error")))
        st.markdown("</div>", unsafe_allow_html=True)

    with c_right:
        st.markdown('<div class="soc-card"><div class="soc-card-header">Ingestion & Container Telemetry</div>', unsafe_allow_html=True)
        st.markdown(
            f"""
            <div style="font-size: 0.8rem; line-height: 1.8; color: #94A3B8;">
                <div><strong>Log Source Status:</strong> <span style="font-family: monospace; color: {'#34D399' if ing_stat=='Available' else '#FBBF24'};">{html_text(ing_stat)}</span></div>
                <div><strong>Ingestion Watermark Offset:</strong> <span style="font-family: monospace; color: #F8FAFC;">{html_text(health['ingestion'].get('watermark_offset', 'None'))} bytes</span></div>
                <div><strong>Last Synced Timestamp:</strong> <span style="font-family: monospace; color: #F8FAFC;">{html_text(health['ingestion'].get('last_synced', 'N/A'))}</span></div>
                <div style="margin-top: 8px; border-top: 1px solid rgba(255,255,255,0.06); padding-top: 8px;">
                    <strong>Sensor Container:</strong> <span style="color: #64748B;">{html_text(health['container']['note'])}</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.markdown("</div>", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------
def main() -> None:
    """Route selected page to corresponding rendering function."""
    render_header()
    selected_page = render_sidebar()

    if selected_page == "Overview":
        render_overview()
    elif selected_page == "Live Monitoring":
        render_live_monitoring()
    elif selected_page == "Threat Detection":
        render_threat_detection()
    elif selected_page == "Attacker Analysis":
        render_attacker_analysis()
    elif selected_page == "Attack Analytics":
        render_attack_analytics()
    elif selected_page == "Security Alerts":
        render_security_alerts()
    elif selected_page == "ML Performance":
        render_ml_performance()
    elif selected_page == "System Health":
        render_system_health()


if __name__ == "__main__":
    main()
