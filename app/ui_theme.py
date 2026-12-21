"""Visual identity and Plotly defaults for the SecOps dashboard."""

from __future__ import annotations

from typing import Any

import plotly.graph_objects as go
import streamlit as st

COLORS = {
    "bg": "#F4F6F8",
    "surface": "#FFFFFF",
    "ink": "#0F172A",
    "muted": "#64748B",
    "line": "#E2E8F0",
    "accent": "#1D4ED8",
    "allowed": "#0F766E",
    "blocked": "#DC2626",
    "warning": "#D97706",
    "info": "#2563EB",
    "positive": "#047857",
    "critical": "#B91C1C",
}

PLOTLY_CONFIG = {"displayModeBar": False, "responsive": True}

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&display=swap');

html, body, [class*="css"] {
  font-family: "IBM Plex Sans", "Segoe UI", sans-serif;
}

.stApp { background: #F4F6F8; }
.block-container { padding-top: 1.1rem; padding-bottom: 2.4rem; max-width: 1440px; }

[data-testid="stSidebar"] {
  background: #0F172A;
  border-right: 1px solid #1E293B;
}
[data-testid="stSidebar"] h1, [data-testid="stSidebar"] h2, [data-testid="stSidebar"] h3,
[data-testid="stSidebar"] p, [data-testid="stSidebar"] label, [data-testid="stSidebar"] span,
[data-testid="stSidebar"] .stMarkdown, [data-testid="stSidebar"] [data-testid="stCaptionContainer"] {
  color: #E2E8F0 !important;
}
[data-testid="stSidebar"] button {
  background: #1E293B !important;
  color: #F8FAFC !important;
  border: 1px solid #334155 !important;
}
[data-testid="stSidebar"] button p, [data-testid="stSidebar"] button span {
  color: #F8FAFC !important;
}
[data-testid="stSidebar"] hr { border-color: #334155; }
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] code {
  color: #93C5FD !important;
  background: transparent;
}

h1, h2, h3 { letter-spacing: -0.02em; color: #0F172A; }
h1 { font-size: 1.55rem !important; font-weight: 700 !important; margin-bottom: 0.15rem !important; }

.hero-kicker {
  color: #1D4ED8;
  font-size: 0.75rem;
  font-weight: 600;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  margin-bottom: 0.2rem;
}
.hero-sub { color: #64748B; font-size: 0.92rem; margin: 0 0 0.9rem 0; }

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 10px;
  margin: 0.4rem 0 1rem 0;
}
.kpi-card {
  background: #FFFFFF;
  border: 1px solid #E2E8F0;
  border-radius: 12px;
  padding: 12px 14px 11px 14px;
  min-height: 96px;
}
.kpi-card.alert { border-color: #FECACA; background: #FFF7F7; }
.kpi-card.warn { border-color: #FDE68A; background: #FFFBEB; }
.kpi-label {
  color: #64748B;
  font-size: 0.72rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  line-height: 1.25;
}
.kpi-value {
  color: #0F172A;
  font-size: 1.45rem;
  font-weight: 700;
  line-height: 1.2;
  margin-top: 6px;
  font-variant-numeric: tabular-nums;
}
.kpi-sub { color: #475569; font-size: 0.78rem; margin-top: 4px; }

.health-row {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 0.8rem;
}
.health-card {
  background: #FFFFFF;
  border: 1px solid #E2E8F0;
  border-radius: 12px;
  padding: 10px 12px;
}
.health-card .lbl { color: #64748B; font-size: 0.72rem; font-weight: 600; text-transform: uppercase; }
.health-card .val { color: #0F172A; font-size: 1.05rem; font-weight: 650; margin-top: 3px; }
.health-card .sub { color: #64748B; font-size: 0.78rem; }

.insight-stack {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
  margin: 0.2rem 0 1rem 0;
}
@media (max-width: 900px) {
  .insight-stack { grid-template-columns: 1fr; }
}
.insight {
  border-radius: 12px;
  padding: 10px 14px;
  border: 1px solid #E2E8F0;
  background: #FFFFFF;
}
.insight.critical { border-left: 4px solid #DC2626; background: #FFF7F7; }
.insight.warning { border-left: 4px solid #D97706; background: #FFFBEB; }
.insight.positive { border-left: 4px solid #059669; background: #F0FDF4; }
.insight.info { border-left: 4px solid #2563EB; background: #F8FAFC; }
.insight .t { font-weight: 650; color: #0F172A; font-size: 0.92rem; }
.insight .d { color: #475569; font-size: 0.84rem; margin-top: 2px; }

.section-lead { color: #475569; font-size: 0.9rem; margin: -0.2rem 0 0.7rem 0; }
.story-title { font-size: 1.05rem; font-weight: 650; color: #0F172A; margin: 0.2rem 0 0.15rem 0; }

.check-row {
  display: flex; justify-content: space-between; gap: 12px;
  background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 10px;
  padding: 8px 12px; margin-bottom: 6px;
}
.check-row .name { font-weight: 600; color: #0F172A; font-size: 0.86rem; }
.check-row .msg { color: #475569; font-size: 0.82rem; }
.badge-ok { color: #047857; font-weight: 700; font-size: 0.78rem; }
.badge-fail { color: #B91C1C; font-weight: 700; font-size: 0.78rem; }

@media (max-width: 1200px) {
  .health-row { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 720px) {
  .health-row { grid-template-columns: 1fr 1fr; }
}
</style>
"""


def inject_theme() -> None:
    st.markdown(CSS, unsafe_allow_html=True)


def apply_chart_layout(fig: go.Figure, *, height: int = 340, legend: bool = True) -> go.Figure:
    fig.update_layout(
        height=height,
        margin=dict(l=8, r=8, t=28 if legend else 12, b=8),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="IBM Plex Sans, Segoe UI, sans-serif", size=12, color=COLORS["ink"]),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0, title=None) if legend else dict(visible=False),
        hoverlabel=dict(bgcolor="#0F172A", font_color="#F8FAFC"),
        colorway=[COLORS["allowed"], COLORS["blocked"], COLORS["accent"], COLORS["warning"]],
    )
    fig.update_xaxes(showgrid=False, zeroline=False, linecolor=COLORS["line"])
    fig.update_yaxes(gridcolor="#E2E8F0", zeroline=False, linecolor=COLORS["line"])
    return fig


def chart_config() -> dict[str, Any]:
    return dict(PLOTLY_CONFIG)
