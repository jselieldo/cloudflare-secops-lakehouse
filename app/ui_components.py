"""Reusable Streamlit presentation components."""

from __future__ import annotations

from html import escape
from typing import Any

import pandas as pd
import streamlit as st

from insights import Insight, fmt_int
from ui_theme import chart_config


def render_kpis(cards: list[dict[str, str]]) -> None:
    html = ['<div class="kpi-grid">']
    for card in cards:
        tone = escape(card.get("tone") or "")
        html.append(
            "<div class='kpi-card {tone}'>"
            "<div class='kpi-label'>{label}</div>"
            "<div class='kpi-value'>{value}</div>"
            "<div class='kpi-sub'>{sub}</div>"
            "</div>".format(
                tone=tone,
                label=escape(card["label"]),
                value=escape(card["value"]),
                sub=escape(card.get("sub") or ""),
            )
        )
    html.append("</div>")
    st.markdown("".join(html), unsafe_allow_html=True)


def render_health(cards: list[dict[str, str]]) -> None:
    html = ['<div class="health-row">']
    for card in cards:
        html.append(
            "<div class='health-card'>"
            "<div class='lbl'>{label}</div>"
            "<div class='val'>{value}</div>"
            "<div class='sub'>{sub}</div>"
            "</div>".format(
                label=escape(card["label"]),
                value=escape(card["value"]),
                sub=escape(card.get("sub") or ""),
            )
        )
    html.append("</div>")
    st.markdown("".join(html), unsafe_allow_html=True)


def render_insights(items: list[Insight]) -> None:
    if not items:
        return
    html = ['<div class="insight-stack">']
    for item in items:
        html.append(
            "<div class='insight {tone}'><div class='t'>{title}</div><div class='d'>{detail}</div></div>".format(
                tone=escape(item.tone),
                title=escape(item.title),
                detail=escape(item.detail),
            )
        )
    html.append("</div>")
    st.markdown("".join(html), unsafe_allow_html=True)


def story_title(text: str, lead: str | None = None) -> None:
    st.markdown(f"<div class='story-title'>{escape(text)}</div>", unsafe_allow_html=True)
    if lead:
        st.markdown(f"<div class='section-lead'>{escape(lead)}</div>", unsafe_allow_html=True)


def render_chart(fig: Any) -> None:
    st.plotly_chart(fig, use_container_width=True, config=chart_config())


def render_checks(checks: list[dict[str, Any]]) -> None:
    for check in checks:
        passed = bool(check.get("passed"))
        badge = "<span class='badge-ok'>PASSOU</span>" if passed else "<span class='badge-fail'>FALHOU</span>"
        st.markdown(
            "<div class='check-row'><div><div class='name'>{name}</div><div class='msg'>{msg}</div></div>{badge}</div>".format(
                name=escape(str(check.get("name") or "check")),
                msg=escape(str(check.get("message") or "")),
                badge=badge,
            ),
            unsafe_allow_html=True,
        )


def style_alerts(df: pd.DataFrame) -> pd.DataFrame:
    renamed = df.rename(
        columns={
            "severity": "Severidade",
            "rule": "Regra",
            "mitre_technique": "MITRE",
            "entity": "Entidade",
            "summary": "Resumo",
            "detected_at_utc": "Detectado em (UTC)",
        }
    )
    return renamed


def empty_state(message: str) -> None:
    st.info(message)


def metric_caption(total: int) -> str:
    return f"{fmt_int(total)} eventos na janela"
