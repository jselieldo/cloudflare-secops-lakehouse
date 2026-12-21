"""Data-grounded narrative helpers for the SecOps dashboard.

Every sentence is derived from computed facts. No claim is emitted unless the
underlying metric is present in the current window.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Insight:
    tone: str
    title: str
    detail: str


def fmt_int(value: int | float | None) -> str:
    if value is None:
        return "n/d"
    return f"{int(value):,}".replace(",", ".")


def fmt_pct(value: float | None, digits: int = 1) -> str:
    if value is None:
        return "n/d"
    return f"{value:.{digits}f}%".replace(".", ",")


def fmt_ms(value: float | None) -> str:
    if value is None:
        return "n/d"
    if value >= 1000:
        return f"{value / 1000:.1f} s".replace(".", ",")
    return f"{value:.0f} ms"


def _plural(n: int, singular: str, plural: str) -> str:
    return singular if n == 1 else plural


def overview_headline(facts: dict[str, Any]) -> str:
    high = int(facts.get("high_alerts") or 0)
    alerts = int(facts.get("alert_count") or 0)
    errors_5xx = int(facts.get("errors_5xx") or 0)
    if high:
        return f"{fmt_int(high)} {_plural(high, 'alerta HIGH pede', 'alertas HIGH pedem')} revisão nesta janela"
    if alerts:
        return f"{fmt_int(alerts)} {_plural(alerts, 'alerta de confiança média', 'alertas de confiança média')} no período"
    if errors_5xx:
        return f"Nenhum alerta HIGH, mas {fmt_int(errors_5xx)} respostas 5xx no tráfego permitido"
    return "Nenhum alerta de alta confiança na janela selecionada"


def build_overview_insights(facts: dict[str, Any]) -> list[Insight]:
    insights: list[Insight] = []
    total = int(facts.get("total_events") or 0)
    allowed = int(facts.get("allowed") or 0)
    blocked = int(facts.get("blocked") or 0)
    alerts = int(facts.get("alert_count") or 0)
    high = int(facts.get("high_alerts") or 0)
    ti_hits = int(facts.get("ti_hits") or 0)
    ti_allowed = facts.get("ti_allowed")
    join_rate = facts.get("join_rate")
    errors_5xx = int(facts.get("errors_5xx") or 0)
    missing_hours = int(facts.get("missing_hours") or 0)
    empty_region = int(facts.get("empty_region") or 0)
    peak_hour = facts.get("peak_hour")
    peak_reqs = facts.get("peak_reqs")
    top_rule = facts.get("top_rule")

    if high:
        rule_txt = f" A regra mais frequente é {top_rule}." if top_rule else ""
        insights.append(
            Insight(
                "critical",
                f"{fmt_int(high)} {_plural(high, 'alerta HIGH', 'alertas HIGH')} na janela",
                f"{fmt_int(alerts)} {_plural(alerts, 'alerta no total', 'alertas no total')}.{rule_txt} Priorize a fila de casos e o Copilot.",
            )
        )
    elif alerts:
        insights.append(
            Insight(
                "warning",
                f"{fmt_int(alerts)} {_plural(alerts, 'alerta aberto', 'alertas abertos')} sem severidade HIGH",
                "Há sinais para triagem, mas nenhum alerta de alta confiança neste recorte.",
            )
        )
    else:
        insights.append(
            Insight(
                "positive",
                "Nenhum alerta de alta confiança neste recorte",
                "As regras calibradas da Fase 2 não dispararam para a janela selecionada.",
            )
        )

    if total:
        insights.append(
            Insight(
                "info",
                f"{fmt_pct(allowed / total * 100)} do tráfego eyeball passou pelo WAF",
                f"{fmt_int(allowed)} permitidos e {fmt_int(blocked)} mitigados de {fmt_int(total)} eventos.",
            )
        )

    if ti_hits:
        if ti_allowed is None:
            insights.append(
                Insight(
                    "warning",
                    f"{fmt_int(ti_hits)} hits de Threat Intel",
                    "O recorte atual não separou hits permitidos e bloqueados.",
                )
            )
        elif int(ti_allowed) > 0:
            insights.append(
                Insight(
                    "critical",
                    f"{fmt_int(int(ti_allowed))} {_plural(int(ti_allowed), 'hit de Threat Intel passou', 'hits de Threat Intel passaram')} pelo WAF",
                    f"De {fmt_int(ti_hits)} hits, {fmt_int(ti_hits - int(ti_allowed))} foram mitigados. Tráfego permitido com IOC é o risco residual.",
                )
            )
        else:
            insights.append(
                Insight(
                    "positive",
                    f"Os {fmt_int(ti_hits)} hits de Threat Intel foram mitigados pelo WAF",
                    "Nenhum evento com match de IOC aparece como permitido nesta janela.",
                )
            )

    if errors_5xx:
        insights.append(
            Insight(
                "warning",
                f"{fmt_int(errors_5xx)} respostas 5xx no tráfego permitido",
                "Erros de origem ou gateway passaram pela borda e merecem leitura na aba de saúde da API.",
            )
        )

    if join_rate is not None:
        rate = float(join_rate)
        tone = "warning" if rate < 0.5 else "info"
        insights.append(
            Insight(
                tone,
                f"Correlação Loki cobre {fmt_pct(rate * 100)} dos eventos",
                "Regras por user_id só disparam quando o RayID encontra identidade no backend.",
            )
        )

    if empty_region:
        insights.append(
            Insight(
                "warning",
                f"{fmt_int(empty_region)} eventos sem região geográfica",
                "Região vazia pode inflar alertas de deslocamento e deve ser lida junto com o Data Quality.",
            )
        )

    if missing_hours:
        insights.append(
            Insight(
                "warning",
                f"Há {fmt_int(missing_hours)} {_plural(missing_hours, 'hora sem eventos', 'horas sem eventos')} na série temporal",
                "A queda no gráfico pode ser lacuna de coleta, não necessariamente redução real de tráfego.",
            )
        )

    if peak_hour and peak_reqs:
        insights.append(
            Insight(
                "info",
                f"Pico de volume em {peak_hour}",
                f"{fmt_int(int(peak_reqs))} requisições nessa hora UTC.",
            )
        )

    return insights[:7]


def api_headline(facts: dict[str, Any]) -> str:
    errors_5xx = int(facts.get("errors_5xx") or 0)
    worst_path = facts.get("worst_p95_path")
    worst_p95 = facts.get("worst_p95_ms")
    if errors_5xx and worst_path and worst_p95 is not None:
        return f"{fmt_int(errors_5xx)} respostas 5xx; pior p95 em {worst_path} ({fmt_ms(float(worst_p95))})"
    if worst_path and worst_p95 is not None:
        return f"Maior p95 nas rotas líderes: {worst_path} com {fmt_ms(float(worst_p95))}"
    if errors_5xx:
        return f"{fmt_int(errors_5xx)} respostas 5xx no tráfego permitido"
    return "Latência e status HTTP do tráfego que passou pelo WAF"


def geo_headline(facts: dict[str, Any]) -> str:
    top_country = facts.get("top_country")
    top_share = facts.get("top_country_share")
    blocked_country = facts.get("top_blocked_country")
    blocked_n = facts.get("top_blocked_country_n")
    if top_country and top_share is not None and blocked_country and blocked_n:
        return (
            f"{top_country} concentra {fmt_pct(float(top_share) * 100)} do volume; "
            f"{blocked_country} lidera mitigações ({fmt_int(int(blocked_n))})"
        )
    if top_country and top_share is not None:
        return f"{top_country} concentra {fmt_pct(float(top_share) * 100)} do volume da janela"
    return "Origem geográfica e concentração de ASN no tráfego permitido"


def identity_headline(facts: dict[str, Any]) -> str:
    risky_users = int(facts.get("multi_region_users") or 0)
    users = int(facts.get("user_rows") or 0)
    if risky_users:
        return f"{fmt_int(risky_users)} {_plural(risky_users, 'usuário aparece', 'usuários aparecem')} em mais de uma região"
    if users:
        return f"{fmt_int(users)} registros de comportamento autenticado na janela"
    return "Sem correlação de usuário disponível neste recorte"
