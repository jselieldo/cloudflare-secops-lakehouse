"""Zero-bloat Multi-LLM client supporting DeepSeek, OpenAI, Google Gemini, and Anthropic Claude.

Uses pure `requests` (no heavy vendor SDK lock-in) and gracefully falls back to
a deterministic offline SecOps triage summary when `provider == "offline"` or no API key is set.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

import requests

PROVIDER_DEFAULTS: dict[str, dict[str, str]] = {
    "deepseek": {
        "base_url": "https://api.deepseek.com/v1/chat/completions",
        "model": "deepseek-chat",
        "protocol": "openai_compat",
    },
    "openai": {
        "base_url": "https://api.openai.com/v1/chat/completions",
        "model": "gpt-4o-mini",
        "protocol": "openai_compat",
    },
    "gemini": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        "model": "gemini-2.5-flash",
        "protocol": "openai_compat",
    },
    "claude": {
        "base_url": "https://api.anthropic.com/v1/messages",
        "model": "claude-3-5-haiku-latest",
        "protocol": "anthropic",
    },
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1/chat/completions",
        "model": "openai/gpt-4o-mini",
        "protocol": "openai_compat",
    },
    "offline": {
        "base_url": "",
        "model": "heuristic-v1",
        "protocol": "offline",
    },
}


@dataclass(frozen=True)
class LLMConfig:
    provider: str = "offline"
    api_key: str = ""
    model: str = ""
    base_url: str = ""
    temperature: float = 0.1
    max_tokens: int = 1500
    timeout: int = 30

    @classmethod
    def from_env(cls) -> LLMConfig:
        provider = os.getenv("LLM_PROVIDER", "offline").strip().lower()
        if provider not in PROVIDER_DEFAULTS:
            provider = "offline"
        defaults = PROVIDER_DEFAULTS[provider]
        return cls(
            provider=provider,
            api_key=os.getenv("LLM_API_KEY", "").strip(),
            model=os.getenv("LLM_MODEL", "").strip() or defaults["model"],
            base_url=os.getenv("LLM_BASE_URL", "").strip() or defaults["base_url"],
        )


def build_provider_request(cfg: LLMConfig, system_prompt: str, user_prompt: str) -> tuple[str, dict[str, str], dict]:
    """Build `(url, headers, json_payload)` for any supported LLM provider."""
    provider = cfg.provider.strip().lower()
    if provider not in PROVIDER_DEFAULTS:
        raise ValueError(f"Unsupported LLM provider '{provider}'. Choose from: {sorted(PROVIDER_DEFAULTS)}")

    defaults = PROVIDER_DEFAULTS[provider]
    url = cfg.base_url or defaults["base_url"]
    model = cfg.model or defaults["model"]
    protocol = defaults["protocol"]

    if protocol == "anthropic":
        headers = {
            "x-api-key": cfg.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload = {
            "model": model,
            "max_tokens": cfg.max_tokens,
            "temperature": cfg.temperature,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        return url, headers, payload

    # OpenAI-compatible protocol (OpenAI, DeepSeek, Gemini OpenAI-compat, OpenRouter)
    headers = {
        "Authorization": f"Bearer {cfg.api_key}",
        "Content-Type": "application/json",
    }
    if provider == "openrouter":
        headers["X-Title"] = "Cloudflare SecOps Lakehouse"
    payload = {
        "model": model,
        "temperature": cfg.temperature,
        "max_tokens": cfg.max_tokens,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    return url, headers, payload


class MultiLLMClient:
    """Unified chat completion client for DeepSeek, OpenAI, Gemini, Claude, and Offline mode."""

    def __init__(self, config: LLMConfig | None = None) -> None:
        self.config = config or LLMConfig.from_env()

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        provider = self.config.provider.strip().lower()
        if provider == "offline" or not self.config.api_key:
            return (
                "**[Modo Offline Heurístico]** Nenhuma API key configurada.\n"
                "Configure `LLM_PROVIDER` (`deepseek`, `openai`, `openrouter`, `gemini` ou `claude`) e `LLM_API_KEY` "
                "para análise completa por IA. Os dados investigativos coletados pelo DuckDB acima já "
                "foram validados em modo somente leitura."
            )

        url, headers, payload = build_provider_request(self.config, system_prompt, user_prompt)
        resp = requests.post(url, headers=headers, json=payload, timeout=self.config.timeout)
        resp.raise_for_status()
        data = resp.json()

        if PROVIDER_DEFAULTS[provider]["protocol"] == "anthropic":
            blocks = data.get("content") or []
            return "\n".join(b.get("text", "") for b in blocks if b.get("type") == "text").strip()

        choices = data.get("choices") or []
        if not choices:
            return ""
        return str(choices[0].get("message", {}).get("content", "")).strip()
