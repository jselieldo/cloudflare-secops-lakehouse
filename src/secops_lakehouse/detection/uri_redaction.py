"""URI query-string redaction for alerts, Telegram notifications, dashboard views, and LLM prompts.

Policy (Decision D6):
- Preserve the URI path and query parameter names so analysts retain full routing visibility.
- Redact values of query parameters whose names look like tokens/secrets/credentials/codes/sessions,
  as well as parameter values shaped like JWTs, bearer/API keys, or high-entropy opaque tokens
  (excluding standard UUID entity identifiers on non-secret parameter names such as `userId=<uuid>`).
- Raw `ClientRequestURI` remains intact in Silver Parquet for forensic queries; redaction is enforced
  on alert payloads, Telegram messages, dashboard alert displays, SOC Copilot outputs, and SOAR prompts.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

SENSITIVE_QUERY_KEY_RE = re.compile(
    r"(?:^|_|-)(?:"
    r"token|access_token|refresh_token|id_token|reset_token|csrf_token| magic_token|"
    r"api_key|apikey|key|secret|client_secret|private_key|"
    r"password|passwd|pwd|pass|"
    r"sig|signature|hmac|"
    r"code|auth|authorization|jwt|bearer|"
    r"session|session_id|sessionid|sid|cookie|credential"
    r")$",
    re.IGNORECASE,
)

UUID_VALUE_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

JWT_OR_PREFIXED_SECRET_RE = re.compile(
    r"^(?:"
    r"eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{4,})*|"
    r"(?:sk|pk|rk|ghp|gho|ghu|ghs|ghr|glpat|xox[baprs])[-_][A-Za-z0-9_-]{10,}|"
    r"github_pat_[A-Za-z0-9_]{12,}|"
    r"AIza[0-9A-Za-z_-]{16,}|"
    r"ya29\.[0-9A-Za-z_-]{16,}"
    r")$"
)

OPAQUE_TOKEN_VALUE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{28,}$")


def _looks_like_secret_value(raw_val: str) -> bool:
    val = unquote(raw_val).strip()
    if not val or UUID_VALUE_RE.match(val):
        return False
    if JWT_OR_PREFIXED_SECRET_RE.match(val):
        return True
    if OPAQUE_TOKEN_VALUE_RE.match(val):
        has_alpha = any(ch.isalpha() for ch in val)
        has_digit = any(ch.isdigit() for ch in val)
        return has_alpha and has_digit
    return False


def redact_sensitive_uri(text: str | None) -> str:
    """Redact token/secret-like query parameter values in a URI or text containing a query string."""
    if text is None:
        return ""
    raw = str(text)
    if "?" not in raw:
        return raw

    def _redact_token(token: str) -> str:
        if "?" not in token:
            return token
        prefix, rest = token.split("?", 1)
        frag = ""
        if "#" in rest:
            rest, frag_body = rest.split("#", 1)
            frag = f"#{frag_body}"

        new_pairs: list[str] = []
        for pair in rest.split("&"):
            if "=" not in pair:
                new_pairs.append(pair)
                continue
            k, v = pair.split("=", 1)
            decoded_key = unquote(k).strip()
            if SENSITIVE_QUERY_KEY_RE.search(decoded_key) or _looks_like_secret_value(v):
                new_pairs.append(f"{k}=[REDACTED]")
            else:
                new_pairs.append(pair)
        return f"{prefix}?{'&'.join(new_pairs)}{frag}"

    # Handle both standalone URIs and free-text summaries containing whitespace-delimited URIs
    return " ".join(_redact_token(part) for part in raw.split(" "))


def redact_alert_payload(obj: Any) -> Any:
    """Recursively redact sensitive query-string parameters across an alert dictionary/list."""
    if isinstance(obj, dict):
        return {k: redact_alert_payload(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_alert_payload(item) for item in obj]
    if isinstance(obj, str):
        return redact_sensitive_uri(obj)
    return obj
