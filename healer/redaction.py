"""Secret/PII scrubbing, bounded truncation, and stable incident fingerprinting."""

from __future__ import annotations

import hashlib
import os
import re
from typing import Iterable, Mapping

MAX_INCIDENT_BYTES = 32 * 1024
REDACTED = "[REDACTED]"

# Patterns for common secrets/credentials that must never leave an isolated job
# or enter logs, issues, PRs, or alerts.
SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # PEM / private key blocks
    re.compile(r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----"),
    # GitHub tokens
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b"),
    # AWS access keys
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    # OpenAI / DeepSeek / Anthropic / Stripe-style secret keys
    re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    # Google AI Studio / GCP API keys
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    # Telegram bot tokens (<bot_id>:<secret>)
    re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b"),
    # JWT tokens (header.payload.signature)
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    # HTTP Authorization / Cookie / Proxy-Authorization headers
    re.compile(r"(?im)^((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-goog-api-key|cf-access-client-secret)\s*:\s*[^\r\n]+"),
    # Bearer / Basic tokens inline
    re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}"),
    # Credentials in URLs: scheme://user:pass@host
    re.compile(r"([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"),
    # Generic key/secret/token/password assignments in logs or JSON
    re.compile(
        r"""(?i)("?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|bot[_-]?token|auth[_-]?token|password|passwd|secret|cookie)"?\s*[:=]\s*["']?)([A-Za-z0-9._~+/=-]{12,})(["']?)"""
    ),
)

DEFAULT_SECRET_ENV_SUBSTRINGS = (
    "TOKEN",
    "SECRET",
    "KEY",
    "PASSWORD",
    "PASSWD",
    "COOKIE",
    "CREDENTIAL",
    "AUTH",
)


def collect_env_secrets(
    env: Mapping[str, str] | None = None,
    explicit_keys: Iterable[str] = (),
    min_length: int = 8,
) -> list[str]:
    """Return non-empty secret values from environment variables for scrubbing."""
    source = os.environ if env is None else env
    explicit = set(explicit_keys)
    values: set[str] = set()
    for name, val in source.items():
        if not val or len(val) < min_length:
            continue
        upper = name.upper()
        if name in explicit or any(sub in upper for sub in DEFAULT_SECRET_ENV_SUBSTRINGS):
            values.add(val)
    # Longest first to prevent partial prefix replacements leaving fragments behind.
    return sorted(values, key=len, reverse=True)


def redact_text(
    text: str,
    extra_secrets: Iterable[str] = (),
    *,
    max_bytes: int | None = None,
) -> str:
    """Scrub known credential patterns and explicit secret strings from text."""
    if not text:
        return ""
    out = text
    for secret in sorted({s for s in extra_secrets if s and len(s) >= 6}, key=len, reverse=True):
        out = out.replace(secret, REDACTED)

    # Apply structured replacements carefully so headers/URLs remain diagnostic.
    out = SECRET_PATTERNS[0].sub(REDACTED, out)
    for pat in SECRET_PATTERNS[1:7]:
        out = pat.sub(REDACTED, out)
    # Headers: preserve header name, redact value
    out = SECRET_PATTERNS[7].sub(lambda m: f"{m.group(1)}: {REDACTED}", out)
    # Bearer/Basic inline: preserve scheme
    out = SECRET_PATTERNS[8].sub(lambda m: f"{m.group(1)} {REDACTED}", out)
    # URL userinfo: preserve scheme
    out = SECRET_PATTERNS[9].sub(lambda m: f"{m.group(1)}{REDACTED}@", out)
    # Key=value / JSON field: preserve key prefix & quote
    out = SECRET_PATTERNS[10].sub(lambda m: f"{m.group(1)}{REDACTED}{m.group(3)}", out)

    if max_bytes is not None:
        out = truncate_utf8(out, max_bytes)
    return out


def redact_value(value, extra_secrets: Iterable[str] = ()):
    """Recursively redact strings inside JSON-like structures."""
    secrets = tuple(extra_secrets)
    if isinstance(value, str):
        return redact_text(value, secrets)
    if isinstance(value, list):
        return [redact_value(item, secrets) for item in value]
    if isinstance(value, dict):
        return {k: redact_value(v, secrets) for k, v in value.items()}
    return value


def truncate_utf8(text: str, max_bytes: int, suffix: str = "\n...[truncated]") -> str:
    """Truncate text so its UTF-8 encoding fits strictly within max_bytes."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    suffix_bytes = suffix.encode("utf-8")
    if max_bytes <= len(suffix_bytes):
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    budget = max_bytes - len(suffix_bytes)
    return encoded[:budget].decode("utf-8", errors="ignore") + suffix


def compute_fingerprint(
    service: str,
    step: str = "",
    error_class: str = "",
    top_frame: str = "",
) -> str:
    """Compute a stable SHA-256 fingerprint for incident deduplication."""
    parts = [
        service.strip().lower(),
        step.strip().lower(),
        error_class.strip(),
        re.sub(r"\s+", " ", top_frame.strip()),
    ]
    payload = "|".join(parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:32]
