"""Ordered AI backend fallback chain with distinct-provider review routing."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence

from healer.backends.agy_cli import AgyCliBackend
from healer.backends.agy_remote import AgyRemoteBackend
from healer.backends.base import (
    BackendAdapter,
    BackendResult,
    BackendSpec,
    HardFailError,
    RetryableFallbackError,
    SchemaInvalidError,
)
from healer.backends.cli_plugins import ClaudeCliBackend, CodexCliBackend
from healer.backends.gemini_api import GeminiApiBackend
from healer.backends.openai_compat import OpenAICompatBackend
from healer.redaction import collect_env_secrets, redact_text

PROVIDER_FAMILY: dict[str, str] = {
    "agy": "google",
    "agy_remote": "google",
    "gemini_api": "google",
    "gemini": "google",
    "deepseek": "deepseek",
    "openai": "openai",
    "codex": "openai",
    "claude": "anthropic",
    "openai_compat": "openai_compat",
}


def default_registry() -> dict[str, BackendAdapter]:
    return {
        "agy": AgyCliBackend(),
        "agy_remote": AgyRemoteBackend(),
        "gemini": GeminiApiBackend(),
        "gemini_api": GeminiApiBackend(),
        "deepseek": OpenAICompatBackend("deepseek"),
        "openai": OpenAICompatBackend("openai"),
        "openai_compat": OpenAICompatBackend("openai_compat"),
        "codex": CodexCliBackend(),
        "claude": ClaudeCliBackend(),
    }


def parse_chain(raw: str | Sequence[str]) -> list[BackendSpec]:
    items = [p.strip() for p in raw.split(",")] if isinstance(raw, str) else [str(p).strip() for p in raw]
    specs = [BackendSpec.parse(item) for item in items if item]
    if not specs:
        raise HardFailError("Backend chain is empty")
    return specs


def provider_family(provider: str) -> str:
    return PROVIDER_FAMILY.get(provider.lower(), provider.lower())


def reorder_for_distinct_provider(
    chain: Sequence[BackendSpec],
    avoid_provider: str | None,
) -> list[BackendSpec]:
    """Place backends from a different provider family ahead of `avoid_provider` while keeping fallback order."""
    if not avoid_provider:
        return list(chain)
    avoid_fam = provider_family(avoid_provider)
    preferred = [s for s in chain if provider_family(s.provider) != avoid_fam]
    fallback = [s for s in chain if provider_family(s.provider) == avoid_fam]
    return preferred + fallback


def run_chain(
    *,
    chain: Sequence[BackendSpec],
    repo_root: Path,
    prompt: str,
    schema: dict[str, Any],
    timeout_seconds: int = 300,
    env: Mapping[str, str] | None = None,
    registry: Mapping[str, BackendAdapter] | None = None,
    avoid_provider: str | None = None,
    schema_retries: int = 1,
) -> BackendResult:
    """Execute backends in order, falling back on RetryableFallbackError or exhausted SchemaInvalidError."""
    if not chain:
        raise HardFailError("Backend chain must contain at least one entry")
    adapters = default_registry() if registry is None else registry
    ordered = reorder_for_distinct_provider(chain, avoid_provider)
    secrets = collect_env_secrets(env)
    attempts: list[dict[str, Any]] = []

    for spec in ordered:
        adapter = adapters.get(spec.provider)
        if adapter is None:
            raise HardFailError(f"Unknown backend provider in chain: {spec.provider!r}")

        active_prompt = prompt
        for attempt_num in range(1 + max(0, int(schema_retries))):
            try:
                result = adapter.run(
                    spec=spec,
                    repo_root=repo_root,
                    prompt=active_prompt,
                    schema=schema,
                    timeout_seconds=timeout_seconds,
                    env=env,
                )
                attempts.append({
                    "backend": spec.label(),
                    "attempt": attempt_num + 1,
                    "status": "success",
                    "duration_seconds": result.duration_seconds,
                })
                result.attempts = attempts
                return result
            except RetryableFallbackError as exc:
                attempts.append({
                    "backend": spec.label(),
                    "attempt": attempt_num + 1,
                    "status": "retryable_fallback",
                    "error": redact_text(str(exc), secrets, max_bytes=512),
                })
                break
            except SchemaInvalidError as exc:
                err_text = redact_text(str(exc), secrets, max_bytes=512)
                attempts.append({
                    "backend": spec.label(),
                    "attempt": attempt_num + 1,
                    "status": "schema_invalid",
                    "error": err_text,
                })
                if attempt_num < schema_retries:
                    active_prompt = (
                        f"{prompt}\n\nYour previous response failed JSON schema validation: {err_text}\n"
                        "Return ONLY a strictly valid JSON object matching the required schema."
                    )
                    continue
                break

    summary = "; ".join(f"{a['backend']} ({a['status']}: {a.get('error', '')})" for a in attempts)
    raise HardFailError(f"All AI backends in chain exhausted: {summary}")
