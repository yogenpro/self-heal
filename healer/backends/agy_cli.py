"""Local read-only Antigravity CLI (`agy`) backend adapter."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Mapping

from healer.backends.base import (
    BackendResult,
    BackendSpec,
    RetryableFallbackError,
    SchemaInvalidError,
    clean_subprocess_env,
    parse_and_validate_output,
)
from healer.redaction import collect_env_secrets, redact_text

RETRYABLE_ERROR_RE = re.compile(
    r"(?i)(authentication required|not authenticated|login required|unauthorized|quota|rate[- ]?limit|"
    r"resource exhausted|too many requests|429|500|502|503|504|temporarily unavailable|timed out|timeout|"
    r"connection refused|connection reset|econnrefused|network error)"
)


class AgyCliBackend:
    """Runs `agy -p` strictly in read-only `--mode plan` with `--json-schema`."""

    name = "agy"

    def run(
        self,
        *,
        spec: BackendSpec,
        repo_root: Path,
        prompt: str,
        schema: dict[str, Any],
        timeout_seconds: int = 300,
        env: Mapping[str, str] | None = None,
    ) -> BackendResult:
        source_env = env or {}
        agy_bin = source_env.get("AGY_BIN") or shutil.which("agy")
        if not agy_bin:
            raise RetryableFallbackError("agy binary not found on PATH (set AGY_BIN or use agy_remote)")

        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="self-heal-agy-schema-") as tmp_dir:
            schema_path = Path(tmp_dir) / "schema.json"
            schema_path.write_text(json.dumps(schema), encoding="utf-8")

            cmd = [
                agy_bin,
                "-p",
                prompt,
                "--output-format",
                "json",
                "--json-schema",
                str(schema_path),
                "--mode",
                "plan",
                "--disable-slash-commands",
                "--print-timeout",
                f"{max(30, int(timeout_seconds))}s",
            ]
            if spec.model:
                cmd += ["--model", spec.model]
            if spec.effort:
                cmd += ["--effort", spec.effort]

            # Never pass GitHub tokens or other providers' API keys into agy.
            sub_env = clean_subprocess_env(env, allow_keys=("AGY_CONFIG_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"))

            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(repo_root),
                    env=sub_env,
                    capture_output=True,
                    text=True,
                    timeout=max(35, int(timeout_seconds) + 15),
                )
            except subprocess.TimeoutExpired as exc:
                raise RetryableFallbackError(f"agy CLI timed out after {timeout_seconds}s") from exc
            except OSError as exc:
                raise RetryableFallbackError(f"Failed to invoke agy CLI: {exc}") from exc

        duration = round(time.monotonic() - started, 3)
        stdout = (proc.stdout or "").strip()
        stderr = redact_text((proc.stderr or "").strip(), collect_env_secrets(env), max_bytes=1024)

        envelope: dict[str, Any] | None = None
        if stdout:
            try:
                candidate = json.loads(stdout)
                if isinstance(candidate, dict):
                    envelope = candidate
            except json.JSONDecodeError:
                envelope = None

        if proc.returncode != 0 or (envelope is not None and envelope.get("status") != "SUCCESS"):
            err_msg = ""
            if envelope and envelope.get("error"):
                err_msg = str(envelope["error"])
            elif stderr:
                err_msg = stderr
            else:
                err_msg = f"agy exited with status {proc.returncode}"
            err_msg = redact_text(err_msg, collect_env_secrets(env), max_bytes=1024)
            if RETRYABLE_ERROR_RE.search(err_msg) or proc.returncode in (124, 137):
                raise RetryableFallbackError(f"agy CLI retryable failure: {err_msg}")
            # Treat unknown runtime/service failures from agy as retryable fallback so the chain can recover.
            raise RetryableFallbackError(f"agy CLI failed: {err_msg}")

        if envelope is None:
            raise SchemaInvalidError("agy CLI succeeded but stdout was not a valid JSON envelope")

        payload = envelope.get("structured_output")
        if payload is None:
            payload = envelope.get("response", "")
        validated = parse_and_validate_output(payload, schema)
        return BackendResult(
            provider=self.name,
            model=spec.model or "agy-default",
            output=validated,
            duration_seconds=duration,
            usage=envelope.get("usage") if isinstance(envelope.get("usage"), dict) else {},
        )
