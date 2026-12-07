"""Pluggable read-only CLI adapters for Codex and Claude Code."""

from __future__ import annotations

import json
import os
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
    clean_subprocess_env,
    parse_and_validate_output,
)
from healer.redaction import collect_env_secrets, redact_text


class CodexCliBackend:
    """Read-only Codex CLI adapter (requires OPENAI_API_KEY + codex binary)."""

    name = "codex"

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
        source = os.environ if env is None else env
        if not (source.get("OPENAI_API_KEY") or "").strip():
            raise RetryableFallbackError("Missing OPENAI_API_KEY for codex backend")
        codex_bin = source.get("CODEX_BIN") or shutil.which("codex")
        if not codex_bin:
            raise RetryableFallbackError("codex binary not found on PATH")

        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="self-heal-codex-") as tmp:
            schema_path = Path(tmp) / "schema.json"
            out_path = Path(tmp) / "output.json"
            schema_path.write_text(json.dumps(schema), encoding="utf-8")

            cmd = [
                codex_bin,
                "exec",
                "--sandbox",
                "read-only",
                "--output-schema",
                str(schema_path),
                "--output-last-message",
                str(out_path),
            ]
            if spec.model:
                cmd += ["--model", spec.model]
            cmd.append(prompt)

            sub_env = clean_subprocess_env(source, allow_keys=("OPENAI_API_KEY",))
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(repo_root),
                    env=sub_env,
                    capture_output=True,
                    text=True,
                    timeout=max(30, int(timeout_seconds)),
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                raise RetryableFallbackError(f"codex CLI execution failed: {exc}") from exc

            if proc.returncode != 0 or not out_path.is_file():
                err = redact_text(proc.stderr or proc.stdout, collect_env_secrets(source), max_bytes=1024)
                raise RetryableFallbackError(f"codex CLI failed (exit {proc.returncode}): {err}")
            raw_out = out_path.read_text(encoding="utf-8")

        validated = parse_and_validate_output(raw_out, schema)
        return BackendResult(
            provider=self.name,
            model=spec.model or "codex-default",
            output=validated,
            duration_seconds=round(time.monotonic() - started, 3),
        )


class ClaudeCliBackend:
    """Read-only Claude Code CLI adapter (requires ANTHROPIC_API_KEY + claude binary)."""

    name = "claude"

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
        source = os.environ if env is None else env
        if not (source.get("ANTHROPIC_API_KEY") or "").strip():
            raise RetryableFallbackError("Missing ANTHROPIC_API_KEY for claude backend")
        claude_bin = source.get("CLAUDE_BIN") or shutil.which("claude")
        if not claude_bin:
            raise RetryableFallbackError("claude binary not found on PATH")

        started = time.monotonic()
        cmd = [
            claude_bin,
            "-p",
            prompt,
            "--output-format",
            "json",
            "--json-schema",
            json.dumps(schema, separators=(",", ":")),
            "--permission-mode",
            "plan",
        ]
        if spec.model:
            cmd += ["--model", spec.model]

        sub_env = clean_subprocess_env(source, allow_keys=("ANTHROPIC_API_KEY",))
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(repo_root),
                env=sub_env,
                capture_output=True,
                text=True,
                timeout=max(30, int(timeout_seconds)),
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise RetryableFallbackError(f"claude CLI execution failed: {exc}") from exc

        if proc.returncode != 0:
            err = redact_text(proc.stderr or proc.stdout, collect_env_secrets(source), max_bytes=1024)
            raise RetryableFallbackError(f"claude CLI failed (exit {proc.returncode}): {err}")

        try:
            envelope = json.loads(proc.stdout)
            raw_payload = envelope.get("structured_output") or envelope.get("result") or proc.stdout
        except json.JSONDecodeError:
            raw_payload = proc.stdout

        validated = parse_and_validate_output(raw_payload, schema)
        return BackendResult(
            provider=self.name,
            model=spec.model or "claude-default",
            output=validated,
            duration_seconds=round(time.monotonic() - started, 3),
        )
