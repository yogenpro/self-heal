"""Remote HMAC-authenticated read-only client for a sandboxed `agy-worker` service."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Mapping

from healer.backends.base import (
    BackendResult,
    BackendSpec,
    RetryableFallbackError,
    SchemaInvalidError,
    parse_and_validate_output,
)
from healer.policy import path_matches_any
from healer.redaction import collect_env_secrets, redact_text

MAX_BUNDLE_FILE_BYTES = 2 * 1024 * 1024
MAX_BUNDLE_RAW_BYTES = 24 * 1024 * 1024
MAX_BUNDLE_COMPRESSED_BYTES = 8 * 1024 * 1024
MAX_BUNDLE_FILES = 4000

EXCLUDED_DIRS = frozenset({
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".next",
    ".terraform",
})

EXCLUDED_FILE_PATTERNS = (
    ".env",
    ".env.*",
    "**/.env",
    "**/.env.*",
    "*.pem",
    "**/*.pem",
    "*.key",
    "**/*.key",
    "*.p12",
    "**/*.p12",
    "*.pfx",
    "**/*.pfx",
    "*.local.md",
    "**/*.local.md",
)


def sign_request(secret: str, timestamp: str, body_bytes: bytes) -> str:
    msg = timestamp.encode("ascii") + b"\n" + body_bytes
    mac = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"sha256={mac}"


def pack_readonly_workspace(repo_root: Path) -> bytes:
    """Pack a strictly filtered, symlink-free, secret-free tar.gz snapshot of repo_root."""
    root = repo_root.resolve()
    buf = io.BytesIO()
    total_raw = 0
    file_count = 0

    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=6) as tf:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            cur = Path(dirpath)
            rel_dir = cur.relative_to(root)
            kept: list[str] = []
            for d in sorted(dirnames):
                if d in EXCLUDED_DIRS:
                    continue
                if (cur / d).is_symlink():
                    continue
                kept.append(d)
            dirnames[:] = kept

            for fname in sorted(filenames):
                fpath = cur / fname
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                rel = (rel_dir / fname).as_posix() if rel_dir != Path(".") else fname
                if path_matches_any(rel, EXCLUDED_FILE_PATTERNS):
                    continue
                st = fpath.stat()
                if st.st_size > MAX_BUNDLE_FILE_BYTES:
                    continue
                if total_raw + st.st_size > MAX_BUNDLE_RAW_BYTES:
                    continue
                if file_count >= MAX_BUNDLE_FILES:
                    break
                data = fpath.read_bytes()
                info = tarfile.TarInfo(name=rel)
                info.size = len(data)
                info.mode = 0o444
                info.mtime = 0
                tf.addfile(info, io.BytesIO(data))
                total_raw += len(data)
                file_count += 1
            if file_count >= MAX_BUNDLE_FILES:
                break

    compressed = buf.getvalue()
    if len(compressed) > MAX_BUNDLE_COMPRESSED_BYTES:
        raise RetryableFallbackError(
            f"Workspace tarball ({len(compressed)} bytes) exceeds remote worker limit ({MAX_BUNDLE_COMPRESSED_BYTES})"
        )
    return compressed


class AgyRemoteBackend:
    """Dispatches read-only repair/review prompts to a hardened remote `agy-worker` over HTTPS."""

    name = "agy_remote"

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
        worker_url = (source.get("AGY_WORKER_URL") or "").strip().rstrip("/")
        worker_secret = (source.get("AGY_WORKER_SECRET") or "").strip()
        if not worker_url or not worker_secret:
            raise RetryableFallbackError("AGY_WORKER_URL or AGY_WORKER_SECRET is not configured")

        started = time.monotonic()
        tar_bytes = pack_readonly_workspace(repo_root)
        payload = {
            "prompt": prompt,
            "schema": schema,
            "model": spec.model,
            "effort": spec.effort,
            "timeout_seconds": int(timeout_seconds),
            "workspace_tar_gz_b64": base64.b64encode(tar_bytes).decode("ascii"),
        }
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ts = str(int(time.time()))
        headers = {
            "Content-Type": "application/json",
            "X-Self-Heal-Timestamp": ts,
            "X-Self-Heal-Signature": sign_request(worker_secret, ts, body),
        }
        cf_id = (source.get("AGY_CF_ACCESS_CLIENT_ID") or "").strip()
        cf_sec = (source.get("AGY_CF_ACCESS_CLIENT_SECRET") or "").strip()
        if cf_id and cf_sec:
            headers["CF-Access-Client-Id"] = cf_id
            headers["CF-Access-Client-Secret"] = cf_sec

        req = urllib.request.Request(f"{worker_url}/v1/run", data=body, headers=headers, method="POST")
        secrets = collect_env_secrets(source)

        try:
            with urllib.request.urlopen(req, timeout=max(45, int(timeout_seconds) + 30)) as resp:
                resp_raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            try:
                err_body = redact_text(exc.read().decode("utf-8", errors="replace"), secrets, max_bytes=1024)
            finally:
                exc.close()
            if exc.code == 422:
                raise SchemaInvalidError(f"Remote agy worker returned schema error (422): {err_body}") from exc
            raise RetryableFallbackError(f"Remote agy worker HTTP {exc.code}: {err_body}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RetryableFallbackError(
                f"Remote agy worker unreachable: {redact_text(str(exc), secrets, max_bytes=512)}"
            ) from exc

        try:
            data = json.loads(resp_raw)
        except json.JSONDecodeError as exc:
            raise RetryableFallbackError("Remote agy worker returned non-JSON response") from exc

        if not isinstance(data, dict) or data.get("status") != "ok":
            err = redact_text(str(data.get("error") if isinstance(data, dict) else data), secrets, max_bytes=1024)
            raise RetryableFallbackError(f"Remote agy worker returned error: {err}")

        validated = parse_and_validate_output(data.get("output"), schema)
        duration = round(time.monotonic() - started, 3)
        return BackendResult(
            provider=self.name,
            model=str(data.get("model") or spec.model or "agy-default"),
            output=validated,
            duration_seconds=duration,
            usage=data.get("usage") if isinstance(data.get("usage"), dict) else {},
        )
