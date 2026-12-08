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
    """Dispatches read-only repair/review prompts to a hardened remote `agy-worker` over HTTPS.

    Prefers async job submission (`POST /v1/jobs` + polled `GET /v1/jobs/<id>`) so long-running
    AI reasoning never trips Cloudflare/reverse-proxy 100s origin response timeouts (HTTP 524),
    falling back transparently to synchronous `POST /v1/run` if the worker does not expose `/v1/jobs`.
    """

    name = "agy_remote"

    @staticmethod
    def _auth_headers(
        worker_secret: str,
        signed_payload: bytes,
        source: Mapping[str, str],
        *,
        content_type: str | None = None,
    ) -> dict[str, str]:
        ts = str(int(time.time()))
        headers = {
            "X-Self-Heal-Timestamp": ts,
            "X-Self-Heal-Signature": sign_request(worker_secret, ts, signed_payload),
        }
        if content_type:
            headers["Content-Type"] = content_type
        cf_id = (source.get("AGY_CF_ACCESS_CLIENT_ID") or "").strip()
        cf_sec = (source.get("AGY_CF_ACCESS_CLIENT_SECRET") or "").strip()
        if cf_id and cf_sec:
            headers["CF-Access-Client-Id"] = cf_id
            headers["CF-Access-Client-Secret"] = cf_sec
        return headers

    def _submit_and_poll(
        self,
        *,
        worker_url: str,
        worker_secret: str,
        body: bytes,
        source: Mapping[str, str],
        secrets: list[str],
        timeout_seconds: int,
    ) -> dict[str, Any] | None:
        """Submit async job via `POST /v1/jobs` and poll until complete; return None on 404 (legacy server)."""
        headers = self._auth_headers(worker_secret, body, source, content_type="application/json")
        req = urllib.request.Request(f"{worker_url}/v1/jobs", data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                resp_raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            try:
                err_body = redact_text(exc.read().decode("utf-8", errors="replace"), secrets, max_bytes=1024)
            finally:
                exc.close()
            if exc.code == 404:
                return None
            if exc.code == 422:
                raise SchemaInvalidError(f"Remote agy worker returned schema error (422): {err_body}") from exc
            raise RetryableFallbackError(f"Remote agy worker HTTP {exc.code}: {err_body}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RetryableFallbackError(
                f"Remote agy worker unreachable: {redact_text(str(exc), secrets, max_bytes=512)}"
            ) from exc

        try:
            submit_data = json.loads(resp_raw)
        except json.JSONDecodeError as exc:
            raise RetryableFallbackError("Remote agy worker returned non-JSON job submission response") from exc

        job_id = str(submit_data.get("job_id") or "").strip() if isinstance(submit_data, dict) else ""
        if not job_id:
            raise RetryableFallbackError("Remote agy worker did not return a job_id")

        raw_poll = source.get("AGY_POLL_INTERVAL_SECONDS")
        if raw_poll:
            try:
                poll_interval = max(0.05, min(15.0, float(raw_poll)))
            except ValueError:
                poll_interval = 3.0
        else:
            poll_interval = max(0.5, min(15.0, float(submit_data.get("poll_after_seconds", 3.0))))

        deadline = time.monotonic() + max(45, int(timeout_seconds) + 30)
        poll_path = f"/v1/jobs/{job_id}"
        consecutive_transient = 0

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RetryableFallbackError(f"Remote agy worker job timed out after {timeout_seconds}s")
            time.sleep(min(poll_interval, max(0.05, remaining)))

            poll_headers = self._auth_headers(worker_secret, poll_path.encode("utf-8"), source)
            poll_req = urllib.request.Request(f"{worker_url}{poll_path}", headers=poll_headers, method="GET")
            try:
                with urllib.request.urlopen(poll_req, timeout=min(30, max(5, int(deadline - time.monotonic()) + 5))) as resp:
                    poll_raw = resp.read().decode("utf-8", errors="replace")
                consecutive_transient = 0
            except urllib.error.HTTPError as exc:
                try:
                    err_body = redact_text(exc.read().decode("utf-8", errors="replace"), secrets, max_bytes=1024)
                finally:
                    exc.close()
                if exc.code == 422:
                    raise SchemaInvalidError(f"Remote agy worker returned schema error (422): {err_body}") from exc
                if exc.code in (502, 504, 520, 521, 522, 523, 524) and consecutive_transient < 2:
                    consecutive_transient += 1
                    continue
                raise RetryableFallbackError(f"Remote agy worker poll HTTP {exc.code}: {err_body}") from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                consecutive_transient += 1
                if consecutive_transient <= 2 and time.monotonic() < deadline:
                    continue
                raise RetryableFallbackError(
                    f"Remote agy worker poll unreachable: {redact_text(str(exc), secrets, max_bytes=512)}"
                ) from exc

            try:
                data = json.loads(poll_raw)
            except json.JSONDecodeError as exc:
                raise RetryableFallbackError("Remote agy worker returned non-JSON poll response") from exc

            if isinstance(data, dict) and data.get("status") == "running":
                continue
            return data

    def _run_sync(
        self,
        *,
        worker_url: str,
        worker_secret: str,
        body: bytes,
        source: Mapping[str, str],
        secrets: list[str],
        timeout_seconds: int,
    ) -> dict[str, Any]:
        headers = self._auth_headers(worker_secret, body, source, content_type="application/json")
        req = urllib.request.Request(f"{worker_url}/v1/run", data=body, headers=headers, method="POST")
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
            return json.loads(resp_raw)
        except json.JSONDecodeError as exc:
            raise RetryableFallbackError("Remote agy worker returned non-JSON response") from exc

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
        secrets = collect_env_secrets(source)

        data = self._submit_and_poll(
            worker_url=worker_url,
            worker_secret=worker_secret,
            body=body,
            source=source,
            secrets=secrets,
            timeout_seconds=timeout_seconds,
        )
        if data is None:
            data = self._run_sync(
                worker_url=worker_url,
                worker_secret=worker_secret,
                body=body,
                source=source,
                secrets=secrets,
                timeout_seconds=timeout_seconds,
            )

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
