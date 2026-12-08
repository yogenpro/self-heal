"""Hardened, read-only HTTP worker service executing `agy` in ephemeral read-only workspaces.

Security invariants:
- Authenticated with HMAC-SHA256 over `<unix_ts>\n<body>` + ±300s replay window (constant-time compare).
- Refuses to start without a >=32-char AGY_WORKER_SECRET.
- Strictly validates and extracts workspace tar.gz (rejects symlinks, hardlinks, devices, traversal, bombs).
- Marks extracted workspace read-only (`0555`/`0444`) before invoking `agy --mode plan --disable-slash-commands`.
- Strips AGY_WORKER_SECRET from subprocess environment; runs zero repo/app/GitHub secrets.
- Enforces bounded concurrency (default 1) and returns HTTP 429 when busy so callers fall back cleanly.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import io
import json
import os
import re
import secrets
import shutil
import stat
import tarfile
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping

from healer.backends.agy_cli import AgyCliBackend
from healer.backends.agy_remote import (
    MAX_BUNDLE_COMPRESSED_BYTES,
    MAX_BUNDLE_FILE_BYTES,
    MAX_BUNDLE_FILES,
    MAX_BUNDLE_RAW_BYTES,
    sign_request,
)
from healer.backends.base import (
    BackendAdapter,
    BackendSpec,
    RetryableFallbackError,
    SchemaInvalidError,
)
from healer.policy import PolicyError, normalize_rel_path
from healer.redaction import redact_text

MAX_REQUEST_BYTES = 12 * 1024 * 1024
MAX_PROMPT_BYTES = 256 * 1024
MAX_SCHEMA_BYTES = 64 * 1024
MAX_TIMEOUT_SECONDS = 600
REPLAY_WINDOW_SECONDS = 300
JOB_TTL_SECONDS = 900
MAX_RETAINED_JOBS = 64
JOB_ID_RE = re.compile(r"^[0-9a-f]{32}$")


class BundleError(ValueError):
    """Raised when an uploaded workspace archive fails safety validation."""


def safe_extract_tar_gz(tar_gz_bytes: bytes, dest_dir: Path) -> int:
    """Safely extract a filtered tar.gz into `dest_dir`, blocking symlinks, traversal, and bombs."""
    if len(tar_gz_bytes) > MAX_BUNDLE_COMPRESSED_BYTES:
        raise BundleError("Compressed archive exceeds maximum allowed size")

    dest = dest_dir.resolve()
    total_raw = 0
    file_count = 0

    try:
        tf = tarfile.open(fileobj=io.BytesIO(tar_gz_bytes), mode="r:gz")
    except (tarfile.TarError, OSError) as exc:
        raise BundleError(f"Invalid gzip tarball: {exc}") from exc

    with tf:
        for member in tf:
            if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                raise BundleError(f"Forbidden tar member type: {member.name!r}")
            raw_name = member.name
            if raw_name.startswith("/") or raw_name.startswith("\\"):
                raise BundleError(f"Absolute tar member path prohibited: {raw_name!r}")
            if raw_name in (".", "./"):
                continue
            name = raw_name.removeprefix("./")
            if not name:
                continue
            try:
                rel = normalize_rel_path(name)
            except PolicyError as exc:
                raise BundleError(f"Unsafe tar member path {raw_name!r}: {exc}") from exc

            target = (dest / rel).resolve()
            if target != dest and dest not in target.parents:
                raise BundleError(f"Tar member escapes destination: {member.name!r}")

            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                raise BundleError(f"Unsupported tar member: {member.name!r}")

            file_count += 1
            if file_count > MAX_BUNDLE_FILES:
                raise BundleError("Archive exceeds maximum file count")
            if member.size < 0 or member.size > MAX_BUNDLE_FILE_BYTES:
                raise BundleError(f"Member {rel!r} exceeds per-file size limit")
            if total_raw + member.size > MAX_BUNDLE_RAW_BYTES:
                raise BundleError("Archive exceeds maximum uncompressed size")

            extracted = tf.extractfile(member)
            if extracted is None:
                raise BundleError(f"Could not read tar member: {rel!r}")
            data = extracted.read(MAX_BUNDLE_FILE_BYTES + 1)
            if len(data) > MAX_BUNDLE_FILE_BYTES:
                raise BundleError(f"Member {rel!r} stream exceeded per-file limit")
            total_raw += len(data)
            if total_raw > MAX_BUNDLE_RAW_BYTES:
                raise BundleError("Archive stream exceeded maximum uncompressed size")

            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

    return file_count


def _chmod_tree(root: Path, *, readonly: bool) -> None:
    """Recursively toggle read-only (`0555`/`0444`) or owner-writable (`0755`/`0644`) permissions."""
    if readonly:
        # Files first, then directories bottom-up so traversal stays permitted during walk.
        for dirpath, _, filenames in os.walk(root, topdown=False, followlinks=False):
            dp = Path(dirpath)
            for fn in filenames:
                os.chmod(dp / fn, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
            os.chmod(dp, stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    else:
        # Directories top-down first so files inside become modifiable/deletable.
        for dirpath, _, filenames in os.walk(root, topdown=True, followlinks=False):
            dp = Path(dirpath)
            os.chmod(dp, stat.S_IRWXU)
            for fn in filenames:
                os.chmod(dp / fn, stat.S_IRUSR | stat.S_IWUSR)


def verify_hmac_headers(
    secret: str,
    timestamp_header: str,
    signature_header: str,
    body_bytes: bytes,
    *,
    now: float | None = None,
) -> tuple[bool, str]:
    if not timestamp_header or not signature_header:
        return False, "Missing authentication headers"
    try:
        ts_val = int(timestamp_header)
    except ValueError:
        return False, "Invalid timestamp header"
    current = int(time.time() if now is None else now)
    if abs(current - ts_val) > REPLAY_WINDOW_SECONDS:
        return False, "Request timestamp outside replay window"
    expected = sign_request(secret, timestamp_header, body_bytes)
    if not hmac.compare_digest(expected, signature_header.strip()):
        return False, "Invalid HMAC signature"
    return True, "ok"


class AgyWorkerServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        secret: str,
        backend: BackendAdapter | None = None,
        max_concurrent: int = 1,
        env: Mapping[str, str] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not secret or len(secret) < 32:
            raise ValueError("AGY_WORKER_SECRET must be at least 32 characters")
        self.worker_secret = secret
        self.backend: BackendAdapter = AgyCliBackend() if backend is None else backend
        self.semaphore = threading.BoundedSemaphore(max(1, int(max_concurrent)))
        # Keep worker env scrubbed of the HTTP shared secret before passing to agy.
        raw_env = dict(os.environ if env is None else env)
        raw_env.pop("AGY_WORKER_SECRET", None)
        self.worker_env = raw_env
        self.clock = time.time if clock is None else clock
        self._jobs_lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        super().__init__(server_address, _AgyWorkerHandler)

    def _prune_jobs_locked(self, now: float) -> None:
        expired = [
            jid
            for jid, rec in self._jobs.items()
            if rec.get("status") != "running" and (now - float(rec.get("updated_at", 0.0))) > JOB_TTL_SECONDS
        ]
        for jid in expired:
            self._jobs.pop(jid, None)
        if len(self._jobs) > MAX_RETAINED_JOBS:
            completed = sorted(
                ((float(rec.get("updated_at", 0.0)), jid) for jid, rec in self._jobs.items() if rec.get("status") != "running")
            )
            for _, jid in completed[: max(0, len(self._jobs) - MAX_RETAINED_JOBS)]:
                self._jobs.pop(jid, None)

    def execute_workspace_job(
        self,
        *,
        tar_bytes: bytes,
        model: str,
        effort: str,
        prompt: str,
        schema: dict[str, Any],
        timeout_seconds: int,
    ) -> tuple[int, dict[str, Any]]:
        tmp_root = Path(tempfile.mkdtemp(prefix="agy-worker-job-"))
        ws_dir = tmp_root / "workspace"
        ws_dir.mkdir(mode=0o700)
        try:
            safe_extract_tar_gz(tar_bytes, ws_dir)
            _chmod_tree(ws_dir, readonly=True)

            spec = BackendSpec(provider="agy", model=model, effort=effort)
            result = self.backend.run(
                spec=spec,
                repo_root=ws_dir,
                prompt=prompt,
                schema=schema,
                timeout_seconds=timeout_seconds,
                env=self.worker_env,
            )
            return 200, {
                "status": "ok",
                "provider": result.provider,
                "model": result.model,
                "output": result.output,
                "duration_seconds": result.duration_seconds,
                "usage": result.usage,
            }
        except BundleError as exc:
            return 400, {"status": "error", "error": str(exc)}
        except SchemaInvalidError as exc:
            return 422, {
                "status": "schema_invalid",
                "error": redact_text(str(exc), (self.worker_secret,), max_bytes=1024),
            }
        except RetryableFallbackError as exc:
            return 503, {
                "status": "retryable_fallback",
                "error": redact_text(str(exc), (self.worker_secret,), max_bytes=1024),
            }
        except Exception as exc:
            return 500, {
                "status": "error",
                "error": redact_text(f"Worker internal failure: {type(exc).__name__}", (self.worker_secret,)),
            }
        finally:
            try:
                _chmod_tree(ws_dir, readonly=False)
            except OSError:
                pass
            shutil.rmtree(tmp_root, ignore_errors=True)

    def start_async_job(
        self,
        *,
        tar_bytes: bytes,
        model: str,
        effort: str,
        prompt: str,
        schema: dict[str, Any],
        timeout_seconds: int,
    ) -> str | None:
        if not self.semaphore.acquire(blocking=False):
            return None
        now = float(self.clock())
        job_id = secrets.token_hex(16)
        with self._jobs_lock:
            self._prune_jobs_locked(now)
            self._jobs[job_id] = {
                "status": "running",
                "started_at": now,
                "updated_at": now,
            }

        def _runner() -> None:
            try:
                code, payload = self.execute_workspace_job(
                    tar_bytes=tar_bytes,
                    model=model,
                    effort=effort,
                    prompt=prompt,
                    schema=schema,
                    timeout_seconds=timeout_seconds,
                )
                done_now = float(self.clock())
                with self._jobs_lock:
                    self._jobs[job_id] = {
                        "status": "completed" if code == 200 else "failed",
                        "http_status": code,
                        "payload": payload,
                        "started_at": now,
                        "updated_at": done_now,
                    }
                    self._prune_jobs_locked(done_now)
            finally:
                self.semaphore.release()

        thread = threading.Thread(target=_runner, name=f"agy-job-{job_id[:8]}", daemon=True)
        thread.start()
        return job_id

    def poll_async_job(self, job_id: str) -> tuple[int, dict[str, Any]]:
        now = float(self.clock())
        with self._jobs_lock:
            self._prune_jobs_locked(now)
            rec = self._jobs.get(job_id)
            if rec is None:
                return 404, {"status": "error", "error": "Job not found"}
            if rec.get("status") == "running":
                elapsed = max(0.0, round(now - float(rec.get("started_at", now)), 1))
                return 200, {"status": "running", "job_id": job_id, "elapsed_seconds": elapsed}
            # Single-read consumption for terminal job states.
            self._jobs.pop(job_id, None)
            return int(rec.get("http_status", 500)), dict(rec.get("payload") or {"status": "error", "error": "Empty job result"})


class _AgyWorkerHandler(BaseHTTPRequestHandler):
    server: AgyWorkerServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Emit concise, secret-free JSON access logs to stderr.
        msg = format % args if args else format
        entry = {"ts": int(time.time()), "client": self.client_address[0], "msg": msg}
        try:
            os.write(2, (json.dumps(entry) + "\n").encode("utf-8"))
        except OSError:
            pass

    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            agy_bin = self.server.worker_env.get("AGY_BIN") or shutil.which("agy")
            home = Path(self.server.worker_env.get("HOME") or str(Path.home()))
            token_present = (home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token").is_file()
            self._send_json(200, {
                "ok": True,
                "agy_present": bool(agy_bin),
                "oauth_token_present": token_present,
                "async_jobs": True,
            })
            return

        if self.path.startswith("/v1/jobs/"):
            job_id = self.path.removeprefix("/v1/jobs/")
            if not JOB_ID_RE.fullmatch(job_id):
                self._send_json(404, {"status": "error", "error": "Not found"})
                return
            ok, auth_err = verify_hmac_headers(
                self.server.worker_secret,
                self.headers.get("X-Self-Heal-Timestamp", ""),
                self.headers.get("X-Self-Heal-Signature", ""),
                self.path.encode("utf-8"),
                now=self.server.clock(),
            )
            if not ok:
                self._send_json(401, {"status": "error", "error": auth_err})
                return
            code, payload = self.server.poll_async_job(job_id)
            self._send_json(code, payload)
            return

        self._send_json(404, {"status": "error", "error": "Not found"})

    def _parse_signed_run_request(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"status": "error", "error": "Invalid Content-Length"})
            return None
        if length <= 0 or length > MAX_REQUEST_BYTES:
            self._send_json(413, {"status": "error", "error": "Request body size outside allowed bounds"})
            return None

        body = self.rfile.read(length)
        ok, auth_err = verify_hmac_headers(
            self.server.worker_secret,
            self.headers.get("X-Self-Heal-Timestamp", ""),
            self.headers.get("X-Self-Heal-Signature", ""),
            body,
            now=self.server.clock(),
        )
        if not ok:
            self._send_json(401, {"status": "error", "error": auth_err})
            return None

        try:
            req_data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"status": "error", "error": "Malformed JSON body"})
            return None

        if not isinstance(req_data, dict):
            self._send_json(400, {"status": "error", "error": "Request body must be a JSON object"})
            return None

        prompt = req_data.get("prompt")
        schema = req_data.get("schema")
        tar_b64 = req_data.get("workspace_tar_gz_b64")
        model = str(req_data.get("model") or "").strip()
        effort = str(req_data.get("effort") or "").strip()
        try:
            timeout_seconds = max(30, min(MAX_TIMEOUT_SECONDS, int(req_data.get("timeout_seconds", 300))))
        except (TypeError, ValueError):
            self._send_json(400, {"status": "error", "error": "Invalid timeout_seconds"})
            return None

        if not isinstance(prompt, str) or not prompt.strip() or len(prompt.encode("utf-8")) > MAX_PROMPT_BYTES:
            self._send_json(400, {"status": "error", "error": "Invalid or oversized prompt"})
            return None
        if not isinstance(schema, dict) or len(json.dumps(schema).encode("utf-8")) > MAX_SCHEMA_BYTES:
            self._send_json(400, {"status": "error", "error": "Invalid or oversized schema"})
            return None
        if not isinstance(tar_b64, str) or not tar_b64:
            self._send_json(400, {"status": "error", "error": "Missing workspace_tar_gz_b64"})
            return None
        try:
            tar_bytes = base64.b64decode(tar_b64, validate=True)
        except (binascii.Error, ValueError):
            self._send_json(400, {"status": "error", "error": "Invalid base64 archive"})
            return None

        return {
            "prompt": prompt,
            "schema": schema,
            "tar_bytes": tar_bytes,
            "model": model,
            "effort": effort,
            "timeout_seconds": timeout_seconds,
        }

    def do_POST(self) -> None:  # noqa: N802
        if self.path not in ("/v1/run", "/v1/jobs"):
            self._send_json(404, {"status": "error", "error": "Not found"})
            return

        parsed = self._parse_signed_run_request()
        if parsed is None:
            return

        if self.path == "/v1/jobs":
            job_id = self.server.start_async_job(**parsed)
            if job_id is None:
                self._send_json(429, {"status": "retryable_fallback", "error": "Worker busy; retry or fall back"})
                return
            self._send_json(202, {"status": "accepted", "job_id": job_id, "poll_after_seconds": 3})
            return

        if not self.server.semaphore.acquire(blocking=False):
            self._send_json(429, {"status": "retryable_fallback", "error": "Worker busy; retry or fall back"})
            return
        try:
            code, payload = self.server.execute_workspace_job(**parsed)
            self._send_json(code, payload)
        finally:
            self.server.semaphore.release()


def serve_forever(
    bind: str = "127.0.0.1",
    port: int = 8795,
    *,
    secret: str | None = None,
    max_concurrent: int = 1,
) -> None:
    worker_secret = (secret if secret is not None else os.environ.get("AGY_WORKER_SECRET", "")).strip()
    server = AgyWorkerServer((bind, port), secret=worker_secret, max_concurrent=max_concurrent)
    try:
        server.serve_forever()
    finally:
        server.server_close()
