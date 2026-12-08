import base64
import io
import json
import os
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from healer.agy_worker import AgyWorkerServer, BundleError, safe_extract_tar_gz, verify_hmac_headers
from healer.backends.agy_remote import AgyRemoteBackend, pack_readonly_workspace, sign_request
from healer.backends.base import BackendResult, BackendSpec, RetryableFallbackError, SchemaInvalidError
from healer.schema_validate import load_schema


class _ReadOnlyCheckingBackend:
    name = "agy"

    def __init__(self, hold_event: threading.Event | None = None):
        self.hold_event = hold_event
        self.observed = {}

    def run(self, *, spec, repo_root, prompt, schema, timeout_seconds=300, env=None):
        # Verify worker stripped AGY_WORKER_SECRET and made workspace strictly read-only.
        self.observed["secret_in_env"] = "AGY_WORKER_SECRET" in (env or {})
        self.observed["file_exists"] = (repo_root / "src" / "main.py").is_file()
        self.observed["env_excluded"] = not (repo_root / ".env").exists()
        write_blocked = False
        try:
            (repo_root / "src" / "pwn.txt").write_text("nope", encoding="utf-8")
        except PermissionError:
            write_blocked = True
        self.observed["write_blocked"] = write_blocked
        if self.hold_event is not None:
            self.hold_event.wait(timeout=5)
        return BackendResult(
            provider="agy",
            model=spec.model or "agy-default",
            output={"summary": "Remote agy fixed it", "files": []},
            duration_seconds=0.05,
        )


def _make_tar_gz(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for info, data in entries:
            if data is not None:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            else:
                tf.addfile(info)
    return buf.getvalue()


class AgyWorkerTests(unittest.TestCase):
    def setUp(self):
        self.secret = "0123456789abcdef0123456789abcdef0123456789abcdef"
        self.schema = load_schema("proposal")

    def test_refuses_weak_secret(self):
        with self.assertRaises(ValueError):
            AgyWorkerServer(("127.0.0.1", 0), secret="too-short")

    def test_verify_hmac_and_replay_window(self):
        body = b'{"hello":"world"}'
        ts = "1700000000"
        sig = sign_request(self.secret, ts, body)
        self.assertTrue(verify_hmac_headers(self.secret, ts, sig, body, now=1700000100)[0])
        self.assertFalse(verify_hmac_headers(self.secret, ts, sig, body, now=1700000500)[0])
        self.assertFalse(verify_hmac_headers(self.secret, ts, sig, b'{"tampered":1}', now=1700000010)[0])

    def test_safe_extract_blocks_tar_slip_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            # Traversal
            t1 = tarfile.TarInfo(name="../evil.txt")
            with self.assertRaises(BundleError):
                safe_extract_tar_gz(_make_tar_gz([(t1, b"x")]), dest)
            # Absolute path
            t2 = tarfile.TarInfo(name="/etc/evil")
            with self.assertRaises(BundleError):
                safe_extract_tar_gz(_make_tar_gz([(t2, b"x")]), dest)
            # Symlink
            t3 = tarfile.TarInfo(name="link.txt")
            t3.type = tarfile.SYMTYPE
            t3.linkname = "/etc/passwd"
            with self.assertRaises(BundleError):
                safe_extract_tar_gz(_make_tar_gz([(t3, None)]), dest)

    def test_end_to_end_remote_client_to_worker(self):
        fake = _ReadOnlyCheckingBackend()
        server = AgyWorkerServer(
            ("127.0.0.1", 0),
            secret=self.secret,
            backend=fake,
            env={"AGY_WORKER_SECRET": self.secret, "HOME": "/tmp"},
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Health check
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
                health = json.loads(resp.read().decode())
                self.assertTrue(health["ok"])
                self.assertNotIn(self.secret, json.dumps(health))

            # Full signed round-trip
            with tempfile.TemporaryDirectory() as repo_tmp:
                root = Path(repo_tmp)
                (root / "src").mkdir()
                (root / "src" / "main.py").write_text("print('hi')\n", encoding="utf-8")
                (root / ".env").write_text("SECRET=should-not-be-packed\n", encoding="utf-8")

                client = AgyRemoteBackend()
                res = client.run(
                    spec=BackendSpec(provider="agy_remote", model="Gemini 4 Neon"),
                    repo_root=root,
                    prompt="Inspect src/main.py",
                    schema=self.schema,
                    env={
                        "AGY_WORKER_URL": f"http://127.0.0.1:{port}",
                        "AGY_WORKER_SECRET": self.secret,
                        "AGY_POLL_INTERVAL_SECONDS": "0.05",
                    },
                )
                self.assertEqual(res.provider, "agy_remote")
                self.assertEqual(res.output["summary"], "Remote agy fixed it")
                self.assertFalse(fake.observed["secret_in_env"])
                self.assertTrue(fake.observed["file_exists"])
                self.assertTrue(fake.observed["env_excluded"])
                self.assertTrue(fake.observed["write_blocked"])

                # Legacy synchronous /v1/run still works
                tar_b64 = base64.b64encode(pack_readonly_workspace(root)).decode("ascii")
                sync_body = json.dumps({
                    "prompt": "Inspect src/main.py",
                    "schema": self.schema,
                    "workspace_tar_gz_b64": tar_b64,
                }).encode("utf-8")
                ts = str(int(time.time()))
                sync_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v1/run",
                    data=sync_body,
                    headers={
                        "Content-Type": "application/json",
                        "X-Self-Heal-Timestamp": ts,
                        "X-Self-Heal-Signature": sign_request(self.secret, ts, sync_body),
                    },
                    method="POST",
                )
                with urllib.request.urlopen(sync_req, timeout=5) as resp:
                    sync_out = json.loads(resp.read().decode())
                    self.assertEqual(sync_out["status"], "ok")

                # Poll endpoint enforces HMAC auth and rejects unknown/malformed job IDs
                bad_poll = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v1/jobs/{'a' * 32}",
                    method="GET",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_unauth:
                    urllib.request.urlopen(bad_poll, timeout=5)
                ctx_unauth.exception.close()
                self.assertEqual(ctx_unauth.exception.code, 401)

                missing_path = f"/v1/jobs/{'b' * 32}"
                ts2 = str(int(time.time()))
                missing_poll = urllib.request.Request(
                    f"http://127.0.0.1:{port}{missing_path}",
                    headers={
                        "X-Self-Heal-Timestamp": ts2,
                        "X-Self-Heal-Signature": sign_request(self.secret, ts2, missing_path.encode("utf-8")),
                    },
                    method="GET",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_missing:
                    urllib.request.urlopen(missing_poll, timeout=5)
                ctx_missing.exception.close()
                self.assertEqual(ctx_missing.exception.code, 404)

                # Wrong secret gets 401 -> RetryableFallbackError
                with self.assertRaises(RetryableFallbackError):
                    client.run(
                        spec=BackendSpec(provider="agy_remote"),
                        repo_root=root,
                        prompt="Inspect",
                        schema=self.schema,
                        env={
                            "AGY_WORKER_URL": f"http://127.0.0.1:{port}",
                            "AGY_WORKER_SECRET": "wrong-" + self.secret,
                            "AGY_POLL_INTERVAL_SECONDS": "0.05",
                        },
                    )
        finally:
            server.shutdown()
            server.server_close()

    def test_async_job_propagates_schema_invalid_422(self):
        class _SchemaFailingBackend:
            name = "agy"

            def run(self, **kwargs):
                raise SchemaInvalidError("bad json")

        server = AgyWorkerServer(("127.0.0.1", 0), secret=self.secret, backend=_SchemaFailingBackend())
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as repo_tmp:
                root = Path(repo_tmp)
                (root / "main.py").write_text("x = 1\n", encoding="utf-8")
                client = AgyRemoteBackend()
                with self.assertRaises(SchemaInvalidError):
                    client.run(
                        spec=BackendSpec(provider="agy_remote"),
                        repo_root=root,
                        prompt="Inspect",
                        schema=self.schema,
                        env={
                            "AGY_WORKER_URL": f"http://127.0.0.1:{port}",
                            "AGY_WORKER_SECRET": self.secret,
                            "AGY_POLL_INTERVAL_SECONDS": "0.05",
                        },
                    )
        finally:
            server.shutdown()
            server.server_close()

    def test_concurrency_cap_returns_429(self):
        gate = threading.Event()
        fake = _ReadOnlyCheckingBackend(hold_event=gate)
        server = AgyWorkerServer(("127.0.0.1", 0), secret=self.secret, backend=fake, max_concurrent=1)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as repo_tmp:
                root = Path(repo_tmp)
                (root / "src").mkdir()
                (root / "src" / "main.py").write_text("x = 1\n", encoding="utf-8")
                env = {
                    "AGY_WORKER_URL": f"http://127.0.0.1:{port}",
                    "AGY_WORKER_SECRET": self.secret,
                    "AGY_POLL_INTERVAL_SECONDS": "0.05",
                }
                client = AgyRemoteBackend()

                t1 = threading.Thread(
                    target=lambda: client.run(
                        spec=BackendSpec(provider="agy_remote"),
                        repo_root=root,
                        prompt="first",
                        schema=self.schema,
                        env=env,
                    )
                )
                t1.start()
                time.sleep(0.2)
                with self.assertRaises(RetryableFallbackError) as ctx:
                    client.run(
                        spec=BackendSpec(provider="agy_remote"),
                        repo_root=root,
                        prompt="second",
                        schema=self.schema,
                        env=env,
                    )
                self.assertIn("429", str(ctx.exception))
                gate.set()
                t1.join(timeout=5)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
