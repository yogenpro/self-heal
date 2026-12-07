import json
import os
import stat
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from healer.backends import parse_chain, reorder_for_distinct_provider, run_chain
from healer.backends.agy_cli import AgyCliBackend
from healer.backends.base import (
    BackendResult,
    BackendSpec,
    HardFailError,
    ReadOnlyRepoTools,
    RetryableFallbackError,
    SchemaInvalidError,
    clean_subprocess_env,
)
from healer.backends.openai_compat import OpenAICompatBackend
from healer.schema_validate import load_schema


class _FakeAdapter:
    def __init__(self, name, actions):
        self.name = name
        self.actions = list(actions)
        self.calls = 0

    def run(self, *, spec, repo_root, prompt, schema, timeout_seconds=300, env=None):
        self.calls += 1
        action = self.actions.pop(0)
        if isinstance(action, Exception):
            raise action
        return BackendResult(provider=self.name, model=spec.model or "m", output=action, duration_seconds=0.1)


class BackendChainTests(unittest.TestCase):
    def setUp(self):
        self.schema = load_schema("proposal")

    def test_fallback_on_retryable_and_distinct_reviewer_order(self):
        primary = _FakeAdapter("agy_remote", [RetryableFallbackError("quota exhausted (429)")])
        secondary = _FakeAdapter("deepseek", [{"summary": "fixed", "files": []}])
        chain = parse_chain("agy_remote:Gemini 4 Neon,deepseek:deepseek-reasoner")
        res = run_chain(
            chain=chain,
            repo_root=Path("."),
            prompt="fix it",
            schema=self.schema,
            registry={"agy_remote": primary, "deepseek": secondary},
        )
        self.assertEqual(res.provider, "deepseek")
        self.assertEqual(len(res.attempts), 2)
        self.assertEqual(res.attempts[0]["status"], "retryable_fallback")
        self.assertEqual(res.attempts[1]["status"], "success")

        # Distinct reviewer reordering puts deepseek ahead of google-family backends when agy_remote authored repair.
        reordered = reorder_for_distinct_provider(chain, avoid_provider="agy_remote")
        self.assertEqual([s.provider for s in reordered], ["deepseek", "agy_remote"])

    def test_schema_retry_then_fallback(self):
        bad_primary = _FakeAdapter("agy_remote", [SchemaInvalidError("bad json 1"), SchemaInvalidError("bad json 2")])
        good_secondary = _FakeAdapter("deepseek", [{"summary": "ok", "files": []}])
        res = run_chain(
            chain=parse_chain("agy_remote,deepseek:deepseek-reasoner"),
            repo_root=Path("."),
            prompt="fix",
            schema=self.schema,
            registry={"agy_remote": bad_primary, "deepseek": good_secondary},
            schema_retries=1,
        )
        self.assertEqual(bad_primary.calls, 2)
        self.assertEqual(res.provider, "deepseek")

    def test_all_backends_exhausted_hard_fails_with_redaction(self):
        secret = "sk-proj-secret1234567890abcdef12345"
        a = _FakeAdapter("agy_remote", [RetryableFallbackError(f"failed with {secret}")])
        with self.assertRaises(HardFailError) as ctx:
            run_chain(
                chain=parse_chain("agy_remote"),
                repo_root=Path("."),
                prompt="fix",
                schema=self.schema,
                env={"DEEPSEEK_API_KEY": secret},
                registry={"agy_remote": a},
            )
        self.assertNotIn(secret, str(ctx.exception))

    def test_clean_subprocess_env_isolates_credentials(self):
        env = {
            "PATH": "/usr/bin",
            "HOME": "/tmp",
            "GH_TOKEN": "ghp_secret",
            "DEEPSEEK_API_KEY": "sk-ds",
            "OPENAI_API_KEY": "sk-oa",
            "AGY_WORKER_SECRET": "worker-secret",
        }
        cleaned = clean_subprocess_env(env, allow_keys=("OPENAI_API_KEY",))
        self.assertIn("OPENAI_API_KEY", cleaned)
        for leaked in ("GH_TOKEN", "DEEPSEEK_API_KEY", "AGY_WORKER_SECRET"):
            self.assertNotIn(leaked, cleaned)

    def test_readonly_repo_tools_confinement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            outside = Path(tmp) / "outside.txt"
            outside.write_text("TOP SECRET OUTSIDE", encoding="utf-8")
            (root / "src").mkdir(parents=True)
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text("secret git config", encoding="utf-8")
            (root / ".env").write_text("API_KEY=123456789012345", encoding="utf-8")
            (root / "src" / "app.py").write_text("def parse():\n    return 42\n", encoding="utf-8")
            os.symlink(outside, root / "src" / "escape_link.txt")

            tools = ReadOnlyRepoTools(root)
            listed = tools.list_files()
            self.assertEqual(listed["files"], ["src/app.py"])

            read_ok = tools.read_file("src/app.py")
            self.assertIn("return 42", read_ok["content"])

            for bad in ("../outside.txt", "src/escape_link.txt", ".env", ".git/config"):
                res = tools.dispatch("read_file", {"path": bad})
                self.assertIn("error", res, f"Should block reading {bad}")

            grep_ok = tools.grep("return 42")
            self.assertEqual(len(grep_ok["hits"]), 1)
            self.assertEqual(grep_ok["hits"][0]["path"], "src/app.py")

    def test_agy_cli_backend_isolates_env_and_handles_auth_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mock_ok = root / "mock-agy-ok.py"
            mock_ok.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "assert 'DEEPSEEK_API_KEY' not in os.environ\n"
                "assert 'GH_TOKEN' not in os.environ\n"
                "print(json.dumps({'status': 'SUCCESS', 'structured_output': {'summary': 'fixed', 'files': []}}))\n",
                encoding="utf-8",
            )
            mock_ok.chmod(stat.S_IRWXU)

            backend = AgyCliBackend()
            res = backend.run(
                spec=BackendSpec(provider="agy", model="Gemini 4 Neon"),
                repo_root=root,
                prompt="repair",
                schema=self.schema,
                env={
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "AGY_BIN": str(mock_ok),
                    "DEEPSEEK_API_KEY": "sk-must-not-leak",
                    "GH_TOKEN": "ghp_must_not_leak",
                },
            )
            self.assertEqual(res.output["summary"], "fixed")

            mock_auth = root / "mock-agy-auth.py"
            mock_auth.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "print(json.dumps({'status': 'ERROR', 'error': 'authentication required'}))\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            mock_auth.chmod(stat.S_IRWXU)
            with self.assertRaises(RetryableFallbackError):
                backend.run(
                    spec=BackendSpec(provider="agy"),
                    repo_root=root,
                    prompt="repair",
                    schema=self.schema,
                    env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "AGY_BIN": str(mock_auth)},
                )

    def test_openai_compat_deepseek_tool_loop_and_429_fallback(self):
        turns = {"n": 0, "seen_reasoning": False}

        class MockHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers["Content-Length"])
                req = json.loads(self.rfile.read(length))
                if req.get("model") == "trigger-429":
                    self.send_response(429)
                    self.end_headers()
                    self.wfile.write(b'{"error": "rate limit"}')
                    return

                turns["n"] += 1
                if turns["n"] == 1:
                    resp = {
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "reasoning_content": "Let me inspect src/x.py first.",
                                "tool_calls": [{
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {"name": "read_file", "arguments": json.dumps({"path": "src/x.py"})},
                                }],
                            }
                        }],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
                    }
                else:
                    # Verify reasoning_content was preserved and tool output was supplied.
                    for m in req["messages"]:
                        if m.get("role") == "assistant" and m.get("reasoning_content"):
                            turns["seen_reasoning"] = True
                    tool_msgs = [m for m in req["messages"] if m.get("role") == "tool"]
                    assert tool_msgs and "BUG_HERE" in tool_msgs[0]["content"]
                    resp = {
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": json.dumps({"summary": "Fixed BUG_HERE", "files": []}),
                            }
                        }],
                        "usage": {"prompt_tokens": 150, "completion_tokens": 30, "total_tokens": 180},
                    }
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = HTTPServer(("127.0.0.1", 0), MockHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "src").mkdir()
                (root / "src" / "x.py").write_text("# BUG_HERE\n", encoding="utf-8")

                backend = OpenAICompatBackend("deepseek")
                env = {
                    "DEEPSEEK_API_KEY": "sk-test-deepseek-key-1234567890",
                    "DEEPSEEK_BASE_URL": f"http://127.0.0.1:{port}/v1",
                }
                res = backend.run(
                    spec=BackendSpec(provider="deepseek", model="deepseek-reasoner"),
                    repo_root=root,
                    prompt="Inspect and fix",
                    schema=self.schema,
                    env=env,
                )
                self.assertEqual(res.output["summary"], "Fixed BUG_HERE")
                self.assertTrue(turns["seen_reasoning"])
                self.assertEqual(res.usage["total_tokens"], 300)

                with self.assertRaises(RetryableFallbackError):
                    backend.run(
                        spec=BackendSpec(provider="deepseek", model="trigger-429"),
                        repo_root=root,
                        prompt="Inspect",
                        schema=self.schema,
                        env=env,
                    )
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
