import base64
import tempfile
import unittest
from pathlib import Path

from healer.controller import (
    BOT_LOGIN,
    _validate_github_api_path,
    escalate_incomplete_recovery,
    finalize_recovery,
    prepare_incident,
    publish_candidate,
)
from healer.policy import PolicyError, canonical_digest


class _MockGitHub:
    def __init__(self, *, protected=False, blob_tamper=False, bad_mode=False):
        self.repo = "example/demo"
        self.base_sha = "1" * 40
        self.head_sha = "2" * 40
        self.tree_sha = "3" * 40
        self.merge_sha = "4" * 40
        self.protected = protected
        self.blob_tamper = blob_tamper
        self.bad_mode = bad_mode
        self.issues = []
        self.comments = []
        self.calls = []
        self.blobs = {}
        self.pr_merged = False
        self.pr_assignees = []
        self.statuses = []
        self.dispatched_runs = []

    def branch_sha(self, branch):
        return self.base_sha if branch == "main" else self.head_sha

    def comment(self, issue_number, body):
        self.comments.append((issue_number, body))

    def api(self, path, method="GET", body=None, binary=False):
        self.calls.append((method, path, body))
        if path == "" and method == "GET":
            return {"default_branch": "main", "owner": {"type": "User", "login": "owner"}}
        if path.startswith("/issues?state=all"):
            return list(self.issues)
        if path == "/issues" and method == "POST":
            num = len(self.issues) + 1
            issue = {"number": num, "body": body["body"], "user": {"login": BOT_LOGIN}}
            self.issues.append(issue)
            return issue
        if path.startswith("/issues/") and method == "PATCH":
            if body and "assignees" in body:
                self.pr_assignees = list(body["assignees"])
            return {"ok": True}
        if path == f"/git/commits/{self.base_sha}":
            return {"tree": {"sha": "0" * 40}}
        if path == "/git/blobs" and method == "POST":
            sha = f"{len(self.blobs) + 1:040x}"
            self.blobs[sha] = body["content"]
            return {"sha": sha}
        if path == "/git/trees" and method == "POST":
            self._tree_entries = body["tree"]
            return {"sha": self.tree_sha}
        if path == "/git/commits" and method == "POST":
            if len(body["parents"]) == 2:
                return {"sha": self.merge_sha}
            return {"sha": self.head_sha}
        if path == "/git/refs" and method == "POST":
            return {"ref": body["ref"]}
        if path == "/pulls" and method == "POST":
            self._pr_branch = body["head"]
            return {"number": 42, "html_url": "https://github.com/example/demo/pull/42"}
        if path == "/actions/workflows/ci.yml":
            return {"id": 1001}
        if path == "/actions/workflows/collect.yml":
            return {"id": 2002}
        if path.endswith("/dispatches") and method == "POST":
            wf = path.split("/")[3]
            rid = 9000 + len(self.dispatched_runs) + 1
            self.dispatched_runs.append((wf, rid, body["ref"], body["inputs"]))
            return None
        if "/actions/workflows/" in path and "/runs?" in path:
            wf = path.split("/")[3]
            runs = []
            for d_wf, rid, ref, inputs in self.dispatched_runs:
                if d_wf == wf:
                    sha = inputs.get("recovery_head_sha") or self.merge_sha
                    runs.append({
                        "id": rid,
                        "workflow_id": 1001 if wf == "ci.yml" else 2002,
                        "head_repository": {"full_name": self.repo},
                        "event": "workflow_dispatch",
                        "head_sha": sha,
                        "head_branch": ref,
                        "actor": {"login": BOT_LOGIN},
                        "run_attempt": 1,
                        "status": "completed",
                        "conclusion": "success",
                        "html_url": f"https://github.com/{self.repo}/actions/runs/{rid}",
                    })
            return {"workflow_runs": runs}
        if path.startswith("/actions/runs/") and path.endswith("/jobs"):
            return {"jobs": [{"name": "check", "conclusion": "success"}]}
        if path.startswith("/actions/runs/"):
            rid = int(path.rsplit("/", 1)[1])
            for d_wf, drid, ref, inputs in self.dispatched_runs:
                if drid == rid:
                    sha = inputs.get("recovery_head_sha") or self.merge_sha
                    return {
                        "id": rid,
                        "workflow_id": 1001 if d_wf == "ci.yml" else 2002,
                        "head_repository": {"full_name": self.repo},
                        "event": "workflow_dispatch",
                        "head_sha": sha,
                        "head_branch": ref,
                        "actor": {"login": BOT_LOGIN},
                        "run_attempt": 1,
                        "status": "completed",
                        "conclusion": "success",
                        "html_url": f"https://github.com/{self.repo}/actions/runs/{rid}",
                    }
        if path == "/branches/main":
            return {"protected": self.protected}
        if path == "/pulls/42":
            return {
                "number": 42,
                "state": "open",
                "draft": False,
                "merged": self.pr_merged,
                "user": {"login": BOT_LOGIN},
                "head": {"repo": {"full_name": self.repo}, "ref": self._pr_branch, "sha": self.head_sha},
                "base": {"ref": "main"},
            }
        if path.startswith("/compare/"):
            files = []
            for entry in self._tree_entries:
                files.append({"filename": entry["path"], "status": "modified", "sha": entry["sha"]})
            return {"total_commits": 1, "files": files}
        if path.startswith("/git/blobs/"):
            sha = path.rsplit("/", 1)[1]
            txt = self.blobs[sha]
            if self.blob_tamper:
                txt += "\n# tampered\n"
            return {"size": len(txt.encode()), "encoding": "base64", "content": base64.b64encode(txt.encode()).decode()}
        if path.startswith("/git/trees/"):
            mode = "100755" if self.bad_mode else "100644"
            return {
                "sha": self.tree_sha,
                "truncated": False,
                "tree": [{"path": e["path"], "mode": mode, "type": "blob"} for e in self._tree_entries],
            }
        if path.startswith("/statuses/"):
            self.statuses.append(body)
            return {"id": 1}
        if path == "/git/refs/heads/main" and method == "PATCH":
            assert body["force"] is False
            assert body["sha"] == self.merge_sha
            self.pr_merged = True
            return {"ref": "refs/heads/main"}
        raise AssertionError(f"Unhandled mock API call: {method} {path}")


class ControllerTests(unittest.TestCase):
    def _policy(self, autonomy="pr-only"):
        return {
            "schema_version": 1,
            "service": "demo",
            "autonomy_mode": autonomy,
            "allowed_paths": ["src/*.py"],
            "non_code_error_patterns": [
                {"name": "cookie", "pattern": "cookie expired", "reason": "Refresh cookie"}
            ],
            "verify_workflow": "ci.yml",
            "verify_required_jobs": ["check"],
            "deploy_adapter": "github-actions",
            "replacement_workflow": "collect.yml",
        }

    def _incident(self, summary="KeyError in parser"):
        return {
            "schema_version": 1,
            "service": "demo",
            "repo": "example/demo",
            "source": "grafana-loki",
            "incident_id": "inc-1",
            "fingerprint": "abcdef0123456789",
            "occurred_at": "2026-12-07T02:30:00Z",
            "summary": summary,
        }

    def test_prepare_non_code_short_circuit_and_dedupe(self):
        gh = _MockGitHub()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rec = root / ".recovery"
            ev = prepare_incident(
                gh=gh, repo_root=root, policy=self._policy(),
                incident=self._incident("cookie expired on login"), recovery_dir=rec,
            )
            self.assertEqual(ev["mode"], "manual")
            # Second identical incident skips via dedupe.
            ev2 = prepare_incident(
                gh=gh, repo_root=root, policy=self._policy(),
                incident=self._incident("cookie expired on login"), recovery_dir=rec,
            )
            self.assertEqual(ev2["mode"], "skip")

    def test_pr_only_assigns_without_merging(self):
        gh = _MockGitHub()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            rec = root / ".recovery"
            pol = self._policy("pr-only")
            ev = prepare_incident(gh=gh, repo_root=root, policy=pol, incident=self._incident(), recovery_dir=rec)
            self.assertEqual(ev["mode"], "repair")
            proposal = {"summary": "Fix KeyError", "files": [{"path": "src/app.py", "content": "x = 2\n"}]}
            cand = publish_candidate(
                gh=gh, repo_root=root, policy=pol, evidence=ev, proposal=proposal,
                recovery_dir=rec, workflow_run_id="555", sleep_fn=lambda _: None,
            )
            review = {
                "approved": True,
                "head_sha": cand["head_sha"],
                "ci_run_id": cand["ci_run_id"],
                "reason": "Clean fix.",
                "risks": [],
            }
            out = finalize_recovery(
                gh=gh, repo_root=root, policy=pol, evidence=ev, proposal=proposal,
                candidate=cand, review=review, workflow_run_id="555", sleep_fn=lambda _: None,
            )
            self.assertEqual(out["action"], "pr_ready_for_human")
            self.assertEqual(gh.pr_assignees, ["owner"])
            self.assertFalse(gh.pr_merged)

    def test_bounded_auto_merge_exact_tree_and_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            rec = root / ".recovery"
            pol = self._policy("bounded-auto-merge")
            proposal = {"summary": "Fix KeyError", "files": [{"path": "src/app.py", "content": "x = 2\n"}]}

            # Happy path: exact-tree merge + replacement dispatch
            gh = _MockGitHub()
            ev = prepare_incident(gh=gh, repo_root=root, policy=pol, incident=self._incident(), recovery_dir=rec)
            cand = publish_candidate(
                gh=gh, repo_root=root, policy=pol, evidence=ev, proposal=proposal,
                recovery_dir=rec, workflow_run_id="555", sleep_fn=lambda _: None,
            )
            review = {"approved": True, "head_sha": cand["head_sha"], "ci_run_id": cand["ci_run_id"], "reason": "OK", "risks": []}
            out = finalize_recovery(
                gh=gh, repo_root=root, policy=pol, evidence=ev, proposal=proposal,
                candidate=cand, review=review, workflow_run_id="555", sleep_fn=lambda _: None,
            )
            self.assertEqual(out["action"], "merged")
            self.assertTrue(gh.pr_merged)
            self.assertEqual(len(gh.dispatched_runs), 2)

            # Protected branch refused
            for kwargs, label in [
                ({"protected": True}, "protected branch"),
                ({"blob_tamper": True}, "tampered blob"),
                ({"bad_mode": True}, "executable mode 100755"),
            ]:
                gh_bad = _MockGitHub(**kwargs)
                ev_b = prepare_incident(gh=gh_bad, repo_root=root, policy=pol, incident=self._incident(), recovery_dir=rec)
                cand_b = publish_candidate(
                    gh=gh_bad, repo_root=root, policy=pol, evidence=ev_b, proposal=proposal,
                    recovery_dir=rec, workflow_run_id="555", sleep_fn=lambda _: None,
                )
                rev_b = {"approved": True, "head_sha": cand_b["head_sha"], "ci_run_id": cand_b["ci_run_id"], "reason": "OK", "risks": []}
                with self.assertRaises(PolicyError, msg=f"Should reject {label}"):
                    finalize_recovery(
                        gh=gh_bad, repo_root=root, policy=pol, evidence=ev_b, proposal=proposal,
                        candidate=cand_b, review=rev_b, workflow_run_id="555", sleep_fn=lambda _: None,
                    )
                self.assertFalse(gh_bad.pr_merged)

    def test_escalate_incomplete_recovery_posts_redacted_comment(self):
        gh = _MockGitHub()
        with tempfile.TemporaryDirectory() as tmp:
            rec = Path(tmp) / ".recovery"
            rec.mkdir()
            (rec / "repair_telemetry.json").write_text(
                '{"provider": "deepseek", "model": "deepseek-reasoner", "attempts": [{}, {}]}\n',
                encoding="utf-8",
            )
            ev = {"issue": 7, "service": "demo"}
            out = escalate_incomplete_recovery(
                gh=gh,
                evidence=ev,
                recovery_dir=rec,
                reason="Independent reviewer did not approve the candidate PR.",
                review={"approved": False, "reason": "Missing negative test.", "risks": ["Edge case unchecked"]},
                candidate={"pr_url": "https://github.com/example/demo/pull/42"},
                workflow_run_id="999",
            )
            self.assertEqual(out["action"], "escalated")
            self.assertEqual(len(gh.comments), 1)
            issue_num, body = gh.comments[0]
            self.assertEqual(issue_num, 7)
            self.assertIn("deepseek", body)
            self.assertIn("Edge case unchecked", body)
            self.assertIn("https://github.com/example/demo/pull/42", body)

    def test_github_api_path_allows_compare_triple_dot_and_blocks_traversal(self):
        base = "a" * 40
        head = "b" * 40
        _validate_github_api_path("")
        _validate_github_api_path("/pulls")
        _validate_github_api_path(f"/compare/{base}...{head}")
        _validate_github_api_path("/issues?state=all&creator=github-actions%5Bbot%5D")
        for bad in (
            "/../other/repo",
            "/pulls/..",
            "/pulls/./1",
            "/%2e%2e/other",
            "/pulls\\..\\other",
            "https://api.github.com/repos/x/y",
            "pulls",
        ):
            with self.assertRaises(PolicyError, msg=bad):
                _validate_github_api_path(bad)

    def test_prepare_accepts_declared_service_alias(self):
        gh = _MockGitHub()
        policy = {
            "schema_version": 1,
            "service": "collector-suite",
            "service_aliases": ["collector-ingest", "collector-export"],
            "autonomy_mode": "pr-only",
            "allowed_paths": ["src/collector/*.py", "tests/test_*.py"],
            "verify_workflow": "ci.yml",
            "deploy_adapter": "host-pull",
        }
        incident = {
            "schema_version": 1,
            "service": "collector-ingest",
            "repo": "example/demo",
            "source": "grafana-loki",
            "incident_id": "inc-alias-1",
            "fingerprint": "abcdef123456",
            "occurred_at": "2026-12-08T10:00:00Z",
            "summary": "Parser KeyError on upstream field",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = prepare_incident(gh=gh, repo_root=root, policy=policy, incident=incident, recovery_dir=root / ".recovery")
            self.assertEqual(out["mode"], "repair")
            self.assertEqual(out["issue"], 1)


if __name__ == "__main__":
    unittest.main()
