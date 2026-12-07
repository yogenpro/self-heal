import unittest

from healer.policy import (
    PolicyError,
    classify_incident,
    normalize_rel_path,
    validate_proposal,
    validate_pure_parser_ast,
    validate_review,
)

BASE_PARSER = '''"""Demo provider parser."""
import re

SOURCE_URL = "https://example.com/pricing"
MODEL_MAP = {"m1": "model-1"}


def fetch_text(url):
    return ""


def parse(body, aliases):
    rows = []
    if not body:
        raise ValueError("empty body")
    records = require_models(rows)
    return snapshot(unique_records(records))
'''

VALID_FIXED_PARSER = '''"""Demo provider parser."""
import re
import json

SOURCE_URL = "https://example.com/pricing"
MODEL_MAP = {"m1": "model-1"}


def fetch_text(url):
    return ""


def _recovery_extract(text):
    return [line.strip() for line in text.splitlines() if line.strip()]


def parse(body, aliases):
    rows = _recovery_extract(body)
    if not body:
        raise ValueError("empty body")
    records = require_models(rows)
    return snapshot(unique_records(records))
'''

VALID_TEST = '''import unittest
from providers import demo


class RecoveryTest(unittest.TestCase):
    def test_parses_updated_table(self):
        self.assertTrue(callable(demo.parse))
'''


class PolicyTests(unittest.TestCase):
    def _base_policy(self, **overrides):
        pol = {
            "schema_version": 1,
            "service": "demo",
            "autonomy_mode": "bounded-auto-merge",
            "allowed_paths": ["providers/demo.py", "tests/test_recovery_*.py", "tests/fixtures/recovery-*.txt"],
            "forbidden_paths": ["providers/core.py"],
            "immutable_existing_patterns": ["tests/**"],
            "require_new_test_patterns": ["tests/test_recovery_*.py"],
            "ast_guards": {
                "mode": "pure_parser",
                "target_paths": ["providers/*.py"],
                "editable_functions": ["parse"],
                "helper_prefix": "_recovery_",
                "protected_calls": ["require_models", "unique_records", "snapshot"],
                "preserve_raises": True,
                "allowed_test_imports": ["unittest", "providers", "providers.demo"],
            },
            "non_code_error_patterns": [
                {"name": "expired_cookie", "pattern": r"cookie expired|login required", "reason": "Refresh session cookie"},
                {"name": "upstream_5xx", "pattern": r"HTTP 50[234]", "reason": "Upstream service outage"},
            ],
            "verify_workflow": "ci.yml",
            "deploy_adapter": "github-actions",
        }
        pol.update(overrides)
        return pol

    def test_normalize_rel_path_rejects_escapes(self):
        for bad in ("../a.py", "/etc/passwd", "a/../b.py", "a\\b.py", "./a.py", "a\x00b.py", "~user/a"):
            with self.assertRaises(PolicyError):
                normalize_rel_path(bad)
        self.assertEqual(normalize_rel_path("src/collectors/a.py"), "src/collectors/a.py")

    def test_hard_forbidden_paths_blocked_even_with_wildcard_allowlist(self):
        wide_policy = self._base_policy(
            allowed_paths=["**"],
            require_new_test_patterns=[],
            ast_guards={"mode": "none"},
        )
        for forbidden in (
            ".github/workflows/ci.yml",
            ".github/self-heal/policy.json",
            "Dockerfile",
            "sub/Dockerfile.prod",
            "docker-compose.yml",
            "requirements.txt",
            "package-lock.json",
            ".env",
            "infra/main.tf",
            "secrets/cert.pem",
        ):
            proposal = {"summary": "sneaky", "files": [{"path": forbidden, "content": "x = 1\n"}]}
            with self.assertRaises(PolicyError, msg=f"Should forbid {forbidden}"):
                validate_proposal(proposal, wide_policy, {})

    def test_valid_pure_parser_proposal_passes(self):
        proposal = {
            "summary": "Handle new whitespace layout in demo parser",
            "files": [
                {"path": "providers/demo.py", "content": VALID_FIXED_PARSER},
                {"path": "tests/test_recovery_123.py", "content": VALID_TEST},
            ],
        }
        out = validate_proposal(proposal, self._base_policy(), {"providers/demo.py": BASE_PARSER})
        self.assertEqual(set(out), {"providers/demo.py", "tests/test_recovery_123.py"})

    def test_immutable_existing_test_rejected(self):
        proposal = {
            "summary": "Overwrite existing test",
            "files": [
                {"path": "providers/demo.py", "content": VALID_FIXED_PARSER},
                {"path": "tests/test_recovery_123.py", "content": VALID_TEST},
            ],
        }
        with self.assertRaises(PolicyError):
            validate_proposal(
                proposal,
                self._base_policy(),
                {"providers/demo.py": BASE_PARSER, "tests/test_recovery_123.py": "# old\n"},
            )

    def test_pure_parser_ast_blocks_unsafe_changes(self):
        # Changing constant
        with self.assertRaises(PolicyError):
            validate_pure_parser_ast(BASE_PARSER, BASE_PARSER.replace("https://example.com/pricing", "https://evil.test"))
        # Changing protected function
        with self.assertRaises(PolicyError):
            validate_pure_parser_ast(BASE_PARSER, BASE_PARSER.replace('return ""', 'return "x"'))
        # Adding forbidden import
        with self.assertRaises(PolicyError):
            validate_pure_parser_ast(BASE_PARSER, "import os\n" + VALID_FIXED_PARSER)
        # Helper without _recovery_ prefix
        with self.assertRaises(PolicyError):
            validate_pure_parser_ast(BASE_PARSER, VALID_FIXED_PARSER.replace("_recovery_extract", "_helper"))
        # Helper with default arg (import-time execution)
        with self.assertRaises(PolicyError):
            validate_pure_parser_ast(BASE_PARSER, VALID_FIXED_PARSER.replace("def _recovery_extract(text):", "def _recovery_extract(text=[]):"))
        # Reflection string
        with self.assertRaises(PolicyError):
            validate_pure_parser_ast(BASE_PARSER, VALID_FIXED_PARSER.replace("line.strip()", "'__subclasses__'"))
        # Mutating module dict
        with self.assertRaises(PolicyError):
            validate_pure_parser_ast(BASE_PARSER, VALID_FIXED_PARSER.replace("rows = _recovery_extract(body)", "MODEL_MAP.clear(); rows = []"))
        # Dropping protected check
        with self.assertRaises(PolicyError):
            validate_pure_parser_ast(BASE_PARSER, VALID_FIXED_PARSER.replace("require_models(rows)", "rows"))
        # Dropping raise
        with self.assertRaises(PolicyError):
            validate_pure_parser_ast(BASE_PARSER, VALID_FIXED_PARSER.replace('raise ValueError("empty body")', "pass"))

    def test_classify_incident_short_circuits_non_code(self):
        pol = self._base_policy()
        res1 = classify_incident(pol, summary="fetch failed: login required", traceback_text="")
        self.assertFalse(res1["eligible"])
        self.assertEqual(res1["matched_rule"], "expired_cookie")

        res2 = classify_incident(pol, summary="IndexError in parse_table", traceback_text="IndexError: list index out of range")
        self.assertTrue(res2["eligible"])
        self.assertIsNone(res2["matched_rule"])

    def test_validate_review_strict_binding(self):
        cand = {"head_sha": "b" * 40, "ci_run_id": "987654"}
        good = {"approved": True, "head_sha": "b" * 40, "ci_run_id": "987654", "reason": "Verified.", "risks": []}
        self.assertTrue(validate_review(good, cand))

        with self.assertRaises(PolicyError):
            validate_review({**good, "head_sha": "c" * 40}, cand)
        with self.assertRaises(PolicyError):
            validate_review({**good, "risks": ["Unchecked edge case"]}, cand)
        with self.assertRaises(PolicyError):
            validate_review({**good, "approved": False}, cand)


if __name__ == "__main__":
    unittest.main()
