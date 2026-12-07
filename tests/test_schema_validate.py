import unittest

from healer.schema_validate import SchemaValidationError, load_schema, validate_json


class SchemaValidateTests(unittest.TestCase):
    def test_valid_incident_policy_proposal_review(self):
        validate_json(
            {
                "schema_version": 1,
                "service": "demo-collector",
                "repo": "example/demo-collector",
                "source": "grafana-loki",
                "incident_id": "inc-2026-01",
                "fingerprint": "0123456789abcdef",
                "occurred_at": "2026-12-07T02:30:00Z",
                "summary": "Parser failed on updated upstream table",
            },
            load_schema("incident"),
        )
        validate_json(
            {
                "schema_version": 1,
                "service": "demo-collector",
                "autonomy_mode": "pr-only",
                "allowed_paths": ["src/collectors/*.py", "tests/test_recovery_*.py"],
                "verify_workflow": "ci.yml",
                "deploy_adapter": "host-pull",
            },
            load_schema("policy"),
        )
        validate_json(
            {"summary": "Fix table column offset", "files": [{"path": "src/a.py", "content": "x = 1\n"}]},
            load_schema("proposal"),
        )
        validate_json(
            {
                "approved": True,
                "head_sha": "a" * 40,
                "ci_run_id": "123456789",
                "reason": "Minimal safe parser fix verified against replay.",
                "risks": [],
            },
            load_schema("review"),
        )

    def test_rejects_bool_as_integer_and_extra_fields(self):
        with self.assertRaises(SchemaValidationError):
            validate_json(
                {
                    "schema_version": True,
                    "service": "demo",
                    "autonomy_mode": "pr-only",
                    "allowed_paths": ["src/*.py"],
                    "verify_workflow": "ci.yml",
                    "deploy_adapter": "none",
                },
                load_schema("policy"),
            )
        with self.assertRaises(SchemaValidationError):
            validate_json(
                {"summary": "ok", "files": [], "unexpected": 1},
                load_schema("proposal"),
            )
        with self.assertRaises(SchemaValidationError):
            validate_json(
                {
                    "approved": True,
                    "head_sha": "not-a-sha",
                    "ci_run_id": "123",
                    "reason": "ok",
                    "risks": [],
                },
                load_schema("review"),
            )


if __name__ == "__main__":
    unittest.main()
