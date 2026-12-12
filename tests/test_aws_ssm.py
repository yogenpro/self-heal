"""Offline unit tests for healer.aws_ssm (zero live AWS credentials or network)."""

from __future__ import annotations

import datetime
import io
import json
from pathlib import Path
import tempfile
import unittest
import urllib.error

from healer.aws_ssm import (
    SsmFetchError,
    export_to_github_env,
    fetch_ssm_backend_env,
    sign_ssm_request,
)

FIXTURE_AK = "AKIAIOSFODNN7EXAMPLE"
FIXTURE_SK = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
FIXTURE_TOKEN = "IQoJb3JpZ2luX2VjEFfixtureTokenValue1234567890=="
FIXTURE_SECRET = "FIXTURE-NOT-A-REAL-API-KEY-9876543210"
FIXED_NOW = datetime.datetime(2026, 12, 12, 3, 0, 0, tzinfo=datetime.timezone.utc)


class _FakeResponse:
    def __init__(self, obj: dict) -> None:
        self._raw = json.dumps(obj).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


class AwsSsmTests(unittest.TestCase):
    def test_sign_ssm_request_includes_sts_token(self) -> None:
        req = sign_ssm_request(
            region="us-west-2",
            target="AmazonSSM.GetParametersByPath",
            payload={"Path": "/ci/self-heal/", "WithDecryption": True},
            access_key=FIXTURE_AK,
            secret_key=FIXTURE_SK,
            session_token=FIXTURE_TOKEN,
            now=FIXED_NOW,
        )
        self.assertEqual(req.get_header("X-amz-security-token"), FIXTURE_TOKEN)
        auth = req.get_header("Authorization") or ""
        self.assertIn(
            "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target,",
            auth,
        )

    def test_fetch_paginates_filters_allowlist_and_skips_placeholders(self) -> None:
        pages = [
            {
                "Parameters": [
                    {"Name": "/ci/self-heal/agy-worker-url", "Value": "https://example.invalid"},
                    {
                        "Name": "/ci/self-heal/deepseek-api-key",
                        "Value": "PLACEHOLDER \u2014 value set out of band, see aws/README.md",
                    },
                    {"Name": "/ci/self-heal/unrecognized-extra", "Value": "ignored"},
                ],
                "NextToken": "page-2",
            },
            {
                "Parameters": [
                    {"Name": "/ci/self-heal/agy-worker-secret", "Value": FIXTURE_SECRET},
                    {"Name": "/ci/self-heal/nested/subkey", "Value": "ignored-nested"},
                ],
            },
        ]

        def fake_urlopen(req, timeout=20):
            return _FakeResponse(pages.pop(0))

        loaded, skipped, ignored = fetch_ssm_backend_env(
            prefix="/ci/self-heal",
            region="us-west-2",
            access_key=FIXTURE_AK,
            secret_key=FIXTURE_SK,
            session_token=FIXTURE_TOKEN,
            urlopen=fake_urlopen,
        )
        self.assertEqual(
            loaded,
            {
                "AGY_WORKER_URL": "https://example.invalid",
                "AGY_WORKER_SECRET": FIXTURE_SECRET,
            },
        )
        self.assertEqual(skipped, ["DEEPSEEK_API_KEY"])
        self.assertEqual(ignored, ["nested/subkey", "unrecognized-extra"])

    def test_http_error_sanitizes_response_body(self) -> None:
        body = json.dumps({
            "__type": "com.amazonaws.ssm#AccessDeniedException",
            "Message": f"do not leak {FIXTURE_SECRET}",
        }).encode("utf-8")

        def fake_urlopen(req, timeout=20):
            raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, io.BytesIO(body))

        with self.assertRaises(SsmFetchError) as ctx:
            fetch_ssm_backend_env(
                prefix="/ci/self-heal/",
                region="us-west-2",
                access_key=FIXTURE_AK,
                secret_key=FIXTURE_SK,
                urlopen=fake_urlopen,
            )
        self.assertIn("AccessDeniedException", str(ctx.exception))
        self.assertNotIn(FIXTURE_SECRET, str(ctx.exception))

    def test_export_masks_before_writing_and_clears_aws_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / "github_env"
            mask_buf = io.StringIO()
            exported = export_to_github_env(
                {"AGY_WORKER_SECRET": FIXTURE_SECRET},
                github_env_path=env_file,
                env_prefix="SSM_",
                clear_aws_env=True,
                mask_stream=mask_buf,
            )
            self.assertEqual(exported, ["SSM_AGY_WORKER_SECRET"])
            self.assertIn(f"::add-mask::{FIXTURE_SECRET}\n", mask_buf.getvalue())
            content = env_file.read_text(encoding="utf-8")
            self.assertIn("SSM_AGY_WORKER_SECRET<<EOF_SSM_", content)
            self.assertIn(FIXTURE_SECRET, content)
            self.assertIn("AWS_ACCESS_KEY_ID=\n", content)
            self.assertIn("AWS_SECRET_ACCESS_KEY=\n", content)
            self.assertIn("AWS_SESSION_TOKEN=\n", content)


if __name__ == "__main__":
    unittest.main()
