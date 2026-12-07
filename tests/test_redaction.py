import unittest

from healer.redaction import (
    REDACTED,
    collect_env_secrets,
    compute_fingerprint,
    redact_text,
    redact_value,
    truncate_utf8,
)


class RedactionTests(unittest.TestCase):
    def test_scrubs_known_secret_patterns(self):
        samples = [
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "github_pat_11ABCDEFG_0123456789abcdefghijklmno",
            "AKIAIOSFODNN7EXAMPLE",
            "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
            "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeZx",
            "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ]
        for secret in samples:
            cleaned = redact_text(f"failure with {secret} in log")
            self.assertNotIn(secret, cleaned)
            self.assertIn(REDACTED, cleaned)

    def test_scrubs_headers_urls_and_pem(self):
        text = (
            "Authorization: Bearer supersecret_token_value_12345\n"
            "Cookie: session=abcdef1234567890\n"
            "CF-Access-Client-Secret: deadbeefdeadbeefdeadbeef\n"
            "https://alice:hunter2secret@example.com/api\n"
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n"
        )
        cleaned = redact_text(text)
        for leaked in ("supersecret_token_value_12345", "abcdef1234567890", "deadbeefdeadbeefdeadbeef", "hunter2secret", "MIIEowIBAAKCAQEA"):
            self.assertNotIn(leaked, cleaned)
        self.assertIn("Authorization: [REDACTED]", cleaned)
        self.assertIn("https://[REDACTED]@example.com/api", cleaned)

    def test_collect_env_secrets_and_recursive_redact(self):
        env = {
            "DEEPSEEK_API_KEY": "my-custom-provider-secret-999",
            "NORMAL_VAR": "hello-world-not-a-secret",
            "SHORT_KEY": "123",
        }
        secrets = collect_env_secrets(env)
        self.assertEqual(secrets, ["my-custom-provider-secret-999"])
        obj = {"nested": ["leak my-custom-provider-secret-999 here"], "safe": "ok"}
        cleaned = redact_value(obj, secrets)
        self.assertEqual(cleaned["nested"][0], f"leak {REDACTED} here")
        self.assertEqual(cleaned["safe"], "ok")

    def test_truncate_utf8_respects_byte_budget(self):
        text = "你好" * 100
        out = truncate_utf8(text, 64)
        self.assertLessEqual(len(out.encode("utf-8")), 64)

    def test_compute_fingerprint_stable_and_normalized(self):
        fp1 = compute_fingerprint("DemoSvc", "sync", "ValueError", "  line 10   in parse() ")
        fp2 = compute_fingerprint("demosvc", "SYNC", "ValueError", "line 10 in parse()")
        fp3 = compute_fingerprint("demosvc", "sync", "KeyError", "line 10 in parse()")
        self.assertEqual(fp1, fp2)
        self.assertNotEqual(fp1, fp3)
        self.assertEqual(len(fp1), 32)


if __name__ == "__main__":
    unittest.main()
