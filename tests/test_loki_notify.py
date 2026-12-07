import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from healer.loki_notify import build_loki_payload, push_loki_event


class LokiNotifyTests(unittest.TestCase):
    def test_build_payload_scrubs_secrets_and_uses_low_cardinality_labels(self):
        payload = build_loki_payload(
            service="demo",
            event="workflow_failed",
            status="error",
            summary="failed with ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            repo="example/demo",
            run_id="12345",
            timestamp_ns=1700000000000000000,
        )
        stream = payload["streams"][0]
        self.assertEqual(stream["stream"], {"job": "self-heal/events", "service": "demo", "status": "error"})
        line = json.loads(stream["values"][0][1])
        self.assertNotIn("ghp_", line["summary"])
        self.assertIn("[REDACTED]", line["summary"])

    def test_push_soft_skips_when_unconfigured_and_succeeds_against_mock(self):
        ok, detail = push_loki_event(service="demo", event="e", status="error", summary="s", env={})
        self.assertFalse(ok)
        self.assertIn("skipping", detail)

        received = {}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                received["auth"] = self.headers.get("Authorization")
                received["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                self.send_response(204)
                self.end_headers()

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            ok, detail = push_loki_event(
                service="demo",
                event="ci_failed",
                status="error",
                summary="boom",
                env={
                    "LOKI_PUSH_URL": f"http://127.0.0.1:{port}/loki/api/v1/push",
                    "LOKI_USERNAME": "12345",
                    "LOKI_TOKEN": "tok-super-secret-value-12345",
                },
            )
            self.assertTrue(ok, detail)
            self.assertTrue(received["auth"].startswith("Basic "))
            self.assertEqual(received["body"]["streams"][0]["stream"]["job"], "self-heal/events")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
