"""Metadata-only Loki event push helper for GitHub Actions and healthchecks."""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Mapping

from healer.redaction import collect_env_secrets, redact_text, redact_value


def build_loki_payload(
    *,
    service: str,
    event: str,
    status: str,
    summary: str,
    repo: str = "",
    run_id: str = "",
    extra: Mapping[str, Any] | None = None,
    timestamp_ns: int | None = None,
    extra_secrets: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Construct a low-cardinality, metadata-only Loki push payload."""
    ts_ns = str(time.time_ns() if timestamp_ns is None else int(timestamp_ns))
    body: dict[str, Any] = {
        "service": service,
        "event": event,
        "status": status,
        "summary": redact_text(summary, extra_secrets, max_bytes=1024),
    }
    if repo:
        body["repo"] = repo
    if run_id:
        body["run_id"] = str(run_id)
    if extra:
        body["meta"] = redact_value(dict(extra), extra_secrets)

    return {
        "streams": [
            {
                "stream": {
                    "job": "self-heal/events",
                    "service": service,
                    "status": status,
                },
                "values": [[ts_ns, json.dumps(body, ensure_ascii=False, separators=(",", ":"))]],
            }
        ]
    }


def push_loki_event(
    *,
    service: str,
    event: str,
    status: str,
    summary: str,
    repo: str = "",
    run_id: str = "",
    extra: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
    timeout_seconds: int = 10,
) -> tuple[bool, str]:
    """Push a metadata-only event to Grafana Cloud Loki. Returns (ok, detail); never raises."""
    source = os.environ if env is None else env
    loki_url = (source.get("LOKI_PUSH_URL") or "").strip()
    loki_user = (source.get("LOKI_USERNAME") or "").strip()
    loki_token = (source.get("LOKI_TOKEN") or "").strip()
    if not loki_url or not loki_user or not loki_token:
        return False, "LOKI_PUSH_URL/LOKI_USERNAME/LOKI_TOKEN not configured; skipping push"

    secrets = tuple(collect_env_secrets(source))
    payload = build_loki_payload(
        service=service,
        event=event,
        status=status,
        summary=summary,
        repo=repo,
        run_id=run_id,
        extra=extra,
        extra_secrets=secrets,
    )
    auth = base64.b64encode(f"{loki_user}:{loki_token}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        loki_url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Authorization": f"Basic {auth}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            if 200 <= resp.status < 300:
                return True, f"HTTP {resp.status}"
            return False, f"Unexpected HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        return False, redact_text(f"HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')}", secrets, max_bytes=256)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, redact_text(str(exc), secrets, max_bytes=256)
