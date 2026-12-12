"""Stdlib-only AWS SSM Parameter Store reader for GitHub Actions OIDC jobs.

Fetches an explicit allowlist of backend credential parameters under a slash-delimited
SSM path prefix using AWS SigV4 (supporting STS `x-amz-security-token`), masks every
value for GitHub Actions logs (`::add-mask::`), writes them to `GITHUB_ENV`, and
optionally clears `AWS_*` STS variables so downstream AI steps never hold AWS creds.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sys
from typing import Any, Callable, Mapping, TextIO
import urllib.error
import urllib.request

REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
PREFIX_RE = re.compile(r"^/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*/?$")

# Explicit allowlist: SSM leaf name -> backend environment variable name.
ALLOWED_SSM_KEYS: dict[str, str] = {
    "agy-worker-url": "AGY_WORKER_URL",
    "agy-worker-secret": "AGY_WORKER_SECRET",
    "agy-cf-access-client-id": "AGY_CF_ACCESS_CLIENT_ID",
    "agy-cf-access-client-secret": "AGY_CF_ACCESS_CLIENT_SECRET",
    "deepseek-api-key": "DEEPSEEK_API_KEY",
    "gemini-api-key": "GEMINI_API_KEY",
    "openai-api-key": "OPENAI_API_KEY",
    "anthropic-api-key": "ANTHROPIC_API_KEY",
    "openai-compat-base-url": "OPENAI_COMPAT_BASE_URL",
    "openai-compat-api-key": "OPENAI_COMPAT_API_KEY",
}

PLACEHOLDER_PREFIXES = (
    "PLACEHOLDER \u2014 value set out of band",
    "PLACEHOLDER - value set out of band",
)

AWS_ENV_VARS_TO_CLEAR = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
)


class SsmFetchError(RuntimeError):
    """Fixed, secret-free error raised when SSM parameter retrieval fails."""


def normalize_prefix(prefix: str) -> str:
    if not isinstance(prefix, str) or ".." in prefix.split("/") or not PREFIX_RE.match(prefix):
        raise SsmFetchError("AWS SSM prefix must be a valid slash-delimited path")
    return prefix if prefix.endswith("/") else prefix + "/"


def validate_region(region: str) -> str:
    if not isinstance(region, str) or not REGION_RE.match(region.strip()):
        raise SsmFetchError("AWS region must be a valid region identifier (e.g. us-west-2)")
    return region.strip()


def is_placeholder(value: str) -> bool:
    stripped = value.strip()
    return any(stripped.startswith(p) for p in PLACEHOLDER_PREFIXES)


def sign_ssm_request(
    *,
    region: str,
    target: str,
    payload: Mapping[str, Any],
    access_key: str,
    secret_key: str,
    session_token: str | None = None,
    now: datetime.datetime | None = None,
) -> urllib.request.Request:
    """Build a SigV4-signed AWS SSM JSON 1.1 POST request (stdlib only)."""
    region = validate_region(region)
    host = f"ssm.{region}.amazonaws.com"
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    else:
        now = now.astimezone(datetime.timezone.utc)
    stamp, date = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    body_hash = hashlib.sha256(body).hexdigest()

    token = (session_token or "").strip()
    headers_to_sign = {
        "content-type": "application/x-amz-json-1.1",
        "host": host,
        "x-amz-content-sha256": body_hash,
        "x-amz-date": stamp,
        "x-amz-target": target,
    }
    if token:
        headers_to_sign["x-amz-security-token"] = token

    sorted_headers = sorted(headers_to_sign.items())
    canonical_headers = "".join(f"{k}:{v}\n" for k, v in sorted_headers)
    signed_headers = ";".join(k for k, _ in sorted_headers)

    canonical = f"POST\n/\n\n{canonical_headers}\n{signed_headers}\n{body_hash}"
    scope = f"{date}/{region}/ssm/aws4_request"
    to_sign = (
        f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n"
        + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    )
    k = f"AWS4{secret_key}".encode("utf-8")
    for part in (date, region, "ssm", "aws4_request"):
        k = hmac.new(k, part.encode("utf-8"), hashlib.sha256).digest()
    sig = hmac.new(k, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    req_headers = {
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={sig}"
        ),
        "Content-Type": "application/x-amz-json-1.1",
        "x-amz-content-sha256": body_hash,
        "x-amz-date": stamp,
        "x-amz-target": target,
    }
    if token:
        req_headers["x-amz-security-token"] = token

    return urllib.request.Request(
        f"https://{host}/", data=body, headers=req_headers, method="POST"
    )


def fetch_ssm_backend_env(
    *,
    prefix: str,
    region: str,
    access_key: str,
    secret_key: str,
    session_token: str | None = None,
    urlopen: Callable[..., Any] | None = None,
    timeout: int = 20,
) -> tuple[dict[str, str], list[str], list[str]]:
    """Fetch allowlisted backend credentials under `prefix`.

    Returns `(env_map, skipped_placeholders, ignored_keys)`.
    """
    norm_prefix = normalize_prefix(prefix)
    region = validate_region(region)
    if not access_key.strip() or not secret_key.strip():
        raise SsmFetchError("AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY must be set")

    opener = urllib.request.urlopen if urlopen is None else urlopen
    loaded: dict[str, str] = {}
    skipped_placeholders: list[str] = []
    ignored_keys: list[str] = []
    next_token: str | None = None

    while True:
        payload: dict[str, Any] = {
            "Path": norm_prefix,
            "Recursive": False,
            "WithDecryption": True,
            "MaxResults": 10,
        }
        if next_token:
            payload["NextToken"] = next_token

        req = sign_ssm_request(
            region=region,
            target="AmazonSSM.GetParametersByPath",
            payload=payload,
            access_key=access_key.strip(),
            secret_key=secret_key.strip(),
            session_token=session_token,
        )
        try:
            with opener(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_type = "HTTPError"
            try:
                body = json.loads(exc.read().decode("utf-8", errors="replace"))
                if isinstance(body, dict) and isinstance(body.get("__type"), str):
                    err_type = body["__type"].split("#")[-1][:64]
            except Exception:
                pass
            raise SsmFetchError(
                f"AWS SSM GetParametersByPath failed (HTTP {exc.code}, {err_type})"
            ) from None
        except urllib.error.URLError:
            raise SsmFetchError("AWS SSM GetParametersByPath network request failed") from None
        except (ValueError, UnicodeError):
            raise SsmFetchError("AWS SSM GetParametersByPath returned unreadable JSON") from None

        if not isinstance(data, dict):
            raise SsmFetchError("AWS SSM GetParametersByPath returned unexpected response")

        for param in data.get("Parameters") or []:
            if not isinstance(param, dict):
                continue
            name = str(param.get("Name") or "")
            if not name.startswith(norm_prefix):
                continue
            leaf = name[len(norm_prefix):]
            if "/" in leaf or leaf not in ALLOWED_SSM_KEYS:
                ignored_keys.append(leaf or name)
                continue
            val = param.get("Value")
            if not isinstance(val, str) or not val.strip():
                continue
            if is_placeholder(val):
                skipped_placeholders.append(ALLOWED_SSM_KEYS[leaf])
                continue
            loaded[ALLOWED_SSM_KEYS[leaf]] = val

        next_token = data.get("NextToken")
        if not next_token:
            break

    return loaded, sorted(skipped_placeholders), sorted(ignored_keys)


def export_to_github_env(
    values: Mapping[str, str],
    *,
    github_env_path: Path,
    env_prefix: str = "",
    clear_aws_env: bool = False,
    mask_stream: TextIO | None = None,
) -> list[str]:
    """Emit `::add-mask::` lines first, then append safely-delimited vars to `GITHUB_ENV`."""
    if env_prefix and not re.fullmatch(r"[A-Z0-9_]+", env_prefix):
        raise SsmFetchError("--env-prefix must match [A-Z0-9_]+")

    out = sys.stdout if mask_stream is None else mask_stream
    # Always emit masks before writing anything to GITHUB_ENV.
    for key in sorted(values.keys()):
        val = values[key]
        if not val:
            continue
        for line in val.splitlines():
            if line:
                out.write(f"::add-mask::{line}\n")
    out.flush()

    exported: list[str] = []
    with github_env_path.open("a", encoding="utf-8") as fh:
        for key in sorted(values.keys()):
            target_key = f"{env_prefix}{key}"
            delimiter = f"EOF_SSM_{secrets.token_hex(12)}"
            val = values[key]
            while delimiter in val:
                delimiter = f"EOF_SSM_{secrets.token_hex(12)}"
            fh.write(f"{target_key}<<{delimiter}\n{val}\n{delimiter}\n")
            exported.append(target_key)
        if clear_aws_env:
            for aws_var in AWS_ENV_VARS_TO_CLEAR:
                fh.write(f"{aws_var}=\n")
    return exported
