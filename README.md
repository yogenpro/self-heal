# self-heal

A generic, reusable, **privilege-separated 5-stage AI self-healing workflow engine** and **pluggable AI backend runner** for scheduled jobs, collectors, bots, and web services.

Zero third-party Python runtime dependencies — the entire engine (`healer/`) runs on Python 3.11+ standard library.

## Security Architecture (5-Stage Pipeline)

Every recovery runs inside the target service's own repository across five isolated GitHub Actions stages:

1. **`prepare` (trusted default branch):** Validates the incident envelope (`schemas/incident.schema.json`), deduplicates by fingerprint within cooldown, opens a tracking issue, and short-circuits non-code failures (expired cookies, MFA, upstream outages, proxy errors) straight to human action without invoking AI.
2. **`repair` (read-only AI sandbox):** Drops passwordless `sudo`, marks the checkout read-only, holds **zero** repository write or application secrets, executes an ordered pluggable AI fallback chain, and emits strictly schema-validated JSON (`schemas/proposal.schema.json`).
3. **`publish` (trusted default branch):** Enforces deterministic repository policy (`schemas/policy.schema.json` — hard-forbidden paths, allowlists, size/count caps, immutable tests/fixtures, optional Python AST guards), builds the commit/PR directly via the GitHub Git Data API (`100644` blobs only), and dispatches exact-head secret-free verification CI.
4. **`review` (independent read-only AI verdict):** Separate dropped-sudo, read-only session that never executes candidate code, prefers a **distinct provider family** from the repair author, and binds its structured verdict (`schemas/review.schema.json`) to the exact `head_sha` and `ci_run_id`.
5. **`finalize` (trusted default branch):** Re-reads live PR blobs, regular file modes (`100644`), exact `proposal_sha256`, CI status, and independent review verdict:
   - `pr-only`: assigns the verified PR to the repository owner for one-click merge.
   - `bounded-auto-merge`: refuses protected/ruleset branches, performs an atomic two-parent exact-tree merge (`force: false`), and optionally dispatches one non-looping replacement run.

> **Prompts are not the security boundary.** All logs, tracebacks, external responses, and model outputs are treated as untrusted data. Enforcement lives in deterministic policy/AST validation, read-only sandboxes, secret-free CI, exact-blob re-verification, and atomic exact-tree merges.

## Pluggable AI Backends & Fallback Chain

Backends are specified as ordered comma-separated `provider[:model[:effort]]` entries (for example: `agy_remote,deepseek:deepseek-reasoner`):

| Provider | Transport | Notes |
|---|---|---|
| `agy_remote` | HTTPS + HMAC-SHA256 + optional Access Service Token | Sends a filtered, symlink-free read-only workspace archive to a self-hosted sandboxed `agy-worker` container (`Dockerfile.agy-worker`). |
| `agy` | Local `agy` CLI (`--mode plan --json-schema --disable-slash-commands`) | Read-only Antigravity CLI invocation. |
| `deepseek` | OpenAI-compatible HTTPS (`DEEPSEEK_API_KEY`) | Bounded read-only repo tools (`list_files`, `read_file`, `grep`) blocking symlinks, path escapes, and `.env`/key files. |
| `openai_compat` / `openai` | OpenAI-compatible HTTPS | Same bounded read-only tool loop for OpenAI, Fireworks, OpenRouter, or self-hosted endpoints. |
| `gemini_api` | Direct Gemini REST API (`GEMINI_API_KEY`) | Optional API-key path with the same bounded read-only tool loop. |
| `codex` / `claude` | Local read-only CLI plug-ins | Drop-in adapters behind the same strict schema contract. |

Missing credentials, HTTP `429`/quota exhaustion, `5xx`/timeouts, worker unavailability, or expired CLI auth trigger `RetryableFallbackError`, recording redacted telemetry and falling through cleanly to the next backend in the chain.

## Sandboxed Remote `agy-worker` Container

`Dockerfile.agy-worker` packages a non-root (`uid 10010`), SHA-512-pinned multi-arch (`linux/amd64`, `linux/arm64`) image running `python3 -m healer agy-worker`:

- Requires a >=32-char `AGY_WORKER_SECRET` and verifies HMAC-SHA256 + ±300s replay timestamp on every request.
- Strips `AGY_WORKER_SECRET` before invoking `agy`; holds zero GitHub or application credentials.
- Extracts uploaded workspace archives with strict tar-slip, symlink, hardlink, device, file-count, and size limits, then `chmod`s the workspace read-only (`0555`/`0444`) prior to execution.
- Designed to run with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, loopback bind, and a read-only `settings.json` denying `command(*)`, `write_file(*)`, `read_url(*)`, `execute_url(*)`, and `mcp(*)`.

## Testing

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
```
