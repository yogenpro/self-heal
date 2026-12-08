# `self-heal-router` — Cloudflare Worker Incident Router & Signed Pin Server

A tiny, zero-dependency Cloudflare Worker serving two functions for the self-healing platform:

1. **Incident router (`POST /v1/grafana-webhook`):**
   - Verifies constant-time `Authorization: Bearer <GRAFANA_WEBHOOK_SECRET>`.
   - Checks global kill-switch (`SELF_HEAL_ENABLED="true"`).
   - Filters firing alerts carrying `labels.self_heal="true"` and maps `labels.service` against the strict allowlist in `SERVICE_REPO_MAP`.
   - Enforces per-fingerprint cooldown deduplication in R2 (`dedupe/<service>/<fingerprint>.json`).
   - Redacts secrets/emails/credentials and emits a strict `schemas/incident.schema.json` v1 `repository_dispatch` (`event_type: "self-heal-incident"`).
   - Supports either a scoped GitHub App (`GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID`, `GITHUB_APP_PRIVATE_KEY` — minting single-repo `contents: write` installation tokens via WebCrypto RS256) or a scoped fine-grained PAT (`GITHUB_DISPATCH_TOKEN`).
2. **Read-only signed pin manifest server (`GET /v1/rn-pins.json`, `GET /v1/rn-pins.bundle`):**
   - Serves Cosign-signed host-pull pin manifests and Sigstore bundles stored in R2 (`pins/rn-pins.json`, `pins/rn-pins.bundle`) with `ETag` / `If-None-Match` (`304 Not Modified`).
   - Hosts verify both the manifest's Cosign bundle and each target container image's Cosign signature independently before pulling.

## Local Tests

```bash
node --test router/test/router.test.mjs
```
