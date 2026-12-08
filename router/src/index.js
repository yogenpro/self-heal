/**
 * Generic, public-safe Cloudflare Worker for self-heal incident routing
 * and read-only Cosign-signed host-pull pin manifest serving.
 *
 * Routes:
 *   GET  /healthz               - liveness + non-secret config status
 *   GET  /v1/rn-pins.json       - read-only signed host-pull manifest from R2 (ETag/304)
 *   GET  /v1/rn-pins.bundle     - read-only Cosign Sigstore bundle from R2 (ETag/304)
 *   GET  /v1/pins.json          - generic alias for /v1/rn-pins.json
 *   GET  /v1/pins.bundle        - generic alias for /v1/rn-pins.bundle
 *   POST /v1/grafana-webhook    - authenticated Grafana Unified Alerting webhook -> GitHub repository_dispatch
 */

const MAX_WEBHOOK_BYTES = 256 * 1024;
const MAX_INCIDENT_BYTES = 32 * 1024;
const DEFAULT_COOLDOWN_SECONDS = 6 * 3600;
const SERVICE_RE = /^[a-z0-9][a-z0-9._-]{0,79}$/;
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

const PIN_ROUTES = new Map([
  ["/v1/rn-pins.json", { key: "pins/rn-pins.json", contentType: "application/json; charset=utf-8" }],
  ["/v1/rn-pins.bundle", { key: "pins/rn-pins.bundle", contentType: "application/json; charset=utf-8" }],
  ["/v1/pins.json", { key: "pins/rn-pins.json", contentType: "application/json; charset=utf-8" }],
  ["/v1/pins.bundle", { key: "pins/rn-pins.bundle", contentType: "application/json; charset=utf-8" }],
]);

const REDACT_PATTERNS = [
  /Bearer\s+[A-Za-z0-9._~+/-]+=*/gi,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bsk-[A-Za-z0-9_-]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g,
  /\bbot\d{6,}:[A-Za-z0-9_-]{20,}\b/g,
  /([a-z][a-z0-9+.-]*:\/\/)([^:@\s/]+):([^@\s/]+)@/gi,
  /((?:[?&]|\b)(?:api[_-]?key|token|secret|password|auth|access_token)\s*[=:]\s*)[^\s&"']+/gi,
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
];

function baseHeaders(extra = {}) {
  return {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    ...extra,
  };
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: baseHeaders({
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    }),
  });
}

async function sha256Bytes(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

export async function sha256Hex(text) {
  const bytes = await sha256Bytes(text);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function timingSafeStringEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const [da, db] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  let diff = 0;
  for (let i = 0; i < da.length; i += 1) {
    diff |= da[i] ^ db[i];
  }
  return diff === 0;
}

export function redactText(input, maxLen = 2000) {
  let text = String(input ?? "");
  for (const pat of REDACT_PATTERNS) {
    if (pat.source.startsWith("([a-z]")) {
      text = text.replace(pat, "$1[REDACTED]@");
    } else if (pat.source.startsWith("((?:[?&]")) {
      text = text.replace(pat, "$1[REDACTED]");
    } else {
      text = text.replace(pat, "[REDACTED]");
    }
  }
  text = text.replace(/\r\n/g, "\n").trim();
  if (text.length > maxLen) {
    return `${text.slice(0, Math.max(0, maxLen - 16))}...[truncated]`;
  }
  return text;
}

export function parseServiceRepoMap(raw) {
  if (!raw) {
    return new Map();
  }
  let parsed;
  try {
    parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
  } catch {
    return new Map();
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return new Map();
  }
  const out = new Map();
  for (const [service, repo] of Object.entries(parsed)) {
    if (typeof service === "string" && typeof repo === "string" && SERVICE_RE.test(service) && REPO_RE.test(repo)) {
      out.set(service, repo);
    }
  }
  return out;
}

function parseCooldownSeconds(raw) {
  if (raw === undefined || raw === null || raw === "") {
    return DEFAULT_COOLDOWN_SECONDS;
  }
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) {
    return DEFAULT_COOLDOWN_SECONDS;
  }
  return Math.min(Math.floor(n), 7 * 24 * 3600);
}

function normalizeEtag(etag) {
  if (!etag) {
    return "";
  }
  return String(etag).trim().replace(/^W\//i, "").replace(/^"+|"+$/g, "");
}

function headerMatchesEtag(ifNoneMatch, etag) {
  if (!ifNoneMatch || !etag) {
    return false;
  }
  const target = normalizeEtag(etag);
  return ifNoneMatch
    .split(",")
    .map((part) => normalizeEtag(part))
    .some((candidate) => candidate === "*" || candidate === target);
}

async function handlePinFetch(request, env, routeSpec) {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonResponse({ error: "method_not_allowed" }, 405, { Allow: "GET, HEAD" });
  }
  if (!env.PINS_BUCKET || typeof env.PINS_BUCKET.get !== "function") {
    return jsonResponse({ error: "pins_bucket_unconfigured" }, 503);
  }
  const obj = await env.PINS_BUCKET.get(routeSpec.key);
  if (!obj) {
    return jsonResponse({ error: "not_found" }, 404);
  }
  const rawEtag = obj.httpEtag || (obj.etag ? `"${obj.etag}"` : "");
  const headers = baseHeaders({
    "Content-Type": routeSpec.contentType,
    "Cache-Control": "no-cache",
    ...(rawEtag ? { ETag: rawEtag } : {}),
  });
  if (rawEtag && headerMatchesEtag(request.headers.get("If-None-Match"), rawEtag)) {
    if (obj.body && typeof obj.body.cancel === "function") {
      try {
        await obj.body.cancel();
      } catch {
        // Ignore stream cancellation error on 304.
      }
    }
    return new Response(null, { status: 304, headers });
  }
  if (request.method === "HEAD") {
    if (obj.body && typeof obj.body.cancel === "function") {
      try {
        await obj.body.cancel();
      } catch {
        // Ignore stream cancellation error on HEAD.
      }
    }
    return new Response(null, { status: 200, headers });
  }
  const text = await obj.text();
  return new Response(text, { status: 200, headers });
}

function toBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodePemPkcs8(pem) {
  const cleaned = String(pem)
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export async function signGitHubAppJwt(appId, privateKeyPem, nowSec) {
  const header = toBase64Url(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const payload = toBase64Url(
    new TextEncoder().encode(
      JSON.stringify({
        iat: nowSec - 60,
        exp: nowSec + 540,
        iss: String(appId),
      })
    )
  );
  const signingInput = `${header}.${payload}`;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    decodePemPkcs8(privateKeyPem),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(signingInput));
  return `${signingInput}.${toBase64Url(new Uint8Array(sig))}`;
}

async function resolveGitHubToken(env, repo, fetchImpl, nowMs) {
  const apiBase = String(env.GITHUB_API_BASE || "https://api.github.com").replace(/\/+$/, "");
  if (env.GITHUB_APP_ID && env.GITHUB_APP_PRIVATE_KEY && env.GITHUB_APP_INSTALLATION_ID) {
    const jwt = await signGitHubAppJwt(env.GITHUB_APP_ID, env.GITHUB_APP_PRIVATE_KEY, Math.floor(nowMs / 1000));
    const repoName = repo.split("/")[1];
    const resp = await fetchImpl(
      `${apiBase}/app/installations/${encodeURIComponent(String(env.GITHUB_APP_INSTALLATION_ID))}/access_tokens`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${jwt}`,
          Accept: "application/vnd.github+json",
          "Content-Type": "application/json",
          "User-Agent": "self-heal-router/1.0",
          "X-GitHub-Api-Version": "2022-11-28",
        },
        body: JSON.stringify({
          repositories: [repoName],
          permissions: { contents: "write" },
        }),
      }
    );
    if (!resp.ok) {
      throw new Error(`github_app_token_http_${resp.status}`);
    }
    const data = await resp.json();
    if (!data || typeof data.token !== "string" || !data.token) {
      throw new Error("github_app_token_missing");
    }
    return { token: data.token, apiBase };
  }
  if (env.GITHUB_DISPATCH_TOKEN) {
    return { token: String(env.GITHUB_DISPATCH_TOKEN), apiBase };
  }
  return null;
}

function isoTimestampOrNow(candidate, nowMs) {
  if (typeof candidate === "string" && candidate.length >= 20 && candidate.length <= 40) {
    const parsed = Date.parse(candidate);
    if (!Number.isNaN(parsed) && parsed > 0) {
      return new Date(parsed).toISOString();
    }
  }
  return new Date(nowMs).toISOString();
}

export async function buildIncidentFromAlert(alert, { service, repo, nowMs }) {
  const labels = alert && typeof alert.labels === "object" && alert.labels ? alert.labels : {};
  const annotations = alert && typeof alert.annotations === "object" && alert.annotations ? alert.annotations : {};
  const alertname = redactText(labels.alertname || "alert", 160);
  const rawSummary = annotations.summary || annotations.description || alertname;
  const summary = redactText(`${alertname}: ${rawSummary}`, 1800) || `${service} alert firing`;
  const detailParts = [];
  if (annotations.description && annotations.description !== annotations.summary) {
    detailParts.push(annotations.description);
  }
  if (alert.valueString) {
    detailParts.push(`value: ${alert.valueString}`);
  }
  if (labels.severity) {
    detailParts.push(`severity: ${labels.severity}`);
  }
  const tracebackRedacted = redactText(detailParts.join("\n"), 8000);
  const fpSeed = `${service}\n${alertname}\n${alert.fingerprint || summary}`;
  const fingerprint = (await sha256Hex(fpSeed)).slice(0, 32);
  const occurredAt = isoTimestampOrNow(alert.startsAt, nowMs);
  const incidentId = `grafana-${fingerprint.slice(0, 12)}-${Math.floor(nowMs / 1000)}`;

  const metadata = { alertname: alertname.slice(0, 256) };
  if (labels.severity) {
    metadata.severity = redactText(labels.severity, 64);
  }
  if (labels.instance) {
    metadata.instance = redactText(labels.instance, 128);
  }

  const incident = {
    schema_version: 1,
    service,
    repo,
    source: "grafana-loki",
    incident_id: incidentId,
    fingerprint,
    occurred_at: occurredAt,
    summary,
    ...(tracebackRedacted ? { traceback_redacted: tracebackRedacted } : {}),
    metadata,
  };

  // Enforce strict <= 32 KiB envelope bound.
  const encoded = new TextEncoder().encode(JSON.stringify(incident));
  if (encoded.length > MAX_INCIDENT_BYTES && incident.traceback_redacted) {
    incident.traceback_redacted = incident.traceback_redacted.slice(0, 2048);
  }
  return incident;
}

async function checkAndRecordCooldown(bucket, service, fingerprint, cooldownSeconds, nowMs, write = false) {
  if (!bucket || cooldownSeconds <= 0) {
    return { active: false };
  }
  const key = `dedupe/${service}/${fingerprint}.json`;
  if (!write) {
    const obj = await bucket.get(key);
    if (!obj) {
      return { active: false };
    }
    try {
      const rec = JSON.parse(await obj.text());
      const dispatchedAtMs = Number(rec.dispatched_at_ms || 0);
      if (dispatchedAtMs > 0 && nowMs - dispatchedAtMs < cooldownSeconds * 1000) {
        return { active: true, remaining_seconds: Math.ceil((cooldownSeconds * 1000 - (nowMs - dispatchedAtMs)) / 1000) };
      }
    } catch {
      return { active: false };
    }
    return { active: false };
  }
  await bucket.put(
    key,
    JSON.stringify({ service, fingerprint, dispatched_at_ms: nowMs, dispatched_at: new Date(nowMs).toISOString() }),
    { httpMetadata: { contentType: "application/json; charset=utf-8" } }
  );
  return { active: true };
}

async function handleGrafanaWebhook(request, env, { fetchImpl, nowMs }) {
  if (request.method !== "POST") {
    return jsonResponse({ error: "method_not_allowed" }, 405, { Allow: "POST" });
  }
  const expectedSecret = String(env.GRAFANA_WEBHOOK_SECRET || "");
  if (!expectedSecret) {
    return jsonResponse({ error: "webhook_secret_unconfigured" }, 503);
  }
  const authHeader = request.headers.get("Authorization") || "";
  const m = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!m || !(await timingSafeStringEqual(m[1].trim(), expectedSecret))) {
    return jsonResponse({ error: "unauthorized" }, 401);
  }

  const contentLength = Number(request.headers.get("Content-Length") || 0);
  if (contentLength > MAX_WEBHOOK_BYTES) {
    return jsonResponse({ error: "payload_too_large" }, 413);
  }
  const rawBody = await request.text();
  if (new TextEncoder().encode(rawBody).length > MAX_WEBHOOK_BYTES) {
    return jsonResponse({ error: "payload_too_large" }, 413);
  }

  let body;
  try {
    body = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ error: "invalid_json" }, 400);
  }

  if (String(env.SELF_HEAL_ENABLED || "").toLowerCase() !== "true") {
    return jsonResponse({ status: "disabled", dispatched: 0 }, 202);
  }

  const serviceMap = parseServiceRepoMap(env.SERVICE_REPO_MAP);
  const cooldownSeconds = parseCooldownSeconds(env.COOLDOWN_SECONDS);
  const alerts = Array.isArray(body && body.alerts) ? body.alerts : [];

  const results = {
    status: "ok",
    dispatched: 0,
    skipped_non_firing: 0,
    skipped_non_self_heal: 0,
    skipped_unmapped: 0,
    skipped_cooldown: 0,
    errors: 0,
    incidents: [],
  };

  for (const alert of alerts.slice(0, 20)) {
    const status = String((alert && alert.status) || (body && body.status) || "").toLowerCase();
    if (status !== "firing") {
      results.skipped_non_firing += 1;
      continue;
    }
    const labels = alert && typeof alert.labels === "object" && alert.labels ? alert.labels : {};
    if (String(labels.self_heal || "").toLowerCase() !== "true") {
      results.skipped_non_self_heal += 1;
      continue;
    }
    const service = String(labels.service || "").trim();
    const repo = serviceMap.get(service);
    if (!repo) {
      results.skipped_unmapped += 1;
      continue;
    }

    const incident = await buildIncidentFromAlert(alert, { service, repo, nowMs });
    const dedupe = await checkAndRecordCooldown(
      env.PINS_BUCKET,
      service,
      incident.fingerprint,
      cooldownSeconds,
      nowMs,
      false
    );
    if (dedupe.active) {
      results.skipped_cooldown += 1;
      results.incidents.push({
        service,
        fingerprint: incident.fingerprint,
        action: "skipped_cooldown",
      });
      continue;
    }

    let ghAuth;
    try {
      ghAuth = await resolveGitHubToken(env, repo, fetchImpl, nowMs);
    } catch (err) {
      results.errors += 1;
      results.incidents.push({
        service,
        fingerprint: incident.fingerprint,
        action: "error",
        reason: redactText(err && err.message ? err.message : "auth_error", 160),
      });
      continue;
    }
    if (!ghAuth) {
      return jsonResponse({ error: "github_dispatch_unconfigured" }, 503);
    }

    const dispatchResp = await fetchImpl(`${ghAuth.apiBase}/repos/${repo}/dispatches`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${ghAuth.token}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "self-heal-router/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
      },
      body: JSON.stringify({
        event_type: "self-heal-incident",
        client_payload: incident,
      }),
    });

    if (!dispatchResp.ok) {
      results.errors += 1;
      results.incidents.push({
        service,
        fingerprint: incident.fingerprint,
        action: "error",
        reason: `github_dispatch_http_${dispatchResp.status}`,
      });
      continue;
    }

    await checkAndRecordCooldown(env.PINS_BUCKET, service, incident.fingerprint, cooldownSeconds, nowMs, true);
    results.dispatched += 1;
    results.incidents.push({
      service,
      incident_id: incident.incident_id,
      fingerprint: incident.fingerprint,
      action: "dispatched",
    });
  }

  return jsonResponse(results, results.errors > 0 && results.dispatched === 0 ? 502 : 200);
}

export async function handleRequest(request, env, options = {}) {
  const fetchImpl = options.fetchImpl || fetch;
  const nowMs = typeof options.nowMs === "number" ? options.nowMs : Date.now();
  const url = new URL(request.url);
  const pathname = url.pathname;

  if (pathname === "/healthz") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse({ error: "method_not_allowed" }, 405, { Allow: "GET, HEAD" });
    }
    const serviceMap = parseServiceRepoMap(env.SERVICE_REPO_MAP);
    return jsonResponse({
      ok: true,
      enabled: String(env.SELF_HEAL_ENABLED || "").toLowerCase() === "true",
      services_configured: serviceMap.size,
      pins_bucket_bound: Boolean(env.PINS_BUCKET),
    });
  }

  const pinRoute = PIN_ROUTES.get(pathname);
  if (pinRoute) {
    return handlePinFetch(request, env, pinRoute);
  }

  if (pathname === "/v1/grafana-webhook") {
    return handleGrafanaWebhook(request, env, { fetchImpl, nowMs });
  }

  return jsonResponse({ error: "not_found" }, 404);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
