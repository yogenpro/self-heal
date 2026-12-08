import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildIncidentFromAlert,
  handleRequest,
  redactText,
  signGitHubAppJwt,
} from "../src/index.js";

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const INCIDENT_SCHEMA = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, "../../schemas/incident.schema.json"), "utf8")
);

class MemoryR2 {
  constructor() {
    this.store = new Map();
    this.seq = 0;
  }
  async get(key) {
    const item = this.store.get(key);
    if (!item) return null;
    return {
      etag: item.etag,
      httpEtag: `"${item.etag}"`,
      async text() {
        return item.value;
      },
      body: { async cancel() {} },
    };
  }
  async put(key, value) {
    this.seq += 1;
    const etag = `etag-${this.seq}`;
    this.store.set(key, { value: String(value), etag });
  }
}

function makeWebhookReq(body, token = "webhook-secret-xyz") {
  const headers = { "Content-Type": "application/json" };
  if (token !== null) {
    headers.Authorization = `Bearer ${token}`;
  }
  return new Request("https://router.example.test/v1/grafana-webhook", {
    method: "POST",
    headers,
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

test("healthz returns non-secret readiness status", async () => {
  const bucket = new MemoryR2();
  const resp = await handleRequest(new Request("https://router.example.test/healthz"), {
    SELF_HEAL_ENABLED: "true",
    SERVICE_REPO_MAP: JSON.stringify({ "demo-app": "example/demo-app" }),
    PINS_BUCKET: bucket,
  });
  assert.equal(resp.status, 200);
  const data = await resp.json();
  assert.deepEqual(data, {
    ok: true,
    enabled: true,
    services_configured: 1,
    pins_bucket_bound: true,
  });
});

test("pin endpoints serve R2 objects with ETag and 304 conditional GET", async () => {
  const bucket = new MemoryR2();
  const env = { PINS_BUCKET: bucket };

  const missing = await handleRequest(new Request("https://router.example.test/v1/rn-pins.json"), env);
  assert.equal(missing.status, 404);

  await bucket.put("pins/rn-pins.json", JSON.stringify({ schema_version: 1, services: {} }));
  await bucket.put("pins/rn-pins.bundle", JSON.stringify({ mediaType: "application/vnd.dev.sigstore.bundle+json" }));

  const first = await handleRequest(new Request("https://router.example.test/v1/rn-pins.json"), env);
  assert.equal(first.status, 200);
  const etag = first.headers.get("ETag");
  assert.ok(etag);
  assert.equal(first.headers.get("Cache-Control"), "no-cache");
  assert.deepEqual(await first.json(), { schema_version: 1, services: {} });

  const notMod = await handleRequest(
    new Request("https://router.example.test/v1/rn-pins.json", {
      headers: { "If-None-Match": etag },
    }),
    env
  );
  assert.equal(notMod.status, 304);

  const bundleResp = await handleRequest(new Request("https://router.example.test/v1/rn-pins.bundle"), env);
  assert.equal(bundleResp.status, 200);
  assert.ok((await bundleResp.text()).includes("sigstore"));
});

test("webhook enforces secret config, bearer auth, size limit, and kill switch", async () => {
  const unconfigured = await handleRequest(makeWebhookReq({ alerts: [] }), {});
  assert.equal(unconfigured.status, 503);

  const env = {
    GRAFANA_WEBHOOK_SECRET: "webhook-secret-xyz",
    SELF_HEAL_ENABLED: "false",
    GITHUB_DISPATCH_TOKEN: "ghp_dummy_token_value",
  };
  const badAuth = await handleRequest(makeWebhookReq({ alerts: [] }, "wrong-secret"), env);
  assert.equal(badAuth.status, 401);

  const missingAuth = await handleRequest(makeWebhookReq({ alerts: [] }, null), env);
  assert.equal(missingAuth.status, 401);

  const disabled = await handleRequest(makeWebhookReq({ alerts: [] }), env);
  assert.equal(disabled.status, 202);
  assert.equal((await disabled.json()).status, "disabled");

  const huge = await handleRequest(makeWebhookReq("x".repeat(300 * 1024)), {
    ...env,
    SELF_HEAL_ENABLED: "true",
  });
  assert.equal(huge.status, 413);

  const badJson = await handleRequest(makeWebhookReq("{not-json"), {
    ...env,
    SELF_HEAL_ENABLED: "true",
  });
  assert.equal(badJson.status, 400);
});

test("webhook filters alerts, scrubs secrets, dispatches schema-valid incident, and enforces R2 cooldown", async () => {
  const bucket = new MemoryR2();
  const dispatched = [];
  const fetchImpl = async (url, init) => {
    dispatched.push({ url, init, body: JSON.parse(init.body) });
    return new Response(null, { status: 204 });
  };

  const env = {
    GRAFANA_WEBHOOK_SECRET: "webhook-secret-xyz",
    SELF_HEAL_ENABLED: "true",
    COOLDOWN_SECONDS: "3600",
    SERVICE_REPO_MAP: JSON.stringify({ "demo-collector": "example/demo-collector" }),
    GITHUB_DISPATCH_TOKEN: "pat-for-test",
    PINS_BUCKET: bucket,
  };

  const payload = {
    status: "firing",
    alerts: [
      {
        status: "resolved",
        labels: { alertname: "Resolved alert", service: "demo-collector", self_heal: "true" },
      },
      {
        status: "firing",
        labels: { alertname: "Human only alert", service: "demo-collector", self_heal: "false" },
      },
      {
        status: "firing",
        labels: { alertname: "Unknown svc", service: "unmapped-svc", self_heal: "true" },
      },
      {
        status: "firing",
        fingerprint: "fp-demo-1",
        startsAt: "2026-12-07T02:30:00Z",
        labels: {
          alertname: "Collector failed",
          service: "demo-collector",
          self_heal: "true",
          severity: "critical",
          instance: "worker-1",
        },
        annotations: {
          summary: "Failed with Bearer secret123 and user@example.com https://u:pass@api.example/x?api_key=abc999",
          description: "KeyError while parsing payload with sk-1234567890abcdef123456",
        },
      },
    ],
  };

  const nowMs = Date.parse("2026-12-07T03:00:00Z");
  const resp1 = await handleRequest(makeWebhookReq(payload), env, { fetchImpl, nowMs });
  assert.equal(resp1.status, 200);
  const body1 = await resp1.json();
  assert.equal(body1.dispatched, 1);
  assert.equal(body1.skipped_non_firing, 1);
  assert.equal(body1.skipped_non_self_heal, 1);
  assert.equal(body1.skipped_unmapped, 1);
  assert.equal(dispatched.length, 1);
  assert.equal(dispatched[0].url, "https://api.github.com/repos/example/demo-collector/dispatches");
  assert.equal(dispatched[0].body.event_type, "self-heal-incident");

  const inc = dispatched[0].body.client_payload;
  for (const key of INCIDENT_SCHEMA.required) {
    assert.ok(inc[key] !== undefined, `missing required field ${key}`);
  }
  assert.equal(inc.schema_version, 1);
  assert.equal(inc.service, "demo-collector");
  assert.equal(inc.repo, "example/demo-collector");
  assert.equal(inc.source, "grafana-loki");
  assert.match(inc.fingerprint, /^[a-f0-9]{32}$/);
  assert.ok(!inc.summary.includes("secret123"));
  assert.ok(!inc.summary.includes("user@example.com"));
  assert.ok(!inc.summary.includes("pass@"));
  assert.ok(!inc.summary.includes("abc999"));
  assert.ok(!inc.traceback_redacted.includes("sk-1234567890abcdef123456"));

  // Second identical alert within 3600s cooldown must be deduplicated without dispatching.
  const resp2 = await handleRequest(makeWebhookReq(payload), env, { fetchImpl, nowMs: nowMs + 600 * 1000 });
  assert.equal(resp2.status, 200);
  const body2 = await resp2.json();
  assert.equal(body2.dispatched, 0);
  assert.equal(body2.skipped_cooldown, 1);
  assert.equal(dispatched.length, 1);

  // After cooldown expires, alert dispatches again.
  const resp3 = await handleRequest(makeWebhookReq(payload), env, { fetchImpl, nowMs: nowMs + 4000 * 1000 });
  assert.equal(resp3.status, 200);
  const body3 = await resp3.json();
  assert.equal(body3.dispatched, 1);
  assert.equal(dispatched.length, 2);
});

test("GitHub App RS256 JWT + scoped installation token exchange works cleanly", async () => {
  // Generate an ephemeral RSA keypair in memory for testing (never hardcoded).
  const keyPair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"]
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey));
  let b64 = "";
  for (let i = 0; i < pkcs8.length; i += 1) {
    b64 += String.fromCharCode(pkcs8[i]);
  }
  const pem = `-----BEGIN PRIVATE KEY-----\n${btoa(b64)}\n-----END PRIVATE KEY-----`;

  const jwt = await signGitHubAppJwt("12345", pem, 1700000000);
  assert.equal(jwt.split(".").length, 3);

  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init, body: JSON.parse(init.body) });
    if (url.includes("/access_tokens")) {
      return new Response(JSON.stringify({ token: "ghs_ephemeral_inst_token" }), { status: 201 });
    }
    return new Response(null, { status: 204 });
  };

  const env = {
    GRAFANA_WEBHOOK_SECRET: "webhook-secret-xyz",
    SELF_HEAL_ENABLED: "true",
    COOLDOWN_SECONDS: "0",
    SERVICE_REPO_MAP: JSON.stringify({ "demo-collector": "example/demo-collector" }),
    GITHUB_APP_ID: "12345",
    GITHUB_APP_INSTALLATION_ID: "67890",
    GITHUB_APP_PRIVATE_KEY: pem,
  };

  const resp = await handleRequest(
    makeWebhookReq({
      status: "firing",
      alerts: [
        {
          status: "firing",
          labels: { alertname: "Failure", service: "demo-collector", self_heal: "true" },
          annotations: { summary: "boom" },
        },
      ],
    }),
    env,
    { fetchImpl, nowMs: Date.parse("2026-12-07T03:00:00Z") }
  );
  assert.equal(resp.status, 200);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].url, "https://api.github.com/app/installations/67890/access_tokens");
  assert.deepEqual(calls[0].body, {
    repositories: ["demo-collector"],
    permissions: { contents: "write" },
  });
  assert.equal(calls[1].url, "https://api.github.com/repos/example/demo-collector/dispatches");
  assert.equal(calls[1].init.headers.Authorization, "Bearer ghs_ephemeral_inst_token");
});

test("redactText and buildIncidentFromAlert strip tokens and obey length caps", async () => {
  const red = redactText("token=abc1234567890 ghp_abcdefghijklmnopqrstuvwxyz1234", 200);
  assert.ok(!red.includes("abc1234567890"));
  assert.ok(!red.includes("ghp_"));
  const inc = await buildIncidentFromAlert(
    { labels: { alertname: "Test" }, annotations: { summary: "x".repeat(3000) } },
    { service: "demo", repo: "example/demo", nowMs: Date.parse("2026-12-07T00:00:00Z") }
  );
  assert.ok(inc.summary.length <= 2000);
});
