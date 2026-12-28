// Unit & regression tests for AI Browser Assistant v4.2.3
// (Router AI White-Box Metadata + Fast-Tier Parameter Tightening + Model Tier Preferences + Overlay Safety).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  AI_BUS_MODELS,
  AI_FAST_TIMEOUT_MS,
  AI_MODEL_PREFS_KEY,
  AI_STRONG_TIMEOUT_MS,
  buildAiBusChatPayload,
  computeFastTierMaxTokens,
  DEFAULT_AI_MODEL_PREFS,
  loadAiModelPrefs,
  normalizeAiModelPrefs,
  resetAiModelPrefs,
  saveAiModelPrefs,
  selectAiBusModel,
  sendUntrustedAiBusChat,
} from "../src/lib/ai-bus.js";
import {
  extractAiResponseMeta,
  fetchRouterModels,
  normalizeAiUsage,
  postAiBusChat,
  resetAiBusEndpointCache,
} from "../src/lib/router-api.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

function makeHeaders(map = {}) {
  const lower = Object.fromEntries(Object.entries(map).map(([k, v]) => [k.toLowerCase(), v]));
  return {
    get(name) {
      return lower[String(name || "").toLowerCase()] ?? null;
    },
  };
}

function makeSseStream(chunks) {
  const enc = new TextEncoder();
  let idx = 0;
  return {
    getReader() {
      return {
        async read() {
          if (idx >= chunks.length) return { done: true, value: undefined };
          const val = enc.encode(chunks[idx++]);
          return { done: false, value: val };
        },
        releaseLock() {},
      };
    },
  };
}

function makeMemoryStorage(initial = {}) {
  const data = { ...initial };
  return {
    data,
    async get(key) {
      if (typeof key === "string") return { [key]: data[key] };
      return { ...data };
    },
    async set(obj) {
      Object.assign(data, obj);
    },
  };
}

test("extractAiResponseMeta and postAiBusChat extract HTTP headers + JSON body + SSE trailing usage incrementally", async () => {
  resetAiBusEndpointCache();

  // 1. Direct header + body merge
  const merged = extractAiResponseMeta(
    makeHeaders({
      "X-Cairn-Provider": "ai-service",
      "X-Cairn-Provider-Tier": "l1_bus",
      "X-Cairn-Bus-Cache": "HIT",
    }),
    {
      model: "model-fast-demo",
      usage: { prompt_tokens: 42, completion_tokens: 18, cost_usd: 0.0002 },
    },
  );
  assert.equal(merged.model, "model-fast-demo");
  assert.equal(merged.provider, "ai-service");
  assert.equal(merged.providerTier, "l1_bus");
  assert.equal(merged.cacheHit, true);
  assert.equal(merged.usage.total_tokens, 60);
  assert.equal(merged.usage.cost_usd, 0.0002);
  assert.equal(normalizeAiUsage({ prompt_tokens: "bad" }), null);

  // 2. SSE streaming with incremental model/provider/usage (usage only on final OpenAI chunk)
  const origFetch = globalThis.fetch;
  const metaUpdates = [];
  const deltas = [];
  globalThis.fetch = async (url) => {
    assert.ok(url.endsWith("/api/ai-bus/chat"));
    return {
      ok: true,
      status: 200,
      headers: makeHeaders({
        "content-type": "text/event-stream; charset=utf-8",
        "X-Cairn-Provider": "desktop",
        "X-Cairn-Provider-Tier": "l1_host",
        "X-Cairn-Bus-Cache": "miss",
      }),
      body: makeSseStream([
        'data: {"model":"model-fast-alt","choices":[{"delta":{"content":"你好"}}]}\n\n',
        'data: {"choices":[{"delta":{"content":"世界"}}]}\n\n',
        'data: {"choices":[],"model":"model-fast-alt","x_cairn_provider":"ai-service","x_cairn_provider_tier":"router_fallback","usage":{"prompt_tokens":100,"completion_tokens":25,"total_tokens":125,"estimated_cost":0.0001}}\n\n',
        "data: [DONE]\n\n",
      ]),
    };
  };
  try {
    const res = await postAiBusChat(
      { message: "hello", model: "cairn-fast", untrusted_content: true, tool_mode: "none" },
      { routerOrigin: "http://192.168.123.1", token: "tok-sse" },
      {
        stream: true,
        onDelta: (piece) => deltas.push(piece),
        onMeta: (m) => metaUpdates.push(m),
      },
    );
    assert.equal(res.ok, true);
    assert.equal(res.reply, "你好世界");
    assert.equal(res.endpoint, "ai_bus");
    assert.equal(res.model, "model-fast-alt");
    assert.equal(res.provider, "ai-service");
    assert.equal(res.providerTier, "router_fallback");
    assert.equal(res.cacheHit, false);
    assert.equal(res.usage.total_tokens, 125);
    assert.equal(res.usage.estimated_cost, 0.0001);
    assert.deepEqual(deltas, ["你好", "世界"]);
    assert.ok(metaUpdates.length >= 2, "onMeta should fire incrementally for headers, model, and trailing usage");
    assert.equal(metaUpdates[metaUpdates.length - 1].usage.total_tokens, 125);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("postAiBusChat automatically strips reasoning_effort & thinking and retries once on HTTP 400", async () => {
  resetAiBusEndpointCache();
  const origFetch = globalThis.fetch;
  const sentBodies = [];
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    sentBodies.push({ url, body });
    if (sentBodies.length === 1) {
      return {
        ok: false,
        status: 400,
        headers: makeHeaders({ "content-type": "application/json" }),
        async json() {
          return { ok: false, error: "unknown field: reasoning_effort" };
        },
      };
    }
    return {
      ok: true,
      status: 200,
      headers: makeHeaders({
        "content-type": "application/json",
        "X-Cairn-Provider": "cloud",
        "X-Cairn-Bus-Cache": "hit",
      }),
      async json() {
        return { ok: true, reply: "翻译成功", model: "qwen-turbo", usage: { total_tokens: 88 } };
      },
    };
  };
  try {
    const res = await postAiBusChat(
      {
        message: "translate",
        model: "cairn-fast",
        reasoning_effort: "none",
        thinking: false,
        untrusted_content: true,
        tool_mode: "all",
      },
      { routerOrigin: "http://192.168.123.1", token: "tok-400" },
    );
    assert.equal(sentBodies.length, 2);
    assert.ok(sentBodies[0].url.endsWith("/api/ai-bus/chat"));
    assert.ok(sentBodies[1].url.endsWith("/api/ai-bus/chat"));
    assert.equal(sentBodies[0].body.reasoning_effort, "none");
    assert.equal(sentBodies[0].body.thinking, false);
    assert.equal("reasoning_effort" in sentBodies[1].body, false);
    assert.equal("thinking" in sentBodies[1].body, false);
    assert.equal(sentBodies[1].body.untrusted_content, true);
    assert.equal(sentBodies[1].body.tool_mode, "none");
    assert.equal(res.reply, "翻译成功");
    assert.equal(res.model, "qwen-turbo");
    assert.equal(res.cacheHit, true);
    assert.equal(res.thinkingFallback, true);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("fast tier tightens timeout to 35s, computes dynamic max_tokens, disables thinking by default, while strong keeps 125s", async () => {
  assert.equal(AI_FAST_TIMEOUT_MS, 35000);
  assert.equal(AI_STRONG_TIMEOUT_MS, 125000);
  assert.equal(computeFastTierMaxTokens(10), 256);
  assert.equal(computeFastTierMaxTokens(100), 400);
  assert.equal(computeFastTierMaxTokens(500), 1024);
  assert.equal(computeFastTierMaxTokens(10, 700), 700);

  let fastCall = null;
  await sendUntrustedAiBusChat(
    { message: "hello world", taskType: "summary", selectedLen: 120 },
    {
      prefs: DEFAULT_AI_MODEL_PREFS,
      postFn: async (payload, _cfg, opts) => {
        fastCall = { payload, opts };
        return { ok: true, reply: "你好世界", model: "model-fast-demo" };
      },
    },
  );
  assert.equal(fastCall.opts.timeoutMs, 35000);
  assert.equal(fastCall.payload.max_tokens, 480);
  assert.equal(fastCall.payload.reasoning_effort, "none");
  assert.deepEqual(fastCall.payload.thinking, { type: "disabled" });
  assert.equal(fastCall.payload.untrusted_content, true);
  assert.equal(fastCall.payload.tool_mode, "none");

  let strongCall = null;
  await sendUntrustedAiBusChat(
    { message: "generate monitor recipe", taskType: "monitor_generate" },
    {
      prefs: DEFAULT_AI_MODEL_PREFS,
      postFn: async (payload, _cfg, opts) => {
        strongCall = { payload, opts };
        return { ok: true, reply: "{}" };
      },
    },
  );
  assert.equal(strongCall.opts.timeoutMs, 125000);
  assert.equal(strongCall.payload.model, AI_BUS_MODELS.STRONG);
  assert.equal("reasoning_effort" in strongCall.payload, false);
  assert.equal("thinking" in strongCall.payload, false);
});

test("aiModelPrefs persistence, validation, and model tier routing priority", async () => {
  const store = makeMemoryStorage();
  const initial = await loadAiModelPrefs(store);
  assert.deepEqual(initial, DEFAULT_AI_MODEL_PREFS);

  const saved = await saveAiModelPrefs(
    {
      fastModel: "model-fast-alt",
      strongModel: "model-strong-demo",
      fastDisableThinking: false,
    },
    store,
  );
  assert.equal(saved.fastModel, "model-fast-alt");
  assert.equal(saved.strongModel, "model-strong-demo");
  assert.equal(saved.fastDisableThinking, false);
  assert.deepEqual(store.data[AI_MODEL_PREFS_KEY], saved);

  // Routing priority: explicit > user tier pref > default cairn-fast/cairn-strong
  assert.equal(selectAiBusModel("summary", "", saved), "model-fast-alt");
  assert.equal(selectAiBusModel("monitor_generate", "", saved), "model-strong-demo");
  assert.equal(selectAiBusModel("summary", "model-fast-demo", saved), "model-fast-demo");

  // fastDisableThinking=false omits reasoning_effort/thinking
  const p = buildAiBusChatPayload({ message: "hi", taskType: "summary", prefs: saved });
  assert.equal(p.model, "model-fast-alt");
  assert.equal("reasoning_effort" in p, false);
  assert.equal("thinking" in p, false);

  // Invalid characters are safely stripped
  const sanitized = normalizeAiModelPrefs({
    fastModel: "bad model <script>",
    strongModel: "cairn-strong",
  });
  assert.equal(sanitized.fastModel, "");
  assert.equal(sanitized.strongModel, "");

  // Reset restores defaults
  const reset = await resetAiModelPrefs(store);
  assert.deepEqual(reset, DEFAULT_AI_MODEL_PREFS);
});

test("fetchRouterModels parses /v1/models and degrades gracefully on error", async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    assert.ok(url.endsWith("/v1/models"));
    return {
      ok: true,
      status: 200,
      headers: makeHeaders({ "content-type": "application/json" }),
      async json() {
        return {
          object: "list",
          data: [
            { id: "cairn-fast", owned_by: "cairn" },
            { id: "model-fast-demo", owned_by: "demo" },
            { id: "model-fast-demo", owned_by: "demo" },
          ],
        };
      },
    };
  };
  try {
    const okRes = await fetchRouterModels({ routerOrigin: "http://192.168.123.1", token: "tok" });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.models.length, 2);
    assert.equal(okRes.models[1].id, "model-fast-demo");
  } finally {
    globalThis.fetch = origFetch;
  }

  globalThis.fetch = async () => ({
    ok: false,
    status: 404,
    headers: makeHeaders({ "content-type": "application/json" }),
    async json() {
      return { ok: false, error: "not found" };
    },
  });
  try {
    const errRes = await fetchRouterModels({ routerOrigin: "http://192.168.123.1", token: "tok" });
    assert.equal(errRes.ok, false);
    assert.deepEqual(errRes.models, []);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("v4.5.5 static security & copy guards: zero innerHTML, zero '扩展' in options model card, valid manifest 4.5.5", () => {
  const manifest = JSON.parse(readFileSync(join(ROOT, "manifest.json"), "utf8"));
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  assert.equal(manifest.version, "4.5.5");
  assert.equal(pkg.version, "4.5.5");
  assert.ok(manifest.key && manifest.key.length > 100, "manifest key must remain intact");

  for (const rel of [
    "src/lib/ai-bus.js",
    "src/lib/router-api.js",
    "src/lib/monitor-builtin-templates.js",
    "src/lib/env-selfcheck.js",
    "src/options/options.js",
  ]) {
    const code = readFileSync(join(ROOT, rel), "utf8");
    assert.doesNotMatch(code, /\.innerHTML\s*=/, `${rel} must not use innerHTML`);
    assert.doesNotMatch(code, /\beval\s*\(|new\s+Function\s*\(/, `${rel} must stay MV3 compliant`);
  }

  // Verify the AI model tier preferences section in options.html has zero "扩展" and zero stripped copy
  const optHtml = readFileSync(join(ROOT, "src/options/options.html"), "utf8");
  const secMatch = optHtml.match(/<section id="aiModelPrefsSection"[\s\S]*?<\/section>/);
  assert.ok(secMatch, "aiModelPrefsSection must exist in options.html");
  assert.doesNotMatch(secMatch[0], /扩展/, "aiModelPrefsSection must use 插件 instead of 扩展");
  assert.doesNotMatch(secMatch[0], /蒸馏|划词/, "aiModelPrefsSection must not reference stripped features");
  assert.match(secMatch[0], /网页监控规则生成/);
});
