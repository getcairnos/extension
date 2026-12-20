import assert from "node:assert/strict";
import { test } from "node:test";

import {
  defaultFeatureState,
  evaluateMonitorBaseStatus,
  FEATURE_HUB_STORAGE_KEY,
  isFeatureEnabled,
  listFeatureModules,
  loadFeatureState,
  normalizeFeatureState,
  setFeatureEnabled,
} from "../src/lib/feature-hub.js";
import {
  checkRouterPluginStatus,
  installRouterPlugin,
  startRouterPlugin,
} from "../src/lib/router-api.js";

function createMemoryStorage() {
  const store = new Map();
  return {
    async get(key) {
      return { [key]: store.get(key) };
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) store.set(k, v);
    },
    async remove(key) {
      store.delete(key);
    },
  };
}

test("feature-hub registers only web-monitor with default enabled state in v4.3.0", () => {
  const mods = listFeatureModules();
  assert.deepEqual(
    mods.map((m) => m.id),
    ["web-monitor"],
  );
  assert.deepEqual(defaultFeatureState(), {
    "web-monitor": true,
  });
});

test("feature-hub persists toggles and rejects unknown module ids", async () => {
  const storage = createMemoryStorage();
  assert.equal(await isFeatureEnabled("web-monitor", storage), true);
  assert.equal(await isFeatureEnabled("content-filter", storage), false);
  assert.equal(await isFeatureEnabled("capability-recipes", storage), false);

  const offRes = await setFeatureEnabled("web-monitor", false, storage);
  assert.equal(offRes.ok, true);
  assert.equal(offRes.enabled, false);
  assert.equal(await isFeatureEnabled("web-monitor", storage), false);

  const reloaded = await loadFeatureState(storage);
  assert.deepEqual(reloaded, {
    "web-monitor": false,
  });

  const bad = await setFeatureEnabled("non-existent-module", true, storage);
  assert.equal(bad.ok, false);

  const norm = normalizeFeatureState({ "web-monitor": false, unknownKey: true });
  assert.deepEqual(norm, {
    "web-monitor": false,
  });
  assert.ok(FEATURE_HUB_STORAGE_KEY);
});

test("evaluateMonitorBaseStatus distinguishes running, stopped, not_installed, and legacy", () => {
  const running = evaluateMonitorBaseStatus({
    installed_plugins: [{ id: "native-web-monitor", version: "1.2.0", running: true }],
  });
  assert.equal(running.state, "running");
  assert.equal(running.installed, true);
  assert.equal(running.running, true);
  assert.equal(running.canAutoAction, false);
  assert.match(running.label, /1\.2\.0/);

  const stopped = evaluateMonitorBaseStatus({
    installed_plugins: [{ id: "native-web-monitor", version: "1.2.0", running: false }],
  });
  assert.equal(stopped.state, "stopped");
  assert.equal(stopped.canAutoAction, true);
  assert.match(stopped.actionLabel, /一键启动/);

  const missing = evaluateMonitorBaseStatus({
    installed_plugins: [{ id: "ai-service", version: "1.0.0", running: true }],
  });
  assert.equal(missing.state, "not_installed");
  assert.equal(missing.canAutoAction, true);
  assert.match(missing.actionLabel, /24×7/);

  const legacy = evaluateMonitorBaseStatus({ legacy: true, installed_plugins: [] });
  assert.equal(legacy.state, "unknown");
  assert.equal(legacy.canAutoAction, false);
});

test("router plugin linkage APIs detect status, install/start, and handle 401/403 gracefully", async () => {
  const origFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), method: init.method, body: init.body ? JSON.parse(init.body) : null });
    if (String(url).endsWith("/api/client/handshake")) {
      return new Response(
        JSON.stringify({
          schema_version: 1,
          core_version: "0.9.6",
          installed_plugins: [{ id: "native-web-monitor", version: "1.3.0", running: true }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (String(url).endsWith("/api/plugins/catalog/install")) {
      return new Response(JSON.stringify({ ok: false, error: "需要管理员会话" }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (String(url).endsWith("/api/plugins/action")) {
      return new Response(JSON.stringify({ ok: true, action: "start" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response(JSON.stringify({ ok: false }), { status: 404 });
  };

  try {
    const cfg = { routerOrigin: "http://192.168.103.1", token: "test-token" };
    const st = await checkRouterPluginStatus("native-web-monitor", cfg);
    assert.equal(st.ok, true);
    assert.equal(st.installed, true);
    assert.equal(st.running, true);
    assert.equal(st.version, "1.3.0");

    const inst = await installRouterPlugin("native-web-monitor", cfg);
    assert.equal(inst.ok, false);
    assert.equal(inst.needsAdminAuth, true);
    assert.equal(inst.status, 403);
    assert.deepEqual(inst.fallbackLoc, { target_tab: "plugins", target_sub_tab: "market" });

    const started = await startRouterPlugin("native-web-monitor", cfg);
    assert.equal(started.ok, true);
    assert.equal(calls[1].body.app_id, "native-web-monitor");
    assert.equal(calls[2].body.plugin_id, "native-web-monitor");
    assert.equal(calls[2].body.action, "start");
  } finally {
    globalThis.fetch = origFetch;
  }
});
