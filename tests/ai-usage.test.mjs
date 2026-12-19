// This device's AI usage card and default-config.json prefill (Issue #188, third batch).
// Run: node --test clients/browser-assistant/tests/ai-usage.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  describeAiUsage,
  formatHitRate,
  formatMoney,
  loadDefaultConfig,
  sanitizeDefaultConfig,
} from "../src/lib/ai-usage.js";

test("ok payload shows cost, requests, token hit rate, savings and source with time", () => {
  const view = describeAiUsage({
    ok: true,
    status: "ok",
    updated_at: "2026-12-18T06:05:00Z",
    usage: { requests: 3, cost_usd: 0.3, cost_cny: 2.1, saved_usd: 0.12, saved_cny: 0.84, prompt_cache_hit_rate: 0.8 },
  });
  assert.equal(view.ok, true);
  assert.equal(view.cost, "¥2.10（$0.30）");
  assert.equal(view.requests, "3");
  assert.equal(view.hitRate, "80.0%");
  assert.equal(view.saved, "¥0.84（$0.12）");
  assert.match(view.meta, /^来源：路由器账本 · 更新于 \d{2}:\d{2}$/);
});

test("non-ok statuses give a reason and never zeros", () => {
  for (const [status, re] of [
    ["ai_service_not_installed", /未安装 AI 服务/],
    ["ai_service_unavailable", /未启动/],
    ["no_usage_today", /今天还没有/],
  ]) {
    const view = describeAiUsage({ ok: true, status, updated_at: "2026-12-18T06:05:00Z" });
    assert.equal(view.ok, false);
    assert.match(view.reason, re);
    assert.equal(view.cost, undefined);
    assert.equal(view.requests, undefined);
  }
  const failed = describeAiUsage(null, new Error("连接路由器超时"));
  assert.equal(failed.ok, false);
  assert.match(failed.reason, /连接路由器超时/);
});

test("formatting keeps tiny amounts visible and unknown hit rate as a dash", () => {
  assert.equal(formatMoney(0.0012, "$"), "$0.0012");
  assert.equal(formatMoney(1.5, "¥"), "¥1.50");
  assert.equal(formatMoney(undefined, "$"), "");
  assert.equal(formatHitRate(null), "—");
  assert.equal(formatHitRate(0.12345), "12.3%");
  // Without a CNY rate only USD is shown.
  const view = describeAiUsage({ status: "ok", usage: { requests: 1, cost_usd: 0.5, saved_usd: 0, prompt_cache_hit_rate: null } });
  assert.equal(view.cost, "$0.50");
  assert.equal(view.hitRate, "—");
});

test("default-config.json only yields a router address; token fields are dropped", () => {
  const cfg = sanitizeDefaultConfig({
    routerUrl: "http://192.168.101.1/",
    apiBaseUrl: "http://192.168.101.1/v1",
    token: "tok-should-be-ignored",
    gatewayToken: "gw-should-be-ignored",
    apiKey: "key-should-be-ignored",
  });
  assert.deepEqual(cfg, { routerUrl: "http://192.168.101.1" });
  assert.deepEqual(sanitizeDefaultConfig({ routerUrl: "javascript:alert(1)" }), { routerUrl: "" });
  assert.deepEqual(sanitizeDefaultConfig(null), { routerUrl: "" });
  assert.deepEqual(sanitizeDefaultConfig(["x"]), { routerUrl: "" });
});

test("loadDefaultConfig falls back to no prefill when the file is missing or broken", async () => {
  const okFetch = async () => ({ ok: true, json: async () => ({ routerUrl: "192.168.101.1", token: "x" }) });
  assert.deepEqual(await loadDefaultConfig(okFetch, "default-config.json"), { routerUrl: "http://192.168.101.1" });
  const missing = async () => ({ ok: false, json: async () => ({}) });
  assert.deepEqual(await loadDefaultConfig(missing, "default-config.json"), { routerUrl: "" });
  const throws = async () => {
    throw new TypeError("Failed to fetch");
  };
  assert.deepEqual(await loadDefaultConfig(throws, "default-config.json"), { routerUrl: "" });
  const badJson = async () => ({ ok: true, json: async () => { throw new SyntaxError("bad"); } });
  assert.deepEqual(await loadDefaultConfig(badJson, "default-config.json"), { routerUrl: "" });
});

test("popup shows AI usage inside collapsed More Tools without admin detail link and never stores default-config tokens", () => {
  const html = readFileSync(new URL("../src/popup/popup.html", import.meta.url), "utf8");
  const js = readFileSync(new URL("../src/popup/popup.js", import.meta.url), "utf8");
  const api = readFileSync(new URL("../src/lib/router-api.js", import.meta.url), "utf8");
  for (const id of ["moreToolsDetails", "moreToolsUsageHint", "aiUsageSection", "aiUsageCost", "aiUsageRequests", "aiUsageHitRate", "aiUsageSaved", "aiUsageReason", "aiUsageMeta"]) {
    assert.match(html, new RegExp(`id="${id}"`), `popup.html missing #${id}`);
  }
  assert.match(html, /今日 AI 用量/);
  assert.doesNotMatch(html, /id="aiUsageDetailBtn"/, "admin router detail link removed from popup");
  assert.doesNotMatch(html, /在路由器上查看明细/, "admin router detail link text removed from popup");
  assert.match(api, /\/api\/ext\/ai-usage/);
  assert.match(js, /loadDefaultConfig/);
  // The default config is read for prefill only, never written to storage.
  const lib = readFileSync(new URL("../src/lib/ai-usage.js", import.meta.url), "utf8");
  assert.doesNotMatch(lib, /chrome\.storage/);
});
