// Unit & protocol tests for related-domain batch rules, Zero-Injection Vault fallback,
// temporary 24h / global scope options, and direct-connect anomaly proactive rescue.
// Run: node --test tests/related-domains.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildBatchDomainList,
  collectRelatedDomainsFlow,
  DEFAULT_TARGET_ID,
  DIRECT_TARGET_ID,
  evaluateDirectRescueOffer,
  executeDirectRescueAction,
  extractRelatedDomains,
  extractVaultFallbackDomains,
  formatSwitchReceiptMeta,
  isChromeErrorPageUrl,
  isFailedResourceEntry,
  MAX_OTHER_DOMAINS,
  mergeBatchInspectIntoRelated,
  normalizeRelatedHost,
  normalizeSwitchTargets,
  normalizeSwitchWriteOptions,
  parseManualDomainsInput,
  pickPreferredFixedExitTarget,
} from "../src/lib/related-domains.js";
import {
  fetchRecentDomains,
  inspectDomainsBatch,
  setDomainExit,
} from "../src/lib/router-api.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

function withMockChromeAndFetch(pairing, fetchImpl, fn) {
  const origChrome = globalThis.chrome;
  const origFetch = globalThis.fetch;
  globalThis.chrome = {
    storage: {
      local: {
        async get(key) {
          if (key === "pairing") return { pairing };
          return {};
        },
        async set() {},
        async remove() {},
      },
    },
  };
  globalThis.fetch = fetchImpl;
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      globalThis.chrome = origChrome;
      globalThis.fetch = origFetch;
    });
}

// ---------- 1. Failed Resource Detection & Host Filtering ----------

test("isFailedResourceEntry identifies >=400 and >4000ms zero-transfer timeouts without misclassifying opaque cross-origin 200s", () => {
  assert.equal(isFailedResourceEntry({ responseStatus: 403, transferSize: 512, duration: 80 }), true);
  assert.equal(isFailedResourceEntry({ responseStatus: 502, transferSize: 0, duration: 200 }), true);
  assert.equal(isFailedResourceEntry({ responseStatus: 200, transferSize: 0, duration: 4500 }), true);
  assert.equal(isFailedResourceEntry({ responseStatus: 0, transferSize: 0, duration: 4500 }), true);

  // P1-1 regression: W3C Resource Timing L2 cross-origin 200 without Timing-Allow-Origin
  // returns responseStatus === 0 && transferSize === 0 within normal duration — MUST NOT be flagged as failed!
  assert.equal(isFailedResourceEntry({ responseStatus: 0, transferSize: 0, duration: 35 }), false);
  assert.equal(isFailedResourceEntry({ responseStatus: 0, transferSize: 0, duration: 120 }), false);

  // Healthy responses are not flagged as failed
  assert.equal(isFailedResourceEntry({ responseStatus: 200, transferSize: 1024, duration: 300 }), false);
  assert.equal(isFailedResourceEntry({ responseStatus: 200, transferSize: 0, duration: 50 }), false);
  assert.equal(isFailedResourceEntry({ responseStatus: 0, transferSize: 640, duration: 180 }), false);
});

test("extractRelatedDomains filters primary host, loopback/LAN, router.cairnos.net, and caps otherDomains at 12", () => {
  const entries = [
    // Excluded hosts
    { name: "https://app.example.org/main.js", responseStatus: 500, transferSize: 0, duration: 100 },
    { name: "http://127.0.0.1:8080/health", responseStatus: 500, transferSize: 0, duration: 10 },
    { name: "http://localhost:3000/api", responseStatus: 503, transferSize: 0, duration: 10 },
    { name: "http://[::1]:8080/test", responseStatus: 500, transferSize: 0, duration: 10 },
    { name: "http://192.168.123.1/api/status", responseStatus: 500, transferSize: 0, duration: 10 },
    { name: "http://router.cairnos.net/api/ext/ping", responseStatus: 500, transferSize: 0, duration: 10 },
    { name: "http://printer.local/icon.png", responseStatus: 404, transferSize: 0, duration: 10 },
    { name: "https://gw.example.net/admin", responseStatus: 500, transferSize: 0, duration: 10 },
    // Failed third-party domains (default checked)
    { name: "https://api.example.net/v1/data", responseStatus: 503, transferSize: 0, duration: 250 },
    { name: "https://auth.example.com/token", responseStatus: 403, transferSize: 0, duration: 150 },
    { name: "https://slow.example.net/bundle.js", responseStatus: 0, transferSize: 0, duration: 5200 },
    // Fast cross-origin opaque CDN resource (0/0/35ms) -> MUST stay in otherDomains, NOT failedDomains
    { name: "https://opaque-cdn.example.com/font.woff2", responseStatus: 0, transferSize: 0, duration: 35 },
  ];

  // Add 15 healthy third-party domains to verify cap = 12
  for (let i = 1; i <= 15; i += 1) {
    entries.push({
      name: `https://cdn${String(i).padStart(2, "0")}.example.com/a.js`,
      responseStatus: 200,
      transferSize: 1200,
      duration: 100 + i,
    });
  }

  const out = extractRelatedDomains(entries, {
    pageHost: "app.example.org",
    routerOrigin: "https://gw.example.net",
  });

  const failedHosts = out.failedDomains.map((d) => d.host).sort();
  assert.deepEqual(failedHosts, ["api.example.net", "auth.example.com", "slow.example.net"]);
  assert.ok(!failedHosts.includes("opaque-cdn.example.com"), "fast opaque cross-origin resource must NOT be failed");
  assert.ok(out.failedDomains.every((d) => d.defaultChecked === true));

  assert.equal(out.otherDomains.length, MAX_OTHER_DOMAINS);
  assert.equal(out.otherDomains.length, 12);
  assert.ok(out.otherDomains.every((d) => d.defaultChecked === false));

  // Verify excluded hosts never leak
  const allHosts = [...out.failedDomains, ...out.otherDomains].map((d) => d.host);
  for (const excluded of ["app.example.org", "127.0.0.1", "localhost", "192.168.123.1", "router.cairnos.net", "printer.local", "gw.example.net"]) {
    assert.ok(!allHosts.includes(excluded), `excluded host ${excluded} must not appear`);
  }
  assert.equal(normalizeRelatedHost("router.cairnos.net", "app.example.org"), "");
  assert.equal(normalizeRelatedHost("127.0.0.1", "app.example.org"), "");
});

// ---------- 2. Batch Route-Inspect Merge & Split Detection ----------

test("mergeBatchInspectIntoRelated tags decisions and promotes route-split domains to default checked", () => {
  const primaryInspect = {
    ok: true,
    decision: "slot",
    slot: { id: "slot_us_1", label: "US-Fixed-01" },
  };
  const failedDomains = [
    { host: "api.example.net", failed: true, failedCount: 2, reason: "HTTP 502", defaultChecked: true },
  ];
  const otherDomains = [
    { host: "cdn.example.net", failed: false, count: 3, defaultChecked: false },
    { host: "assets.example.org", failed: false, count: 1, defaultChecked: false },
  ];
  const batchResults = {
    ok: true,
    results: [
      { domain: "api.example.net", decision: "direct" },
      { domain: "cdn.example.net", decision: "direct" },
      { domain: "assets.example.org", decision: "slot", slot: { id: "slot_us_1", label: "US-Fixed-01" } },
    ],
  };

  const merged = mergeBatchInspectIntoRelated({
    failedDomains,
    otherDomains,
    batchResults,
    primaryInspect,
  });

  // Both api.example.net (failed + split) and cdn.example.net (promoted split) are in failedDomains and checked
  assert.deepEqual(
    merged.failedDomains.map((d) => d.host),
    ["api.example.net", "cdn.example.net"],
  );
  assert.equal(merged.failedDomains[0].decisionLabel, "路由分裂");
  assert.equal(merged.failedDomains[0].mismatch, true);
  assert.equal(merged.failedDomains[1].decisionLabel, "路由分裂");
  assert.equal(merged.failedDomains[1].defaultChecked, true);
  assert.equal(merged.splitCount, 2);

  // Aligned assets.example.org remains in collapsed otherDomains with 指定出口 tag
  assert.equal(merged.otherDomains.length, 1);
  assert.equal(merged.otherDomains[0].host, "assets.example.org");
  assert.equal(merged.otherDomains[0].decisionLabel, "指定出口");
  assert.equal(merged.otherDomains[0].mismatch, false);
  assert.equal(merged.otherDomains[0].defaultChecked, false);
});

// ---------- 3. Zero-Injection Vault Fallback vs Normal Collector Flow ----------

test("collectRelatedDomainsFlow in Vault Zero-Injection mode NEVER injects scripts and falls back to preflight + recent-domains", async () => {
  let injectCalls = 0;
  let recentSinceArg = 0;
  let batchInput = null;

  const res = await collectRelatedDomainsFlow({
    pageHost: "workspace.example.org",
    routerOrigin: "http://router.cairnos.net",
    vaultEnabled: true,
    tabUrl: "https://workspace.example.org/app",
    preflight: {
      related_domains: ["static.example.org", "cdn.example.net"],
      split_related_domains: ["auth.example.org"],
    },
    primaryInspect: {
      ok: true,
      decision: "slot",
      slot: { id: "slot_fixed_1", label: "Fixed-01" },
    },
    runPageCollector: async () => {
      injectCalls += 1;
      return [{ host: "should-never-run.example.com", responseStatus: 500, transferSize: 0, duration: 100 }];
    },
    fetchRecentDomains: async (sinceSec) => {
      recentSinceArg = sinceSec;
      return {
        ok: true,
        domains: [
          "workspace.example.org",
          "router.cairnos.net",
          "127.0.0.1",
          "media.example.net",
        ],
      };
    },
    inspectDomainsBatch: async (domains) => {
      batchInput = domains;
      return {
        ok: true,
        results: [
          { domain: "auth.example.org", decision: "direct" },
          { domain: "static.example.org", decision: "slot", slot: { id: "slot_fixed_1", label: "Fixed-01" } },
          { domain: "cdn.example.net", decision: "direct" },
          { domain: "media.example.net", decision: "slot", slot: { id: "slot_fixed_1", label: "Fixed-01" } },
        ],
      };
    },
  });

  assert.equal(injectCalls, 0, "Vault Zero-Injection mode MUST NEVER invoke page script collector");
  assert.equal(recentSinceArg, 120);
  assert.equal(res.mode, "vault_zero_injection");
  assert.equal(res.injected, false);
  assert.ok(Array.isArray(batchInput) && batchInput.includes("auth.example.org") && batchInput.includes("media.example.net"));
  assert.ok(!batchInput.includes("workspace.example.org"));
  assert.ok(!batchInput.includes("router.cairnos.net"));

  // Split domains promoted to default checked priority list
  assert.deepEqual(
    res.failedDomains.map((d) => d.host).sort(),
    ["auth.example.org", "cdn.example.net"],
  );
  assert.deepEqual(
    res.otherDomains.map((d) => d.host).sort(),
    ["media.example.net", "static.example.org"],
  );

  // Pure helper direct verification
  const rawVault = extractVaultFallbackDomains({
    pageHost: "workspace.example.org",
    preflight: { split_related_domains: ["auth.example.org"], related_domains: ["static.example.org"] },
    recentDomains: [{ domain: "err.example.net", failed: true, status_code: 502 }],
  });
  assert.deepEqual(
    rawVault.failedDomains.map((d) => d.host).sort(),
    ["auth.example.org", "err.example.net"],
  );
});

test("collectRelatedDomainsFlow in normal mode uses page collector and falls back gracefully on collector error", async () => {
  let injectCalls = 0;
  let recentCalls = 0;

  const normalRes = await collectRelatedDomainsFlow({
    pageHost: "app.example.org",
    vaultEnabled: false,
    tabUrl: "https://app.example.org/",
    primaryInspect: { ok: true, decision: "direct" },
    runPageCollector: async () => {
      injectCalls += 1;
      return [
        { host: "api.example.net", responseStatus: 0, transferSize: 0, duration: 4800 },
        { host: "cdn.example.net", responseStatus: 0, transferSize: 0, duration: 35 },
      ];
    },
    fetchRecentDomains: async () => {
      recentCalls += 1;
      return { ok: true, domains: [] };
    },
    inspectDomainsBatch: async () => ({
      ok: true,
      results: [
        { domain: "api.example.net", decision: "direct" },
        { domain: "cdn.example.net", decision: "direct" },
      ],
    }),
  });

  assert.equal(injectCalls, 1);
  assert.equal(recentCalls, 0);
  assert.equal(normalRes.mode, "page_resource");
  assert.equal(normalRes.injected, true);
  assert.equal(normalRes.failedDomains.length, 1);
  assert.equal(normalRes.failedDomains[0].host, "api.example.net");
  assert.equal(normalRes.otherDomains.length, 1);
  assert.equal(normalRes.otherDomains[0].host, "cdn.example.net");

  // Degraded path when executeScript fails
  const degradedRes = await collectRelatedDomainsFlow({
    pageHost: "app.example.org",
    vaultEnabled: false,
    tabUrl: "https://app.example.org/",
    runPageCollector: async () => {
      throw new Error("permission denied");
    },
    fetchRecentDomains: async () => {
      recentCalls += 1;
      return { ok: true, domains: ["fallback.example.net"] };
    },
    inspectDomainsBatch: async () => ({ ok: true, results: [] }),
  });
  assert.equal(recentCalls, 1);
  assert.equal(degradedRes.degraded, true);
  assert.equal(degradedRes.mode, "router_fallback");
  assert.deepEqual(degradedRes.otherDomains.map((d) => d.host), ["fallback.example.net"]);
});

// ---------- 4. Router API Protocol Tests (batch inspect, recent-domains 404 fallback, setDomainExit batch/direct/ttl/scope) ----------

test("router-api protocol: inspectDomainsBatch, fetchRecentDomains 404 fallback, and setDomainExit batch + __direct__ + ttl_hours + scope", async () => {
  const calls = [];
  const pairing = { routerOrigin: "http://router.cairnos.net", token: "tok-test-123" };

  await withMockChromeAndFetch(
    pairing,
    async (url, opts) => {
      const parsedBody = opts && opts.body ? JSON.parse(opts.body) : null;
      calls.push({ url, method: opts.method, body: parsedBody, token: opts.headers["X-Ext-Token"] });

      if (url.includes("/api/ext/recent-domains")) {
        return {
          ok: false,
          status: 404,
          async json() {
            return { ok: false, error: "not found" };
          },
        };
      }
      if (url.includes("/api/ext/route-inspect/batch")) {
        return {
          ok: true,
          status: 200,
          async json() {
            return {
              ok: true,
              results: [{ domain: "api.example.net", decision: "direct" }],
            };
          },
        };
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return { ok: true, snapshot_id: "snap-001", whitebox_receipt: { summary: "ok" } };
        },
      };
    },
    async () => {
      // 1. fetchRecentDomains gracefully falls back on 404
      const recent = await fetchRecentDomains(120);
      assert.equal(recent.ok, true);
      assert.deepEqual(recent.domains, []);
      assert.equal(recent.unsupported, true);
      assert.equal(calls[0].url, "http://router.cairnos.net/api/ext/recent-domains?since_sec=120");

      // 2. inspectDomainsBatch calls POST /api/ext/route-inspect/batch
      const batch = await inspectDomainsBatch(["API.Example.Net", "api.example.net"]);
      assert.equal(batch.ok, true);
      assert.equal(batch.results.length, 1);
      assert.equal(calls[1].url, "http://router.cairnos.net/api/ext/route-inspect/batch");
      assert.deepEqual(calls[1].body, { domains: ["api.example.net"] });

      // 3. setDomainExit backward-compatible single domain string
      await setDomainExit("app.example.org", "slot_fixed_1", "device");
      assert.deepEqual(calls[2].body, {
        domain: "app.example.org",
        target_slot: "slot_fixed_1",
        scope: "device",
        ttl_hours: 0,
        note: "AI浏览器助手指定",
      });

      // 4. setDomainExit batch domains[] + __direct__ + ttl_hours: 24 + scope: "global"
      await setDomainExit(["app.example.org", "api.example.net", "auth.example.com"], DIRECT_TARGET_ID, {
        scope: "global",
        ttlHours: 24,
      });
      assert.equal(calls[3].url, "http://router.cairnos.net/api/ext/domain-slot-rule");
      assert.deepEqual(calls[3].body, {
        domain: "app.example.org",
        domains: ["app.example.org", "api.example.net", "auth.example.com"],
        target_slot: "__direct__",
        scope: "global",
        ttl_hours: 24,
        note: "AI浏览器助手指定",
      });

      // 5. setDomainExit batch with __default__
      await setDomainExit(["app.example.org", "api.example.net"], DEFAULT_TARGET_ID, {
        scope: "device",
        ttlHours: 0,
      });
      assert.equal(calls[4].body.target_slot, "__default__");
      assert.equal(calls[4].body.scope, "device");
      assert.equal(calls[4].body.ttl_hours, 0);
      assert.deepEqual(calls[4].body.domains, ["app.example.org", "api.example.net"]);
    },
  );
});

// ---------- 5. Switch Targets, Manual Input, RBAC Clamping & Receipt Meta ----------

test("normalizeSwitchTargets, parseManualDomainsInput, RBAC scope clamping, and receipt metadata work cleanly", () => {
  const norm = normalizeSwitchTargets(
    [
      { id: "slot_us_1", kind: "slot", label: "US-Fixed-01", exit_country: "US" },
      { id: "default", kind: "default", label: "默认" },
    ],
    { decision: "slot", slot: { id: "slot_us_1" } },
  );
  assert.deepEqual(
    norm.targets.map((t) => t.id),
    ["__direct__", "slot_us_1", "__default__"],
  );
  assert.equal(norm.targets[0].label, "本地直连");
  assert.equal(norm.targets[2].label, "恢复默认");
  assert.equal(norm.defaultValue, "slot_us_1");

  const parsed = parseManualDomainsInput("api.example.net, https://cdn.example.com/a.js\n127.0.0.1; router.cairnos.net, bad_host", {
    pageHost: "app.example.org",
  });
  assert.deepEqual(parsed.domains, ["api.example.net", "cdn.example.com"]);
  assert.equal(parsed.invalid.length, 3);

  const batch = buildBatchDomainList("app.example.org", ["api.example.net"], "cdn.example.com, api.example.net");
  assert.deepEqual(batch, ["app.example.org", "api.example.net", "cdn.example.com"]);

  // Member role locked to scope="device" even if global requested
  assert.deepEqual(normalizeSwitchWriteOptions({ scope: "global", ttlHours: 24, role: "member" }), {
    scope: "device",
    ttlHours: 24,
  });
  assert.deepEqual(normalizeSwitchWriteOptions({ scope: "global", ttlHours: 24, role: "admin" }), {
    scope: "global",
    ttlHours: 24,
  });

  const meta = formatSwitchReceiptMeta({
    domains: batch,
    targetLabel: "US-Fixed-01",
    scope: "global",
    ttlHours: 24,
  });
  assert.match(meta.metaLine, /全路由共享/);
  assert.match(meta.metaLine, /24 小时临时/);
  assert.match(meta.metaLine, /共 3 个域名/);
});

// ---------- 6. Direct-Connect Anomaly Proactive Rescue (#1) ----------

test("direct-connect anomaly rescue card shows on direct failure/failed-related, hides on normal, and executes setDomainExit + reload", async () => {
  assert.equal(isChromeErrorPageUrl("chrome-error://chromewebdata/"), true);
  assert.equal(isChromeErrorPageUrl("https://app.example.org/"), false);

  const directInspect = {
    ok: true,
    decision: "direct",
    available_targets: [
      { id: "slot_us_1", kind: "slot", label: "US-Fixed-01", pinned: true },
      { id: "__default__", kind: "default", label: "恢复默认" },
    ],
  };

  // Normal direct page (no tab anomaly, 0 failed related domains) -> strictly hidden
  const normalOffer = evaluateDirectRescueOffer({
    host: "app.example.org",
    inspectResult: directInspect,
    tabAnomaly: null,
    failedDomains: [],
    role: "admin",
  });
  assert.equal(normalOffer.show, false);

  // Already on fixed exit -> hidden
  const alreadySlotOffer = evaluateDirectRescueOffer({
    host: "app.example.org",
    inspectResult: { ...directInspect, decision: "slot", slot: { id: "slot_us_1" } },
    tabAnomaly: { host: "app.example.org", reason: "加载超时" },
    failedDomains: [{ host: "api.example.net" }],
    role: "admin",
  });
  assert.equal(alreadySlotOffer.show, false);

  // Member role -> hidden
  const memberOffer = evaluateDirectRescueOffer({
    host: "app.example.org",
    inspectResult: directInspect,
    tabAnomaly: { host: "app.example.org", reason: "页面直连加载失败或连接重置" },
    role: "member",
  });
  assert.equal(memberOffer.show, false);

  // Direct route + failed related domain -> shown with exact pure-white copy
  const offer = evaluateDirectRescueOffer({
    host: "app.example.org",
    inspectResult: directInspect,
    tabAnomaly: null,
    failedDomains: [{ host: "api.example.net" }, { host: "auth.example.com" }],
    role: "admin",
  });
  assert.equal(offer.show, true);
  assert.equal(offer.targetId, "slot_us_1");
  assert.equal(offer.message, "检测到当前页面存在直连异常，是否一键切换至固定出口并刷新？");
  assert.equal(offer.tempButtonText, "24h 临时切出口并刷新");
  assert.equal(offer.permButtonText, "永久切出口并刷新");
  assert.deepEqual(offer.domains, ["app.example.org", "api.example.net", "auth.example.com"]);

  // Direct route + chrome-error tab anomaly (even with 0 related domains) -> shown
  const errorTabOffer = evaluateDirectRescueOffer({
    host: "app.example.org",
    inspectResult: directInspect,
    tabAnomaly: { host: "app.example.org", reason: "页面直连加载失败或连接重置" },
    failedDomains: [],
    role: "admin",
  });
  assert.equal(errorTabOffer.show, true);

  // P2-1 regression: when ALL fixed exit slots are expired/tripped/offline, pickPreferredFixedExitTarget
  // MUST return null and rescue bar MUST stay hidden (never recommend broken slot)
  const brokenSlots = [
    { id: "slot_expired", kind: "slot", label: "Expired-01", expired: true },
    { id: "slot_tripped", kind: "slot", label: "Tripped-01", pin_tripped: "203.0.113.5" },
    { id: "slot_offline", kind: "slot", label: "Offline-01", healthy: false },
  ];
  assert.equal(
    pickPreferredFixedExitTarget(brokenSlots, { slot_id: "slot_expired", bound: true, online: true }),
    null,
  );
  const brokenOffer = evaluateDirectRescueOffer({
    host: "app.example.org",
    inspectResult: { ok: true, decision: "direct", available_targets: brokenSlots },
    tabAnomaly: { host: "app.example.org", reason: "页面直连加载失败或连接重置" },
    failedDomains: [{ host: "api.example.net" }],
    role: "admin",
  });
  assert.equal(brokenOffer.show, false);

  // Clicking 24h temporary rescue -> calls setDomainExit(domains, targetId, { scope: "device", ttlHours: 24 }) + reloadTab
  const written = [];
  const reloadedTabs = [];
  const res24 = await executeDirectRescueAction({
    host: offer.host,
    failedDomains: offer.failedHosts,
    targetId: offer.targetId,
    ttlHours: 24,
    scope: "device",
    role: "admin",
    setDomainExit: async (domains, target, opts) => {
      written.push({ domains, target, opts });
      return { ok: true, snapshot_id: "snap-24" };
    },
    reloadTab: async (tabId) => {
      reloadedTabs.push(tabId);
    },
    tabId: 42,
  });
  assert.equal(res24.ok, true);
  assert.equal(res24.reloaded, true);
  assert.deepEqual(written[0], {
    domains: ["app.example.org", "api.example.net", "auth.example.com"],
    target: "slot_us_1",
    opts: { scope: "device", ttlHours: 24 },
  });
  assert.deepEqual(reloadedTabs, [42]);

  // Clicking permanent rescue -> ttlHours: 0 + reloadTab
  await executeDirectRescueAction({
    host: offer.host,
    failedDomains: [],
    targetId: offer.targetId,
    ttlHours: 0,
    scope: "device",
    role: "admin",
    setDomainExit: async (domains, target, opts) => {
      written.push({ domains, target, opts });
      return { ok: true, snapshot_id: "snap-perm" };
    },
    reloadTab: async (tabId) => {
      reloadedTabs.push(tabId);
    },
    tabId: 42,
  });
  assert.deepEqual(written[1], {
    domains: "app.example.org",
    target: "slot_us_1",
    opts: { scope: "device", ttlHours: 0 },
  });
  assert.deepEqual(reloadedTabs, [42, 42]);
});

// ---------- 7. Static Wiring, Zero-Permission & 380px Layout Guards ----------

test("static guards: zero manifest permission bloat, Vault zero-injection wiring, compact UI controls, and non-closing reload verify", () => {
  const manifest = JSON.parse(readFileSync(join(ROOT, "manifest.json"), "utf8"));
  assert.deepEqual(
    [...manifest.permissions].sort(),
    ["activeTab", "alarms", "contextMenus", "notifications", "scripting", "sidePanel", "storage", "tabs"],
  );
  assert.deepEqual([...(manifest.optional_permissions || [])].sort(), ["management", "privacy"]);
  assert.equal(manifest.content_scripts, undefined);
  assert.equal(manifest.declarative_net_request, undefined);

  const bg = readFileSync(join(ROOT, "src/background.js"), "utf8");
  assert.match(bg, /msg\.type === "collect-related-domains"/);
  assert.match(bg, /collectRelatedDomainsFlow/);
  assert.match(bg, /isChromeErrorPageUrl/);
  assert.equal((bg.match(/chrome\.scripting\.executeScript\s*\(/g) || []).length, 1);
  // P1-2 static regression guards: error branch clears slow tracker; non-public URL navigation deletes stale lastTabHosts
  const errorBranchIdx = bg.indexOf("if (isChromeErrorPageUrl(candidateUrl))");
  assert.ok(errorBranchIdx > 0);
  const errorBranchSlice = bg.slice(errorBranchIdx, errorBranchIdx + 1300);
  assert.match(errorBranchSlice, /clearSlowTracker\(tabId\)/);
  assert.match(errorBranchSlice, /else if \(changeInfo\.url\)\s*\{\s*lastTabHosts\.delete\(tabId\)/);

  const html = readFileSync(join(ROOT, "src/popup/popup.html"), "utf8");
  for (const id of [
    "ttlSelect",
    "scopeSelect",
    "relatedToggleBtn",
    "relatedDomainsPanel",
    "relatedFailedList",
    "relatedOtherDetails",
    "manualDomainsInput",
    "directRescueBar",
    "rescueTempBtn",
    "rescuePermBtn",
    "receiptMeta",
    "undoBtn",
    "reloadBtn",
  ]) {
    assert.match(html, new RegExp(`id="${id}"`), `popup.html missing #${id}`);
  }
  assert.match(html, /刷新当前页验证/);
  assert.match(html, /撤回修改/);
  assert.match(html, /24h 临时切出口并刷新/);
  assert.match(html, /永久切出口并刷新/);

  const popupJs = readFileSync(join(ROOT, "src/popup/popup.js"), "utf8");
  // P2-2 static regression guard: global -> device scope downgrade enables applyBtn and renderTargets syncs scopeSelect
  assert.match(popupJs, /scopeVal\s*!==\s*currentRuleScope/);
  assert.match(popupJs, /scopeSel\.value\s*=\s*isMember\s*\?\s*"device"\s*:\s*currentRuleScopeForInspect\(res\)/);
  const reloadIdx = popupJs.indexOf('$("reloadBtn").addEventListener');
  assert.ok(reloadIdx > 0);
  const reloadSlice = popupJs.slice(reloadIdx, reloadIdx + 1100);
  assert.match(reloadSlice, /chrome\.tabs\.reload/);
  assert.match(reloadSlice, /runEnvSelfCheck/);
  assert.doesNotMatch(reloadSlice, /window\.close\(/, "Sidepanel reload-verify must NOT close the sidepanel");
});
