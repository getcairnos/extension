// Unit & static guard tests for Zero-Injection AI Vault Shield (ADR-061, v4.4.0).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  addCustomAllowDomain,
  addSessionAllowDomain,
  areTimezonesEquivalent,
  buildVaultDnrRules,
  classifyThirdPartyExtension,
  disableThirdPartyExtension,
  evaluateVaultHealth,
  formatExitProfileSummary,
  isOverseasAiMainSite,
  isOverseasAiSite,
  isValidHttpUrl,
  loadSessionAllowDomains,
  loadVaultSettings,
  normalizeExitProfile,
  parseVaultBlockedParams,
  removeCustomAllowDomain,
  saveVaultSettings,
  scanThirdPartyExtensions,
  shouldBlockPageInjection,
  shouldShowDailyReverseGuide,
  syncVaultDnrRules,
  VAULT_DNR_RULE_ID_MAX,
  VAULT_DNR_RULE_ID_MIN,
  vaultBadgeFor,
} from "../src/lib/ai-vault.js";
import { fetchExitProfile } from "../src/lib/router-api.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

function makeMemoryStorage() {
  const data = {};
  return {
    data,
    async get(key) {
      if (typeof key === "string") return key in data ? { [key]: data[key] } : {};
      return { ...data };
    },
    async set(obj) {
      Object.assign(data, obj);
    },
    async remove(key) {
      delete data[key];
    },
  };
}

// ---------- 1. Zero-Injection Architecture & Static Regression Guard ----------

test("Zero-Injection runtime gate blocks all page injection in Vault mode (100% invisible on AI sites)", () => {
  assert.equal(isOverseasAiMainSite("https://claude.ai/chat/123"), true);
  assert.equal(isOverseasAiMainSite("https://chatgpt.com/"), true);
  assert.equal(isOverseasAiMainSite("https://gemini.google.com/app"), true);
  assert.equal(isOverseasAiMainSite("https://www.baidu.com/"), false);
  assert.equal(isOverseasAiSite("https://oaistatic.com/assets/app.js"), true);

  const blockedAi = shouldBlockPageInjection({ vaultEnabled: true, urlOrHost: "https://claude.ai/new" });
  assert.equal(blockedAi.blocked, true);
  assert.equal(blockedAi.reason, "vault_zero_injection_ai_site");

  const blockedOther = shouldBlockPageInjection({ vaultEnabled: true, urlOrHost: "https://example.com" });
  assert.equal(blockedOther.blocked, true);
  assert.equal(blockedOther.reason, "vault_zero_injection_mode");

  const allowedDaily = shouldBlockPageInjection({ vaultEnabled: false, urlOrHost: "https://claude.ai/new" });
  assert.equal(allowedDaily.blocked, false);
});

test("Zero-Injection static regression guard: every executeScript in background/popup/sidepanel is guarded", () => {
  const bg = readFileSync(join(ROOT, "src/background.js"), "utf8");
  const rawBgCalls = bg.match(/chrome\.scripting\.executeScript\s*\(/g) || [];
  assert.equal(
    rawBgCalls.length,
    1,
    "background.js must funnel ALL chrome.scripting.executeScript calls through guardedExecuteScript",
  );
  const gateFnIdx = bg.indexOf("async function guardedExecuteScript");
  assert.ok(gateFnIdx > 0, "guardedExecuteScript must exist in background.js");
  const gateFnSlice = bg.slice(gateFnIdx, gateFnIdx + 500);
  assert.match(gateFnSlice, /shouldBlockPageInjection/, "guardedExecuteScript must enforce shouldBlockPageInjection");

  for (const rel of ["src/popup/popup.js", "src/sidepanel/sidepanel.js"]) {
    const src = readFileSync(join(ROOT, rel), "utf8");
    const matches = [...src.matchAll(/chrome\.scripting\.executeScript\s*\(/g)];
    assert.ok(matches.length > 0, `${rel} expected to have scripting calls`);
    for (const m of matches) {
      const lookbehind = src.slice(Math.max(0, m.index - 450), m.index);
      assert.match(
        lookbehind,
        /shouldBlockPageInjection/,
        `${rel} chrome.scripting.executeScript at offset ${m.index} must be guarded by shouldBlockPageInjection`,
      );
    }
  }

  // Verify vault-blocked.js has zero innerHTML and zero eval
  const blockedJs = readFileSync(join(ROOT, "src/guard/vault-blocked.js"), "utf8");
  assert.doesNotMatch(blockedJs, /\.innerHTML\s*=/);
  assert.doesNotMatch(blockedJs, /\beval\s*\(|new\s+Function\s*\(/);
});

// ---------- 2. DNR Pre-Packet Interception Rules & Whitelist ----------

test("buildVaultDnrRules builds domestic blocklist redirect rules and honors custom/session allowlists", () => {
  assert.deepEqual(buildVaultDnrRules({ enabled: false }), []);

  const blockedPageUrl = "chrome-extension://njekkogjoepclckgldbhpmfijgnaabab/src/guard/vault-blocked.html";
  const rules = buildVaultDnrRules({
    enabled: true,
    strictWhitelistOnly: false,
    customAllowDomains: ["docs.example.com"],
    sessionAllowDomains: ["zhihu.com"],
    blockedPageUrl,
    canRedirect: true,
  });

  assert.equal(rules.length, 2);
  const blockRule = rules[0];
  assert.equal(blockRule.id, VAULT_DNR_RULE_ID_MIN);
  assert.equal(blockRule.action.type, "redirect");
  assert.equal(blockRule.action.redirect.regexSubstitution, `${blockedPageUrl}?r=domestic&u=\\0`);
  assert.deepEqual(blockRule.condition.resourceTypes, ["main_frame"]);

  // Verify compiled regex matches major domestic sites and does NOT match overseas AI sites
  const re = new RegExp(blockRule.condition.regexFilter, "i");
  for (const u of [
    "https://www.baidu.com/s?wd=test",
    "https://taobao.com/",
    "https://wx.qq.com/",
    "https://www.zhihu.com/question/123",
    "https://www.bilibili.com/video/BV1",
    "https://mail.163.com/",
    "https://feishu.cn/docs",
    "https://www.xiaohongshu.com/explore",
    "https://www.douyin.com/",
  ]) {
    assert.match(u, re, `domestic regex should match ${u}`);
  }
  for (const u of ["https://claude.ai/new", "https://chatgpt.com/", "https://gemini.google.com/app"]) {
    assert.doesNotMatch(u, re, `domestic regex must NOT match ${u}`);
  }

  const allowRule = rules[1];
  assert.equal(allowRule.action.type, "allow");
  assert.ok(allowRule.priority > blockRule.priority);
  assert.deepEqual(allowRule.condition.requestDomains, ["docs.example.com", "zhihu.com"]);
});

test("buildVaultDnrRules strict whitelist mode redirects unknown sites and allows AI + LAN + custom domains", () => {
  const blockedPageUrl = "chrome-extension://njekkogjoepclckgldbhpmfijgnaabab/src/guard/vault-blocked.html";
  const rules = buildVaultDnrRules({
    enabled: true,
    strictWhitelistOnly: true,
    customAllowDomains: ["internal.example.org"],
    routerOrigin: "http://192.168.101.203",
    blockedPageUrl,
    canRedirect: true,
  });

  const catchAll = rules.find((r) => r.action.type === "redirect");
  assert.ok(catchAll);
  assert.equal(catchAll.priority, 10);
  assert.equal(catchAll.condition.regexFilter, "^https?://.+");
  assert.match(catchAll.action.redirect.regexSubstitution, /\?r=not_whitelisted&u=\\0$/);

  const domainAllow = rules.find((r) => r.action.type === "allow" && Array.isArray(r.condition.requestDomains));
  assert.ok(domainAllow);
  assert.equal(domainAllow.priority, 100);
  assert.ok(domainAllow.condition.requestDomains.includes("claude.ai"));
  assert.ok(domainAllow.condition.requestDomains.includes("chatgpt.com"));
  assert.ok(domainAllow.condition.requestDomains.includes("stripe.com"));
  assert.ok(domainAllow.condition.requestDomains.includes("internal.example.org"));

  const lanRules = rules.filter((r) => r.action.type === "allow" && (r.condition.urlFilter || r.condition.regexFilter));
  assert.ok(lanRules.some((r) => r.condition.urlFilter === "||localhost^"));
  const rfc1918Rule = lanRules.find((r) => r.condition.regexFilter);
  assert.ok(rfc1918Rule);
  const rfc1918Re = new RegExp(rfc1918Rule.condition.regexFilter);
  assert.match("http://192.168.101.203/", rfc1918Re);
  assert.match("http://10.0.0.1:8080/login", rfc1918Re);
  assert.doesNotMatch("https://10.evil.com/", rfc1918Re);
  assert.doesNotMatch("https://192.168.evil.com/", rfc1918Re);
});

test("parseVaultBlockedParams preserves &, #, and + in unencoded DNR regexSubstitution URLs", () => {
  const unencoded =
    "chrome-extension://testid/src/guard/vault-blocked.html?r=domestic&u=https://www.baidu.com/s?wd=a+b&ie=utf-8#top";
  const parsed = parseVaultBlockedParams(unencoded);
  assert.equal(parsed.reason, "domestic");
  assert.equal(parsed.host, "www.baidu.com");
  assert.equal(parsed.safeUrl, "https://www.baidu.com/s?wd=a+b&ie=utf-8#top");

  const encoded =
    "chrome-extension://testid/src/guard/vault-blocked.html?r=not_whitelisted&u=" +
    encodeURIComponent("https://shop.example.org/item?a=1&b=2#sec");
  const parsedEnc = parseVaultBlockedParams(encoded);
  assert.equal(parsedEnc.reason, "not_whitelisted");
  assert.equal(parsedEnc.host, "shop.example.org");
  assert.equal(parsedEnc.safeUrl, "https://shop.example.org/item?a=1&b=2#sec");

  const badProto = "chrome-extension://testid/src/guard/vault-blocked.html?r=domestic&u=javascript:alert(1)";
  assert.equal(parseVaultBlockedParams(badProto).safeUrl, "");
});

test("syncVaultDnrRules falls back to block when host permissions are not granted and preserves non-vault rules", async () => {
  let lastUpdate = null;
  const fakeDnr = {
    async getDynamicRules() {
      return [
        { id: 100, priority: 1 },
        { id: VAULT_DNR_RULE_ID_MIN, priority: 20 },
        { id: VAULT_DNR_RULE_ID_MAX, priority: 100 },
      ];
    },
    async updateDynamicRules(arg) {
      lastUpdate = arg;
    },
  };
  const res = await syncVaultDnrRules({
    settings: { enabled: true, strictWhitelistOnly: false, customAllowDomains: [] },
    dnrApi: fakeDnr,
    runtimeApi: { getURL: (p) => `chrome-extension://testid/${p}` },
    permissionsApi: { contains: async () => false },
  });
  assert.equal(res.ok, true);
  assert.equal(res.redirectEnabled, false);
  assert.deepEqual(lastUpdate.removeRuleIds, [VAULT_DNR_RULE_ID_MIN, VAULT_DNR_RULE_ID_MAX]);
  assert.equal(lastUpdate.addRules[0].action.type, "block");
});

// ---------- 3. chrome.management Third-Party Extension Scanner & One-Click Disable ----------

test("scanThirdPartyExtensions skips self/themes, flags high-risk extensions, and supports one-click disable", async () => {
  const disabledIds = [];
  const fakeMgmt = {
    async getAll() {
      return [
        { id: "self-id", name: "AI浏览器助手", type: "extension", enabled: true },
        { id: "theme-1", name: "Dark Theme", type: "theme", enabled: true },
        { id: "ext-normal", name: "JSON Viewer", type: "extension", enabled: true, mayDisable: true },
        { id: "ext-trans", name: "沉浸式翻译 Immersive Translate", type: "extension", enabled: true, mayDisable: true },
        { id: "ext-proxy", name: "SwitchyOmega", type: "extension", enabled: false, mayDisable: true, permissions: ["proxy"] },
      ];
    },
    async setEnabled(id, enabled) {
      if (!enabled) disabledIds.push(id);
    },
  };

  assert.equal(classifyThirdPartyExtension({ id: "self-id", type: "extension" }, "self-id"), null);
  const scan = await scanThirdPartyExtensions(fakeMgmt, "self-id");
  assert.equal(scan.granted, true);
  assert.equal(scan.extensions.length, 3);
  assert.equal(scan.enabledCount, 2);
  assert.equal(scan.highRiskEnabledCount, 1);
  assert.equal(scan.extensions[0].id, "ext-trans");
  assert.equal(scan.extensions[0].riskLevel, "high");

  const dis = await disableThirdPartyExtension("ext-trans", fakeMgmt);
  assert.equal(dis.ok, true);
  assert.deepEqual(disabledIds, ["ext-trans"]);
});

// ---------- 4. ExitProfile Consumption & Traffic-Light Badge ----------

test("evaluateVaultHealth & vaultBadgeFor enforce green vs red conditions strictly", () => {
  assert.equal(areTimezonesEquivalent("US/Pacific", "America/Los_Angeles"), true);
  assert.equal(areTimezonesEquivalent("Asia/Shanghai", "America/Los_Angeles"), false);

  const pairing = { routerOrigin: "http://192.168.101.203", token: "tok" };
  const goodProfile = normalizeExitProfile({
    ok: true,
    exit_profile: {
      country_code: "US",
      iana_timezone: "America/Los_Angeles",
      exit_ip: "198.51.100.10",
      slot_id: "us-res-1",
      slot_label: "美西静态住宅",
      online: true,
      is_residential: true,
      drifted: false,
    },
  });
  assert.match(formatExitProfileSummary(goodProfile), /US · America\/Los_Angeles · 固定住宅在线/);

  const green = evaluateVaultHealth({
    pairing,
    exitProfile: goodProfile,
    browserTimeZone: "America/Los_Angeles",
    riskyExtensions: [],
  });
  assert.equal(green.status, "green");
  assert.equal(green.code, "ready");
  assert.equal(vaultBadgeFor(green).text, "舱");
  assert.equal(vaultBadgeFor(green).color, "#2e8540");

  // Timezone unknown (empty browserTimeZone) -> red (never falsely green)
  const tzUnknownRed = evaluateVaultHealth({
    pairing,
    exitProfile: goodProfile,
    browserTimeZone: "",
    riskyExtensions: [],
  });
  assert.equal(tzUnknownRed.status, "red");
  assert.equal(tzUnknownRed.code, "timezone_mismatch");

  // Timezone mismatch -> red
  const tzRed = evaluateVaultHealth({
    pairing,
    exitProfile: goodProfile,
    browserTimeZone: "Asia/Shanghai",
    riskyExtensions: [],
  });
  assert.equal(tzRed.status, "red");
  assert.equal(tzRed.code, "timezone_mismatch");
  assert.equal(vaultBadgeFor(tzRed).text, "!");
  assert.equal(vaultBadgeFor(tzRed).color, "#c62828");

  // Risky enabled third-party extension -> red
  const extRed = evaluateVaultHealth({
    pairing,
    exitProfile: goodProfile,
    browserTimeZone: "America/Los_Angeles",
    riskyExtensions: [{ id: "ext-1", name: "翻译", enabled: true }],
  });
  assert.equal(extRed.status, "red");
  assert.equal(extRed.code, "risky_extensions");

  // Drifted exit -> red
  const driftRed = evaluateVaultHealth({
    pairing,
    exitProfile: { ...goodProfile, drifted: true },
    browserTimeZone: "America/Los_Angeles",
  });
  assert.equal(driftRed.status, "red");
  assert.equal(driftRed.code, "ip_drifted");

  // Offline exit -> red
  const offRed = evaluateVaultHealth({
    pairing,
    exitProfile: { ...goodProfile, online: false },
    browserTimeZone: "America/Los_Angeles",
  });
  assert.equal(offRed.status, "red");
  assert.equal(offRed.code, "exit_offline");
});

test("fetchExitProfile calls /api/ext/exit-profile and falls back to /api/ext/status on 404", async () => {
  const origFetch = globalThis.fetch;
  const origChrome = globalThis.chrome;
  const called = [];
  globalThis.chrome = {
    storage: {
      local: {
        async get() {
          return { pairing: { routerOrigin: "http://192.168.101.203", token: "tok-1" } };
        },
      },
    },
  };
  globalThis.fetch = async (url) => {
    called.push(url);
    if (url.endsWith("/api/ext/exit-profile")) {
      return { ok: false, status: 404, async json() { return { ok: false, error: "not found" }; } };
    }
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          ok: true,
          role: "admin",
          exit_profile: { country_code: "US", iana_timezone: "America/Los_Angeles", online: true },
        };
      },
    };
  };
  try {
    const res = await fetchExitProfile();
    assert.equal(res.ok, true);
    assert.equal(res.exit_profile.country_code, "US");
    assert.equal(called.length, 2);
    assert.ok(called[0].endsWith("/api/ext/exit-profile"));
    assert.ok(called[1].endsWith("/api/ext/status"));
  } finally {
    globalThis.fetch = origFetch;
    globalThis.chrome = origChrome;
  }
});

// ---------- 5. Daily Browser Reverse Guide & Storage Persistence ----------

test("shouldShowDailyReverseGuide triggers non-injecting badge only in daily mode on AI sites and respects mute/off", async () => {
  const store = makeMemoryStorage();
  const sess = makeMemoryStorage();

  const initial = await loadVaultSettings(store);
  assert.equal(initial.enabled, false);
  assert.equal(initial.dailyReverseGuide, true);

  const g1 = shouldShowDailyReverseGuide({ settings: initial, urlOrHost: "https://claude.ai/chat/abc", now: 1000 });
  assert.equal(g1.show, true);
  assert.equal(g1.host, "claude.ai");
  assert.equal(g1.badge.text, "舱");

  // Non-AI site does not trigger
  assert.equal(shouldShowDailyReverseGuide({ settings: initial, urlOrHost: "https://example.com", now: 1000 }).show, false);

  // Muted -> suppressed until expiry
  const muted = await saveVaultSettings({ dailyReverseGuideMuteUntil: 5000 }, store);
  assert.equal(shouldShowDailyReverseGuide({ settings: muted, urlOrHost: "https://chatgpt.com/", now: 2000 }).show, false);
  assert.equal(shouldShowDailyReverseGuide({ settings: muted, urlOrHost: "https://chatgpt.com/", now: 6000 }).show, true);

  // Vault enabled -> never shows daily reverse guide
  const vaultOn = await saveVaultSettings({ enabled: true }, store);
  assert.equal(shouldShowDailyReverseGuide({ settings: vaultOn, urlOrHost: "https://claude.ai/", now: 6000 }).show, false);

  // Custom & session allowlist persistence
  const afterAdd = await addCustomAllowDomain("https://Docs.Example.com/guide", store);
  assert.deepEqual(afterAdd.customAllowDomains, ["docs.example.com"]);
  const afterRm = await removeCustomAllowDomain("docs.example.com", store);
  assert.deepEqual(afterRm.customAllowDomains, []);

  await addSessionAllowDomain("https://www.zhihu.com/p/1", sess);
  assert.deepEqual(await loadSessionAllowDomains(sess), ["www.zhihu.com"]);
  assert.equal(isValidHttpUrl("https://www.baidu.com/"), true);
  assert.equal(isValidHttpUrl("javascript:alert(1)"), false);
});
