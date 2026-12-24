// Unit & static guard tests for Zero-Injection AI Vault Shield (ADR-061, v4.4.0).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  addCustomAllowDomain,
  addSessionAllowDomain,
  AI_VAULT_PITFALL_COOLDOWN_KEY,
  areTimezonesEquivalent,
  buildVaultChecklistItems,
  buildVaultDnrRules,
  classifyThirdPartyExtension,
  disableThirdPartyExtension,
  evaluateVaultHealth,
  formatExitProfileSummary,
  isClearBrowserDataUrl,
  isIncognitoVaultRisk,
  isOverseasAiMainSite,
  isOverseasAiSite,
  isValidHttpUrl,
  loadSessionAllowDomains,
  loadVaultSettings,
  maybeNotifyVaultPitfall,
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
  VAULT_PITFALL_COOLDOWN_MS,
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

  // Verify vault-blocked.js has zero innerHTML, zero eval, and no legacy domestic-block copy
  const blockedJs = readFileSync(join(ROOT, "src/guard/vault-blocked.js"), "utf8");
  assert.doesNotMatch(blockedJs, /\.innerHTML\s*=/);
  assert.doesNotMatch(blockedJs, /\beval\s*\(|new\s+Function\s*\(/);
  assert.doesNotMatch(blockedJs, /拦截国内站点/);
});

// ---------- 2. DNR Pre-Packet Interception Rules & Whitelist ----------

test("buildVaultDnrRules returns empty in disabled or default mode (allows domestic sites) and clears legacy rules", () => {
  assert.deepEqual(buildVaultDnrRules({ enabled: false }), []);
  assert.deepEqual(
    buildVaultDnrRules({
      enabled: true,
      strictWhitelistOnly: false,
      customAllowDomains: ["docs.example.com"],
      sessionAllowDomains: ["zhihu.com"],
      blockedPageUrl: "chrome-extension://njekkogjoepclckgldbhpmfijgnaabab/src/guard/vault-blocked.html",
      canRedirect: true,
    }),
    [],
  );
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
    "chrome-extension://testid/src/guard/vault-blocked.html?r=not_whitelisted&u=https://www.baidu.com/s?wd=a+b&ie=utf-8#top";
  const parsed = parseVaultBlockedParams(unencoded);
  assert.equal(parsed.reason, "not_whitelisted");
  assert.equal(parsed.host, "www.baidu.com");
  assert.equal(parsed.safeUrl, "https://www.baidu.com/s?wd=a+b&ie=utf-8#top");

  const defaultReason = parseVaultBlockedParams(
    "chrome-extension://testid/src/guard/vault-blocked.html?u=https://example.org/path",
  );
  assert.equal(defaultReason.reason, "not_whitelisted");
  assert.equal(defaultReason.host, "example.org");
  assert.equal(parseVaultBlockedParams("chrome-extension://testid/src/guard/vault-blocked.html").reason, "not_whitelisted");

  const encoded =
    "chrome-extension://testid/src/guard/vault-blocked.html?r=not_whitelisted&u=" +
    encodeURIComponent("https://shop.example.org/item?a=1&b=2#sec");
  const parsedEnc = parseVaultBlockedParams(encoded);
  assert.equal(parsedEnc.reason, "not_whitelisted");
  assert.equal(parsedEnc.host, "shop.example.org");
  assert.equal(parsedEnc.safeUrl, "https://shop.example.org/item?a=1&b=2#sec");

  const badProto = "chrome-extension://testid/src/guard/vault-blocked.html?r=not_whitelisted&u=javascript:alert(1)";
  assert.equal(parseVaultBlockedParams(badProto).safeUrl, "");
});

test("syncVaultDnrRules clears vault rules in default mode, falls back to block in strict mode without host perms, and preserves non-vault rules", async () => {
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

  // Default mode (strictWhitelistOnly: false): clears legacy vault rules and adds none
  const defaultRes = await syncVaultDnrRules({
    settings: { enabled: true, strictWhitelistOnly: false, customAllowDomains: [] },
    dnrApi: fakeDnr,
    runtimeApi: { getURL: (p) => `chrome-extension://testid/${p}` },
    permissionsApi: { contains: async () => true },
  });
  assert.equal(defaultRes.ok, true);
  assert.equal(defaultRes.ruleCount, 0);
  assert.equal(defaultRes.redirectEnabled, false);
  assert.deepEqual(lastUpdate.removeRuleIds, [VAULT_DNR_RULE_ID_MIN, VAULT_DNR_RULE_ID_MAX]);
  assert.deepEqual(lastUpdate.addRules, []);

  // Strict whitelist mode without host permissions: falls back to block action
  const strictRes = await syncVaultDnrRules({
    settings: { enabled: true, strictWhitelistOnly: true, customAllowDomains: [] },
    dnrApi: fakeDnr,
    runtimeApi: { getURL: (p) => `chrome-extension://testid/${p}` },
    permissionsApi: { contains: async () => false },
  });
  assert.equal(strictRes.ok, true);
  assert.equal(strictRes.redirectEnabled, false);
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
  assert.equal(green.countryCode, "US");
  assert.equal(vaultBadgeFor(green).text, "US");
  assert.equal(vaultBadgeFor(green).color, "#2e8540");

  // v4.5.3: 2-letter uppercase country codes take priority across regions (never "舱")
  for (const [rawCc, tz, expected] of [
    ["us", "America/Los_Angeles", "US"],
    ["JP", "Asia/Tokyo", "JP"],
    ["sg", "Asia/Singapore", "SG"],
    ["HK", "Asia/Hong_Kong", "HK"],
    ["GB", "Europe/London", "GB"],
    ["de", "Europe/Berlin", "DE"],
    ["TW", "Asia/Taipei", "TW"],
  ]) {
    const p = normalizeExitProfile({
      ok: true,
      exit_profile: {
        country_code: rawCc,
        iana_timezone: tz,
        exit_ip: "198.51.100.20",
        slot_id: `slot-${expected.toLowerCase()}`,
        online: true,
        drifted: false,
      },
    });
    const h = evaluateVaultHealth({ pairing, exitProfile: p, browserTimeZone: tz, riskyExtensions: [] });
    const b = vaultBadgeFor(h);
    assert.equal(b.text, expected);
    assert.equal(b.color, "#2e8540");
  }

  // Optional 2nd exitProfile argument provides country code even if health omitted countryCode
  assert.equal(vaultBadgeFor({ status: "green", headline: "安全舱就绪", detail: "" }, goodProfile).text, "US");

  // Clean fallback when exit is healthy but country code is missing or non-2-letter (never "舱")
  for (const missingCc of ["", "USA", "12", "  "]) {
    const noCcProfile = normalizeExitProfile({
      ok: true,
      exit_profile: {
        country_code: missingCc,
        iana_timezone: "America/Los_Angeles",
        exit_ip: "198.51.100.30",
        slot_id: "slot-nocountry",
        online: true,
        drifted: false,
      },
    });
    const noCcHealth = evaluateVaultHealth({
      pairing,
      exitProfile: noCcProfile,
      browserTimeZone: "America/Los_Angeles",
      riskyExtensions: [],
    });
    assert.equal(noCcHealth.status, "green");
    const fallbackBadge = vaultBadgeFor(noCcHealth);
    assert.equal(fallbackBadge.text, "OK");
    assert.notEqual(fallbackBadge.text, "舱");
    assert.equal(fallbackBadge.color, "#2e8540");
  }

  // Unpaired / profile unavailable / unbound -> red "!"
  assert.equal(vaultBadgeFor(evaluateVaultHealth({ pairing: null, exitProfile: goodProfile })).text, "!");
  assert.equal(vaultBadgeFor(evaluateVaultHealth({ pairing, exitProfile: null })).text, "!");
  assert.equal(
    vaultBadgeFor(evaluateVaultHealth({ pairing, exitProfile: { ok: true, exit_profile: { bound: false } } })).text,
    "!",
  );
  assert.equal(vaultBadgeFor(null), null);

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
  assert.equal(g1.badge.text, "!");
  assert.notEqual(g1.badge.text, "舱");

  // Static regression guard: no badge code in src/ may emit "舱"
  for (const rel of ["src/lib/ai-vault.js", "src/lib/badge.js", "src/background.js"]) {
    const code = readFileSync(join(ROOT, rel), "utf8");
    assert.doesNotMatch(code, /text:\s*["']舱["']/, `${rel} must not set badge text to "舱"`);
    assert.doesNotMatch(code, /flashBadge\([^)]*["']舱["']/, `${rel} must not flashBadge "舱"`);
  }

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

// ---------- 6. Anti-Pitfall Guardrails (Incognito & Clear Browser Data, ADR-061 #3) ----------

test("isClearBrowserDataUrl & isIncognitoVaultRisk accurately detect vault pitfalls without false positives", () => {
  for (const u of [
    "chrome://settings/clearBrowserData",
    "chrome://settings/clearBrowserData/",
    "chrome://settings/clearBrowserData?from=history",
    "CHROME://SETTINGS/CLEARBROWSERDATA",
    "chrome://settings/siteData",
    "edge://settings/clearBrowserData",
    "edge://settings/privacy/clearBrowsingData",
    "brave://settings/clearBrowserData",
  ]) {
    assert.equal(isClearBrowserDataUrl(u), true, `expected clear-data match for ${u}`);
  }

  for (const u of [
    "",
    "https://claude.ai/settings/clearBrowserData",
    "http://settings/clearBrowserData",
    "chrome://settings/appearance",
    "chrome://extensions/",
    "chrome://history/",
    "about:blank",
  ]) {
    assert.equal(isClearBrowserDataUrl(u), false, `expected NO match for ${u}`);
  }

  assert.equal(isIncognitoVaultRisk({ vaultEnabled: true, incognito: true }), true);
  assert.equal(isIncognitoVaultRisk({ vaultEnabled: false, incognito: true }), false);
  assert.equal(isIncognitoVaultRisk({ vaultEnabled: true, incognito: false }), false);
});

test("maybeNotifyVaultPitfall debounces per kind in persistent storage and fires exact Chinese copy", async () => {
  const sess = makeMemoryStorage();
  const created = [];
  const fakeNotif = {
    async create(id, opts) {
      created.push({ id, opts });
    },
  };
  const fakeRuntime = { getURL: (p) => `chrome-extension://testid/${p}` };

  // Disabled vault -> never notifies
  const off = await maybeNotifyVaultPitfall({
    kind: "incognito",
    vaultEnabled: false,
    now: 10_000,
    storage: sess,
    notificationsApi: fakeNotif,
    runtimeApi: fakeRuntime,
  });
  assert.equal(off.notified, false);
  assert.equal(off.reason, "vault_disabled");
  assert.equal(created.length, 0);

  // First incognito warning -> fires notification and persists cooldown timestamp
  const inc1 = await maybeNotifyVaultPitfall({
    kind: "incognito",
    vaultEnabled: true,
    now: 10_000,
    storage: sess,
    notificationsApi: fakeNotif,
    runtimeApi: fakeRuntime,
  });
  assert.equal(inc1.notified, true);
  assert.equal(created.length, 1);
  assert.match(created[0].opts.message, /安全舱请勿使用无痕模式/);
  assert.equal(created[0].opts.iconUrl, "chrome-extension://testid/icons/icon128.png");
  assert.equal(sess.data[AI_VAULT_PITFALL_COOLDOWN_KEY].incognito, 10_000);

  // Within cooldown -> throttled
  const inc2 = await maybeNotifyVaultPitfall({
    kind: "incognito",
    vaultEnabled: true,
    now: 10_000 + 15_000,
    storage: sess,
    notificationsApi: fakeNotif,
    runtimeApi: fakeRuntime,
  });
  assert.equal(inc2.notified, false);
  assert.equal(inc2.reason, "throttled");
  assert.equal(created.length, 1);

  // Independent kind (clear_browser_data) is NOT blocked by incognito cooldown
  const clr1 = await maybeNotifyVaultPitfall({
    kind: "clear_browser_data",
    vaultEnabled: true,
    now: 10_000 + 15_000,
    storage: sess,
    notificationsApi: fakeNotif,
    runtimeApi: fakeRuntime,
  });
  assert.equal(clr1.notified, true);
  assert.equal(created.length, 2);
  assert.match(created[1].opts.message, /请勿清空 Cookie 与站点数据/);

  // After cooldown expires -> fires again
  const inc3 = await maybeNotifyVaultPitfall({
    kind: "incognito",
    vaultEnabled: true,
    now: 10_000 + VAULT_PITFALL_COOLDOWN_MS + 1,
    storage: sess,
    notificationsApi: fakeNotif,
    runtimeApi: fakeRuntime,
  });
  assert.equal(inc3.notified, true);
  assert.equal(created.length, 3);
});

test("maybeNotifyVaultPitfall serializes concurrent calls, preserves cross-kind timestamps, and never locks cooldown on API error", async () => {
  const sess = makeMemoryStorage();
  const created = [];
  let failOnce = true;
  const fakeNotif = {
    async create(id, opts) {
      await Promise.resolve();
      if (failOnce) {
        failOnce = false;
        throw new Error("transient_notif_failure");
      }
      created.push({ id, opts });
    },
  };
  const fakeRuntime = { getURL: (p) => `chrome-extension://testid/${p}` };

  // 1. API error must NOT lock cooldown -> immediate retry must succeed
  const errRes = await maybeNotifyVaultPitfall({
    kind: "incognito",
    vaultEnabled: true,
    now: 20_000,
    storage: sess,
    notificationsApi: fakeNotif,
    runtimeApi: fakeRuntime,
  });
  assert.equal(errRes.notified, false);
  assert.equal(errRes.reason, "api_error");
  assert.equal(sess.data[AI_VAULT_PITFALL_COOLDOWN_KEY], undefined);

  // 2. Concurrent same-kind + cross-kind burst -> serialized cleanly (no duplicate, no lost update)
  const [r1, r2, r3] = await Promise.all([
    maybeNotifyVaultPitfall({
      kind: "incognito",
      vaultEnabled: true,
      now: 20_001,
      storage: sess,
      notificationsApi: fakeNotif,
      runtimeApi: fakeRuntime,
    }),
    maybeNotifyVaultPitfall({
      kind: "incognito",
      vaultEnabled: true,
      now: 20_002,
      storage: sess,
      notificationsApi: fakeNotif,
      runtimeApi: fakeRuntime,
    }),
    maybeNotifyVaultPitfall({
      kind: "clear_browser_data",
      vaultEnabled: true,
      now: 20_003,
      storage: sess,
      notificationsApi: fakeNotif,
      runtimeApi: fakeRuntime,
    }),
  ]);

  assert.equal(r1.notified, true);
  assert.equal(r2.notified, false);
  assert.equal(r2.reason, "throttled");
  assert.equal(r3.notified, true);
  assert.equal(created.length, 2);
  assert.equal(sess.data[AI_VAULT_PITFALL_COOLDOWN_KEY].incognito, 20_001);
  assert.equal(sess.data[AI_VAULT_PITFALL_COOLDOWN_KEY].clear_browser_data, 20_003);
});

test("buildVaultChecklistItems renders neutral loading state when enabled with health=null", () => {
  const loadingItems = buildVaultChecklistItems({
    settings: { enabled: true },
    health: null,
    dnr: { ok: true, ruleCount: 1 },
    extScan: { granted: false, enabledCount: 0 },
  });
  assert.equal(loadingItems[0].key, "exit_env");
  assert.equal(loadingItems[0].tone, "muted");
  assert.equal(loadingItems[0].text, "检测中…");
});

test("buildVaultChecklistItems produces clean 3/3 green items in default mode and 4 items in strict whitelist mode", () => {
  // Default mode (strictWhitelistOnly: false): 3/3 all-green even with ruleCount=0 (no domestic isolation warning)
  const defaultGreen = buildVaultChecklistItems({
    settings: { enabled: true, strictWhitelistOnly: false },
    health: {
      status: "green",
      headline: "安全舱就绪",
      detail: "US · America/Los_Angeles · 固定住宅在线",
      checks: { exitOnline: true, noDrift: true, tzAligned: true, extClean: true },
    },
    dnr: { ok: true, ruleCount: 0 },
    extScan: { granted: true, enabledCount: 0 },
    isIncognitoWindow: false,
    notificationsAvailable: true,
  });
  assert.equal(defaultGreen.length, 3);
  assert.deepEqual(
    defaultGreen.map((i) => [i.key, i.tone]),
    [
      ["exit_env", "ok"],
      ["ext_clean", "ok"],
      ["pitfall_guard", "ok"],
    ],
  );
  assert.match(defaultGreen[1].text, /0 个/);
  assert.match(defaultGreen[2].text, /勿用无痕 \/ 勿清 Cookie/);

  // Strict whitelist mode (strictWhitelistOnly: true): appends 4th strict_whitelist isolation item
  const strictGreen = buildVaultChecklistItems({
    settings: { enabled: true, strictWhitelistOnly: true },
    health: {
      status: "green",
      headline: "安全舱就绪",
      detail: "US · America/Los_Angeles · 固定住宅在线",
      checks: { exitOnline: true, noDrift: true, tzAligned: true, extClean: true },
    },
    dnr: { ok: true, ruleCount: 4 },
    extScan: { granted: true, enabledCount: 0 },
    isIncognitoWindow: false,
    notificationsAvailable: true,
  });
  assert.equal(strictGreen.length, 4);
  assert.deepEqual(
    strictGreen.map((i) => [i.key, i.tone]),
    [
      ["exit_env", "ok"],
      ["strict_whitelist", "ok"],
      ["ext_clean", "ok"],
      ["pitfall_guard", "ok"],
    ],
  );
  assert.equal(strictGreen[1].text, "严格白名单拦截");

  // Strict whitelist mode with unsynced DNR -> warn on strict_whitelist; risks on other 3 items
  const strictRisk = buildVaultChecklistItems({
    settings: { enabled: true, strictWhitelistOnly: true },
    health: {
      status: "red",
      headline: "时区与出口未对齐",
      detail: "本机与出口时区不一致",
      checks: { exitOnline: true, noDrift: true, tzAligned: false, extClean: false },
    },
    dnr: { ok: false, ruleCount: 0 },
    extScan: { granted: true, enabledCount: 2 },
    isIncognitoWindow: true,
    notificationsAvailable: true,
  });
  assert.deepEqual(
    strictRisk.map((i) => [i.key, i.tone]),
    [
      ["exit_env", "error"],
      ["strict_whitelist", "warn"],
      ["ext_clean", "error"],
      ["pitfall_guard", "error"],
    ],
  );
  assert.match(strictRisk[2].text, /2 个/);
  assert.match(strictRisk[3].text, /无痕窗口/);

  // Default mode with risks -> still 3 items (never shows domestic/strict isolation row)
  const defaultRisk = buildVaultChecklistItems({
    settings: { enabled: true, strictWhitelistOnly: false },
    health: {
      status: "red",
      headline: "时区与出口未对齐",
      detail: "本机与出口时区不一致",
      checks: { exitOnline: true, noDrift: true, tzAligned: false, extClean: false },
    },
    dnr: { ok: false, ruleCount: 0 },
    extScan: { granted: true, enabledCount: 2 },
    isIncognitoWindow: true,
    notificationsAvailable: true,
  });
  assert.equal(defaultRisk.length, 3);
  assert.deepEqual(
    defaultRisk.map((i) => [i.key, i.tone]),
    [
      ["exit_env", "error"],
      ["ext_clean", "error"],
      ["pitfall_guard", "error"],
    ],
  );
});

test("Zero-Injection & MV3 static guards for anti-pitfall listeners and UI containers", () => {
  const manifest = JSON.parse(readFileSync(join(ROOT, "manifest.json"), "utf8"));
  assert.equal(manifest.content_scripts, undefined, "manifest must have zero content_scripts");
  assert.equal(manifest.host_permissions, undefined, "manifest must have zero install-time host_permissions");
  assert.ok(manifest.permissions.includes("notifications"), "manifest must include notifications permission");

  const bg = readFileSync(join(ROOT, "src/background.js"), "utf8");
  assert.match(bg, /chrome\.windows\.onCreated\.addListener/);
  assert.doesNotMatch(bg, /chrome\.windows\.query\s*\(/, "chrome.windows.query does not exist in MV3");
  assert.match(bg, /isClearBrowserDataUrl/);
  assert.match(bg, /maybeNotifyVaultPitfall/);

  const popupHtml = readFileSync(join(ROOT, "src/popup/popup.html"), "utf8");
  assert.match(popupHtml, /id="vaultChecklist"/);

  const blockedHtml = readFileSync(join(ROOT, "src/guard/vault-blocked.html"), "utf8");
  assert.match(blockedHtml, /id="vaultGuardChecklist"/);
});
