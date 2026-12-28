// Unit & static guard tests for Zero-Injection AI Vault Shield (ADR-061, v4.4.0).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  AI_VAULT_PITFALL_COOLDOWN_KEY,
  areTimezonesEquivalent,
  buildVaultChecklistItems,
  classifyThirdPartyExtension,
  disableThirdPartyExtension,
  evaluateVaultHealth,
  formatExitProfileSummary,
  isClearBrowserDataUrl,
  isIncognitoVaultRisk,
  isOverseasAiMainSite,
  isOverseasAiSite,
  loadVaultSettings,
  maybeNotifyVaultPitfall,
  normalizeExitProfile,
  normalizeVaultSettings,
  saveVaultSettings,
  scanThirdPartyExtensions,
  shouldBlockPageInjection,
  shouldShowDailyReverseGuide,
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

test("Zero-Injection runtime gate blocks all page injection in Vault mode and uses router protected-list only (zero hardcoded fallback)", () => {
  const routerGroups = [
    {
      id: "team_workspace",
      name: "Team Workspace",
      primary: "workspace.example.org",
      is_ai_platform: true,
      main_domains: ["workspace.example.org"],
      domains: ["workspace.example.org", "cdn.workspace.example.org"],
    },
  ];

  // Unpaired / empty routerGroups -> zero hardcoded domain matches
  assert.equal(isOverseasAiMainSite("https://workspace.example.org/chat/123"), false);
  assert.equal(isOverseasAiSite("https://cdn.workspace.example.org/app.js"), false);

  // With router-served groups -> matches cleanly
  assert.equal(isOverseasAiMainSite("https://workspace.example.org/chat/123", routerGroups), true);
  assert.equal(isOverseasAiMainSite("https://other.example.net/", routerGroups), false);
  assert.equal(isOverseasAiSite("https://cdn.workspace.example.org/app.js", routerGroups), true);

  const blockedAi = shouldBlockPageInjection({
    vaultEnabled: true,
    urlOrHost: "https://workspace.example.org/new",
    routerGroups,
  });
  assert.equal(blockedAi.blocked, true);
  assert.equal(blockedAi.reason, "vault_zero_injection_ai_site");

  const blockedOther = shouldBlockPageInjection({ vaultEnabled: true, urlOrHost: "https://example.com" });
  assert.equal(blockedOther.blocked, true);
  assert.equal(blockedOther.reason, "vault_zero_injection_mode");

  const allowedDaily = shouldBlockPageInjection({
    vaultEnabled: false,
    urlOrHost: "https://workspace.example.org/new",
    routerGroups,
  });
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

});

// ---------- 2. Legacy Whitelist Settings Stripped Completely (v4.5.5) ----------

test("normalizeVaultSettings strips legacy strictWhitelistOnly and customAllowDomains completely", async () => {
  const store = makeMemoryStorage();
  await store.set({
    ai_vault_settings_v1: {
      enabled: true,
      userExplicitlyDisabled: false,
      strictWhitelistOnly: true,
      customAllowDomains: ["example.com", "docs.example.org"],
      dailyReverseGuide: false,
      dailyReverseGuideMuteUntil: 12345,
    },
  });
  const loaded = await loadVaultSettings(store);
  assert.deepEqual(loaded, {
    enabled: true,
    userExplicitlyDisabled: false,
    dailyReverseGuide: false,
    dailyReverseGuideMuteUntil: 12345,
  });
  assert.equal("strictWhitelistOnly" in loaded, false);
  assert.equal("customAllowDomains" in loaded, false);

  const normalized = normalizeVaultSettings({ enabled: true, strictWhitelistOnly: true, customAllowDomains: ["a.com"] });
  assert.equal("strictWhitelistOnly" in normalized, false);
  assert.equal("customAllowDomains" in normalized, false);
});

// ---------- 3. chrome.management Third-Party Extension Scanner & One-Click Disable ----------

test("scanThirdPartyExtensions uses pure declarative permission dimensions, respects optional management permission, and supports one-click disable", async () => {
  const disabledIds = [];
  const fakeMgmt = {
    async getAll() {
      return [
        { id: "self-id", name: "AI浏览器助手", type: "extension", enabled: true },
        { id: "theme-1", name: "Dark Theme", type: "theme", enabled: true },
        { id: "ext-normal", name: "JSON Viewer", type: "extension", enabled: true, mayDisable: true, permissions: ["storage"] },
        {
          id: "ext-broad",
          name: "Page Reader",
          type: "extension",
          enabled: true,
          mayDisable: true,
          permissions: ["scripting"],
          hostPermissions: ["<all_urls>"],
        },
        {
          id: "ext-webrequest",
          name: "Header Inspector",
          type: "extension",
          enabled: true,
          mayDisable: true,
          permissions: ["webRequest"],
        },
        {
          id: "ext-netcfg",
          name: "Network Profile Manager",
          type: "extension",
          enabled: false,
          mayDisable: true,
          permissions: ["proxy"],
        },
      ];
    },
    async setEnabled(id, enabled) {
      if (!enabled) disabledIds.push(id);
    },
  };

  // Optional management permission not yet granted -> graceful degradation without throwing
  const deniedScan = await scanThirdPartyExtensions(fakeMgmt, "self-id", {
    permissionsApi: { contains: async () => false },
  });
  assert.equal(deniedScan.granted, false);
  assert.deepEqual(deniedScan.extensions, []);

  assert.equal(classifyThirdPartyExtension({ id: "self-id", type: "extension" }, "self-id"), null);
  const scan = await scanThirdPartyExtensions(fakeMgmt, "self-id", {
    permissionsApi: { contains: async () => true },
  });
  assert.equal(scan.granted, true);
  assert.equal(scan.extensions.length, 4);
  assert.equal(scan.enabledCount, 3);
  assert.equal(scan.highRiskEnabledCount, 2);
  assert.equal(scan.extensions.find((e) => e.id === "ext-normal")?.riskLevel, "medium");
  assert.equal(scan.extensions.find((e) => e.id === "ext-broad")?.riskLevel, "high");
  assert.equal(scan.extensions.find((e) => e.id === "ext-webrequest")?.riskLevel, "high");
  assert.equal(scan.extensions.find((e) => e.id === "ext-netcfg")?.riskLevel, "high");

  const dis = await disableThirdPartyExtension("ext-broad", fakeMgmt);
  assert.equal(dis.ok, true);
  assert.deepEqual(disabledIds, ["ext-broad"]);
});

// ---------- 4. ExitProfile Consumption & Traffic-Light Badge ----------

test("evaluateVaultHealth & vaultBadgeFor enforce green vs red conditions strictly", () => {
  assert.equal(areTimezonesEquivalent("US/Pacific", "America/Los_Angeles"), true);
  assert.equal(areTimezonesEquivalent("Asia/Shanghai", "America/Los_Angeles"), false);

  const pairing = { routerOrigin: "http://192.168.123.1", token: "tok" };
  const goodProfile = normalizeExitProfile({
    ok: true,
    exit_profile: {
      country_code: "US",
      iana_timezone: "America/Los_Angeles",
      exit_ip: "198.51.100.10",
      slot_id: "us-fixed-1",
      slot_label: "US-West-01",
      online: true,
      is_residential: true,
      drifted: false,
    },
  });
  assert.match(formatExitProfileSummary(goodProfile), /US · America\/Los_Angeles · 指定固定出口在线/);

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
          return { pairing: { routerOrigin: "http://192.168.123.1", token: "tok-1" } };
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

test("shouldShowDailyReverseGuide triggers non-injecting badge only in daily mode on router-configured sites and respects mute/off", async () => {
  const store = makeMemoryStorage();
  const routerGroups = [
    {
      id: "team_ai",
      name: "Team AI",
      primary: "app.team-ai.example.org",
      is_ai_platform: true,
      main_domains: ["app.team-ai.example.org", "console.team-ai.example.org"],
      domains: ["app.team-ai.example.org", "console.team-ai.example.org"],
    },
  ];

  const initial = await loadVaultSettings(store);
  assert.equal(initial.enabled, false);
  assert.equal(initial.dailyReverseGuide, true);

  // Without routerGroups -> never triggers
  assert.equal(
    shouldShowDailyReverseGuide({ settings: initial, urlOrHost: "https://app.team-ai.example.org/chat/abc", now: 1000 }).show,
    false,
  );

  const g1 = shouldShowDailyReverseGuide({
    settings: initial,
    urlOrHost: "https://app.team-ai.example.org/chat/abc",
    routerGroups,
    now: 1000,
  });
  assert.equal(g1.show, true);
  assert.equal(g1.host, "app.team-ai.example.org");
  assert.equal(g1.badge.text, "!");
  assert.notEqual(g1.badge.text, "舱");

  // Static regression guard: no badge code in src/ may emit "舱"
  for (const rel of ["src/lib/ai-vault.js", "src/lib/badge.js", "src/background.js"]) {
    const code = readFileSync(join(ROOT, rel), "utf8");
    assert.doesNotMatch(code, /text:\s*["']舱["']/, `${rel} must not set badge text to "舱"`);
    assert.doesNotMatch(code, /flashBadge\([^)]*["']舱["']/, `${rel} must not flashBadge "舱"`);
  }

  // Non-protected site does not trigger
  assert.equal(
    shouldShowDailyReverseGuide({ settings: initial, urlOrHost: "https://example.com", routerGroups, now: 1000 }).show,
    false,
  );

  // Muted -> suppressed until expiry
  const muted = await saveVaultSettings({ dailyReverseGuideMuteUntil: 5000 }, store);
  assert.equal(
    shouldShowDailyReverseGuide({ settings: muted, urlOrHost: "https://console.team-ai.example.org/", routerGroups, now: 2000 }).show,
    false,
  );
  assert.equal(
    shouldShowDailyReverseGuide({ settings: muted, urlOrHost: "https://console.team-ai.example.org/", routerGroups, now: 6000 }).show,
    true,
  );

  // Vault enabled -> never shows daily reverse guide
  const vaultOn = await saveVaultSettings({ enabled: true }, store);
  assert.equal(
    shouldShowDailyReverseGuide({ settings: vaultOn, urlOrHost: "https://app.team-ai.example.org/", routerGroups, now: 6000 }).show,
    false,
  );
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
    "https://app.example.org/settings/clearBrowserData",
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
    extScan: { granted: false, enabledCount: 0 },
  });
  assert.equal(loadingItems.length, 3);
  assert.equal(loadingItems[0].key, "exit_env");
  assert.equal(loadingItems[0].tone, "muted");
  assert.equal(loadingItems[0].text, "检测中…");
});

test("buildVaultChecklistItems always produces strictly 3 core guardrail items even if legacy strictWhitelistOnly=true", () => {
  // Always 3/3 all-green when healthy, even if an old Profile still had strictWhitelistOnly: true
  const allGreen = buildVaultChecklistItems({
    settings: { enabled: true, strictWhitelistOnly: true },
    health: {
      status: "green",
      headline: "安全舱就绪",
      detail: "US · America/Los_Angeles · 指定固定出口在线",
      checks: { exitOnline: true, noDrift: true, tzAligned: true, extClean: true },
    },
    extScan: { granted: true, enabledCount: 0 },
    isIncognitoWindow: false,
    notificationsAvailable: true,
  });
  assert.equal(allGreen.length, 3);
  assert.deepEqual(
    allGreen.map((i) => [i.key, i.tone]),
    [
      ["exit_env", "ok"],
      ["ext_clean", "ok"],
      ["pitfall_guard", "ok"],
    ],
  );
  assert.match(allGreen[1].text, /0 个/);
  assert.match(allGreen[2].text, /勿用无痕 \/ 勿清 Cookie/);

  // Risks on all 3 items -> strictly 3 items, never any whitelist isolation row
  const allRisk = buildVaultChecklistItems({
    settings: { enabled: true, strictWhitelistOnly: true },
    health: {
      status: "red",
      headline: "时区与出口未对齐",
      detail: "本机与出口时区不一致",
      checks: { exitOnline: true, noDrift: true, tzAligned: false, extClean: false },
    },
    extScan: { granted: true, enabledCount: 2 },
    isIncognitoWindow: true,
    notificationsAvailable: true,
  });
  assert.equal(allRisk.length, 3);
  assert.deepEqual(
    allRisk.map((i) => [i.key, i.tone]),
    [
      ["exit_env", "error"],
      ["ext_clean", "error"],
      ["pitfall_guard", "error"],
    ],
  );
  assert.match(allRisk[1].text, /2 个/);
  assert.match(allRisk[2].text, /无痕窗口/);
});

test("Zero-Injection & MV3 static guards for anti-pitfall listeners, UI containers, and zero whitelist dead code", () => {
  const manifest = JSON.parse(readFileSync(join(ROOT, "manifest.json"), "utf8"));
  assert.equal(manifest.content_scripts, undefined, "manifest must have zero content_scripts");
  assert.equal(manifest.host_permissions, undefined, "manifest must have zero install-time host_permissions");
  assert.equal(manifest.web_accessible_resources, undefined, "manifest must have zero web_accessible_resources");
  assert.equal(manifest.permissions.includes("declarativeNetRequest"), false, "manifest must not request declarativeNetRequest");
  assert.ok(manifest.permissions.includes("notifications"), "manifest must include notifications permission");
  assert.doesNotMatch(manifest.description, /白名单/);

  const bg = readFileSync(join(ROOT, "src/background.js"), "utf8");
  assert.match(bg, /chrome\.windows\.onCreated\.addListener/);
  assert.doesNotMatch(bg, /chrome\.windows\.query\s*\(/, "chrome.windows.query does not exist in MV3");
  assert.match(bg, /isClearBrowserDataUrl/);
  assert.match(bg, /maybeNotifyVaultPitfall/);
  assert.doesNotMatch(bg, /syncVaultDnrRules|vault-allow-session-domain|loadSessionAllowDomains/);

  const popupHtml = readFileSync(join(ROOT, "src/popup/popup.html"), "utf8");
  assert.match(popupHtml, /id="vaultChecklist"/);
  assert.doesNotMatch(popupHtml, /vaultStrictToggle|严格仅放行白名单|白名单隔离/);

  const popupJs = readFileSync(join(ROOT, "src/popup/popup.js"), "utf8");
  assert.doesNotMatch(popupJs, /vaultStrictToggle|strictWhitelistOnly|syncVaultDnrRules/);

  const optionsHtml = readFileSync(join(ROOT, "src/options/options.html"), "utf8");
  assert.doesNotMatch(optionsHtml, /vaultAllowAddForm|vaultAllowList|放行白名单/);
});
