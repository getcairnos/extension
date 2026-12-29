// ADR-087 Mechanical Frozen Guards & Unified Exit Status Regression Tests.
// Run: node --test tests/adr087-sentinel.test.mjs
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import { buildContextMenuSpecs } from "../src/lib/context-menu.js";
import { evaluateEnvSelfCheck, resolveEffectiveSelfCheckProfile } from "../src/lib/env-selfcheck.js";
import { resolveUnifiedPurityStatus } from "../src/lib/popup-view.js";
import {
  LAST_SYNCED_ROUTER_THEME_KEY,
  saveThemePref,
  syncThemeFromRouterStatus,
  THEME_PREF_KEY,
} from "../src/lib/theme-pref.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const PAIRING = { routerOrigin: "http://router.cairnos.net", token: "ext-tok-sentinel" };

function collectRepoTextFiles(dir = ROOT, out = []) {
  for (const name of readdirSync(dir)) {
    if (name === ".git" || name === "node_modules" || name === "dist") continue;
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      collectRepoTextFiles(full, out);
    } else if (/\.(?:js|mjs|json|html|css|md|txt)$/.test(name)) {
      out.push({ rel: relative(ROOT, full).replaceAll("\\", "/"), text: readFileSync(full, "utf8") });
    }
  }
  return out;
}

// ---------- 1. Root-Cause Bug Fix: Top Badge & 6-Item Self-Check NEVER Contradict ----------

test("ADR-087: fixed exit offline NEVER shows green badge even if slot.pinned=true or cardData.statusTone=ok", () => {
  const offlineProfile = {
    ok: true,
    exit_profile: {
      bound: true,
      online: false,
      drifted: false,
      fixed_residential: true,
      slot_id: "slot-us-fixed",
      slot_label: "US-Fixed-01",
      exit_ip: "198.51.100.10",
      country_code: "US",
      iana_timezone: "America/Los_Angeles",
    },
  };

  const selfCheck = evaluateEnvSelfCheck({
    pairing: PAIRING,
    rawProfile: offlineProfile,
    browserTimeZone: "America/Los_Angeles",
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: { protected: true, permissionGranted: true, policyValue: "disable_non_proxied_udp" },
  });
  assert.equal(selfCheck.items[0].status, "error");
  assert.equal(selfCheck.items[0].shortValue, "出口离线");

  // Even when route-inspect reports a pinned slot with cardData.statusTone="ok", top badge MUST be red "固定出口离线"!
  const pinnedOverseas = resolveUnifiedPurityStatus({
    pairing: PAIRING,
    cardData: { viewMode: "overseas", statusTone: "ok", statusBadge: "固定出口 · 已绑定", isLocked: true },
    exitProfile: offlineProfile,
    envSelfCheck: selfCheck,
    inspectResult: { ok: true, decision: "slot", slot: { id: "slot-us-fixed", pinned: true, healthy: true } },
  });
  assert.equal(pinnedOverseas.tone, "error");
  assert.equal(pinnedOverseas.text, "固定出口离线");
  assert.equal(pinnedOverseas.exitHealthy, false);
  assert.notEqual(pinnedOverseas.tone, "ok");

  // Even on a domestic direct tab, offline fixed exit MUST surface red "固定出口离线", never green!
  const domesticTabWithOfflineExit = resolveUnifiedPurityStatus({
    pairing: PAIRING,
    cardData: { viewMode: "domestic", statusTone: "ok", statusBadge: "本地直连 · 零绕路" },
    exitProfile: offlineProfile,
    envSelfCheck: selfCheck,
    inspectResult: { ok: true, decision: "direct", slot: null },
  });
  assert.equal(domesticTabWithOfflineExit.tone, "error");
  assert.equal(domesticTabWithOfflineExit.text, "固定出口离线");

  // Even before envSelfCheck finishes, if exitProfile or slot.healthy===false shows offline -> red immediately!
  const earlyOffline = resolveUnifiedPurityStatus({
    pairing: PAIRING,
    cardData: { viewMode: "overseas", statusTone: "ok", statusBadge: "固定出口 · 已绑定", isLocked: true },
    exitProfile: offlineProfile,
    envSelfCheck: null,
    inspectResult: { ok: true, decision: "slot", slot: { id: "slot-us-fixed", pinned: true, healthy: false } },
  });
  assert.equal(earlyOffline.tone, "error");
  assert.equal(earlyOffline.text, "固定出口离线");
});

test("ADR-087: drifted / unbound fixed exit shows red status; healthy 6/6 shows green status", () => {
  const drifted = resolveUnifiedPurityStatus({
    pairing: PAIRING,
    cardData: { viewMode: "overseas", statusTone: "ok", isLocked: true },
    exitProfile: { bound: true, online: true, drifted: true, exit_ip: "198.51.100.99" },
    envSelfCheck: null,
    inspectResult: null,
  });
  assert.equal(drifted.tone, "error");
  assert.equal(drifted.text, "出口 IP 漂移");

  const unbound = resolveUnifiedPurityStatus({
    pairing: PAIRING,
    cardData: { viewMode: "overseas", statusTone: "ok", isLocked: false },
    exitProfile: { bound: false, online: false, drifted: false },
    envSelfCheck: null,
    inspectResult: null,
  });
  assert.equal(unbound.tone, "error");
  assert.equal(unbound.text, "未绑定固定出口");

  const healthyProfile = {
    ok: true,
    exit_profile: {
      ready: true,
      bound: true,
      online: true,
      drifted: false,
      fixed_residential: true,
      exit_ip: "198.51.100.42",
      country_code: "US",
      city: "Los Angeles",
      iana_timezone: "America/Los_Angeles",
    },
  };
  const selfCheckOk = evaluateEnvSelfCheck({
    pairing: PAIRING,
    rawProfile: healthyProfile,
    browserTimeZone: "America/Los_Angeles",
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: { protected: true, permissionGranted: true, policyValue: "disable_non_proxied_udp" },
  });
  const healthy = resolveUnifiedPurityStatus({
    pairing: PAIRING,
    cardData: { viewMode: "overseas", statusTone: "ok", isLocked: true },
    exitProfile: healthyProfile,
    envSelfCheck: selfCheckOk,
    inspectResult: { ok: true, decision: "slot", slot: { pinned: true, healthy: true } },
  });
  assert.equal(healthy.tone, "ok");
  assert.equal(healthy.exitHealthy, true);
  assert.match(healthy.text, /6\/6/);
});

// ---------- 2. ADR-081 Zero Legacy Domain Residue (unified to router.cairnos.net) ----------

test("ADR-081: zero legacy LAN domain residue across entire repository (unified to router.cairnos.net)", () => {
  const legacyDomainRe = new RegExp("\\bcairn\\.l" + "an\\b", "i");
  for (const { rel, text } of collectRepoTextFiles()) {
    assert.doesNotMatch(text, legacyDomainRe, `${rel} still contains legacy domain residue`);
  }
  for (const rel of [
    "src/lib/branding.js",
    "src/lib/host.js",
    "src/popup/popup.html",
    "src/options/options.html",
    "README.md",
  ]) {
    const text = readFileSync(join(ROOT, rel), "utf8");
    assert.match(text, /router\.cairnos\.net/, `${rel} must use canonical router.cairnos.net`);
  }
});

// ---------- 3. ADR-087 Zero-Baggage Removal Guards ----------

test("ADR-087: deleted sidepanel, monitor, resident, open-api, ai-dlp, ai-usage, and empty catalog files leave zero residue", () => {
  const mustNotExist = [
    "src/sidepanel",
    "src/lib/sidepanel-actions.js",
    "src/lib/ai-dlp.js",
    "src/lib/ai-bus.js",
    "src/lib/intent-handoff.js",
    "src/lib/media-attachments.js",
    "src/lib/web-ai-assist.js",
    "src/lib/markdown.js",
    "src/lib/monitor-recipe.js",
    "src/lib/monitor-runner.js",
    "src/lib/monitor-builtin-templates.js",
    "src/lib/feature-hub.js",
    "src/lib/resident-templates.js",
    "src/lib/resident-inspect.js",
    "src/lib/resident-page.js",
    "src/lib/resident-runner.js",
    "src/lib/resident-engine.js",
    "src/lib/resident-state.js",
    "src/lib/resident-line.js",
    "src/lib/resident-keepalive.js",
    "src/lib/open-api.js",
    "src/lib/open-api-log.js",
    "src/options/options-open-api.js",
    "src/lib/ai-usage.js",
    "src/lib/ai-sites-catalog.js",
  ];
  for (const rel of mustNotExist) {
    assert.equal(existsSync(join(ROOT, rel)), false, `${rel} must be completely deleted under ADR-087`);
  }

  const popupHtml = readFileSync(join(ROOT, "src/popup/popup.html"), "utf8");
  assert.match(popupHtml, /@FROZEN\[ADR-087\]/);
  assert.match(popupHtml, /id="purityCard"/);
  assert.match(popupHtml, /id="vaultCard"/);
  assert.match(popupHtml, /id="openDesktopButlerBtn"[^>]*>✨ 打开电脑助手管家</);
  assert.doesNotMatch(popupHtml, /id="siteCard"|id="envSelfCheckCard"|id="monitorCard"|id="moreToolsDetails"|id="dlpGuardPill"/);

  const optionsHtml = readFileSync(join(ROOT, "src/options/options.html"), "utf8");
  assert.doesNotMatch(
    optionsHtml,
    /aiModelPrefsSection|dlpStatusSection|residentTitle|openApiTitle|openApiLogSection|options-open-api\.js/,
  );

  const specs = buildContextMenuSpecs({ role: "admin" });
  const normal = specs.slice(1).filter((s) => (s.type || "normal") === "normal");
  assert.equal(normal.length, 4, "must retain strictly 4 practical context menu items");
  assert.ok(specs.every((s) => Array.isArray(s.contexts) && s.contexts.length === 1 && s.contexts[0] === "page"));
});

// ---------- 4. Cross-Client ui_theme Sync ----------

test("ADR-087: cross-client ui_theme syncs when ui_theme_explicit=true and preserves local choice when false", async () => {
  const mem = new Map([[THEME_PREF_KEY, "light"]]);
  const store = {
    async get(k) {
      return mem.has(k) ? { [k]: mem.get(k) } : {};
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) mem.set(k, v);
    },
  };

  // Explicit false -> do not override local preference
  const noop = await syncThemeFromRouterStatus({ ui_theme: "dark", ui_theme_explicit: false }, store);
  assert.equal(noop.applied, false);
  assert.equal(mem.get(THEME_PREF_KEY), "light");

  // Explicit true -> sync to dark
  const synced = await syncThemeFromRouterStatus({ ui_theme: "dark", ui_theme_explicit: true }, store);
  assert.equal(synced.applied, true);
  assert.equal(synced.mode, "dark");
  assert.equal(mem.get(THEME_PREF_KEY), "dark");

  // Static wiring check across background, popup, and options
  for (const rel of ["src/background.js", "src/popup/popup.js", "src/options/options.js"]) {
    const code = readFileSync(join(ROOT, rel), "utf8");
    assert.match(code, /syncThemeFromRouterStatus/, `${rel} must wire cross-client ui_theme sync`);
    assert.match(code, /ui_theme_explicit/, `${rel} must check ui_theme_explicit`);
  }

  // HIGH-1 dedup: user manually switches to light while router stays dark -> subsequent poll must NOT revert
  await saveThemePref("light", store);
  assert.equal(mem.get(THEME_PREF_KEY), "light");
  assert.equal(mem.get(LAST_SYNCED_ROUTER_THEME_KEY), "dark");
  const repeatDark = await syncThemeFromRouterStatus({ ui_theme: "dark", ui_theme_explicit: true }, store);
  assert.equal(repeatDark.applied, false);
  assert.equal(mem.get(THEME_PREF_KEY), "light");

  // When router genuinely changes to auto -> extension follows
  const routerChanged = await syncThemeFromRouterStatus({ ui_theme: "auto", ui_theme_explicit: true }, store);
  assert.equal(routerChanged.applied, true);
  assert.equal(mem.get(THEME_PREF_KEY), "auto");
  assert.equal(mem.get(LAST_SYNCED_ROUTER_THEME_KEY), "auto");
});

// ---------- 5. Adversarial Review Regression Guards (HIGH-2, MED-1, MED-2) ----------

test("ADR-087 review fixes: forceProfile clears stale cache (no fake green), site-slot outage aligns top+item, tab listeners & vault switch CSS", () => {
  // HIGH-2: forceProfile=true + null fresh profile -> null effective profile -> red top badge + red exit item
  const staleProfile = { ok: true, ready: true, bound: true, online: true, fixed_residential: true, exit_ip: "198.51.100.42" };
  const effective = resolveEffectiveSelfCheckProfile({ forceProfile: true, freshProfile: null, cachedProfile: staleProfile });
  assert.equal(effective, null);
  const failedCheck = evaluateEnvSelfCheck({ pairing: PAIRING, rawProfile: effective });
  const failedHeader = resolveUnifiedPurityStatus({
    pairing: PAIRING,
    cardData: { viewMode: "overseas", statusTone: "ok", isLocked: true },
    exitProfile: effective,
    envSelfCheck: failedCheck,
  });
  assert.equal(failedCheck.items[0].status, "error");
  assert.equal(failedHeader.tone, "error");
  assert.notEqual(failedHeader.tone, "ok");

  // MED-1: site-level independent slot offline -> both top pill and item #1 agree error
  const siteOfflineInspect = {
    ok: true,
    decision: "slot",
    slot: { id: "slot-alt", label: "Alt-Exit", exit_ip: "203.0.113.7", healthy: false, pinned: true },
  };
  const siteCheck = evaluateEnvSelfCheck({
    pairing: PAIRING,
    rawProfile: staleProfile,
    inspectResult: siteOfflineInspect,
    browserTimeZone: "UTC",
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: { protected: true, permissionGranted: true, policyValue: "disable_non_proxied_udp" },
  });
  const siteHeader = resolveUnifiedPurityStatus({
    pairing: PAIRING,
    cardData: { viewMode: "overseas", statusTone: "ok", isLocked: true },
    exitProfile: staleProfile,
    envSelfCheck: siteCheck,
    inspectResult: siteOfflineInspect,
  });
  assert.equal(siteCheck.items[0].status, "error");
  assert.equal(siteHeader.tone, "error");
  assert.equal(siteHeader.text, "固定出口离线");

  // Static guards for popup.js / popup.html / popup.css
  const popupJs = readFileSync(join(ROOT, "src/popup/popup.js"), "utf8");
  assert.match(popupJs, /fallbackProfile\s*=\s*forceProfile\s*\?\s*null/);
  assert.match(popupJs, /ui\.lastRawExitProfile\s*=\s*null/);
  assert.match(popupJs, /function recomputePurityUI\(/);
  assert.match(popupJs, /chrome\.tabs\.onActivated\.addListener/);
  assert.match(popupJs, /chrome\.tabs\.onUpdated\.addListener/);
  assert.equal((popupJs.match(/function scheduleActiveTabRefresh/g) || []).length, 1);
  assert.equal((popupJs.match(/chrome\.tabs\.onActivated\.addListener\(/g) || []).length, 1);
  assert.equal((popupJs.match(/chrome\.tabs\.onUpdated\.addListener\(/g) || []).length, 1);
  assert.equal(/\b(?:await|return)\s+function\s+scheduleActiveTabRefresh/.test(popupJs), false);
  const localViewSlice = popupJs.slice(popupJs.indexOf("function renderLocalPageView()"), popupJs.indexOf("function renderLocalPageView()") + 260);
  assert.match(localViewSlice, /recomputePurityUI\(\)/);

  const popupHtml = readFileSync(join(ROOT, "src/popup/popup.html"), "utf8");
  assert.match(popupHtml, /id="vaultEnableToggle"[^>]*class="vault-switch-input"/);
  assert.doesNotMatch(popupHtml, /feature-hub-toggle/);

  const popupCss = readFileSync(join(ROOT, "src/popup/popup.css"), "utf8");
  assert.match(popupCss, /\.vault-switch-input\s*\{/);
  assert.match(popupCss, /\.vault-switch-input:checked::after\s*\{/);
  // Narrow 380px viewport (365px with Windows 15px vertical scrollbar) zero-overflow, right breathing padding & circular dot guards
  assert.match(popupCss, /body\s*\{[^}]*min-width:\s*0;[^}]*overflow-x:\s*hidden;/s);
  assert.match(popupCss, /\.bar\s*\{[^}]*padding:\s*10px\s+15px\s+10px\s+12px;/s);
  assert.match(popupCss, /main\s*\{[^}]*padding:\s*10px\s+15px\s+14px\s+12px;/s);
  assert.match(popupCss, /\.brand-footer\s*\{[^}]*padding:\s*4px\s+4px\s+0\s+2px;/s);
  assert.match(popupCss, /\.card\s*\{[^}]*min-width:\s*0;[^}]*box-sizing:\s*border-box;/s);
  for (const dotRe of [
    /\.auth-status\s+\.status-dot\s*\{[^}]*flex-shrink:\s*0;[^}]*border-radius:\s*50%;/s,
    /\.status-pill\s+\.dot\s*\{[^}]*flex-shrink:\s*0;[^}]*border-radius:\s*50%;/s,
    /\.vault-light-dot\s*\{[^}]*flex-shrink:\s*0;[^}]*border-radius:\s*50%;/s,
    /\.vault-check-dot\s*\{[^}]*flex-shrink:\s*0;[^}]*border-radius:\s*50%;/s,
  ]) {
    assert.match(popupCss, dotRe, `status dot rule must enforce flex-shrink: 0 and circular border-radius: ${dotRe}`);
  }

  // Card 2 anti-incognito/cookie guardrail copy stays concise (fits 365px without ellipsis truncation)
  const vaultJs = readFileSync(join(ROOT, "src/lib/ai-vault.js"), "utf8");
  assert.match(vaultJs, /护栏就绪 · 勿无痕\/清 Cookie/);
  assert.match(vaultJs, /已开启 · 勿无痕\/清 Cookie/);
  assert.doesNotMatch(vaultJs, /护栏就绪 · 勿用无痕 \/ 勿清 Cookie/);
});
