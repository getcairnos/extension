// ADR-076 Mechanical SSOT Red-Light Guards for CairnOS Browser Assistant (Wave 3-B).
// Run: node --test tests/ssot-guards.test.mjs
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import {
  DLP_MODES,
  DlpSessionVault,
  evaluateDlpBeforeSend,
  formatDlpGuardPillState,
  isValidBankCardPrefix,
  isValidCnIdCard,
  mergeDlpPolicies,
  normalizeDlpPolicy,
  restoreDlpText,
  sanitizeDlpAlertPayload,
} from "../src/lib/ai-dlp.js";
import {
  canonicalizeGroupId,
  DEFAULT_HIGH_RISK_DOMAINS,
  extractRouterProtectedGroups,
  findGroupById,
  findHighRiskGroup,
  HIGH_RISK_SITE_GROUPS,
  isProtectedDomain,
  OVERSEAS_AI_MAIN_SITES,
  OVERSEAS_AI_PROTECTED_DOMAINS,
} from "../src/lib/ai-sites-catalog.js";
import { evaluateVaultHealth, normalizeExitProfile } from "../src/lib/ai-vault.js";
import { buildRouteDetailsCardData } from "../src/lib/context-menu.js";
import { evaluateEnvSelfCheck } from "../src/lib/env-selfcheck.js";
import { COMMON_ROUTER_ORIGINS } from "../src/lib/host.js";
import { shouldShowEnvRow } from "../src/lib/popup-view.js";
import { fetchAiDlpPolicy, reportAiDlpAlert } from "../src/lib/router-api.js";
import { runLocalWebRTCProbe } from "../src/lib/webrtc-probe.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

function collectSourceFiles(dir = join(ROOT, "src"), out = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      collectSourceFiles(full, out);
    } else if (/\.(?:js|mjs|html|css)$/.test(name)) {
      out.push({
        rel: relative(ROOT, full).replaceAll("\\", "/"),
        text: readFileSync(full, "utf8"),
      });
    }
  }
  return out;
}

// ---------- 1. P0-02: DLP No-False-Green, PolicyExport Schema, Bridge Endpoints & Detection Rules ----------

test("ADR-076 / P0-02: DLP never lights false-green when uninstalled, stopped, off, or uninitialized", () => {
  // Uninstalled plugin envelope from GET /api/ext/dlp/policy
  const uninstalled = normalizeDlpPolicy(
    { ok: true, plugin_id: "native-ai-dlp", installed: false, running: false, policy: null },
    "router",
  );
  assert.equal(uninstalled.enabled, false);
  assert.equal(uninstalled.mode, DLP_MODES.OFF);
  assert.equal(uninstalled.installed, false);
  assert.equal(uninstalled.running, false);

  // Installed but stopped
  const stopped = normalizeDlpPolicy(
    { ok: true, plugin_id: "native-ai-dlp", installed: true, running: false, policy: null },
    "router",
  );
  assert.equal(stopped.enabled, false);
  assert.equal(stopped.mode, DLP_MODES.OFF);
  assert.equal(stopped.installed, true);
  assert.equal(stopped.running, false);

  // Explicitly mode="off"
  const offMode = normalizeDlpPolicy(
    { ok: true, installed: true, running: true, policy: { mode: "off", secret_asset_guard: true } },
    "router",
  );
  assert.equal(offMode.enabled, false);
  assert.equal(offMode.mode, DLP_MODES.OFF);

  // Merge with unset local policy MUST NOT fabricate auto_mask
  const mergedUninstalled = mergeDlpPolicies(
    { ok: true, installed: false, running: false, policy: null },
    null,
  );
  assert.equal(mergedUninstalled.enabled, false);
  assert.equal(mergedUninstalled.mode, DLP_MODES.OFF);

  // Pill states for null / uninstalled / stopped / off are NEVER green ("ok")
  for (const state of [null, undefined, uninstalled, stopped, offMode, mergedUninstalled]) {
    const pill = formatDlpGuardPillState(state);
    assert.equal(pill.active, false);
    assert.notEqual(pill.tone, "ok");
    assert.doesNotMatch(pill.className, /\bok\b/);
    assert.match(pill.title, /AI 侧栏对话/);
  }

  // Active running policy renders honest tone & scope
  const activeAuto = normalizeDlpPolicy(
    {
      ok: true,
      installed: true,
      running: true,
      policy: {
        plugin_id: "native-ai-dlp",
        version: "1.0.0",
        revision: 7,
        mode: "auto_mask",
        secret_asset_guard: true,
        privacy_biz_mask: true,
        custom_confidential_terms: ["内部代号Alpha", "机密报价单"],
        zero_body_retention: true,
        no_https_mitm: true,
      },
    },
    "router",
  );
  assert.equal(activeAuto.enabled, true);
  assert.equal(activeAuto.mode, DLP_MODES.AUTO_MASK);
  assert.equal(activeAuto.installed, true);
  assert.equal(activeAuto.running, true);
  assert.equal(activeAuto.categories.api_key, true);
  assert.equal(activeAuto.categories.cn_id_card, true);
  assert.deepEqual(activeAuto.customTerms, ["内部代号Alpha", "机密报价单"]);

  const activePill = formatDlpGuardPillState(activeAuto);
  assert.equal(activePill.active, true);
  assert.equal(activePill.tone, "ok");
  assert.match(activePill.text, /侧栏隐私/);

  // Static guards: popup.html does NOT hardcode green pill; popup.js actually fetches and assigns ui.dlpPolicy
  const popupHtml = readFileSync(join(ROOT, "src/popup/popup.html"), "utf8");
  assert.doesNotMatch(popupHtml, /id="dlpGuardPill"[^>]*class="[^"]*\bok\b/);
  const popupJs = readFileSync(join(ROOT, "src/popup/popup.js"), "utf8");
  assert.match(popupJs, /fetchAiDlpPolicy/);
  assert.match(popupJs, /ui\.dlpPolicy\s*=/);
  assert.doesNotMatch(popupJs, /ui\.dlpPolicy\s*&&\s*ui\.dlpPolicy\.mode\)\s*\|\|\s*["']auto_mask["']/);

  // Offline / network sync failure and legacy 404 MUST NOT misreport "router plugin not installed"
  const offlineMerged = mergeDlpPolicies({ syncError: true }, null);
  assert.equal(offlineMerged.enabled, false);
  assert.equal(offlineMerged.syncError, true);
  const offlinePill = formatDlpGuardPillState(offlineMerged);
  assert.equal(offlinePill.active, false);
  assert.equal(offlinePill.tone, "muted");
  assert.match(offlinePill.text, /暂无法同步/);
  assert.doesNotMatch(offlinePill.title, /未安装/);

  const legacyMerged = mergeDlpPolicies({ legacyUnsupported: true }, null);
  assert.equal(legacyMerged.enabled, false);
  assert.equal(legacyMerged.legacyUnsupported, true);
  const legacyPill = formatDlpGuardPillState(legacyMerged);
  assert.equal(legacyPill.active, false);
  assert.equal(legacyPill.tone, "muted");
  assert.match(legacyPill.text, /待升级/);
  assert.doesNotMatch(legacyPill.title, /未安装/);

  // Options DLP race & ADR-024 guard: syncDlpStatusUI must always read fresh loadPairing(), never stale currentPairing
  const optionsJs = readFileSync(join(ROOT, "src/options/options.js"), "utf8");
  assert.doesNotMatch(optionsJs, /currentPairing\s*\|\|\s*\(await loadPairing/, "syncDlpStatusUI must not prefer stale currentPairing");
  const forgetBlock = optionsJs.slice(optionsJs.indexOf('$("forgetBtn").addEventListener'), optionsJs.indexOf('$("forgetBtn").addEventListener') + 600);
  assert.match(forgetBlock, /syncDlpStatusUI\(\)/, "forgetBtn must refresh DLP status on unpair");
  const openDlpBlock = optionsJs.slice(optionsJs.indexOf('$("openRouterDlpBtn")'), optionsJs.indexOf('$("openRouterDlpBtn")') + 500);
  assert.match(openDlpBlock, /loadPairing\(/, "openRouterDlpBtn must validate fresh pairing/role");
  assert.match(openDlpBlock, /isMemberRole\(/, "openRouterDlpBtn must enforce ADR-024 member restriction");
});

test("ADR-076 / P0-02: PolicyExport secret_asset_guard / privacy_biz_mask toggles, cn_id_card (GB 11643-1999), github_pat_, and bank card prefix guard", () => {
  // 1. PolicyExport group toggles map cleanly onto fine-grained categories
  const onlySecrets = normalizeDlpPolicy({
    installed: true,
    running: true,
    policy: {
      mode: "strict_block",
      secret_asset_guard: true,
      privacy_biz_mask: false,
      custom_confidential_terms: ["ProjectX"],
    },
  });
  assert.equal(onlySecrets.mode, DLP_MODES.STRICT_BLOCK);
  assert.equal(onlySecrets.categories.api_key, true);
  assert.equal(onlySecrets.categories.private_key, true);
  assert.equal(onlySecrets.categories.bank_card, true);
  assert.equal(onlySecrets.categories.cn_id_card, false);
  assert.equal(onlySecrets.categories.phone, false);
  assert.equal(onlySecrets.categories.custom_term, false);

  // 2. GB 11643-1999 18-digit Chinese ID card validation (strict checksum + calendar date)
  assert.equal(isValidCnIdCard("11010519491231002X"), true);
  assert.equal(isValidCnIdCard("11010519491231002x"), true);
  assert.equal(isValidCnIdCard("110105194912310021"), false, "invalid checksum digit must be rejected");
  assert.equal(isValidCnIdCard("11010519990230002X"), false, "impossible Feb 30 date must be rejected");
  assert.equal(isValidCnIdCard("123456789012345678"), false, "arbitrary 18-digit number must not match");

  // 3. Bank card prefix convergence prevents false positives on ordinary order/tracking numbers
  assert.equal(isValidBankCardPrefix("4532015112830366"), true); // Visa
  assert.equal(isValidBankCardPrefix("6222021001112345678"), true); // UnionPay
  assert.equal(isValidBankCardPrefix("5105105105105100"), true); // Mastercard
  assert.equal(isValidBankCardPrefix("1000000000000008"), false); // Prefix 1 (non-card)
  assert.equal(isValidBankCardPrefix("8888123456789012"), false); // Prefix 8 (non-card)
  assert.equal(isValidBankCardPrefix("9999000011112222"), false); // Prefix 9 (non-card)

  // 4. End-to-end mask + restore for cn_id_card and fine-grained GitHub PAT
  // Assemble synthetic PAT dynamically so static pure-white secret scanners stay 0-violation clean.
  const syntheticGhPat = ["github", "pat", "11ABCDEFGHIJ0123456789_xyz"].join("_");
  const validId = "11010519491231002X";
  const fakeOrderNum = "9000000000000001"; // Luhn-valid (sum=10) but starts with 9 (not a payment card)
  const sample = `身份证 ${validId}，令牌 ${syntheticGhPat}，订单号 ${fakeOrderNum}`;
  const vault = new DlpSessionVault();
  const evalRes = evaluateDlpBeforeSend(
    sample,
    { installed: true, running: true, policy: { mode: "auto_mask", secret_asset_guard: true, privacy_biz_mask: true } },
    vault,
    { siteHost: "app.example.org" },
  );
  assert.equal(evalRes.action, "mask");
  assert.equal(evalRes.hits.length, 2);
  assert.ok(evalRes.hits.some((h) => h.category === "cn_id_card"));
  assert.ok(evalRes.hits.some((h) => h.category === "api_key"));
  assert.equal(evalRes.sanitizedText.includes(validId), false);
  assert.equal(evalRes.sanitizedText.includes(syntheticGhPat), false);
  assert.equal(evalRes.sanitizedText.includes(fakeOrderNum), true, "non-card prefix 9 must not be masked");
  assert.equal(restoreDlpText(evalRes.sanitizedText, vault), sample);

  // 5. Gansu/Xinjiang 18-digit CN ID card starting with 62/65 must classify as cn_id_card, NEVER bank_card
  const gansuId = "620102199001011057";
  assert.equal(isValidCnIdCard(gansuId), true);
  const gansuEval = evaluateDlpBeforeSend(
    `用户身份证：${gansuId}`,
    {
      mode: DLP_MODES.AUTO_MASK,
      categories: { api_key: true, private_key: true, bank_card: true, cn_id_card: true, phone: true, custom_term: true },
    },
    new DlpSessionVault(),
    { siteHost: "app.example.org" },
  );
  assert.equal(gansuEval.action, "mask");
  assert.equal(gansuEval.hits.length, 1);
  assert.equal(gansuEval.hits[0].category, "cn_id_card", "62-prefix 18-digit ID card must be cn_id_card, not bank_card");

  // 6. Router POST /api/ext/dlp/alerts payload has canonical fields & zero forbidden body keys
  const alert = sanitizeDlpAlertPayload(evalRes.alertSummary);
  assert.equal(alert.domain, "app.example.org");
  assert.equal(alert.action, "masked");
  assert.equal(alert.risk_level, "high");
  assert.equal(alert.match_count, 2);
  assert.ok(alert.categories.includes("cn_id_card"));
  for (const forbidden of ["text", "prompt", "body", "content", "raw_text", "message_body", "snippet", "secret"]) {
    assert.equal(forbidden in alert, false, `alert payload must never carry forbidden field "${forbidden}"`);
  }
});

test("ADR-076 / P0-02: router-api uses /api/ext/dlp/* and /api/ext/monitor/* with zero admin-cookie DLP route or dead /api/plugins/monitor", async () => {
  const routerApiSrc = readFileSync(join(ROOT, "src/lib/router-api.js"), "utf8");
  assert.doesNotMatch(routerApiSrc, /\/api\/plugins\/native-ai-dlp\/ui\/api/, "DLP must not blindly hit admin-cookie UI route");
  assert.doesNotMatch(routerApiSrc, /["']\/api\/plugins\/monitor["']/, "dead /api/plugins/monitor prefix must be removed");

  const origFetch = globalThis.fetch;
  const seen = [];
  globalThis.fetch = async (url, init) => {
    seen.push({ path: new URL(url).pathname, method: init.method, token: init.headers["X-Ext-Token"] });
    return new Response(JSON.stringify({ ok: true, installed: true, running: true, policy: { mode: "auto_mask" } }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    await fetchAiDlpPolicy({ routerOrigin: "http://192.168.123.1", token: "ext-tok-1" });
    await reportAiDlpAlert(
      { mode: "strict_block", site_host: "app.example.org", matched_categories: ["cn_id_card"], matched_count: 1 },
      { routerOrigin: "http://192.168.123.1", token: "ext-tok-1" },
    );
    assert.deepEqual(seen, [
      { path: "/api/ext/dlp/policy", method: "GET", token: "ext-tok-1" },
      { path: "/api/ext/dlp/alerts", method: "POST", token: "ext-tok-1" },
    ]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

// ---------- 2. P1-02: US-West Exit + US-East Browser Timezone -> All 3 Cards Consistently Flag Anomaly ----------

test("ADR-076 / P1-02: US-West exit (America/Los_Angeles) + US-East browser (America/New_York) flags anomaly across ALL 3 cards", () => {
  const pairing = { routerOrigin: "http://192.168.123.1", token: "ext-tok" };
  const rawExitProfile = {
    ok: true,
    ready: true,
    fixed_residential: true,
    bound: true,
    online: true,
    drifted: false,
    slot_id: "slot-us-west",
    slot_label: "固定业务出口 #1",
    exit_ip: "198.51.100.42",
    country_code: "US",
    city: "Los Angeles",
    iana_timezone: "America/Los_Angeles",
    recommended_languages: "en-US,en;q=0.9",
    language_tags: ["en-US", "en"],
  };
  const normProfile = normalizeExitProfile(rawExitProfile);
  assert.equal(normProfile.ianaTimezone, "America/Los_Angeles");
  assert.equal(normProfile.recommendedLanguages, "en-US,en;q=0.9");
  assert.deepEqual(normProfile.languageTags, ["en-US", "en"]);

  // Card 1: #siteCard (buildRouteDetailsCardData) with router-served protected group
  const routerGroups = [{ id: "team_ai", name: "Team AI", domains: ["workspace.example.org"] }];
  const siteCard = buildRouteDetailsCardData({
    host: "workspace.example.org",
    paired: true,
    routerGroups,
    exitProfile: rawExitProfile,
    browserTimeZone: "America/New_York",
    browserLanguage: "en-US",
    preflight: { ok: true, is_locked: true, dns_protected: true },
    inspectResult: {
      ok: true,
      decision: "slot",
      slot: { label: "US-West-01", exit_ip: "198.51.100.42", exit_country: "US", exit_city: "Los Angeles", pinned: true },
    },
  });
  assert.equal(siteCard.envCheckTone, "warn", "#siteCard must NOT show green ok on US-West vs US-East TZ mismatch");
  assert.match(siteCard.envCheckText, /America\/New_York ≠ America\/Los_Angeles/);
  assert.equal(shouldShowEnvRow(siteCard), true, "#siteCard must visibly render #envRow warning");

  // Card 2: #vaultCard (evaluateVaultHealth)
  const vaultHealth = evaluateVaultHealth({
    pairing,
    exitProfile: rawExitProfile,
    browserTimeZone: "America/New_York",
    riskyExtensions: [],
  });
  assert.equal(vaultHealth.status, "red");
  assert.equal(vaultHealth.code, "timezone_mismatch");

  // Card 3: #envSelfCheckCard (evaluateEnvSelfCheck)
  const selfCheck = evaluateEnvSelfCheck({
    pairing,
    rawProfile: rawExitProfile,
    browserTimeZone: "America/New_York",
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: { protected: true, permissionGranted: true, policyValue: "disable_non_proxied_udp" },
  });
  const tzItem = selfCheck.items.find((it) => it.key === "timezone");
  assert.equal(tzItem.status, "error");
  assert.equal(tzItem.shortValue, "America/New_York ≠ America/Los_Angeles");
  assert.equal(selfCheck.summary.overallTone, "error");

  // Control check: when browser aligns to America/Los_Angeles (or US/Pacific alias), ALL 3 cards agree green!
  const alignedSiteCard = buildRouteDetailsCardData({
    host: "app.example.org",
    paired: true,
    exitProfile: rawExitProfile,
    browserTimeZone: "US/Pacific",
    browserLanguage: "en-US",
    preflight: { ok: true, is_locked: true, dns_protected: true },
    inspectResult: {
      ok: true,
      decision: "slot",
      slot: { label: "固定业务出口 #1", exit_ip: "198.51.100.42", exit_country: "US", exit_city: "Los Angeles", pinned: true },
    },
  });
  assert.equal(alignedSiteCard.envCheckTone, "ok");
  assert.equal(
    evaluateVaultHealth({ pairing, exitProfile: rawExitProfile, browserTimeZone: "US/Pacific", riskyExtensions: [] }).status,
    "green",
  );
  assert.equal(
    evaluateEnvSelfCheck({
      pairing,
      rawProfile: rawExitProfile,
      browserTimeZone: "US/Pacific",
      browserLanguage: "en-US",
      browserLocale: "en-US",
      webrtcPolicyState: { protected: true, permissionGranted: true, policyValue: "disable_non_proxied_udp" },
    }).summary.overallTone,
    "ok",
  );

  // Cross-country split-routing guard: device exitProfile is US-West (America/Los_Angeles + en-US),
  // but current site is routed via Japan (JP) slot -> MUST evaluate against JP, NOT inherit US exitProfile!
  const jpWithUsBrowser = buildRouteDetailsCardData({
    host: "workspace.example.org",
    paired: true,
    routerGroups,
    exitProfile: rawExitProfile,
    browserTimeZone: "America/Los_Angeles",
    browserLanguage: "en-US",
    preflight: { ok: true, is_locked: true, dns_protected: true },
    inspectResult: {
      ok: true,
      decision: "slot",
      slot: { id: "slot-jp-1", label: "JP-Fixed-01", exit_ip: "203.0.113.88", exit_country: "JP", pinned: true },
    },
  });
  assert.equal(jpWithUsBrowser.envCheckTone, "warn", "JP-routed site with US browser must flag mismatch, not inherit US exitProfile");
  assert.match(jpWithUsBrowser.envCheckText, /America\/Los_Angeles.*JP/);

  const jpWithJpBrowser = buildRouteDetailsCardData({
    host: "workspace.example.org",
    paired: true,
    routerGroups,
    exitProfile: rawExitProfile,
    browserTimeZone: "Asia/Tokyo",
    browserLanguage: "ja-JP",
    preflight: { ok: true, is_locked: true, dns_protected: true },
    inspectResult: {
      ok: true,
      decision: "slot",
      slot: { id: "slot-jp-1", label: "JP-Fixed-01", exit_ip: "203.0.113.88", exit_country: "JP", pinned: true },
    },
  });
  assert.equal(jpWithJpBrowser.envCheckTone, "ok", "JP-routed site with Asia/Tokyo + ja-JP browser must evaluate green");
  assert.equal(jpWithJpBrowser.envCheckText, "时区与语言一致");

  // Same-country different-slot guard: device exitProfile is slot-us-west, site is pinned to slot-us-east (US)
  // -> must NOT force slot-us-west's America/Los_Angeles onto slot-us-east!
  const usEastSlot = buildRouteDetailsCardData({
    host: "workspace.example.org",
    paired: true,
    routerGroups,
    exitProfile: rawExitProfile,
    browserTimeZone: "America/New_York",
    browserLanguage: "en-US",
    preflight: { ok: true, is_locked: true, dns_protected: true },
    inspectResult: {
      ok: true,
      decision: "slot",
      slot: { id: "slot-us-east", label: "固定业务出口 #2", exit_ip: "198.51.100.99", exit_country: "US", pinned: true },
    },
  });
  assert.equal(usEastSlot.envCheckTone, "ok", "different US slot should not falsely inherit slot-us-west LA timezone");
});

// ---------- 3. P1-01: Single High-Risk AI Sites Catalog ----------

test("ADR-076 / P1-01: ai-sites-catalog.js is pure-white empty baseline and 100% router protected-list driven", () => {
  assert.deepEqual(HIGH_RISK_SITE_GROUPS, []);
  assert.deepEqual(DEFAULT_HIGH_RISK_DOMAINS, []);
  assert.deepEqual(OVERSEAS_AI_MAIN_SITES, []);
  assert.deepEqual(OVERSEAS_AI_PROTECTED_DOMAINS, []);
  assert.equal(findHighRiskGroup("app.example.org"), null);
  assert.equal(isProtectedDomain("app.example.org", [], [], null), false);

  // Router-supplied groups from GET /api/ext/guard/protected-list ("high_risk_groups" canonical field + "groups" fallback) drive matching
  const routerPayload = {
    ok: true,
    locked_domains: [],
    high_risk_domains: ["router-ai.example.org"],
    high_risk_groups: [
      {
        id: "custom_ai",
        aliases: ["corp_ai"],
        name: "Router Custom AI",
        domains: ["router-ai.example.org"],
      },
    ],
  };
  const extractedGroups = extractRouterProtectedGroups(routerPayload);
  assert.equal(extractedGroups.length, 1);
  assert.equal(findGroupById("corp_ai", extractedGroups)?.id, "custom_ai");
  assert.equal(findHighRiskGroup("app.router-ai.example.org", extractedGroups)?.id, "custom_ai");
  assert.equal(isProtectedDomain("app.router-ai.example.org", [], [], extractedGroups), true);
  assert.equal(extractRouterProtectedGroups({ groups: [{ id: "legacy_g", domains: ["leg.example.org"] }] }).length, 1);

  // Static guard: background.js reads high_risk_groups via extractRouterProtectedGroups & threads exitProfile in runContextCopySanitizedDiag
  const bgSrc = readFileSync(join(ROOT, "src/background.js"), "utf8");
  assert.match(bgSrc, /groups:\s*extractRouterProtectedGroups\(res\)/);
  const copyDiagStart = bgSrc.indexOf("async function runContextCopySanitizedDiag");
  assert.ok(copyDiagStart > 0);
  const copyDiagSlice = bgSrc.slice(copyDiagStart, copyDiagStart + 1400);
  assert.match(copyDiagSlice, /syncGuardProtectedList\(false\)/, "runContextCopySanitizedDiag must read cached router groups");
  assert.match(copyDiagSlice, /syncVaultExitProfile\(false\)/, "runContextCopySanitizedDiag must read cached exitProfile");
  assert.match(copyDiagSlice, /findHighRiskGroup\(host,\s*routerGroups\)/);
  assert.match(copyDiagSlice, /exitProfile,/);

  // Static SSOT guard: preflight-guard.js and ai-vault.js import from ai-sites-catalog.js with zero hardcoded foreign domains
  const pgSrc = readFileSync(join(ROOT, "src/lib/preflight-guard.js"), "utf8");
  const vaultSrc = readFileSync(join(ROOT, "src/lib/ai-vault.js"), "utf8");
  assert.match(pgSrc, /from\s+["']\.\/ai-sites-catalog\.js["']/);
  assert.match(vaultSrc, /from\s+["']\.\/ai-sites-catalog\.js["']/);

  // Regression guard: popup.js handleGuardLockAction and all buildRouteDetailsCardData calls pass ui.routerGroups
  const popupSrc = readFileSync(join(ROOT, "src/popup/popup.js"), "utf8");
  const lockStart = popupSrc.indexOf("async function handleGuardLockAction");
  assert.ok(lockStart > 0);
  const lockSlice = popupSrc.slice(lockStart, lockStart + 900);
  assert.match(lockSlice, /findHighRiskGroup\(ui\.host,\s*ui\.routerGroups\)/, "handleGuardLockAction must pass ui.routerGroups so extraDomains is populated");
  const cardMatches = [...popupSrc.matchAll(/buildRouteDetailsCardData\(\{[\s\S]*?\}\)/g)];
  assert.ok(cardMatches.length >= 4);
  for (const m of cardMatches) {
    assert.match(m[0], /routerGroups:\s*ui\.routerGroups/, "every popup buildRouteDetailsCardData call must pass routerGroups: ui.routerGroups");
  }
});

// ---------- 4. P1-03 & P1-02: storage-keys.js & webrtc-probe.js Zero-Duplication Guards ----------

test("ADR-076 / P1-03 & P1-02: zero duplicate storage key literals and single RTCPeerConnection probe in webrtc-probe.js", async () => {
  const files = collectSourceFiles();
  const guardedLiterals = [
    "notifications:latest",
    "sidepanel:pending_action",
    "ai_dlp_policy_v1",
    "guard_protected_list_v1",
    "ai_vault_settings_v1",
    "webrtc:guard_pref",
    "slow:",
    "inspect:",
    "consistency:",
    "lastRouterOrigin",
    "instance_id",
  ];
  for (const lit of guardedLiterals) {
    const hits = files.filter((f) => f.text.includes(`"${lit}"`) || f.text.includes(`'${lit}'`)).map((f) => f.rel);
    assert.deepEqual(hits, ["src/lib/storage-keys.js"], `storage key literal "${lit}" duplicated in: ${hits.join(", ")}`);
  }

  // Zero duplicate RTCPeerConnection outside src/lib/webrtc-probe.js
  const rtcFiles = files.filter((f) => /\bRTCPeerConnection\b/.test(f.text)).map((f) => f.rel);
  assert.deepEqual(rtcFiles, ["src/lib/webrtc-probe.js"], `RTCPeerConnection must live ONLY in src/lib/webrtc-probe.js (found in: ${rtcFiles.join(", ")})`);

  // Zero raw changes.pairing literals across src/ (must use changes[PAIRING_STORAGE_KEY])
  const rawPairingChangeFiles = files.filter((f) => /\bchanges\.pairing\b/.test(f.text)).map((f) => f.rel);
  assert.deepEqual(rawPairingChangeFiles, [], `changes.pairing must use changes[PAIRING_STORAGE_KEY] (found in: ${rawPairingChangeFiles.join(", ")})`);

  // Unpair resets DLP state & zero dead vaultPermHint / vaultGrantPermBtn DOM refs in popup.js
  const popupJs = readFileSync(join(ROOT, "src/popup/popup.js"), "utf8");
  assert.doesNotMatch(popupJs, /vaultPermHint|vaultGrantPermBtn|requestVaultOptionalPermissions/, "dead Vault DOM refs must be removed from popup.js");
  assert.match(popupJs, /ui\.pairing\s*=\s*null;\s*ui\.dlpPolicy\s*=\s*null;\s*renderDlpGuardPill\(\)/);

  // In-page route card WebRTC pill stays compact ("WebRTC") and avoids misleading clickable copy
  const cmSrc = readFileSync(join(ROOT, "src/lib/context-menu.js"), "utf8");
  const cardIdx = cmSrc.indexOf("export function showCairnRouteCardInPage");
  assert.ok(cardIdx > 0);
  const cardSlice = cmSrc.slice(cardIdx);
  assert.match(cardSlice, /formatCardWebRTC/);
  assert.match(cardSlice, /可在主面板一键开启防泄露/);

  // Verify runLocalWebRTCProbe enforces strictly iceServers: []
  let seenConfig = null;
  class FakePeerConnection {
    constructor(cfg) {
      seenConfig = cfg;
      this.onicecandidate = null;
    }
    createDataChannel() {}
    async createOffer() {
      return { type: "offer", sdp: "" };
    }
    async setLocalDescription() {
      if (this.onicecandidate) {
        this.onicecandidate({
          candidate: { candidate: "candidate:1 1 udp 2122260223 192.168.123.88 54321 typ host" },
        });
      }
    }
    close() {}
  }
  const probeRes = await runLocalWebRTCProbe({ RTCPeerConnectionCtor: FakePeerConnection, timeoutMs: 80 });
  assert.deepEqual(seenConfig, { iceServers: [] }, "WebRTC probe MUST pass strictly iceServers: []");
  assert.equal(probeRes.status, "leaked");
  assert.equal(probeRes.leaked, true);
});

// ---------- 5. P1-04 (ADR-068): Default Router Gateway Order & Placeholder Alignment ----------

test("ADR-076 / ADR-068: COMMON_ROUTER_ORIGINS starts with cairn.lan then 192.168.123.1 and UI placeholders align", () => {
  assert.deepEqual(COMMON_ROUTER_ORIGINS, [
    "http://cairn.lan",
    "http://192.168.123.1",
    "http://192.168.1.1",
    "http://192.168.100.1",
    "http://192.168.31.1",
  ]);
  for (const rel of [
    "src/popup/popup.html",
    "src/popup/popup.js",
    "src/sidepanel/sidepanel.html",
    "src/sidepanel/sidepanel.js",
  ]) {
    const text = readFileSync(join(ROOT, rel), "utf8");
    assert.doesNotMatch(text, new RegExp("192\\.168\\.101\\." + "1"), `${rel} placeholder/hint must align to 192.168.123.1 (ADR-068)`);
    assert.match(text, /192\.168\.123\.1/, `${rel} should reference canonical default gateway 192.168.123.1`);
  }
});

// ---------- 6. ADR-012: Zero Direct Public IP Probing & Zero External STUN/TURN ----------

test("ADR-076 / ADR-012: shipped src/ has zero direct public IP probes and zero STUN/TURN URLs", () => {
  const forbiddenProbes = [
    /\bstuns?:/i,
    /\bturns?:/i,
    /ipify\.org/i,
    /ipinfo\.io/i,
    /icanhazip\.com/i,
    /ifconfig\.me/i,
    /ip-api\.com/i,
    /checkip\.amazonaws\.com/i,
    /cdn-cgi\/trace/i,
    /ident\.me/i,
    /myip\.com/i,
  ];
  for (const { rel, text } of collectSourceFiles()) {
    for (const re of forbiddenProbes) {
      assert.doesNotMatch(text, re, `${rel} violates ADR-012 by matching forbidden probe pattern ${re}`);
    }
  }
});
