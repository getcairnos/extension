// Run: node --test clients/browser-assistant/tests/
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { test } from "node:test";

import { badgeFor, BADGE_COLORS, exitSummary, scopeLabel, tierLabel } from "../src/lib/badge.js";
import { isLoginLikeUrl, shouldTriggerCapsule } from "../src/lib/capsule-trigger.js";
import {
  applyHistoryUpdate,
  consistencyBadgeMeta,
  evaluateExitConsistency,
  formatExitGeoFull,
  formatIpTypeAndIsp,
  pruneExitHistory,
} from "../src/lib/exit-history.js";
import {
  aiChatURL,
  buildDiagPrompt,
  candidateRouterOrigins,
  inspectableHost,
  jumpURL,
  normalizeRouterOrigin,
  summarizeSlowResources,
} from "../src/lib/host.js";
import { effectiveMuteState, makeNotifPref, shouldShowNotifBadge } from "../src/lib/notif-prefs.js";
import { buildCleanerCss, normalizeCssSelector, normalizeHostRules } from "../src/lib/page-cleaner.js";
import {
  clearPendingPair,
  isPendingPairActive,
  loadPendingPair,
  PENDING_PAIR_KEY,
  pollPendingPairOnce,
  savePendingPair,
} from "../src/lib/pending-pair.js";
import {
  buildLocalPageCardData,
  compactStatusBadge,
  formatLockBarState,
  formatUsageSummaryHint,
  pickDefaultSwitchTarget,
  shouldShowEnvRow,
  shouldShowManualSwitch,
} from "../src/lib/popup-view.js";
import {
  AI_CHAT_TIMEOUT_MESSAGE,
  AI_CHAT_TIMEOUT_MS,
  defaultClientName,
  detectBrowserBrand,
  getOrCreateInstanceId,
  INSTANCE_ID_KEY,
  pingRouter,
  resolvePairNamePayload,
  RouterError,
  sendAiChat,
} from "../src/lib/router-api.js";
import {
  buildWebAiDiagPrompt,
  redactSecrets,
  sanitizeDiagnosticUrl,
  WEB_AI_PLATFORM_LIST,
} from "../src/lib/web-ai-assist.js";

const FIXED_ID = "njekkogjoepclckgldbhpmfijgnaabab";

test("manifest keeps the fixed extension ID and minimal permissions", () => {
  const m = JSON.parse(readFileSync(new URL("../manifest.json", import.meta.url), "utf8"));
  assert.equal(m.manifest_version, 3);
  const hex = createHash("sha256").update(Buffer.from(m.key, "base64")).digest("hex").slice(0, 32);
  const id = [...hex].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
  assert.equal(id, FIXED_ID);
  assert.match(m.version, /^\d+\.\d+\.\d+$/);
  const verParts = m.version.split(".").map(Number);
  assert.ok(
    (verParts[0] - 3 || verParts[1] - 2 || verParts[2] - 1) >= 0,
    `expected manifest version >= 3.2.1, got ${m.version}`,
  );
  assert.deepEqual(m.permissions.sort(), [
    "activeTab",
    "alarms",
    "contextMenus",
    "declarativeNetRequest",
    "scripting",
    "sidePanel",
    "storage",
    "tabs",
  ]);
  assert.deepEqual(m.side_panel, { default_path: "src/sidepanel/sidepanel.html" });
  assert.equal(m.host_permissions, undefined, "router access is granted at pairing time only");
  assert.equal(m.content_scripts, undefined);
  for (const size of ["16", "32", "48", "128"]) {
    readFileSync(new URL(`../${m.icons[size]}`, import.meta.url));
  }
});

test("inspectableHost skips pages without an egress", () => {
  assert.equal(inspectableHost("https://www.Example.org./path"), "www.example.org");
  assert.equal(inspectableHost("chrome://extensions"), "");
  assert.equal(inspectableHost("edge://settings"), "");
  assert.equal(inspectableHost("file:///C:/a.html"), "");
  assert.equal(inspectableHost("http://192.168.1.1/#overview"), "");
  assert.equal(inspectableHost("http://[2001:db8::1]/"), "");
  assert.equal(inspectableHost("http://printer.local/"), "");
  assert.equal(inspectableHost("http://localhost:3000/"), "");
  assert.equal(inspectableHost("http://gw.example.net/", "http://gw.example.net:8080"), "");
  assert.equal(inspectableHost("not a url"), "");
});

test("normalizeRouterOrigin accepts addresses and rejects junk", () => {
  assert.equal(normalizeRouterOrigin(" 192.168.1.1 "), "http://192.168.1.1");
  assert.equal(normalizeRouterOrigin("http://192.168.1.1:8080/#x"), "http://192.168.1.1:8080");
  assert.equal(normalizeRouterOrigin("https://gw.example.net"), "https://gw.example.net");
  assert.equal(normalizeRouterOrigin("ftp://192.168.1.1"), "");
  assert.equal(normalizeRouterOrigin("http://user:pw@192.168.1.1"), "");
  assert.equal(normalizeRouterOrigin(""), "");
});

test("jumpURL builds the WebUI spotlight deep link", () => {
  const url = jumpURL("http://192.168.1.1", { target_tab: "settings", target_sub_tab: "policy", target_selector: "#domainSlotRulesCard" });
  assert.equal(url, "http://192.168.1.1/#jump?tab=settings&sub=policy&selector=%23domainSlotRulesCard");
  assert.equal(jumpURL("http://192.168.1.1", {}), "");
});

test("candidateRouterOrigins prioritizes user input and last origin before common gateways", () => {
  const list = candidateRouterOrigins("192.168.50.1", "http://192.168.101.1");
  assert.equal(list[0], "http://192.168.50.1");
  assert.equal(list[1], "http://192.168.101.1");
  assert.ok(list.includes("http://192.168.1.1"));
  assert.equal(new Set(list).size, list.length);
});

test("aiChatURL and buildDiagPrompt produce clean prefill deep links", () => {
  const prompt = buildDiagPrompt({
    host: "example.org",
    exitText: "US-01 · US",
    signal: { signal_type: "blocked_403", detail: "返回 403" },
  });
  assert.match(prompt, /example\.org/);
  assert.match(prompt, /US-01/);
  assert.match(prompt, /403/);
  const url = aiChatURL("http://192.168.101.1", prompt);
  assert.ok(url.startsWith("http://192.168.101.1/#open-ai-chat?prompt="));
  assert.equal(aiChatURL("http://192.168.101.1", ""), "http://192.168.101.1/#open-ai-chat");
});

const base = { ok: true, domain: "example.org", normalized_domain: "example.org", matched_rule: { rule_tag: "域名定向出口" } };

test("badgeFor maps decisions to badge text and color", () => {
  assert.deepEqual(
    [badgeFor({ ...base, decision: "slot", slot: { id: "slot_us", label: "US-01", exit_country: "us" } })].map((b) => [b.text, b.color]),
    [["US", BADGE_COLORS.slot]],
  );
  assert.equal(badgeFor({ ...base, decision: "slot", slot: { id: "s", label: "Tokyo line" } }).text, "TOK");
  assert.equal(badgeFor({ ...base, decision: "slot", slot: { id: "s", label: "东京线路" } }).text, "东京");
  const tr = badgeFor({ ...base, decision: "transit_direct", slot: { id: "__transit__", label: "前置高速通道 · HK" } });
  assert.equal(tr.text, "速");
  assert.equal(tr.color, BADGE_COLORS.transit);
  assert.equal(badgeFor({ ...base, decision: "direct" }).text, "直");
  assert.equal(badgeFor({ ...base, decision: "blocked" }).text, "停");
  const pin = badgeFor({ ...base, decision: "slot", slot: { id: "s", label: "US", exit_country: "US", pin_tripped: "203.0.113.9" } });
  assert.equal(pin.text, "!");
  assert.equal(pin.color, BADGE_COLORS.stop);
  assert.equal(badgeFor({ ...base, decision: "no_slot" }).text, "?");
  assert.equal(badgeFor(null), null);
  assert.equal(badgeFor({ ok: false }), null);
  assert.match(tr.title, /命中规则：域名定向出口/);
});

test("labels", () => {
  assert.equal(scopeLabel("device"), "仅本机");
  assert.equal(scopeLabel("global"), "全局");
  assert.equal(scopeLabel("builtin"), "内置保护");
  assert.equal(tierLabel({ decision: "direct", ip_dependent: true }), "本地直连（按目的地址判定）");
  assert.equal(tierLabel({ decision: "transit_direct" }), "前置高速通道");
});

test("exitSummary does not repeat a country the label already names", () => {
  assert.equal(exitSummary({ label: "前置高速通道 · HK", exit_country: "HK", exit_ip: "198.51.100.7" }), "前置高速通道 · HK · 198.51.100.7");
  assert.equal(exitSummary({ label: "US-01", exit_country: "US", exit_ip: "203.0.113.10" }), "US-01 · 203.0.113.10");
  assert.equal(exitSummary({ label: "东京线路", exit_country: "JP" }), "东京线路 · JP");
  assert.equal(exitSummary({ label: "AUSTIN", exit_country: "US" }), "AUSTIN · US");
  assert.equal(exitSummary(null), "");
});

test("L3 web AI assist exposes neutral platform and redacts URLs and secrets", () => {
  assert.deepEqual(
    WEB_AI_PLATFORM_LIST.map((p) => p.id),
    ["deepseek"],
  );
  const cleaned = sanitizeDiagnosticUrl("https://user:pw@example.org/app?tab=1&token=abc123456&api_key=xyz#frag");
  assert.equal(cleaned, "https://example.org/app?tab=1");
  assert.equal(redactSecrets("Authorization: Bearer tok_1234567890 and sk-abcdef12345678"), "Authorization: Bearer [REDACTED] and [REDACTED]");

  const prompt = buildWebAiDiagPrompt({
    question: "网页返回 403",
    host: "example.org",
    url: "https://example.org/login?ext_token=secret123456&page=2",
    title: "Example Login",
    routeSummary: "出口 US-01",
    l7Summary: "403 拒绝访问",
    routerDiagText: "- 路由器状态：正常",
    extraSecrets: ["my-pairing-token-9999"],
  });
  assert.match(prompt, /example\.org/);
  assert.match(prompt, /page=2/);
  assert.doesNotMatch(prompt, /secret123456/);
  assert.doesNotMatch(prompt, /my-pairing-token-9999/);
});

test("sidepanel unpaired banner supports inline code-free pairing and recheck feedback", () => {
  const html = readFileSync(new URL("../src/sidepanel/sidepanel.html", import.meta.url), "utf8");
  const js = readFileSync(new URL("../src/sidepanel/sidepanel.js", import.meta.url), "utf8");
  for (const id of ["unpairedBanner", "spRouterInput", "spQuickPairBtn", "recheckPairBtn", "spPairWaitBox", "spOpenApproveBtn", "spPairStatus"]) {
    assert.match(html, new RegExp(`id="${id}"`), `sidepanel.html missing #${id}`);
  }
  assert.match(html, /自动探测并申请授权/);
  assert.match(html, /打开路由器管理页去点“允许”/);
  assert.match(js, /pingRouter/);
  assert.match(js, /requestCodeFreePair/);
  assert.match(js, /pollCodeFreePairStatus/);
  assert.match(js, /尚未检测到已配对路由器，请直接点击“自动探测并申请授权”/);
});

test("summarizeSlowResources aggregates slow third-party hosts", () => {
  const slow = summarizeSlowResources(
    [
      { name: "https://example.org/app.js", duration: 2000, transferSize: 100, responseStatus: 200 },
      { name: "https://cdn.example.net/a.js", duration: 1500, transferSize: 100, responseStatus: 200 },
      { name: "https://cdn.example.net/b.js", duration: 2400, transferSize: 100, responseStatus: 200 },
      { name: "https://api.example.com/err", duration: 300, transferSize: 0, responseStatus: 502 },
      { name: "https://fast.example.org/ok.css", duration: 120, transferSize: 100, responseStatus: 200 },
      { name: "http://192.168.101.1/status", duration: 5000, transferSize: 0, responseStatus: 500 },
    ],
    "example.org",
    "http://192.168.101.1",
  );
  assert.equal(slow.length, 2);
  assert.equal(slow[0].host, "api.example.com");
  assert.equal(slow[0].failedCount, 1);
  assert.equal(slow[1].host, "cdn.example.net");
  assert.equal(slow[1].maxDurationMs, 2400);
  assert.equal(slow[1].count, 2);
});

test("page-cleaner validates CSS selectors strictly and ships zero built-in rules", () => {
  assert.equal(normalizeCssSelector("  .promo-banner  "), ".promo-banner");
  assert.equal(normalizeCssSelector("#modal, .overlay"), "#modal, .overlay");
  assert.equal(normalizeCssSelector(".a { color: red }"), "");
  assert.equal(normalizeCssSelector("@import url(x)"), "");
  assert.equal(normalizeCssSelector("<script>"), "");

  const norm = normalizeHostRules({ enabled: true, selectors: [".a", ".a", ".b", "{bad}"] });
  assert.deepEqual(norm, { enabled: true, selectors: [".a", ".b"] });
  assert.match(buildCleanerCss(norm.selectors), /\.a,\n\.b \{\n  display: none !important;\n\}/);
  assert.equal(buildCleanerCss([]), "");
});

test("notif-prefs enforces normal, badge_only, and 1-hour mute expiration", () => {
  const now = 1_700_000_000_000;
  const payload = { activeCount: 2, dispatchHint: "notify" };
  assert.equal(shouldShowNotifBadge(payload, { mode: "normal" }, now), true);
  assert.equal(shouldShowNotifBadge(payload, { mode: "badge_only" }, now), true);

  const muted = makeNotifPref("mute_1h", now);
  assert.equal(effectiveMuteState(muted, now + 60_000).muted, true);
  assert.equal(shouldShowNotifBadge(payload, muted, now + 60_000), false);
  // Auto-reverts after 1 hour
  assert.equal(effectiveMuteState(muted, now + 3_600_001).mode, "normal");
  assert.equal(shouldShowNotifBadge(payload, muted, now + 3_600_001), true);
});

test("slim popup dashboard, sidepanel anomaly chips, options low-freq controls, and 360px overflow guard", () => {
  const html = readFileSync(new URL("../src/popup/popup.html", import.meta.url), "utf8");
  const css = readFileSync(new URL("../src/popup/popup.css", import.meta.url), "utf8");
  const sidepanelHtml = readFileSync(new URL("../src/sidepanel/sidepanel.html", import.meta.url), "utf8");
  const optionsHtml = readFileSync(new URL("../src/options/options.html", import.meta.url), "utf8");
  const bg = readFileSync(new URL("../src/background.js", import.meta.url), "utf8");

  // Slim Popup core elements
  for (const id of [
    "openSettingsBtn",
    "siteCard",
    "riskBadge",
    "statusPill",
    "exitLineText",
    "exitIpText",
    "copyExitIpBtn",
    "exitLatencyBadge",
    "geoRow",
    "securityRow",
    "securityPills",
    "envRow",
    "envInfoBtn",
    "lockBar",
    "guardLockBtn",
    "guardUnlockBtn",
    "diagActionBtn",
    "openSidePanelBtn",
    "moreToolsDetails",
    "moreToolsUsageHint",
    "switchForm",
    "cleanerSection",
    "cleanerSelectorInput",
    "cleanerToggleBtn",
    "notifDrawer",
    "muteModeSelect",
  ]) {
    assert.match(html, new RegExp(`id="${id}"`), `popup.html missing #${id}`);
  }
  // Removed bloated elements must not remain in Popup
  for (const removed of [
    "guardLockCard",
    "diagCard",
    "boostReportCard",
    "quickBoostBtn",
    "jumpRuleBtn",
    "askAiBtn",
    "capsulePrefCard",
    "residentLine",
    "footBar",
    "renameSelfBox",
    "openApiDetails",
  ]) {
    assert.doesNotMatch(html, new RegExp(`id="${removed}"`), `popup.html should not keep deprecated #${removed}`);
  }
  assert.match(css, /width:\s*360px;\s*max-width:\s*360px;\s*overflow-x:\s*hidden;/);

  // Sidepanel now hosts the 4 anomaly quick chips moved from Popup
  for (const id of ["anomalyQuickBar", "spSubDiagBtn", "spSubDiagBox", "spSubHostList"]) {
    assert.match(sidepanelHtml, new RegExp(`id="${id}"`), `sidepanel.html missing #${id}`);
  }
  assert.match(sidepanelHtml, /data-signal="timeout"/);
  assert.match(sidepanelHtml, /data-signal="blocked_403"/);
  assert.match(sidepanelHtml, /data-signal="region_mismatch"/);

  // Options now hosts pairing self-rename/unpair, capsule preference, and open API access log
  for (const id of [
    "pairingSection",
    "renameSelfBtn",
    "renameSelfBox",
    "forgetBtn",
    "capsulePrefSection",
    "autoCapsuleToggle",
    "grantSitePermBtn",
    "openApiLogSection",
    "openApiLog",
  ]) {
    assert.match(optionsHtml, new RegExp(`id="${id}"`), `options.html missing #${id}`);
  }

  for (const tool of [
    "browser_get_active_tab",
    "browser_inspect_page_issues",
    "browser_reload_tab",
    "browser_toggle_page_clean",
  ]) {
    assert.match(bg, new RegExp(tool), `background.js missing Tool Bus tool ${tool}`);
  }
});

test("exit history detects first_seen, consistent, changed, pin_tripped, direct, and enforces LRU cap", () => {
  const t0 = 1_700_000_000_000;
  const inspectA = {
    ok: true,
    decision: "slot",
    slot: { id: "slot_us", label: "US-01", exit_ip: "45.1.2.3", exit_country: "US" },
  };
  const inspectB = {
    ok: true,
    decision: "slot",
    slot: { id: "slot_us", label: "US-01", exit_ip: "45.9.9.9", exit_country: "US" },
  };
  const inspectPin = {
    ok: true,
    decision: "slot",
    slot: { id: "slot_us", label: "US-01", exit_ip: "45.9.9.9", exit_country: "US", pin_tripped: "45.9.9.9" },
  };
  const inspectDirect = { ok: true, decision: "direct", slot: null };

  // 1. First seen
  const r1 = applyHistoryUpdate({}, "example.org", inspectA, t0);
  assert.equal(r1.consistency.status, "first_seen");
  assert.equal(r1.consistency.curr_exit_ip, "45.1.2.3");

  // 2. Consistent
  const r2 = applyHistoryUpdate(r1.nextMap, "example.org", inspectA, t0 + 10_000);
  assert.equal(r2.consistency.status, "consistent");

  // 3. Changed
  const r3 = applyHistoryUpdate(r2.nextMap, "example.org", inspectB, t0 + 20_000);
  assert.equal(r3.consistency.status, "changed");
  assert.equal(r3.consistency.prev_exit_ip, "45.1.2.3");
  assert.equal(r3.consistency.curr_exit_ip, "45.9.9.9");

  // 4. Immediate re-read within recent window still surfaces changed for Popup consistency
  const r4 = applyHistoryUpdate(r3.nextMap, "example.org", inspectB, t0 + 25_000);
  assert.equal(r4.consistency.status, "changed");
  assert.equal(r4.consistency.prev_exit_ip, "45.1.2.3");

  // 5. After window expires, settles to consistent
  const r5 = applyHistoryUpdate(r4.nextMap, "example.org", inspectB, t0 + 600_000);
  assert.equal(r5.consistency.status, "consistent");

  // 6. Pin tripped & direct
  assert.equal(evaluateExitConsistency(r5.nextMap["example.org"], inspectPin, t0 + 700_000).status, "pin_tripped");
  assert.equal(evaluateExitConsistency(r5.nextMap["example.org"], inspectDirect, t0 + 700_000).status, "direct");

  // 7. LRU pruning cap
  const big = {};
  for (let i = 0; i < 12; i++) {
    big[`d${i}.example.org`] = { exit_ip: `10.0.0.${i}`, updated_at: t0 + i * 1000 };
  }
  const pruned = pruneExitHistory(big, 5);
  assert.equal(Object.keys(pruned).length, 5);
  assert.ok(pruned["d11.example.org"]);
  assert.ok(!pruned["d0.example.org"]);
});

test("exit geo/isp formatters and consistency badge meta format cleanly", () => {
  const slot = {
    exit_country: "us",
    exit_region: "California",
    exit_city: "Los Angeles",
    exit_isp: "Example ISP",
    ip_type: "isp",
    ip_type_label: "住宅宽带",
  };
  assert.equal(formatExitGeoFull(slot), "US · California · Los Angeles");
  assert.equal(formatIpTypeAndIsp(slot), "住宅宽带 · Example ISP");
  const changedMeta = consistencyBadgeMeta({ status: "changed", prev_exit_ip: "1.1.1.1", curr_exit_ip: "2.2.2.2" });
  assert.equal(changedMeta.tone, "warn");
  assert.match(changedMeta.detailText, /1\.1\.1\.1 → 2\.2\.2\.2/);
});

test("capsule trigger respects priority order (alert > guard > login > none)", () => {
  assert.equal(isLoginLikeUrl("https://example.org/login"), true);
  assert.equal(isLoginLikeUrl("https://accounts.example.org/signin"), true);
  assert.equal(isLoginLikeUrl("https://example.org/oauth/authorize"), true);
  assert.equal(isLoginLikeUrl("https://example.org/blog/hello"), false);

  const normalRes = {
    ok: true,
    decision: "slot",
    slot: { id: "slot_us", label: "US", exit_ip: "45.1.2.3" },
    matched_rule: { kind: "overseas_auto" },
    protected_core_guard: { active: false },
  };
  // Priority 1: IP changed -> alert sticky
  const tAlert = shouldTriggerCapsule({
    url: "https://example.org/blog",
    inspectResult: normalRes,
    consistency: { status: "changed", prev_exit_ip: "45.0.0.1", curr_exit_ip: "45.1.2.3" },
  });
  assert.equal(tAlert.trigger, true);
  assert.equal(tAlert.priority, "alert");
  assert.equal(tAlert.sticky, true);

  // Priority 2: protected_core_guard / ai_core / domain_slot_rule
  const tGuard = shouldTriggerCapsule({
    url: "https://example.org/chat",
    inspectResult: { ...normalRes, protected_core_guard: { active: true } },
    consistency: { status: "consistent" },
  });
  assert.equal(tGuard.trigger, true);
  assert.equal(tGuard.priority, "guard");

  const tAiCore = shouldTriggerCapsule({
    url: "https://example.org/app",
    inspectResult: { ...normalRes, matched_rule: { kind: "ai_core" } },
    consistency: { status: "consistent" },
  });
  assert.equal(tAiCore.trigger, true);
  assert.equal(tAiCore.priority, "guard");

  // Priority 3: login URL or password field
  const tLoginUrl = shouldTriggerCapsule({
    url: "https://example.org/sign-in",
    inspectResult: normalRes,
    consistency: { status: "consistent" },
  });
  assert.equal(tLoginUrl.trigger, true);
  assert.equal(tLoginUrl.priority, "login");

  const tPwd = shouldTriggerCapsule({
    url: "https://example.org/",
    inspectResult: normalRes,
    consistency: { status: "consistent" },
    hasPasswordField: true,
  });
  assert.equal(tPwd.trigger, true);
  assert.equal(tPwd.priority, "login");

  // Normal non-login page does not trigger
  const tNone = shouldTriggerCapsule({
    url: "https://example.org/docs",
    inspectResult: normalRes,
    consistency: { status: "consistent" },
    hasPasswordField: false,
  });
  assert.equal(tNone.trigger, false);
});

test("detectBrowserBrand and defaultClientName differentiate browsers on the same machine", () => {
  assert.equal(
    detectBrowserBrand("Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"),
    "Edge",
  );
  assert.equal(
    detectBrowserBrand("Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36 OPR/116.0.0.0"),
    "Opera",
  );
  assert.equal(
    detectBrowserBrand("Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36", { hasBrave: true }),
    "Brave",
  );
  assert.equal(
    detectBrowserBrand("Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"),
    "Chrome",
  );
  assert.equal(defaultClientName("a1b2c3d4-e5f6-7890", "Chrome"), "Chrome · A1B2");
  assert.equal(defaultClientName("9f8e-7777", "Edge"), "Edge · 9F8E");
  assert.equal(defaultClientName("", "Chrome"), "Chrome");
});

test("getOrCreateInstanceId persists stably and survives pairing removal", async () => {
  const mem = {};
  const fakeStorage = {
    async get(key) {
      return { [key]: mem[key] };
    },
    async set(obj) {
      Object.assign(mem, obj);
    },
    async remove(key) {
      delete mem[key];
    },
  };
  const id1 = await getOrCreateInstanceId(fakeStorage);
  assert.ok(id1.length >= 16);
  const id2 = await getOrCreateInstanceId(fakeStorage);
  assert.equal(id2, id1);
  assert.equal(mem[INSTANCE_ID_KEY], id1);

  // Removing pairing key must never remove instance_id
  mem.pairing = { routerOrigin: "http://192.168.101.1", token: "abc" };
  await fakeStorage.remove("pairing");
  assert.equal(mem[INSTANCE_ID_KEY], id1);
});

test("popup-view helpers enforce anti-misclick manual switch rules, lock bar state, and env visibility", () => {
  assert.equal(compactStatusBadge("固定住宅 IP · 安全"), "固定住宅 · 安全");
  assert.equal(compactStatusBadge("共享中转线路"), "共享中转线路");

  // Manual exit switch strictly hidden on high-risk, locked, domestic, local, or unmanaged
  assert.equal(shouldShowManualSwitch({ managed: true, viewMode: "overseas", isHighRisk: false, isLocked: false }), true);
  assert.equal(shouldShowManualSwitch({ managed: true, viewMode: "overseas", isHighRisk: true, isLocked: false }), false);
  assert.equal(shouldShowManualSwitch({ managed: true, viewMode: "overseas", isHighRisk: false, isLocked: true }), false);
  assert.equal(shouldShowManualSwitch({ managed: true, viewMode: "domestic", isHighRisk: false, isLocked: false }), false);
  assert.equal(shouldShowManualSwitch({ managed: false, viewMode: "overseas", isHighRisk: false, isLocked: false }), false);

  // Default switch target prefers current active slot instead of pre-selecting another node
  const targets = [
    { id: "slot_hk", kind: "slot", label: "香港中转" },
    { id: "slot_us", kind: "slot", label: "美国住宅" },
    { id: "default", kind: "default", label: "默认" },
  ];
  assert.equal(pickDefaultSwitchTarget(targets, "", "slot_us"), "slot_us");
  assert.equal(pickDefaultSwitchTarget(targets, "slot_us", "slot_hk"), "slot_us");
  assert.equal(pickDefaultSwitchTarget(targets, "", ""), "default");

  // Env row hidden when normal/ok/muted or domestic
  assert.equal(shouldShowEnvRow({ viewMode: "overseas", envCheckTone: "ok", envCheckText: "时区与语言一致" }), false);
  assert.equal(shouldShowEnvRow({ viewMode: "overseas", envCheckTone: "muted", envCheckText: "中文界面（普通站无影响）" }), false);
  assert.equal(shouldShowEnvRow({ viewMode: "overseas", envCheckTone: "info", envCheckText: "语言 zh-CN ≠ US" }), true);
  assert.equal(shouldShowEnvRow({ viewMode: "overseas", envCheckTone: "warn", envCheckText: "时区 Asia/Shanghai ≠ US" }), true);
  assert.equal(shouldShowEnvRow({ viewMode: "domestic", envCheckTone: "warn", envCheckText: "x" }), false);

  // Lock bar formatting
  const lockedGrp = formatLockBarState({
    viewMode: "overseas",
    managed: true,
    host: "chatgpt.com",
    isLocked: true,
    highRiskGroup: { name: "OpenAI / ChatGPT", domains: ["chatgpt.com", "openai.com", "auth.openai.com"] },
  });
  assert.deepEqual(lockedGrp, { visible: true, locked: true, text: "已同步锁定 3 个关联域名", actionText: "解除" });

  const lockedSolo = formatLockBarState({
    viewMode: "overseas",
    managed: true,
    host: "example.com",
    isLocked: true,
    highRiskGroup: null,
  });
  assert.equal(lockedSolo.text, "已锁定固定住宅 IP");

  const domesticLock = formatLockBarState({ viewMode: "domestic", managed: true, host: "baidu.com", isLocked: false });
  assert.equal(domesticLock.visible, false);

  // Local/LAN minimal view & usage hint
  const local = buildLocalPageCardData({ url: "http://192.168.101.1/#overview", title: "成蹊路由器" });
  assert.equal(local.viewMode, "local");
  assert.equal(local.domain, "192.168.101.1");
  assert.equal(formatUsageSummaryHint({ ok: true, requests: "12" }), "今日 AI 12 次");
  assert.equal(formatUsageSummaryHint({ ok: true, requests: "0" }), "");
  assert.equal(formatUsageSummaryHint({ ok: false, reason: "no_usage_today" }), "");
});

test("resolvePairNamePayload marks explicit_name only when user enters non-empty text", () => {
  const blank = resolvePairNamePayload("   ", "a1b2c3d4-1111");
  assert.equal(blank.explicit_name, false);
  assert.match(blank.client_name, /A1B2$/);

  const explicit = resolvePairNamePayload("  老板电脑  ", "a1b2c3d4-1111");
  assert.equal(explicit.explicit_name, true);
  assert.equal(explicit.client_name, "老板电脑");

  const forcedFalse = resolvePairNamePayload("Chrome · A1B2", "a1b2c3d4-1111", false);
  assert.equal(forcedFalse.explicit_name, false);
  assert.equal(forcedFalse.client_name, "Chrome · A1B2");
});

test("pollPendingPairOnce persists token & clears pending_pair_v1 on approval, survives transient errors", async () => {
  const mem = {};
  const fakeStorage = {
    async get(k) {
      return { [k]: mem[k] };
    },
    async set(obj) {
      Object.assign(mem, obj);
    },
    async remove(k) {
      delete mem[k];
    },
  };
  let savedPairing = null;
  const nowMs = 1_700_000_000_000;
  const pending = {
    routerOrigin: "http://192.168.101.1",
    requestId: "pair-bg-001",
    deviceName: "Chrome · A1B2",
    explicitName: false,
    startedAt: nowMs,
    expiresAt: nowMs + 300_000,
  };
  await savePendingPair(pending, fakeStorage);
  assert.equal(isPendingPairActive(await loadPendingPair(fakeStorage), nowMs + 1000), true);
  assert.equal(mem[PENDING_PAIR_KEY].requestId, "pair-bg-001");

  // 1. Transient network error MUST keep pending_pair_v1 alive for retry
  const retryRes = await pollPendingPairOnce({
    loadPending: () => loadPendingPair(fakeStorage),
    clearPending: () => clearPendingPair(fakeStorage),
    pollStatus: async () => {
      throw Object.assign(new Error("timeout"), { status: 0 });
    },
    savePairing: async (p) => {
      savedPairing = p;
    },
    getInstanceId: async () => "a1b2c3d4",
    now: () => nowMs + 5000,
  });
  assert.equal(retryRes.state, "retry");
  assert.ok(await loadPendingPair(fakeStorage), "pending_pair_v1 must survive transient network error");

  // 2. Approved -> saves pairing with server's canonical custom name and clears pending_pair_v1
  const approvedRes = await pollPendingPairOnce({
    loadPending: () => loadPendingPair(fakeStorage),
    clearPending: () => clearPendingPair(fakeStorage),
    pollStatus: async () => ({
      ok: true,
      status: "approved",
      token: "tok-secret-123",
      pairing_id: "ext_123456",
      device_ip: "192.168.101.55",
      name: "已自定义的 Chrome",
    }),
    savePairing: async (p) => {
      savedPairing = p;
    },
    getInstanceId: async () => "a1b2c3d4",
    now: () => nowMs + 10_000,
  });
  assert.equal(approvedRes.state, "approved");
  assert.equal(savedPairing.token, "tok-secret-123");
  assert.equal(savedPairing.name, "已自定义的 Chrome");
  assert.equal(await loadPendingPair(fakeStorage), null, "pending_pair_v1 must be cleared after approval");

  // 3. Rejected -> clears pending_pair_v1
  await savePendingPair(pending, fakeStorage);
  const rejRes = await pollPendingPairOnce({
    loadPending: () => loadPendingPair(fakeStorage),
    clearPending: () => clearPendingPair(fakeStorage),
    pollStatus: async () => ({ ok: true, status: "rejected" }),
    savePairing: async () => {},
    now: () => nowMs + 10_000,
  });
  assert.equal(rejRes.state, "rejected");
  assert.equal(await loadPendingPair(fakeStorage), null);
});

test("code-free pairing polling lives in background.js, never cancelled on popup unload", () => {
  const popupJs = readFileSync(new URL("../src/popup/popup.js", import.meta.url), "utf8");
  const bgJs = readFileSync(new URL("../src/background.js", import.meta.url), "utf8");
  assert.doesNotMatch(popupJs, /pollCodeFreePairStatus|stopPairPolling|addEventListener\("unload"/);
  assert.match(popupJs, /start-code-free-pair/);
  assert.match(popupJs, /cancel-code-free-pair/);
  assert.match(bgJs, /start-code-free-pair/);
  assert.match(bgJs, /cancel-code-free-pair/);
  assert.match(bgJs, /chrome\.alarms\.onAlarm/);
});

test("sendAiChat uses 125s timeout budget and distinct AI timeout message on AbortError", async () => {
  assert.equal(AI_CHAT_TIMEOUT_MS, 125000);
  assert.equal(AI_CHAT_TIMEOUT_MESSAGE, "AI 诊断响应超时，请稍后重试");

  const origFetch = globalThis.fetch;
  const origChrome = globalThis.chrome;
  const origSetTimeout = globalThis.setTimeout;
  const scheduledDelays = [];
  try {
    globalThis.chrome = {
      storage: {
        local: {
          async get() {
            return { pairing: { routerOrigin: "http://192.168.101.1", token: "tok-test" } };
          },
        },
      },
    };
    globalThis.setTimeout = (fn, ms, ...args) => {
      scheduledDelays.push(ms);
      return origSetTimeout(fn, ms, ...args);
    };
    globalThis.fetch = async () => {
      const err = new Error("aborted");
      err.name = "AbortError";
      throw err;
    };

    await assert.rejects(
      () => sendAiChat({ message: "测试诊断" }),
      (err) => err instanceof RouterError && err.message === "AI 诊断响应超时，请稍后重试" && err.status === 0,
    );
    assert.ok(scheduledDelays.includes(125000), `expected 125000ms timeout, got ${JSON.stringify(scheduledDelays)}`);

    await assert.rejects(
      () => pingRouter("http://192.168.101.1", 1500),
      (err) => err instanceof RouterError && err.message === "连接路由器超时" && err.status === 0,
    );
  } finally {
    globalThis.fetch = origFetch;
    globalThis.chrome = origChrome;
    globalThis.setTimeout = origSetTimeout;
  }
});
