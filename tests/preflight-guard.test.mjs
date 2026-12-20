import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  AUTH_EXPIRED_KEY,
  buildDnrAllowRules,
  buildDnrRedirectRules,
  buildFailClosedPreflight,
  DEFAULT_HIGH_RISK_DOMAINS,
  DNR_ALLOW_PRIORITY,
  DNR_ALLOW_RULE_ID_BASE,
  DNR_REDIRECT_PRIORITY,
  DNR_REDIRECT_RULE_ID_BASE,
  extractSanitizedPageErrorSignals,
  findHighRiskGroup,
  GUARD_ALLOW_ONCE_ALARM,
  isAuthExpiredStatus,
  isLocalAllowOnceActive,
  isProtectedDomain,
  nextAllowOnceExpiryMs,
  parseGuardLocationTarget,
  pruneLocalAllowOnce,
  reasonTitleForPreflight,
  shouldInterceptPreflight,
} from "../src/lib/preflight-guard.js";
import { clearAuthExpired, loadAuthExpired, recordAuthExpired } from "../src/lib/router-api.js";

test("default high-risk catalog includes AI platforms, Discord, PayPal, X, Stripe, and Meta", () => {
  const mustHave = [
    "claude.ai",
    "chatgpt.com",
    "openai.com",
    "gemini.google.com",
    "discord.com",
    "click.discord.com",
    "paypal.com",
    "x.com",
    "twitter.com",
    "stripe.com",
    "instagram.com",
    "facebook.com",
  ];
  for (const d of mustHave) {
    assert.ok(DEFAULT_HIGH_RISK_DOMAINS.includes(d), `expected ${d} in DEFAULT_HIGH_RISK_DOMAINS`);
  }
  assert.equal(findHighRiskGroup("www.claude.ai")?.id, "claude");
  assert.equal(findHighRiskGroup("dashboard.stripe.com")?.id, "stripe");
  assert.equal(findHighRiskGroup("news.ycombinator.com"), null);
});

test("isProtectedDomain matches locked and high-risk domains while skipping ordinary sites", () => {
  assert.equal(isProtectedDomain("claude.ai", []), true);
  assert.equal(isProtectedDomain("custom.example.org", ["example.org"]), true);
  assert.equal(isProtectedDomain("news.ycombinator.com", []), false);
});

test("shouldInterceptPreflight enforces Fail-Closed on block and strict high-risk warn", () => {
  assert.equal(shouldInterceptPreflight({ ok: true, action: "block", reason_code: "ip_drifted" }), true);
  assert.equal(shouldInterceptPreflight({ ok: true, action: "block", reason_code: "residential_down" }), true);
  assert.equal(shouldInterceptPreflight({ ok: true, action: "warn", reason_code: "high_risk_unprotected" }, { strictHighRisk: true }), true);
  assert.equal(shouldInterceptPreflight({ ok: true, action: "allow", reason_code: "ok" }), false);
  assert.equal(shouldInterceptPreflight({ ok: true, action: "allow", reason_code: "allowed_once" }), false);
});

test("extractSanitizedPageErrorSignals extracts generic error patterns without leaking private text", () => {
  const sigs = extractSanitizedPageErrorSignals("Sorry, Access Denied. Error 1015 - You are being rate limited. New login location detected.");
  assert.ok(sigs.includes("Access Denied"));
  assert.ok(sigs.includes("Error 1015 (Rate Limited)"));
  assert.ok(sigs.includes("New login location detected"));
  assert.deepEqual(extractSanitizedPageErrorSignals("Welcome to our normal homepage"), []);
});

test("local allow-once TTL helpers activate and prune expired entries accurately", () => {
  const now = 1_700_000_000_000;
  const map = { "claude.ai": now + 60_000, "discord.com": now - 1000 };
  assert.equal(isLocalAllowOnceActive(map, "claude.ai", now), true);
  assert.equal(isLocalAllowOnceActive(map, "discord.com", now), false);
  assert.deepEqual(pruneLocalAllowOnce(map, now), { "claude.ai": now + 60_000 });
  assert.ok(reasonTitleForPreflight("ip_drifted").includes("漂移"));
  assert.ok(reasonTitleForPreflight("ai_region_unsupported").includes("不支持地区"));
  assert.equal(shouldInterceptPreflight({ ok: true, action: "block", reason_code: "ai_region_unsupported" }), true);
});

test("background context menus remove dangerous direct and switch-IP shortcuts", () => {
  const bg = readFileSync(new URL("../src/background.js", import.meta.url), "utf8");
  const cm = readFileSync(new URL("../src/lib/context-menu.js", import.meta.url), "utf8");
  assert.ok(!bg.includes("MENU_BOOST_PAGE"), "MENU_BOOST_PAGE must be removed");
  assert.ok(!bg.includes("MENU_DIRECT_PAGE"), "MENU_DIRECT_PAGE must be removed");
  assert.ok(!bg.includes("当前网站切纯净线路"), "dangerous boost context menu must be removed");
  assert.ok(!bg.includes("当前网站设为直连"), "dangerous direct context menu must be removed");
  assert.ok(cm.includes("诊断并修复当前页面"), "safe diagnose context menu must remain");
  assert.ok(cm.includes("锁定当前站到海外住宅 IP"), "safe residential lock context menu must be present");
});

test("MV3 DNR dynamic rules use deterministic ID ranges and higher priority for allow-once", () => {
  const guardUrl = "chrome-extension://njekkogjoepclckgldbhpmfijgnaabab/src/guard/guard.html";
  const redirectRules = buildDnrRedirectRules(["claude.ai", "chatgpt.com", "CLAUDE.AI"], guardUrl);
  assert.equal(redirectRules.length, 2);
  assert.equal(redirectRules[0].id, DNR_REDIRECT_RULE_ID_BASE);
  assert.equal(redirectRules[1].id, DNR_REDIRECT_RULE_ID_BASE + 1);
  assert.equal(redirectRules[0].priority, DNR_REDIRECT_PRIORITY);
  assert.equal(redirectRules[0].action.type, "redirect");
  assert.equal(redirectRules[0].action.redirect.regexSubstitution, `${guardUrl}?url=\\0`);
  assert.deepEqual(redirectRules[0].condition.resourceTypes, ["main_frame"]);
  assert.ok(new RegExp(redirectRules[0].condition.regexFilter).test("https://chatgpt.com/c/123"));
  assert.ok(new RegExp(redirectRules[1].condition.regexFilter).test("https://claude.ai/chat"));

  const now = 1_700_000_000_000;
  const allowMap = {
    "claude.ai": now + 300_000,
    "expired.example.org": now - 1000,
  };
  const allowRules = buildDnrAllowRules(allowMap, { now });
  assert.equal(allowRules.length, 1);
  assert.equal(allowRules[0].id, DNR_ALLOW_RULE_ID_BASE);
  assert.equal(allowRules[0].priority, DNR_ALLOW_PRIORITY);
  assert.ok(allowRules[0].priority > redirectRules[0].priority);
  assert.equal(allowRules[0].action.type, "allow");
  assert.ok(new RegExp(allowRules[0].condition.regexFilter).test("https://claude.ai/new"));
  assert.equal(nextAllowOnceExpiryMs(allowMap, now), now + 300_000);
});

test("preflight Fail-Closed intercepts timeout, network error, 401/403, and malformed responses", () => {
  assert.equal(shouldInterceptPreflight(null), true);
  assert.equal(shouldInterceptPreflight({ ok: false }), true);

  const timeoutPf = buildFailClosedPreflight("claude.ai", { status: 0, message: "连接路由器超时" });
  assert.equal(timeoutPf.action, "block");
  assert.equal(timeoutPf.fail_closed, true);
  assert.equal(timeoutPf.reason_code, "preflight_failed");
  assert.equal(shouldInterceptPreflight(timeoutPf), true);
  assert.ok(reasonTitleForPreflight(timeoutPf.reason_code).includes("Fail-Closed"));

  const authPf = buildFailClosedPreflight("claude.ai", { status: 401, message: "令牌无效" });
  assert.equal(authPf.action, "block");
  assert.equal(authPf.reason_code, "auth_expired");
  assert.equal(shouldInterceptPreflight(authPf), true);
  assert.ok(reasonTitleForPreflight(authPf.reason_code).includes("重新配对"));
});

test("auth-expired state detects 401 and non-member 403, persists and clears cleanly", async () => {
  assert.equal(isAuthExpiredStatus(401, "未授权"), true);
  assert.equal(isAuthExpiredStatus(403, "该令牌绑定的是另一台局域网设备"), true);
  assert.equal(isAuthExpiredStatus(403, "当前为普通成员授权，仅管理员可执行此修改"), false);
  assert.equal(isAuthExpiredStatus(500, "内部错误"), false);

  const mem = new Map();
  const fakeStorage = {
    async get(k) { return { [k]: mem.get(k) }; },
    async set(obj) { for (const [k, v] of Object.entries(obj)) mem.set(k, v); },
    async remove(k) { mem.delete(k); },
  };
  await recordAuthExpired(401, "令牌已被吊销", fakeStorage);
  const loaded = await loadAuthExpired(fakeStorage);
  assert.equal(loaded.expired, true);
  assert.equal(loaded.status, 401);
  assert.ok(mem.has(AUTH_EXPIRED_KEY));
  await clearAuthExpired(fakeStorage);
  assert.equal(await loadAuthExpired(fakeStorage), null);
});

test("guard.js, background.js, and sidepanel wire DNR sync, slots/#slotTableView anchor, foreground header, deviceEnv, and auth banner", () => {
  const guardJs = readFileSync(new URL("../src/guard/guard.js", import.meta.url), "utf8");
  assert.ok(guardJs.includes('target_tab: "slots"'), "guard.js must jump to slots tab");
  assert.ok(guardJs.includes('target_selector: "#slotTableView"'), "guard.js must highlight #slotTableView");
  assert.ok(!guardJs.includes("#proxiesCard"), "guard.js must not reference stale #proxiesCard");
  assert.ok(guardJs.includes("guard_allow_once"), "guard.js must install DNR allow-once rule");
  assert.ok(guardJs.includes("buildFailClosedPreflight"), "guard.js must enforce Fail-Closed on live preflight errors");

  const bgJs = readFileSync(new URL("../src/background.js", import.meta.url), "utf8");
  assert.ok(bgJs.includes("chrome.declarativeNetRequest"), "background.js must manage MV3 DNR dynamic rules");
  assert.ok(bgJs.includes("GUARD_ALLOW_ONCE_ALARM"), "background.js must clean up expired allow-once DNR rules via alarms");
  assert.ok(bgJs.includes("guard_rules_changed"), "background.js must invalidate 60s cache on ext-bus guard_rules_changed");
  assert.ok(bgJs.includes("foreground: true"), "background.js must send X-Cairn-Foreground: true on window focus");
  assert.ok(bgJs.includes("fetchDeviceEnv"), "background.js must integrate fetchDeviceEnv()");
  assert.ok(bgJs.includes("buildFailClosedPreflight"), "background.js preflight catch must be Fail-Closed");

  const routerApiJs = readFileSync(new URL("../src/lib/router-api.js", import.meta.url), "utf8");
  assert.ok(routerApiJs.includes("X-Cairn-Foreground"), "router-api.js must pass X-Cairn-Foreground header");

  const spHtml = readFileSync(new URL("../src/sidepanel/sidepanel.html", import.meta.url), "utf8");
  const spJs = readFileSync(new URL("../src/sidepanel/sidepanel.js", import.meta.url), "utf8");
  assert.ok(spHtml.includes('id="authExpiredBanner"'), "sidepanel.html must render #authExpiredBanner");
  assert.ok(spHtml.includes('id="spRepairBtn"'), "sidepanel.html must include #spRepairBtn");
  assert.ok(spHtml.includes('id="tabDeviceEnvNote"'), "sidepanel.html must include #tabDeviceEnvNote");
  assert.ok(spJs.includes("fetchDeviceEnv"), "sidepanel.js must fetch device env snapshot");
  assert.ok(spJs.includes("AUTH_EXPIRED_KEY"), "sidepanel.js must react to auth expiration state");
  assert.equal(GUARD_ALLOW_ONCE_ALARM, "cairn_guard_allow_once_cleanup");
});

test("MV3 DNR falls back to zero-packet-leak block when target host permission is not yet granted", () => {
  const guardUrl = "chrome-extension://njekkogjoepclckgldbhpmfijgnaabab/src/guard/guard.html";
  const rulesRouterOnly = buildDnrRedirectRules(["claude.ai", "chatgpt.com"], guardUrl, {
    grantedOrigins: ["http://192.168.101.1/*"],
  });
  assert.equal(rulesRouterOnly.length, 2);
  assert.equal(rulesRouterOnly[0].action.type, "block");
  assert.equal(rulesRouterOnly[1].action.type, "block");

  const rulesPartial = buildDnrRedirectRules(["claude.ai", "chatgpt.com"], guardUrl, {
    grantedOrigins: ["http://192.168.101.1/*", "https://claude.ai/*"],
  });
  const byFilter = new Map(rulesPartial.map((r) => [r.condition.regexFilter, r]));
  const chatgptRule = rulesPartial.find((r) => r.condition.regexFilter.includes("chatgpt"));
  const claudeRule = rulesPartial.find((r) => r.condition.regexFilter.includes("claude"));
  assert.equal(chatgptRule.action.type, "block");
  assert.equal(claudeRule.action.type, "redirect");
  assert.equal(claudeRule.action.redirect.regexSubstitution, `${guardUrl}?url=\\0`);
  assert.equal(byFilter.size, 2);

  const rulesWildcard = buildDnrRedirectRules(["claude.ai", "chatgpt.com"], guardUrl, {
    grantedOrigins: ["https://*/*"],
  });
  assert.equal(rulesWildcard[0].action.type, "redirect");
  assert.equal(rulesWildcard[1].action.type, "redirect");
});

test("parseGuardLocationTarget preserves unencoded OAuth query params, &k= injection, and #hash", () => {
  const oauth = parseGuardLocationTarget(
    "?url=https://claude.ai/api/auth/callback?code=abc123&state=xyz789&k=evil_token&domain=evil.com",
    "#section=2",
  );
  assert.equal(oauth.mode, "url");
  assert.equal(oauth.token, "");
  assert.equal(oauth.domain, "claude.ai");
  assert.equal(
    oauth.targetUrl,
    "https://claude.ai/api/auth/callback?code=abc123&state=xyz789&k=evil_token&domain=evil.com#section=2",
  );

  const encoded = parseGuardLocationTarget(
    `?url=${encodeURIComponent("https://gemini.google.com/app?hl=en&authuser=0#top")}`,
    "",
  );
  assert.equal(encoded.domain, "gemini.google.com");
  assert.equal(encoded.targetUrl, "https://gemini.google.com/app?hl=en&authuser=0#top");

  const tokenMode = parseGuardLocationTarget("?k=guard_block_1_12345", "");
  assert.equal(tokenMode.mode, "token");
  assert.equal(tokenMode.token, "guard_block_1_12345");

  const badScheme = parseGuardLocationTarget("?url=javascript:alert(1)", "");
  assert.equal(badScheme.targetUrl, "");
  assert.equal(badScheme.domain, "");
});
