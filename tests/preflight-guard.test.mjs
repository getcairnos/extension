import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  DEFAULT_HIGH_RISK_DOMAINS,
  extractSanitizedPageErrorSignals,
  findHighRiskGroup,
  isLocalAllowOnceActive,
  isProtectedDomain,
  pruneLocalAllowOnce,
  reasonTitleForPreflight,
  shouldInterceptPreflight,
} from "../src/lib/preflight-guard.js";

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
