import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  DEFAULT_HIGH_RISK_DOMAINS,
  DEFAULT_HIGH_RISK_GROUPS,
  extractSanitizedPageErrorSignals,
  findHighRiskGroup,
  isLocalAllowOnceActive,
  isProtectedDomain,
  pruneLocalAllowOnce,
  reasonTitleForPreflight,
  shouldInterceptPreflight,
} from "../src/lib/preflight-guard.js";

test("pure-white baseline has zero hardcoded protected domains and matches router-served groups dynamically", () => {
  assert.deepEqual(DEFAULT_HIGH_RISK_GROUPS, []);
  assert.deepEqual(DEFAULT_HIGH_RISK_DOMAINS, []);
  assert.equal(findHighRiskGroup("app.example.org"), null);
  assert.equal(isProtectedDomain("app.example.org", []), false);

  const routerGroups = [
    { id: "corp_portal", name: "Corp Portal", domains: ["portal.example.org", "auth.example.org"] },
    { id: "erp_suite", name: "ERP Suite", domains: ["erp.example.net"] },
  ];
  assert.equal(findHighRiskGroup("www.portal.example.org", routerGroups)?.id, "corp_portal");
  assert.equal(findHighRiskGroup("sub.erp.example.net", routerGroups)?.id, "erp_suite");
  assert.equal(findHighRiskGroup("ordinary.example.com", routerGroups), null);
});

test("isProtectedDomain matches locked, extra, and router-served groups while returning false when unconfigured", () => {
  const routerGroups = [{ id: "corp_portal", name: "Corp Portal", domains: ["portal.example.org"] }];
  assert.equal(isProtectedDomain("portal.example.org", [], [], null), false);
  assert.equal(isProtectedDomain("portal.example.org", [], [], routerGroups), true);
  assert.equal(isProtectedDomain("custom.example.org", ["example.org"]), true);
  assert.equal(isProtectedDomain("extra.example.net", [], ["example.net"]), true);
  assert.equal(isProtectedDomain("ordinary.example.com", [], [], routerGroups), false);
});

test("shouldInterceptPreflight enforces Fail-Closed on block and strict policy warn", () => {
  assert.equal(shouldInterceptPreflight({ ok: true, action: "block", reason_code: "ip_drifted" }), true);
  assert.equal(shouldInterceptPreflight({ ok: true, action: "block", reason_code: "residential_down" }), true);
  assert.equal(shouldInterceptPreflight({ ok: true, action: "warn", reason_code: "high_risk_unprotected" }, { strictHighRisk: true }), true);
  assert.equal(shouldInterceptPreflight({ ok: true, action: "warn", reason_code: "route_policy_mismatch" }, { strictHighRisk: true }), true);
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
  const map = { "portal.example.org": now + 60_000, "erp.example.net": now - 1000 };
  assert.equal(isLocalAllowOnceActive(map, "portal.example.org", now), true);
  assert.equal(isLocalAllowOnceActive(map, "erp.example.net", now), false);
  assert.deepEqual(pruneLocalAllowOnce(map, now), { "portal.example.org": now + 60_000 });
  assert.ok(reasonTitleForPreflight("ip_drifted").includes("漂移"));
  assert.ok(reasonTitleForPreflight("route_policy_mismatch").includes("策略"));
  assert.ok(reasonTitleForPreflight("ai_region_unsupported").includes("策略"));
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
  assert.ok(cm.includes("绑定当前站到指定固定业务出口"), "safe fixed-exit lock context menu must be present");
});
