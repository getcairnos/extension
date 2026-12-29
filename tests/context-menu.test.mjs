import assert from "node:assert/strict";
import { test } from "node:test";

import * as ctxMenu from "../src/lib/context-menu.js";
import {
  buildContextMenuSpecs,
  buildRouteDetailsCardData,
  classifyWebRTCCandidates,
  determineRouteViewMode,
  evaluateEnvConsistency,
  evaluateLanguageConsistency,
  evaluateSafeResidentialLock,
  evaluateTimezoneConsistency,
  formatGeoAndAttrText,
  formatSanitizedDiagText,
  MENU_COPY_DIAG,
  MENU_DIAGNOSE_PAGE,
  MENU_LOCK_RESIDENTIAL,
  MENU_ROOT,
  MENU_ROUTE_DETAILS,
  MENU_SEP_PRIMARY,
} from "../src/lib/context-menu.js";

test("buildContextMenuSpecs builds 4 practical items + 1 separator on page context only (zero selection trigger, zero sidepanel item)", () => {
  const specs = buildContextMenuSpecs();
  assert.equal(specs[0].id, MENU_ROOT);
  assert.equal(specs[0].title, "AI浏览器助手");
  assert.deepEqual(specs[0].contexts, ["page"]);

  const children = specs.slice(1);
  assert.ok(children.every((s) => s.parentId === MENU_ROOT), "all items must sit directly under root");
  assert.ok(children.every((s) => Array.isArray(s.contexts) && s.contexts.length === 1 && s.contexts[0] === "page"), "all items must use page context only");

  assert.deepEqual(
    children.map((s) => ({ id: s.id, type: s.type || "normal", title: s.title || "" })),
    [
      { id: MENU_ROUTE_DETAILS, type: "normal", title: "查看当前网站分流详情" },
      { id: MENU_LOCK_RESIDENTIAL, type: "normal", title: "绑定当前站到指定固定业务出口" },
      { id: MENU_DIAGNOSE_PAGE, type: "normal", title: "诊断并修复当前页面" },
      { id: MENU_SEP_PRIMARY, type: "separator", title: "" },
      { id: MENU_COPY_DIAG, type: "normal", title: "复制脱敏排障信息" },
    ],
  );

  const normalItems = children.filter((s) => (s.type || "normal") === "normal");
  const separators = children.filter((s) => s.type === "separator");
  assert.equal(normalItems.length, 4);
  assert.equal(separators.length, 1);

  assert.equal(ctxMenu.MENU_OPEN_SIDEPANEL, undefined);

  // Removed router-admin jump items & helpers must leave no dead code behind
  for (const removedTitle of ["我的线路与节点", "我的设备", "路由器首页", "当前网站分流规则"]) {
    assert.ok(!children.some((s) => s.title === removedTitle), `removed menu item ${removedTitle} must not exist`);
  }
  assert.equal(ctxMenu.ROUTER_SUBMENU_IDS, undefined);
  assert.equal(ctxMenu.routerSubmenuURL, undefined);
  assert.equal(ctxMenu.MENU_ROUTER_SLOTS, undefined);
  assert.equal(ctxMenu.MENU_ROUTER_DEVICES, undefined);
  assert.equal(ctxMenu.MENU_ROUTER_HOME, undefined);
  assert.equal(ctxMenu.MENU_ROUTER_DOMAIN_RULE, undefined);
});

test("buildRouteDetailsCardData formats locked fixed-exit, default exit, protected split/drift, and router-driven policy states", () => {
  const routerGroups = [{ id: "team_ai", name: "Team AI", domains: ["workspace.example.org"] }];
  // 1. Green: locked fixed-exit IP — canLock MUST be false (no accidental unlock)
  const lockedCard = buildRouteDetailsCardData({
    host: "https://workspace.example.org/chat/secret-id?token=sk-12345",
    paired: true,
    routerGroups,
    browserTimeZone: "America/Los_Angeles",
    browserLanguage: "en-US",
    webrtcStatus: { status: "protected", label: "WebRTC 已防护", tone: "ok" },
    preflight: {
      ok: true,
      is_locked: true,
      dns_protected: true,
      dns_status_label: "DNS 防泄露",
      matched_policy: {
        slot_label: "US-Fixed-01",
        country: "US",
        city: "Los Angeles",
        ip_type: "isp",
        ip_type_label: "ISP",
        policy_ok: true,
        healthy: true,
      },
    },
    inspectResult: {
      ok: true,
      decision: "slot",
      slot: {
        label: "US-Fixed-01",
        exit_ip: "38.135.116.106",
        exit_country: "US",
        exit_city: "Los Angeles",
        ip_type: "residential",
        ip_type_label: "ISP",
        latency_ms: 224.8,
        pinned: true,
        healthy: true,
      },
      matched_rule: { rule_tag: "固定出口规则" },
    },
  });
  assert.equal(lockedCard.viewMode, "overseas");
  assert.equal(lockedCard.domain, "workspace.example.org");
  assert.equal(lockedCard.riskLevel, "high");
  assert.equal(lockedCard.riskBadge, "受保护");
  assert.equal(lockedCard.statusTone, "ok");
  assert.equal(lockedCard.statusBadge, "指定固定出口 · 已绑定");
  assert.equal(lockedCard.lineText, "US-Fixed-01 · 指定固定出口");
  assert.equal(lockedCard.exitIp, "38.135.116.106");
  assert.equal(lockedCard.exitText, "38.135.116.106");
  assert.equal(lockedCard.geoAttrText, "美国 · 洛杉矶 · 企业固定出口 · 稳定");
  assert.equal(lockedCard.securityText, "DNS · WebRTC · IP稳定 · 策略一致");
  assert.deepEqual(lockedCard.securityItems, [
    { key: "dns", label: "DNS", title: "DNS 防泄露已接管", tone: "ok" },
    { key: "webrtc", label: "WebRTC", title: "WebRTC 未暴露本地 IP", tone: "ok" },
    { key: "ip", label: "IP稳定", title: "出口 IP 与基准一致无漂移", tone: "ok" },
    { key: "policy", label: "策略一致", title: "出口与路由器策略一致性校验通过", tone: "ok" },
  ]);
  assert.equal(lockedCard.envCheckText, "时区与语言一致");
  assert.equal(lockedCard.envCheckTone, "ok");
  assert.equal(lockedCard.envCheckAdvice, "");
  assert.equal(lockedCard.linkRouteText, "健康 225ms · 同组域名一致 · 零分裂");
  assert.equal(lockedCard.linkRouteTone, "ok");
  assert.equal(lockedCard.healthText, "健康 · 225ms");
  assert.equal(lockedCard.ruleTone, "ok");
  assert.match(lockedCard.ruleText, /同组域名一致 · 零分裂/);
  assert.equal(lockedCard.isLocked, true);
  assert.equal(lockedCard.canLock, false);
  // Strictly sanitized: no path/query/token leaked into card model
  const serializedLocked = JSON.stringify(lockedCard);
  assert.doesNotMatch(serializedLocked, /secret-id|sk-12345|token=/);

  // 2. Yellow: unlocked default exit — HK does NOT trigger hardcoded CN/HK red light;
  // only explicit router policy_ok=false / reason_code triggers policy error.
  const transitCard = buildRouteDetailsCardData({
    host: "docs.example.net",
    paired: true,
    browserTimeZone: "Asia/Shanghai",
    browserLanguage: "zh-CN",
    preflight: {
      ok: true,
      is_locked: false,
      dns_protected: false,
      dns_status_label: "DNS 待加固",
      suggested_residential: { id: "slot-fixed-1", label: "US-Fixed-01" },
    },
    inspectResult: {
      ok: true,
      decision: "transit_direct",
      slot: {
        label: "HK-Edge-01",
        exit_ip: "198.51.100.12",
        exit_country: "HK",
        ip_type: "datacenter",
        latency_ms: 48,
        healthy: true,
      },
    },
  });
  assert.equal(transitCard.viewMode, "overseas");
  assert.equal(transitCard.riskLevel, "normal");
  assert.equal(transitCard.riskBadge, "标准站点");
  assert.equal(transitCard.statusTone, "warn");
  assert.equal(transitCard.statusBadge, "常规出口线路");
  assert.equal(transitCard.lineText, "HK-Edge-01 · 默认出口");
  assert.equal(transitCard.exitIp, "198.51.100.12");
  assert.equal(transitCard.exitText, "198.51.100.12");
  assert.equal(transitCard.geoAttrText, "中国香港 · 数据中心节点");
  assert.deepEqual(transitCard.securityItems, [
    { key: "dns", label: "DNS", title: "DNS 待加固", tone: "warn" },
    { key: "webrtc", label: "WebRTC", title: "正在检测本地 WebRTC 状态", tone: "muted" },
    { key: "ip", label: "IP稳定", title: "出口 IP 与基准一致无漂移", tone: "ok" },
    { key: "policy", label: "策略一致", title: "已按路由器当前配置策略转发", tone: "ok" },
  ]);
  // Explicit router policy_ok=false flags error neutrally
  const policyBadCard = buildRouteDetailsCardData({
    host: "docs.example.net",
    paired: true,
    preflight: { ok: true, is_locked: false, dns_protected: true, matched_policy: { policy_ok: false } },
    inspectResult: { ok: true, decision: "slot", slot: { label: "Edge-01", exit_ip: "198.51.100.12", exit_country: "SG" } },
  });
  assert.deepEqual(policyBadCard.securityItems[3], {
    key: "policy",
    label: "策略偏差",
    title: "当前出口与路由器策略一致性校验不通过",
    tone: "error",
  });
  // Ordinary site: timezone mismatch stays muted without alarming advice
  assert.equal(transitCard.envCheckText, "时区 Asia/Shanghai ≠ HK（普通站无影响）");
  assert.equal(transitCard.envCheckTone, "muted");
  assert.equal(transitCard.envCheckAdvice, "");
  assert.equal(transitCard.healthText, "健康 · 48ms");
  assert.equal(transitCard.canLock, true);

  // 3. Red: split related domains highlighted clearly
  const splitCard = buildRouteDetailsCardData({
    host: "app.example.org",
    paired: true,
    preflight: {
      ok: true,
      locked: false,
      reason_code: "related_domain_split",
      split_related_domains: ["https://auth.example.org/o/oauth2?secret=1", "cdn.example.org"],
    },
    inspectResult: {
      ok: true,
      decision: "slot",
      slot: { label: "JP-Edge-01", exit_ip: "203.0.113.9", exit_country: "JP", latency_ms: 95 },
    },
  });
  assert.equal(splitCard.statusTone, "error");
  assert.equal(splitCard.ruleTone, "error");
  assert.match(splitCard.ruleText, /auth\.example\.org/);
  assert.match(splitCard.ruleText, /cdn\.example\.org/);
  assert.doesNotMatch(splitCard.ruleText, /secret=|oauth2/);

  // 4. Red: IP drift on locked domain — canLock MUST remain false
  const driftCard = buildRouteDetailsCardData({
    host: "app.example.org",
    paired: true,
    preflight: {
      ok: true,
      action: "block",
      reason_code: "ip_drifted",
      expected_ip: "38.135.116.106",
      current_ip: "38.135.116.200",
    },
    inspectResult: {
      ok: true,
      decision: "slot",
      slot: { label: "固定业务出口 #1", exit_ip: "38.135.116.200", exit_country: "US", pin_tripped: "drift" },
    },
  });
  assert.equal(driftCard.statusTone, "error");
  assert.match(driftCard.statusBadge, /IP 漂移/);
  assert.match(driftCard.exitText, /原 38\.135\.116\.106/);
  assert.ok(driftCard.securityItems.some((s) => s.label === "IP漂移" && s.tone === "error"));
  assert.equal(driftCard.canLock, false);

  // 5. Unpaired & Offline degraded states stay friendly in-page (never require router admin login)
  const unpaired = buildRouteDetailsCardData({ host: "example.com", paired: false });
  assert.equal(unpaired.statusTone, "warn");
  assert.equal(unpaired.statusBadge, "尚未配对");
  assert.equal(unpaired.canLock, false);
  assert.match(unpaired.notice, /配对/);

  const offline = buildRouteDetailsCardData({ host: "example.com", paired: true, offline: true });
  assert.equal(offline.statusTone, "error");
  assert.equal(offline.statusBadge, "路由器离线");
  assert.equal(offline.canLock, false);
});

test("evaluateSafeResidentialLock never unlocks already-locked domains and guards drift/outage", () => {
  // Already locked via preflight.locked
  const r1 = evaluateSafeResidentialLock({
    host: "app.example.org",
    preflight: { ok: true, locked: true, matched_policy: { slot_label: "固定业务出口 #1" } },
  });
  assert.equal(r1.action, "already_locked");
  assert.equal(r1.unlock, false);
  assert.match(r1.message, /已绑定指定固定业务出口/);
  assert.match(r1.message, /固定业务出口 #1/);

  // Already locked via inspectResult.slot.pinned
  const r2 = evaluateSafeResidentialLock({
    host: "api.example.com",
    inspectResult: { ok: true, slot: { label: "固定业务出口 #2", pinned: true } },
  });
  assert.equal(r2.action, "already_locked");
  assert.equal(r2.unlock, false);

  // Already locked via lockedDomains list
  const r3 = evaluateSafeResidentialLock({
    host: "api.app.example.org",
    lockedDomains: ["app.example.org"],
  });
  assert.equal(r3.action, "already_locked");
  assert.equal(r3.unlock, false);

  // IP drift on locked site: must NOT switch landing IP or unlock
  const r4 = evaluateSafeResidentialLock({
    host: "app.example.org",
    preflight: { ok: true, action: "block", reason_code: "ip_drifted" },
  });
  assert.equal(r4.action, "already_locked");
  assert.equal(r4.unlock, false);
  assert.match(r4.message, /漂移/);

  // Fixed-exit down on locked site: must NOT switch exit IP or unlock
  const r5 = evaluateSafeResidentialLock({
    host: "app.example.org",
    preflight: { ok: true, action: "block", reason_code: "residential_down" },
  });
  assert.equal(r5.action, "already_locked");
  assert.equal(r5.unlock, false);
  assert.match(r5.message, /异常/);
});

test("evaluateSafeResidentialLock locks unlocked domain with router-served related family and never sets unlock=true", () => {
  const routerGroups = [
    { id: "team_ai", name: "Team AI", domains: ["workspace.example.org", "auth.example.org", "cdn.example.org"] },
  ];
  const res = evaluateSafeResidentialLock({
    host: "Workspace.Example.ORG.",
    preflight: {
      ok: true,
      locked: false,
      service_group: "Team AI",
      related_domains: ["workspace.example.org", "auth.example.org"],
      suggested_residential: { id: "slot-fixed-1", label: "US-Fixed-01" },
    },
    lockedDomains: ["other.example.net"],
    routerGroups,
  });
  assert.equal(res.action, "lock");
  assert.equal(res.domain, "workspace.example.org");
  assert.equal(res.unlock, false);
  assert.equal(res.includeRelated, true);
  assert.equal(res.targetOutbound, "slot-fixed-1");
  assert.ok(res.extraDomains.includes("auth.example.org"));
  assert.ok(res.extraDomains.includes("cdn.example.org"));

  const invalid = evaluateSafeResidentialLock({ host: "" });
  assert.equal(invalid.action, "invalid");
});

test("buildRouteDetailsCardData switches to minimal domestic view for direct traffic and hides external controls", () => {
  const domCard = buildRouteDetailsCardData({
    host: "https://www.baidu.com/s?wd=secret",
    paired: true,
    browserTimeZone: "Asia/Shanghai",
    browserLanguage: "zh-CN",
    preflight: {
      ok: true,
      is_locked: false,
      dns_protected: true,
      dns_status_label: "DNS 防泄露",
      matched_policy: { decision: "direct", rule_tag: "本地直连规则" },
    },
    inspectResult: {
      ok: true,
      decision: "direct",
      matched_rule: { rule_tag: "本地直连规则" },
    },
  });
  assert.equal(domCard.viewMode, "domestic");
  assert.equal(domCard.domain, "www.baidu.com");
  assert.equal(domCard.riskLevel, "");
  assert.equal(domCard.riskBadge, "");
  assert.equal(domCard.statusTone, "ok");
  assert.equal(domCard.statusBadge, "本地直连 · 零绕路");
  assert.equal(domCard.lineText, "本地宽带直连 · 本地直连规则");
  assert.equal(domCard.policyText, "本地直连 · 零绕路");
  assert.equal(domCard.networkGuardText, "DNS 正常接管");
  assert.equal(domCard.networkGuardTone, "ok");
  // External-only fields & lock button MUST be hidden / disabled
  assert.equal(domCard.canLock, false);
  assert.equal(domCard.exitIp, "");
  assert.equal(domCard.exitText, "");
  assert.equal(domCard.geoAttrText, "");
  assert.equal(domCard.envCheckText, "");
  assert.equal(domCard.securityItems.length, 1);
  assert.ok(!domCard.securityText.includes("策略"));
  assert.ok(!domCard.securityText.includes("WebRTC"));
  assert.ok(!domCard.securityText.includes("IP 无漂移"));

  // Protected unprotected site falling through to direct MUST stay in non-domestic view so user can lock it
  const highRiskDirect = buildRouteDetailsCardData({
    host: "app.example.org",
    paired: true,
    preflight: {
      ok: true,
      is_locked: false,
      action: "block",
      reason_code: "high_risk_unprotected",
    },
    inspectResult: {
      ok: true,
      decision: "direct",
    },
  });
  assert.equal(highRiskDirect.viewMode, "overseas");
  assert.equal(highRiskDirect.statusTone, "error");
  assert.equal(highRiskDirect.canLock, true);
  assert.equal(determineRouteViewMode({ decision: "direct", reasonCode: "high_risk_unprotected" }), "overseas");
  assert.equal(determineRouteViewMode({ decision: "direct" }), "domestic");
});

test("formatGeoAndAttrText, evaluateEnvConsistency, and classifyWebRTCCandidates work accurately", () => {
  assert.equal(
    formatGeoAndAttrText({ countryCode: "US", city: "Los Angeles", ipType: "isp" }),
    "美国 · 洛杉矶 · 企业固定出口 · 稳定",
  );
  // Without city: no trailing or duplicate separator
  assert.equal(
    formatGeoAndAttrText({ countryCode: "US", city: "", ipType: "residential" }),
    "美国 · 企业固定出口 · 稳定",
  );
  // City-state deduplication (Singapore / Hong Kong) + datacenter label
  assert.equal(
    formatGeoAndAttrText({ countryCode: "SG", city: "Singapore", ipType: "hosting" }),
    "新加坡 · 数据中心节点",
  );
  assert.equal(
    formatGeoAndAttrText({ countryCode: "US", city: "", ipType: "datacenter" }),
    "美国 · 数据中心节点",
  );

  const tzMatchUS = evaluateTimezoneConsistency("US", "America/New_York");
  assert.equal(tzMatchUS.status, "match");
  assert.equal(tzMatchUS.tone, "ok");
  assert.equal(tzMatchUS.text, "时区一致");

  const tzMismatchUS = evaluateTimezoneConsistency("US", "Asia/Shanghai");
  assert.equal(tzMismatchUS.status, "mismatch");
  assert.equal(tzMismatchUS.tone, "warn");
  assert.equal(tzMismatchUS.text, "时区 Asia/Shanghai ≠ US");

  const tzMatchJP = evaluateTimezoneConsistency("JP", "Asia/Tokyo");
  assert.equal(tzMatchJP.status, "match");
  assert.equal(tzMatchJP.tone, "ok");

  // Language & combined TZ+Language environment consistency
  assert.equal(evaluateLanguageConsistency("US", "en-US").status, "match");
  assert.equal(evaluateLanguageConsistency("JP", "ja-JP").status, "match");
  assert.equal(evaluateLanguageConsistency("SG", "zh-CN").status, "match");
  assert.equal(evaluateLanguageConsistency("US", "zh-CN").status, "mismatch");

  const envAllMatch = evaluateEnvConsistency("US", {
    browserTimeZone: "America/Los_Angeles",
    browserLanguage: "en-US",
    isHighRisk: true,
  });
  assert.equal(envAllMatch.status, "match");
  assert.equal(envAllMatch.tone, "ok");
  assert.equal(envAllMatch.text, "时区与语言一致");
  assert.equal(envAllMatch.advice, "");

  // High-risk site: TZ + language mismatch -> warn + actionable TZ advice
  const envBothMismatchHigh = evaluateEnvConsistency("US", {
    browserTimeZone: "Asia/Shanghai",
    browserLanguage: "zh-CN",
    isHighRisk: true,
  });
  assert.equal(envBothMismatchHigh.status, "mismatch");
  assert.equal(envBothMismatchHigh.tone, "warn");
  assert.equal(envBothMismatchHigh.text, "时区 Asia/Shanghai · 语言 zh-CN ≠ US");
  assert.equal(envBothMismatchHigh.advice, "出口与系统时区差异可能导致环境一致性异常，建议将系统时区对齐出口地区。");

  // High-risk site: language-only mismatch -> soft info tone + calm language advice
  const envLangOnlyHigh = evaluateEnvConsistency("US", {
    browserTimeZone: "America/New_York",
    browserLanguage: "zh-CN",
    isHighRisk: true,
  });
  assert.equal(envLangOnlyHigh.status, "mismatch");
  assert.equal(envLangOnlyHigh.tone, "info");
  assert.equal(envLangOnlyHigh.text, "语言 zh-CN ≠ US");
  assert.equal(
    envLangOnlyHigh.advice,
    "日常使用影响较小；若新注册账号、运营内容/卖家后台或触发验证，建议切换英文界面。",
  );

  // Ordinary overseas site: language-only mismatch -> muted neutral text, zero alarm/advice
  const envLangOnlyNormal = evaluateEnvConsistency("US", {
    browserTimeZone: "America/New_York",
    browserLanguage: "zh-CN",
    isHighRisk: false,
  });
  assert.equal(envLangOnlyNormal.status, "mismatch");
  assert.equal(envLangOnlyNormal.tone, "muted");
  assert.equal(envLangOnlyNormal.text, "中文界面（普通站无影响）");
  assert.equal(envLangOnlyNormal.advice, "");

  // Ordinary overseas site: TZ mismatch also stays muted without alarm
  const envTzOnlyNormal = evaluateEnvConsistency("US", {
    browserTimeZone: "Asia/Shanghai",
    browserLanguage: "en-US",
    isHighRisk: false,
  });
  assert.equal(envTzOnlyNormal.status, "mismatch");
  assert.equal(envTzOnlyNormal.tone, "muted");
  assert.equal(envTzOnlyNormal.text, "时区 Asia/Shanghai ≠ US（普通站无影响）");
  assert.equal(envTzOnlyNormal.advice, "");

  // DNS unprotected (red) + WebRTC leaked (yellow) + high-risk flag from preflight
  const customHighRiskCard = buildRouteDetailsCardData({
    host: "seller.custom-platform.com",
    paired: true,
    browserTimeZone: "America/Los_Angeles",
    browserLanguage: "zh-CN",
    webrtcStatus: { status: "leaked" },
    preflight: {
      ok: true,
      is_high_risk: true,
      is_locked: false,
      dns_protected: false,
      dns_status_label: "DNS 未接管",
    },
    inspectResult: {
      ok: true,
      decision: "slot",
      slot: { label: "固定业务出口 #2", exit_ip: "38.135.116.88", exit_country: "US", ip_type: "residential" },
    },
  });
  assert.equal(customHighRiskCard.riskLevel, "high");
  assert.equal(customHighRiskCard.riskBadge, "受保护");
  assert.equal(customHighRiskCard.securityItems[0].label, "DNS");
  assert.equal(customHighRiskCard.securityItems[0].tone, "error");
  assert.equal(customHighRiskCard.securityItems[1].label, "WebRTC");
  assert.equal(customHighRiskCard.securityItems[1].tone, "warn");
  assert.equal(customHighRiskCard.envCheckTone, "info");
  assert.equal(customHighRiskCard.envCheckText, "语言 zh-CN ≠ US");
  assert.match(customHighRiskCard.envCheckAdvice, /建议切换英文界面/);

  // Local-only WebRTC candidate classification (zero external STUN)
  assert.deepEqual(classifyWebRTCCandidates([], { supported: false }), {
    status: "disabled",
    label: "WebRTC 已禁用",
    tone: "ok",
    leaked: false,
  });
  assert.deepEqual(
    classifyWebRTCCandidates([
      "candidate:123456 1 udp 2122260223 1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d.local 54321 typ host generation 0",
    ]),
    {
      status: "protected",
      label: "WebRTC 已防护",
      tone: "ok",
      leaked: false,
    },
  );
  assert.deepEqual(
    classifyWebRTCCandidates([
      "candidate:123456 1 udp 2122260223 192.168.101.55 54321 typ host generation 0",
    ]),
    {
      status: "leaked",
      label: "WebRTC 暴露本地 IP",
      tone: "warn",
      leaked: true,
    },
  );
  assert.deepEqual(
    classifyWebRTCCandidates([
      "candidate:123456 1 udp 2122260223 240e:3b0:1234::1 54321 typ host generation 0",
    ]),
    {
      status: "leaked",
      label: "WebRTC 暴露本地 IP",
      tone: "warn",
      leaked: true,
    },
  );
  assert.deepEqual(
    classifyWebRTCCandidates([
      "candidate:123456 1 udp 2122260223 127.0.0.1 54321 typ host generation 0",
    ]),
    {
      status: "protected",
      label: "WebRTC 已防护",
      tone: "ok",
      leaked: false,
    },
  );
});

test("formatSanitizedDiagText outputs dual-view structured summary and strips queries, paths, and tokens", () => {
  const text = formatSanitizedDiagText({
    host: "https://app.example.com/secret/path?token=sk-live-123456&cookie=abc",
    preflight: {
      ok: true,
      is_locked: true,
      dns_protected: true,
      dns_status_label: "DNS 防泄露",
      matched_policy: {
        country: "US",
        city: "Los Angeles",
        ip_type: "isp",
        ai_region_ok: true,
      },
    },
    inspectResult: {
      ok: true,
      decision: "slot",
      slot: {
        label: "固定业务出口 #1",
        exit_country: "US",
        exit_city: "Los Angeles",
        exit_ip: "203.0.113.42",
        ip_type: "isp",
        latency_ms: 142.6,
        pinned: true,
      },
      matched_rule: { rule_tag: "固定出口锁定" },
    },
    failedRequests: [
      { host: "https://cdn.example.net/v2/auth?key=secret999", status_code: 403, error_type: "http_403" },
      { host: "api.example.org", status_code: 0, error_type: "timeout" },
    ],
    errorSignals: ["HTTP 403 Forbidden"],
    paired: true,
    browserTimeZone: "Asia/Shanghai",
    browserLanguage: "zh-CN",
    webrtcStatus: { status: "protected", label: "WebRTC 已防护", tone: "ok" },
    timestamp: "2026-12-19 10:30:00",
  });

  assert.match(text, /主域名：app\.example\.com/);
  assert.match(text, /固定业务出口 #1/);
  assert.match(text, /203\.0\.113\.42/);
  assert.match(text, /143ms/);
  assert.match(text, /已锁定固定出口/);
  assert.match(text, /归属与属性：美国 · 洛杉矶 · 企业固定出口 · 稳定/);
  assert.match(text, /安全防护：DNS 防泄露已接管 · WebRTC 未暴露本地 IP · 出口 IP 与基准一致无漂移 · 出口与路由器策略一致性校验通过/);
  assert.match(text, /环境检测：时区 Asia\/Shanghai · 语言 zh-CN（普通站无影响）/);
  assert.match(text, /命中规则：固定出口锁定/);
  assert.match(text, /cdn\.example\.net \(HTTP 403\)/);
  assert.match(text, /api\.example\.org \(timeout\)/);
  assert.match(text, /页面异常特征：HTTP 403 Forbidden/);
  // Strictly redacted: no path, query, or secret values
  assert.doesNotMatch(text, /secret/);
  assert.doesNotMatch(text, /sk-live/);
  assert.doesNotMatch(text, /token=/);
  assert.doesNotMatch(text, /cookie=/);

  // Domestic direct view diagnostics: clean, zero misleading external risk indicators
  const domesticText = formatSanitizedDiagText({
    host: "https://www.taobao.com/item?id=999&token=secret",
    preflight: {
      ok: true,
      is_locked: false,
      dns_protected: true,
      dns_status_label: "DNS 防泄露",
    },
    inspectResult: {
      ok: true,
      decision: "direct",
      matched_rule: { rule_tag: "本地直连" },
    },
    paired: true,
    browserTimeZone: "Asia/Shanghai",
    browserLanguage: "zh-CN",
  });
  assert.match(domesticText, /主域名：www\.taobao\.com/);
  assert.match(domesticText, /当前模式：本地直连 · 零绕路/);
  assert.match(domesticText, /命中线路：本地宽带直连 · 本地直连/);
  assert.match(domesticText, /当前策略：本地直连 · 零绕路/);
  assert.match(domesticText, /网络防护：DNS 正常接管/);
  assert.doesNotMatch(domesticText, /归属与属性|AI 地区|WebRTC|IP 无漂移|环境检测|secret|token=/);

  const unpaired = formatSanitizedDiagText({ host: "example.com", paired: false });
  assert.match(unpaired, /尚未配对/);
  assert.match(unpaired, /最近失败子域：无/);
});
