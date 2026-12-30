// Unit & static compliance tests for v4.5.0 Environment Purity 6-Item One-Click Self-Check (ADR-061).
// Run: node --test tests/env-selfcheck.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import {
  compareLanguageAndLocale,
  evaluateEnvSelfCheck,
  normalizeSelfCheckProfile,
  resolveEffectiveSelfCheckProfile,
} from "../src/lib/env-selfcheck.js";
import { resolveUnifiedPurityStatus } from "../src/lib/popup-view.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const PAIRING = { routerOrigin: "http://192.168.123.1", token: "ext-tok-demo" };

test("evaluateEnvSelfCheck returns 6/6 green when fixed residential exit, DNS/IPv6, timezone, locale, and WebRTC are aligned", () => {
  const res = evaluateEnvSelfCheck({
    pairing: PAIRING,
    rawProfile: {
      ok: true,
      exit_profile: {
        ready: true,
        fixed_residential: true,
        online: true,
        bound: true,
        exit_ip: "203.0.113.42",
        country_code: "US",
        city: "Los Angeles",
        iana_timezone: "America/Los_Angeles",
        slot_label: "US-LA-Res-01",
      },
    },
    browserTimeZone: "US/Pacific", // IANA alias for America/Los_Angeles
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: {
      permissionGranted: true,
      policyValue: "disable_non_proxied_udp",
      levelOfControl: "controlled_by_this_extension",
      protected: true,
      controllable: true,
    },
    webrtcProbeResult: null,
  });

  assert.equal(res.summary.total, 6);
  assert.equal(res.summary.passCount, 6);
  assert.equal(res.summary.warnCount, 0);
  assert.equal(res.summary.errorCount, 0);
  assert.equal(res.summary.overallTone, "ok");
  assert.equal(res.summary.headline, "6/6 绿灯");

  const byKey = Object.fromEntries(res.items.map((it) => [it.key, it]));
  assert.equal(byKey.exit_ip.status, "ok");
  assert.match(byKey.exit_ip.shortValue, /203\.0\.113\.42/);
  assert.match(byKey.exit_ip.shortValue, /US · Los Angeles/);
  assert.equal(byKey.dns_leak.status, "ok");
  assert.equal(byKey.ipv6_leak.status, "ok");
  assert.equal(byKey.timezone.status, "ok");
  assert.equal(byKey.language_locale.status, "ok");
  assert.equal(byKey.webrtc.status, "ok");
  assert.match(byKey.webrtc.shortValue, /No Leak/);
});

test("timezone mismatch triggers exact plain-language warning and red status", () => {
  const res = evaluateEnvSelfCheck({
    pairing: PAIRING,
    rawProfile: {
      ready: true,
      fixed_residential: true,
      online: true,
      exit_ip: "198.51.100.8",
      country_code: "US",
      iana_timezone: "America/Los_Angeles",
    },
    browserTimeZone: "Asia/Shanghai",
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: { protected: true, permissionGranted: true, policyValue: "disable_non_proxied_udp" },
  });

  const tz = res.items.find((it) => it.key === "timezone");
  assert.equal(tz.status, "error");
  assert.match(tz.shortValue, /Asia\/Shanghai ≠ America\/Los_Angeles/);
  assert.match(tz.reason, /浏览器时区与出口归属地不一致，可能走了另一台路由器或未启用安全舱时区/);
  assert.equal(res.summary.overallTone, "error");
});

test("compareLanguageAndLocale catches en-US vs zh-CN conflict, regional diff, and exact matches", () => {
  const conflict = compareLanguageAndLocale("en-US", "zh-CN");
  assert.equal(conflict.status, "error");
  assert.match(conflict.shortValue, /en-US ≠ zh-CN/);
  assert.match(conflict.reason, /冲突/);

  const regionDiff = compareLanguageAndLocale("en-US", "en-GB");
  assert.equal(regionDiff.status, "warn");
  assert.match(regionDiff.reason, /地区后缀略有差异/);

  const aligned = compareLanguageAndLocale("en-US", "en-US");
  assert.equal(aligned.status, "ok");

  const hansAligned = compareLanguageAndLocale("zh-CN", "zh-Hans-CN");
  assert.equal(hansAligned.status, "ok");

  // BCP 47 Unicode extension (-u-ca-gregory) must not misparse "ca" as region CA
  const bcp47Ext = compareLanguageAndLocale("en-US", "en-u-ca-gregory");
  assert.equal(bcp47Ext.status, "ok");
});

test("explicit router dns_leak and ipv6_fail_closed fields take precedence over fallback heuristics", () => {
  const norm = normalizeSelfCheckProfile({
    ready: true,
    fixed_residential: true,
    online: true,
    dns_leak: true,
    ipv6_fail_closed: false,
    iana_timezone: "America/New_York",
  });
  assert.equal(norm.dnsLeak, true);
  assert.equal(norm.ipv6FailClosed, false);

  const res = evaluateEnvSelfCheck({
    pairing: PAIRING,
    rawProfile: {
      ready: true,
      fixed_residential: true,
      online: true,
      dns_leak: true,
      ipv6_fail_closed: false,
      iana_timezone: "America/New_York",
    },
    browserTimeZone: "America/New_York",
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: { protected: true, permissionGranted: true, policyValue: "disable_non_proxied_udp" },
  });

  const byKey = Object.fromEntries(res.items.map((it) => [it.key, it]));
  assert.equal(byKey.dns_leak.status, "error");
  assert.equal(byKey.ipv6_leak.status, "error");
  assert.equal(res.summary.errorCount, 2);
});

test("WebRTC unprotected states expose one-click fix action and distinguish leaked vs unconfigured", () => {
  const leakedRes = evaluateEnvSelfCheck({
    pairing: PAIRING,
    rawProfile: { ready: true, fixed_residential: true, online: true, iana_timezone: "America/New_York" },
    browserTimeZone: "America/New_York",
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: { permissionGranted: false, protected: false, policyValue: "" },
    webrtcProbeResult: { status: "leaked", leaked: true },
  });
  const w1 = leakedRes.items.find((it) => it.key === "webrtc");
  assert.equal(w1.status, "error");
  assert.equal(w1.actionable, "fix_webrtc");

  const ungrantedRes = evaluateEnvSelfCheck({
    pairing: PAIRING,
    rawProfile: { ready: true, fixed_residential: true, online: true, iana_timezone: "America/New_York" },
    browserTimeZone: "America/New_York",
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: { permissionGranted: false, protected: false, policyValue: "" },
    webrtcProbeResult: { status: "clean", leaked: false },
  });
  const w2 = ungrantedRes.items.find((it) => it.key === "webrtc");
  assert.equal(w2.status, "warn");
  assert.equal(w2.actionable, "fix_webrtc");
});

test("exit IP non-residential online line produces warn, while offline/drifted/unpaired produces error", () => {
  const nonRes = evaluateEnvSelfCheck({
    pairing: PAIRING,
    rawProfile: { ready: true, fixed_residential: false, is_residential: false, online: true, bound: true, exit_ip: "192.0.2.9" },
    browserTimeZone: "UTC",
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: { protected: true, permissionGranted: true, policyValue: "disable_non_proxied_udp" },
  });
  assert.equal(nonRes.items[0].status, "warn");

  const notReadyRes = evaluateEnvSelfCheck({
    pairing: PAIRING,
    rawProfile: { ready: false, fixed_residential: true, is_residential: true, online: true, bound: true, exit_ip: "192.0.2.10" },
    browserTimeZone: "UTC",
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: { protected: true, permissionGranted: true, policyValue: "disable_non_proxied_udp" },
  });
  assert.equal(notReadyRes.items[0].status, "warn");
  assert.match(notReadyRes.items[0].reason, /尚未标记完全就绪/);

  const drifted = evaluateEnvSelfCheck({
    pairing: PAIRING,
    rawProfile: { ready: false, fixed_residential: true, online: true, drifted: true, exit_ip: "192.0.2.9" },
    browserTimeZone: "UTC",
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: { protected: true, permissionGranted: true, policyValue: "disable_non_proxied_udp" },
  });
  assert.equal(drifted.items[0].status, "error");
});

test("pure-white self-check removes all third-party external audit links", () => {
  for (const rel of ["src/lib/env-selfcheck.js", "src/popup/popup.html", "src/popup/popup.js", "src/popup/popup.css"]) {
    const content = readFileSync(join(ROOT, rel), "utf8");
    assert.doesNotMatch(content, /THIRD_PARTY_AUDIT_LINKS|thirdPartyAuditDetails|third-party-audit/i, `${rel} must not retain third-party audit links`);
    assert.doesNotMatch(content, new RegExp("browser" + "leaks\\.com|pixel" + "scan\\.net|ping0\\.cc|scamalytics\\.com", "i"), `${rel} must never reference third-party IP/fingerprint sites`);
  }
});

test("HIGH-2 & MED-1: forceProfile never falls back to stale cache, and unhealthy/pin-tripped site slot turns exit_ip red", () => {
  const cached = { ok: true, bound: true, online: true, fixed_residential: true, exit_ip: "198.51.100.42" };
  assert.equal(resolveEffectiveSelfCheckProfile({ forceProfile: false, freshProfile: null, cachedProfile: cached }), cached);
  assert.equal(resolveEffectiveSelfCheckProfile({ forceProfile: true, freshProfile: null, cachedProfile: cached }), null);
  assert.equal(resolveEffectiveSelfCheckProfile({ forceProfile: true, freshProfile: cached, cachedProfile: null }), cached);

  // Site-level independent slot offline -> exit_ip item turns red even when device exit_profile is online
  const siteSlotOffline = evaluateEnvSelfCheck({
    pairing: PAIRING,
    rawProfile: {
      ok: true,
      ready: true,
      bound: true,
      online: true,
      fixed_residential: true,
      exit_ip: "198.51.100.42",
      country_code: "US",
      iana_timezone: "America/Los_Angeles",
    },
    inspectResult: {
      ok: true,
      decision: "slot",
      slot: { id: "slot-jp-1", label: "JP-Fixed-01", exit_ip: "203.0.113.5", healthy: false },
    },
    browserTimeZone: "America/Los_Angeles",
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: { protected: true, permissionGranted: true, policyValue: "disable_non_proxied_udp" },
  });
  assert.equal(siteSlotOffline.items[0].status, "error");
  assert.equal(siteSlotOffline.items[0].shortValue, "出口离线");
  assert.equal(siteSlotOffline.summary.overallTone, "error");

  // Site-level independent slot pin_tripped -> exit_ip item turns red "出口 IP 漂移"
  const siteSlotTripped = evaluateEnvSelfCheck({
    pairing: PAIRING,
    rawProfile: {
      ok: true,
      ready: true,
      bound: true,
      online: true,
      fixed_residential: true,
      exit_ip: "198.51.100.42",
      country_code: "US",
      iana_timezone: "America/Los_Angeles",
    },
    inspectResult: {
      ok: true,
      decision: "slot",
      slot: { id: "slot-jp-1", label: "JP-Fixed-01", exit_ip: "203.0.113.9", healthy: true, pin_tripped: "203.0.113.9" },
    },
    browserTimeZone: "America/Los_Angeles",
    browserLanguage: "en-US",
    browserLocale: "en-US",
    webrtcPolicyState: { protected: true, permissionGranted: true, policyValue: "disable_non_proxied_udp" },
  });
  assert.equal(siteSlotTripped.items[0].status, "error");
  assert.equal(siteSlotTripped.items[0].shortValue, "出口 IP 漂移");
  assert.equal(siteSlotTripped.summary.overallTone, "error");
});

test("ADR-061 Zero-Injection & UI structure static guards for v4.5.0 self-check", () => {
  const modSrc = readFileSync(join(ROOT, "src/lib/env-selfcheck.js"), "utf8");
  assert.doesNotMatch(modSrc, /executeScript/, "env-selfcheck.js must never inject page scripts");
  assert.doesNotMatch(modSrc, /\.innerHTML\s*=/, "env-selfcheck.js must never use innerHTML");

  const html = readFileSync(join(ROOT, "src/popup/popup.html"), "utf8");
  assert.match(html, /id="purityCard"/);
  assert.match(html, /id="envSelfCheckBtn"/);
  assert.match(html, /id="envSelfCheckList"/);
});

test("isolated vault kernel-locked WebRTC auto-greens to 6/6 without privacy permission while ordinary browser stays yellow (zero false green)", () => {
  const baseInput = {
    pairing: PAIRING,
    rawProfile: {
      ok: true,
      exit_profile: {
        ready: true,
        fixed_residential: true,
        online: true,
        bound: true,
        exit_ip: "203.0.113.42",
        country_code: "US",
        city: "Los Angeles",
        iana_timezone: "America/Los_Angeles",
        slot_label: "US-LA-Res-01",
      },
    },
    browserTimeZone: "America/Los_Angeles",
    browserLanguage: "en-US",
    browserLocale: "en-US",
  };

  // (a) privacy permission granted + policy locked -> green "No Leak · 已锁死" & 6/6
  const privacyRes = evaluateEnvSelfCheck({
    ...baseInput,
    webrtcPolicyState: { permissionGranted: true, protected: true, policyValue: "disable_non_proxied_udp" },
    webrtcProbeResult: null,
    webrtcKernelLock: null,
  });
  const wPrivacy = privacyRes.items.find((it) => it.key === "webrtc");
  assert.equal(wPrivacy.status, "ok");
  assert.equal(wPrivacy.shortValue, "No Leak · 已锁死");
  assert.equal(wPrivacy.actionable, null);
  assert.equal(privacyRes.summary.passCount, 6);

  // (b) No privacy permission + ordinary browser (no kernel lock or isolated_vault_session=false) -> yellow "待开启防护" + fix button, 5/6
  const dailyRes = evaluateEnvSelfCheck({
    ...baseInput,
    webrtcPolicyState: { permissionGranted: false, protected: false, policyValue: "" },
    webrtcProbeResult: { status: "protected", leaked: false },
    webrtcKernelLock: { webrtc_kernel_locked: true, isolated_vault_session: false },
  });
  const wDaily = dailyRes.items.find((it) => it.key === "webrtc");
  assert.equal(wDaily.status, "warn");
  assert.equal(wDaily.shortValue, "待开启防护");
  assert.equal(wDaily.actionable, "fix_webrtc");
  assert.equal(dailyRes.summary.passCount, 5);
  assert.equal(dailyRes.summary.warnCount, 1);
  const dailyTop = resolveUnifiedPurityStatus({
    pairing: PAIRING,
    cardData: { viewMode: "overseas", statusTone: "ok", isLocked: false },
    exitProfile: baseInput.rawProfile,
    envSelfCheck: dailyRes,
  });
  assert.equal(dailyTop.tone, "warn");
  assert.equal(dailyTop.text, "5/6 · 1 项待优化");

  // (c) No privacy permission + verified isolated vault kernel lock -> auto-green "内核级锁死 · 零泄露", hides fix button, 6/6 · 全部就绪
  const vaultRes = evaluateEnvSelfCheck({
    ...baseInput,
    webrtcPolicyState: { permissionGranted: false, protected: false, policyValue: "" },
    webrtcProbeResult: { status: "protected", leaked: false },
    webrtcKernelLock: {
      webrtc_kernel_locked: true,
      isolated_vault_session: true,
      webrtc_policy: "disable_non_proxied_udp",
      vault_id: "vault-default",
    },
  });
  const wVault = vaultRes.items.find((it) => it.key === "webrtc");
  assert.equal(wVault.status, "ok");
  assert.equal(wVault.shortValue, "内核级锁死 · 零泄露");
  assert.equal(wVault.actionable, null);
  assert.equal(vaultRes.summary.passCount, 6);
  assert.equal(vaultRes.summary.warnCount, 0);
  assert.equal(vaultRes.summary.errorCount, 0);
  assert.equal(vaultRes.summary.overallTone, "ok");
  const vaultTop = resolveUnifiedPurityStatus({
    pairing: PAIRING,
    cardData: { viewMode: "overseas", statusTone: "ok", isLocked: false },
    exitProfile: baseInput.rawProfile,
    envSelfCheck: vaultRes,
  });
  assert.equal(vaultTop.tone, "ok");
  assert.equal(vaultTop.text, "6/6 · 全部就绪");

  // (d) Real web-page empirical local ICE leak ALWAYS overrides kernel lock (fail-closed)
  const leakedEvenWithHint = evaluateEnvSelfCheck({
    ...baseInput,
    webrtcPolicyState: { permissionGranted: false, protected: false, policyValue: "" },
    webrtcProbeResult: { status: "leaked", leaked: true, context: "webpage" },
    webrtcKernelLock: {
      webrtc_kernel_locked: true,
      isolated_vault_session: true,
      webrtc_policy: "disable_non_proxied_udp",
      vault_id: "vault-default",
    },
  });
  const wLeaked = leakedEvenWithHint.items.find((it) => it.key === "webrtc");
  assert.equal(wLeaked.status, "error");
  assert.equal(wLeaked.actionable, "fix_webrtc");

  // (e) v4.5.9: chrome-extension:// exempt probe MUST NEVER override verified kernel lock
  //     (Chromium exempts extension pages from webRTCIPHandlingPolicy/mDNS)
  const exemptProbeVaultRes = evaluateEnvSelfCheck({
    ...baseInput,
    webrtcPolicyState: { permissionGranted: false, protected: false, policyValue: "" },
    webrtcProbeResult: { status: "leaked", leaked: true, context: "extension_exempt", exempt: true },
    webrtcKernelLock: {
      webrtc_kernel_locked: true,
      isolated_vault_session: true,
      webrtc_policy: "disable_non_proxied_udp",
      vault_id: "vault-default",
    },
  });
  const wVaultExempt = exemptProbeVaultRes.items.find((it) => it.key === "webrtc");
  assert.equal(wVaultExempt.status, "ok");
  assert.equal(wVaultExempt.shortValue, "内核级锁死 · 零泄露");
  assert.equal(wVaultExempt.actionable, null);
  assert.equal(exemptProbeVaultRes.summary.passCount, 6);

  // (f) Ordinary browser with null/exempt probe and no kernel lock stays honest yellow (never false green or false red)
  const ordinaryNullProbe = evaluateEnvSelfCheck({
    ...baseInput,
    webrtcPolicyState: { permissionGranted: false, protected: false, policyValue: "" },
    webrtcProbeResult: null,
    webrtcKernelLock: null,
  });
  const wOrdNull = ordinaryNullProbe.items.find((it) => it.key === "webrtc");
  assert.equal(wOrdNull.status, "warn");
  assert.equal(wOrdNull.shortValue, "待开启防护");
  assert.equal(wOrdNull.actionable, "fix_webrtc");

  // (g) Static regression guard: popup.js must NEVER invoke runLocalWebRTCProbe() inside chrome-extension:// context
  const popupJs = readFileSync(join(ROOT, "src/popup/popup.js"), "utf8");
  assert.doesNotMatch(popupJs, /runLocalWebRTCProbe/, "popup.js must NOT run RTCPeerConnection probe in chrome-extension:// context");
});
