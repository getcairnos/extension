// ADR-076 / ADR-087 Mechanical SSOT Red-Light Guards for CairnOS Browser Assistant.
// Run: node --test tests/ssot-guards.test.mjs
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import { evaluateVaultHealth, normalizeExitProfile } from "../src/lib/ai-vault.js";
import { buildRouteDetailsCardData } from "../src/lib/context-menu.js";
import { evaluateEnvSelfCheck } from "../src/lib/env-selfcheck.js";
import { COMMON_ROUTER_ORIGINS } from "../src/lib/host.js";
import { shouldShowEnvRow } from "../src/lib/popup-view.js";
import {
  extractRouterProtectedGroups,
  findGroupById,
  findHighRiskGroup,
  isProtectedDomain,
} from "../src/lib/preflight-guard.js";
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

// ---------- 1. P1-02: US-West Exit + US-East Browser Timezone -> Consistent Anomaly Across All Evaluators ----------

test("ADR-076 / P1-02: US-West exit (America/Los_Angeles) + US-East browser (America/New_York) flags anomaly consistently", () => {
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
  assert.equal(siteCard.envCheckTone, "warn");
  assert.match(siteCard.envCheckText, /America\/New_York ≠ America\/Los_Angeles/);
  assert.equal(shouldShowEnvRow(siteCard), true);

  const vaultHealth = evaluateVaultHealth({
    pairing,
    exitProfile: rawExitProfile,
    browserTimeZone: "America/New_York",
    riskyExtensions: [],
  });
  assert.equal(vaultHealth.status, "red");
  assert.equal(vaultHealth.code, "timezone_mismatch");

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

  // Aligned with US/Pacific alias -> all green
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

  // Cross-country split-routing guard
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
  assert.equal(jpWithUsBrowser.envCheckTone, "warn");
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
  assert.equal(jpWithJpBrowser.envCheckTone, "ok");
  assert.equal(jpWithJpBrowser.envCheckText, "时区与语言一致");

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
  assert.equal(usEastSlot.envCheckTone, "ok");
});

// ---------- 2. P1-01: Dynamic Router Protected-List Matching (Zero Empty-Shell Catalog) ----------

test("ADR-076 / ADR-087: preflight-guard.js is 100% router protected-list driven with zero hardcoded catalog", () => {
  assert.equal(findHighRiskGroup("app.example.org"), null);
  assert.equal(isProtectedDomain("app.example.org", [], [], null), false);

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

  const bgSrc = readFileSync(join(ROOT, "src/background.js"), "utf8");
  assert.match(bgSrc, /groups:\s*extractRouterProtectedGroups\(res\)/);
  const copyDiagStart = bgSrc.indexOf("async function runContextCopySanitizedDiag");
  assert.ok(copyDiagStart > 0);
  const copyDiagSlice = bgSrc.slice(copyDiagStart, copyDiagStart + 1400);
  assert.match(copyDiagSlice, /syncGuardProtectedList\(false\)/);
  assert.match(copyDiagSlice, /syncVaultExitProfile\(false\)/);
  assert.match(copyDiagSlice, /findHighRiskGroup\(host,\s*routerGroups\)/);
  assert.match(copyDiagSlice, /exitProfile,/);

  const vaultSrc = readFileSync(join(ROOT, "src/lib/ai-vault.js"), "utf8");
  assert.match(vaultSrc, /from\s+["']\.\/preflight-guard\.js["']/);

  const popupSrc = readFileSync(join(ROOT, "src/popup/popup.js"), "utf8");
  const lockStart = popupSrc.indexOf("async function handleGuardLockAction");
  assert.ok(lockStart > 0);
  const lockSlice = popupSrc.slice(lockStart, lockStart + 900);
  assert.match(lockSlice, /findHighRiskGroup\(ui\.host,\s*ui\.routerGroups\)/);
  const cardMatches = [...popupSrc.matchAll(/buildRouteDetailsCardData\(\{[\s\S]*?\}\)/g)];
  assert.ok(cardMatches.length >= 2);
  for (const m of cardMatches) {
    assert.match(m[0], /routerGroups:\s*ui\.routerGroups/);
  }
});

// ---------- 3. P1-03 & P1-02: storage-keys.js & webrtc-probe.js Zero-Duplication Guards ----------

test("ADR-076 / P1-03 & P1-02: zero duplicate storage key literals and single RTCPeerConnection probe in webrtc-probe.js", async () => {
  const files = collectSourceFiles();
  const guardedLiterals = [
    "notifications:latest",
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

  const rtcFiles = files.filter((f) => /\bRTCPeerConnection\b/.test(f.text)).map((f) => f.rel);
  assert.deepEqual(rtcFiles, ["src/lib/webrtc-probe.js"]);

  const rawPairingChangeFiles = files.filter((f) => /\bchanges\.pairing\b/.test(f.text)).map((f) => f.rel);
  assert.deepEqual(rawPairingChangeFiles, []);

  const popupJs = readFileSync(join(ROOT, "src/popup/popup.js"), "utf8");
  assert.doesNotMatch(popupJs, /vaultPermHint|vaultGrantPermBtn|requestVaultOptionalPermissions/);

  const cmSrc = readFileSync(join(ROOT, "src/lib/context-menu.js"), "utf8");
  const cardIdx = cmSrc.indexOf("export function showCairnRouteCardInPage");
  assert.ok(cardIdx > 0);
  const cardSlice = cmSrc.slice(cardIdx);
  assert.match(cardSlice, /formatCardWebRTC/);
  assert.match(cardSlice, /可在主面板一键开启防泄露/);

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
  assert.deepEqual(seenConfig, { iceServers: [] });
  assert.equal(probeRes.status, "leaked");
  assert.equal(probeRes.leaked, true);
});

// ---------- 4. ADR-081 / ADR-068: Canonical router.cairnos.net Gateway Order & Placeholder Alignment ----------

test("ADR-081 / ADR-068: COMMON_ROUTER_ORIGINS starts with router.cairnos.net then 192.168.123.1 and UI placeholders align", () => {
  assert.deepEqual(COMMON_ROUTER_ORIGINS, [
    "http://router.cairnos.net",
    "http://192.168.123.1",
    "http://192.168.1.1",
    "http://192.168.100.1",
    "http://192.168.31.1",
  ]);
  for (const rel of ["src/popup/popup.html", "src/popup/popup.js", "src/options/options.html"]) {
    const text = readFileSync(join(ROOT, rel), "utf8");
    assert.doesNotMatch(text, new RegExp("192\\.168\\.101\\." + "1"), `${rel} placeholder/hint must align to 192.168.123.1`);
    assert.match(text, /router\.cairnos\.net/, `${rel} must reference canonical router.cairnos.net`);
  }
});

// ---------- 5. ADR-012: Zero Direct Public IP Probing & Zero External STUN/TURN ----------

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
