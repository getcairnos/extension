// Unit & static regression tests for v4.5.2 zero-touch full-height sidepanel upgrade.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import { shouldAutoEnableVaultShield, normalizeVaultSettings } from "../src/lib/ai-vault.js";
import { evaluateEnvSelfCheck } from "../src/lib/env-selfcheck.js";
import { COMMON_ROUTER_ORIGINS } from "../src/lib/host.js";
import {
  REINHERIT_401_COOLDOWN_KEY,
  REINHERIT_401_COOLDOWN_MS,
  resetSilentReinheritStateForTest,
  tryAutoInheritLocalPairing,
  trySilentReinheritOn401,
} from "../src/lib/local-pairing.js";
import { resolveHeaderStatusView } from "../src/lib/popup-view.js";
import {
  autoEnableWebRTCProtectionIfPermitted,
  disableWebRTCProtection,
  WEBRTC_PROTECTED_POLICY,
} from "../src/lib/webrtc-guard.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

function makeMemoryStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    async get(key) {
      if (typeof key === "string") return { [key]: map.get(key) };
      return Object.fromEntries(map.entries());
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj || {})) map.set(k, v);
    },
  };
}

test("v4.5.2 sidepanel behavior, 2-card ADR-087 layout, pure-white label, and router.cairnos.net / 192.168.123.1 gateway", () => {
  const bg = readFileSync(join(ROOT, "src/background.js"), "utf8");
  assert.match(bg, /setPanelBehavior\(\{\s*openPanelOnActionClick:\s*true\s*\}\)/);

  const popupHtml = readFileSync(join(ROOT, "src/popup/popup.html"), "utf8");
  assert.match(popupHtml, /id="purityCard"/);
  assert.match(popupHtml, /id="vaultCard"/);
  assert.doesNotMatch(popupHtml, /id="monitorCard"/);

  assert.equal(COMMON_ROUTER_ORIGINS[0], "http://router.cairnos.net");
  assert.ok(COMMON_ROUTER_ORIGINS.includes("http://192.168.123.1"), "COMMON_ROUTER_ORIGINS must include 192.168.123.1");

  const check = evaluateEnvSelfCheck({ pairing: null, rawProfile: null });
  assert.equal(check.items[0].label, "指定固定出口 IP 与归属地");
  const checkNonRes = evaluateEnvSelfCheck({
    pairing: { routerOrigin: "http://192.168.123.1", token: "t" },
    rawProfile: { bound: true, online: true, fixed_residential: false, exit_ip: "1.2.3.4" },
  });
  assert.equal(checkNonRes.items[0].label, "指定固定出口 IP 与归属地");
  const selfcheckSrc = readFileSync(join(ROOT, "src/lib/env-selfcheck.js"), "utf8");
  assert.match(selfcheckSrc, /指定固定出口 IP 与归属地/);
  // Zero redundant grant button + Informed Opt-Out confirmation dialogs
  assert.doesNotMatch(popupHtml, /id="vaultPermHint"/);
  const popupJs = readFileSync(join(ROOT, "src/popup/popup.js"), "utf8");
  assert.match(popupJs, /关闭 AI 安全舱护航后/);
  assert.doesNotMatch(popupJs, /关闭严格仅放行白名单后/);
  assert.doesNotMatch(popupJs, /\brefresh\s*\(/, "popup.js must not call undefined refresh()");
  const optionsJs = readFileSync(join(ROOT, "src/options/options.js"), "utf8");
  assert.match(optionsJs, /关闭 WebRTC 防泄露后/);
});

test("autoEnableWebRTCProtectionIfPermitted auto-locks WebRTC and respects user manual disable", async () => {
  const storage = makeMemoryStorage();
  let currentPolicy = "default";
  const privacyApi = {
    network: {
      webRTCIPHandlingPolicy: {
        async get() {
          return { value: currentPolicy, levelOfControl: "controllable_by_this_extension" };
        },
        async set({ value }) {
          currentPolicy = value;
        },
        async clear() {
          currentPolicy = "default";
        },
      },
    },
  };
  const permissionsApi = {
    async contains() {
      return true;
    },
  };

  // First run auto-fixes to disable_non_proxied_udp
  const r1 = await autoEnableWebRTCProtectionIfPermitted({ permissionsApi, privacyApi, storage });
  assert.equal(r1.ok, true);
  assert.equal(r1.autoFixed, true);
  assert.equal(currentPolicy, WEBRTC_PROTECTED_POLICY);

  // User explicitly disables -> reversible & remembered
  const dis = await disableWebRTCProtection({ privacyApi, storage });
  assert.equal(dis.ok, true);
  assert.equal(currentPolicy, "default");

  // Subsequent auto-fix MUST respect user's manual opt-out
  const r2 = await autoEnableWebRTCProtectionIfPermitted({ permissionsApi, privacyApi, storage });
  assert.equal(r2.ok, false);
  assert.equal(r2.skipped, "user_disabled");
  assert.equal(currentPolicy, "default");
});

test("shouldAutoEnableVaultShield enables on healthy fixed exit unless user explicitly disabled", () => {
  const healthyProfile = { bound: true, online: true, drifted: false, exitIp: "1.2.3.4" };
  assert.equal(shouldAutoEnableVaultShield({ settings: normalizeVaultSettings({}), exitProfile: healthyProfile }), true);
  assert.equal(
    shouldAutoEnableVaultShield({
      settings: normalizeVaultSettings({ enabled: false, userExplicitlyDisabled: true }),
      exitProfile: healthyProfile,
    }),
    false,
  );
  assert.equal(
    shouldAutoEnableVaultShield({
      settings: normalizeVaultSettings({}),
      exitProfile: { bound: true, online: false, drifted: false },
    }),
    false,
  );
});

test("tryAutoInheritLocalPairing seamlessly inherits pairing from 127.0.0.1:18618 without user input", async () => {
  let saved = null;
  const fetchImpl = async (url, init) => {
    if (String(url).endsWith("/api/local/status")) {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            ok: true,
            paired: true,
            router_origin: "http://192.168.123.1",
            device_name: "Work-PC",
            supports_inherit_pairing: true,
          };
        },
      };
    }
    if (String(url).endsWith("/api/local/pairing/inherit-ext") && init && init.method === "POST") {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            ok: true,
            router_origin: "http://192.168.123.1",
            token: "scoped-ext-token-auto",
            role: "admin",
            client_name: "Chrome · AUTO",
          };
        },
      };
    }
    throw new Error("unexpected url: " + url);
  };

  const res = await tryAutoInheritLocalPairing({
    fetchImpl,
    savePairingFn: async (p) => {
      saved = p;
    },
    getInstanceIdFn: async () => "inst-abc",
  });
  assert.equal(res.ok, true);
  assert.equal(res.pairing.routerOrigin, "http://192.168.123.1");
  assert.equal(res.pairing.token, "scoped-ext-token-auto");
  assert.equal(saved.token, "scoped-ext-token-auto");
});

test("v4.5.5 trySilentReinheritOn401 self-heals on 401, deduplicates concurrent calls, enforces cooldown, and rejects same token", async () => {
  resetSilentReinheritStateForTest();
  const sess = makeMemoryStorage();
  let inheritCalls = 0;

  // 1. Concurrent 401 calls share a single-flight re-inherit attempt and succeed with fresh token
  const [r1, r2, r3] = await Promise.all([
    trySilentReinheritOn401({
      failedToken: "old-revoked-token",
      failedOrigin: "http://192.168.123.1",
      now: 100_000,
      storage: sess,
      tryAutoInheritFn: async () => {
        inheritCalls += 1;
        await Promise.resolve();
        return {
          ok: true,
          pairing: { routerOrigin: "http://192.168.123.1", token: "fresh-token-1" },
        };
      },
    }),
    trySilentReinheritOn401({
      failedToken: "old-revoked-token",
      failedOrigin: "http://192.168.123.1",
      now: 100_001,
      storage: sess,
      tryAutoInheritFn: async () => {
        inheritCalls += 1;
        return { ok: true, pairing: { routerOrigin: "http://192.168.123.1", token: "should-not-run" } };
      },
    }),
    trySilentReinheritOn401({
      failedToken: "old-revoked-token",
      failedOrigin: "http://192.168.123.1",
      now: 100_002,
      storage: sess,
      tryAutoInheritFn: async () => {
        inheritCalls += 1;
        return { ok: true, pairing: { routerOrigin: "http://192.168.123.1", token: "should-not-run" } };
      },
    }),
  ]);
  assert.equal(inheritCalls, 1, "concurrent 401s must deduplicate to 1 loopback inherit call");
  assert.equal(r1.ok, true);
  assert.equal(r2.ok, true);
  assert.equal(r3.ok, true);
  assert.equal(r1.pairing.token, "fresh-token-1");
  assert.equal((await sess.get(REINHERIT_401_COOLDOWN_KEY))[REINHERIT_401_COOLDOWN_KEY], 100_000);

  // 2. Immediate follow-up 401 within cooldown MUST NOT loop
  const throttled = await trySilentReinheritOn401({
    failedToken: "fresh-token-1",
    failedOrigin: "http://192.168.123.1",
    now: 100_000 + 5_000,
    storage: sess,
    tryAutoInheritFn: async () => {
      inheritCalls += 1;
      return { ok: true, pairing: { routerOrigin: "http://192.168.123.1", token: "loop-token" } };
    },
  });
  assert.equal(throttled.ok, false);
  assert.equal(throttled.reason, "cooldown");
  assert.equal(inheritCalls, 1);

  // 3. After cooldown expires, returning the exact same failed token is rejected (no infinite retry)
  const sameTok = await trySilentReinheritOn401({
    failedToken: "fresh-token-1",
    failedOrigin: "http://192.168.123.1",
    now: 100_000 + REINHERIT_401_COOLDOWN_MS + 1,
    storage: sess,
    tryAutoInheritFn: async () => {
      inheritCalls += 1;
      return { ok: true, pairing: { routerOrigin: "http://192.168.123.1", token: "fresh-token-1" } };
    },
  });
  assert.equal(sameTok.ok, false);
  assert.equal(sameTok.reason, "same_token");
  assert.equal(inheritCalls, 2);

  // 4. When desktop helper is offline, returns unavailable cleanly
  const offline = await trySilentReinheritOn401({
    failedToken: "fresh-token-1",
    failedOrigin: "http://192.168.123.1",
    now: 100_000 + REINHERIT_401_COOLDOWN_MS * 2 + 2,
    storage: sess,
    tryAutoInheritFn: async () => ({ ok: false, reason: "unavailable" }),
  });
  assert.equal(offline.ok, false);
  assert.equal(offline.reason, "unavailable");
  resetSilentReinheritStateForTest();
});

test("v4.5.5 resolveHeaderStatusView prevents split-brain green pill when pairing is invalid or unpaired", () => {
  const connected = resolveHeaderStatusView({
    pairing: { routerOrigin: "http://192.168.123.1", token: "tok" },
    authState: "connected",
  });
  assert.equal(connected.visible, true);
  assert.equal(connected.tone, "ok");
  assert.equal(connected.text, "已连接");
  assert.match(connected.title, /192\.168\.123\.1/);

  const invalid = resolveHeaderStatusView({
    pairing: { routerOrigin: "http://192.168.123.1", token: "revoked" },
    authState: "invalid",
  });
  assert.equal(invalid.visible, true);
  assert.equal(invalid.tone, "error");
  assert.equal(invalid.text, "配对失效");
  assert.notEqual(invalid.text, "已连接");

  const unpaired = resolveHeaderStatusView({ pairing: null, authState: "unpaired" });
  assert.equal(unpaired.visible, true);
  assert.equal(unpaired.tone, "warn");
  assert.equal(unpaired.text, "未连接");
  assert.notEqual(unpaired.tone, "ok");
});
