// Unit & static regression tests for v4.5.2 zero-touch full-height sidepanel upgrade.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import { shouldAutoEnableVaultShield, normalizeVaultSettings } from "../src/lib/ai-vault.js";
import { evaluateEnvSelfCheck } from "../src/lib/env-selfcheck.js";
import { COMMON_ROUTER_ORIGINS } from "../src/lib/host.js";
import { tryAutoInheritLocalPairing } from "../src/lib/local-pairing.js";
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

test("v4.5.2 sidepanel behavior, default collapsed monitor card, pure-white label, and 192.168.123.1 gateway", () => {
  const bg = readFileSync(join(ROOT, "src/background.js"), "utf8");
  assert.match(bg, /setPanelBehavior\(\{\s*openPanelOnActionClick:\s*true\s*\}\)/);

  const popupHtml = readFileSync(join(ROOT, "src/popup/popup.html"), "utf8");
  assert.match(popupHtml, /<details id="monitorCard" class="card fold more-tools-fold monitor-card">/);
  assert.doesNotMatch(popupHtml, /<details id="monitorCard"[^>]*\bopen\b/);

  assert.ok(COMMON_ROUTER_ORIGINS.includes("http://192.168.123.1"), "COMMON_ROUTER_ORIGINS must include 192.168.123.1");

  const check = evaluateEnvSelfCheck({ pairing: null, rawProfile: null });
  assert.equal(check.items[0].label, "固定出口 IP 与归属地");
  const checkNonRes = evaluateEnvSelfCheck({
    pairing: { routerOrigin: "http://192.168.123.1", token: "t" },
    rawProfile: { bound: true, online: true, fixed_residential: false, exit_ip: "1.2.3.4" },
  });
  assert.equal(checkNonRes.items[0].label, "固定出口 IP 与归属地");
  const selfcheckSrc = readFileSync(join(ROOT, "src/lib/env-selfcheck.js"), "utf8");
  assert.doesNotMatch(selfcheckSrc, /出口 IP 与住宅属性/);
  // Zero redundant grant button + Informed Opt-Out confirmation dialogs
  assert.doesNotMatch(popupHtml, /id="vaultPermHint"/);
  const popupJs = readFileSync(join(ROOT, "src/popup/popup.js"), "utf8");
  assert.match(popupJs, /关闭 AI 安全舱护航后/);
  assert.match(popupJs, /关闭严格仅放行白名单后/);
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
