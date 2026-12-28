import assert from "node:assert/strict";
import { test } from "node:test";

import { buildRouteDetailsCardData, classifyWebRTCCandidates } from "../src/lib/context-menu.js";
import {
  disableWebRTCProtection,
  enableWebRTCProtection,
  isWebRTCPolicyProtected,
  readWebRTCProtectionState,
  resolveEffectiveWebRTCStatus,
  WEBRTC_GUARD_PREF_KEY,
  WEBRTC_PROTECTED_POLICY,
} from "../src/lib/webrtc-guard.js";

function makeMemoryStorage(initial = {}) {
  const store = { ...initial };
  return {
    store,
    async get(key) {
      if (typeof key === "string") return { [key]: store[key] };
      return { ...store };
    },
    async set(obj) {
      Object.assign(store, obj);
    },
  };
}

function makeMockChrome({ granted = false, policyValue = "default", levelOfControl = "controllable_by_this_extension", grantOnRequest = true } = {}) {
  let isGranted = granted;
  let currentVal = policyValue;
  const permissionsApi = {
    async contains({ permissions }) {
      return isGranted && Array.isArray(permissions) && permissions.includes("privacy");
    },
    async request({ permissions }) {
      if (grantOnRequest && Array.isArray(permissions) && permissions.includes("privacy")) {
        isGranted = true;
        return true;
      }
      return false;
    },
  };
  const privacyApi = {
    network: {
      webRTCIPHandlingPolicy: {
        async get() {
          return { value: currentVal, levelOfControl };
        },
        async set({ value }) {
          currentVal = value;
        },
        async clear() {
          currentVal = "default";
        },
      },
    },
  };
  return {
    permissionsApi,
    privacyApi,
    getPolicy: () => currentVal,
    isGranted: () => isGranted,
  };
}

test("isWebRTCPolicyProtected detects disable_non_proxied_udp strictly", () => {
  assert.equal(isWebRTCPolicyProtected("disable_non_proxied_udp"), true);
  assert.equal(isWebRTCPolicyProtected("default"), false);
  assert.equal(isWebRTCPolicyProtected("default_public_interface_only"), false);
  assert.equal(isWebRTCPolicyProtected(""), false);
});

test("enableWebRTCProtection requests optional privacy permission and sets disable_non_proxied_udp", async () => {
  const storage = makeMemoryStorage();
  const mock = makeMockChrome({ granted: false, grantOnRequest: true });

  const before = await readWebRTCProtectionState({
    permissionsApi: mock.permissionsApi,
    privacyApi: mock.privacyApi,
    storage,
  });
  assert.equal(before.permissionGranted, false);
  assert.equal(before.protected, false);

  const res = await enableWebRTCProtection({
    permissionsApi: mock.permissionsApi,
    privacyApi: mock.privacyApi,
    storage,
  });
  assert.equal(res.ok, true);
  assert.equal(res.protected, true);
  assert.equal(res.policyValue, WEBRTC_PROTECTED_POLICY);
  assert.equal(mock.getPolicy(), WEBRTC_PROTECTED_POLICY);
  assert.equal(storage.store[WEBRTC_GUARD_PREF_KEY].enabled, true);

  const after = await readWebRTCProtectionState({
    permissionsApi: mock.permissionsApi,
    privacyApi: mock.privacyApi,
    storage,
  });
  assert.equal(after.permissionGranted, true);
  assert.equal(after.protected, true);
  assert.equal(after.policyValue, WEBRTC_PROTECTED_POLICY);

  // Disabling clears policy override back to browser default
  const off = await disableWebRTCProtection({ privacyApi: mock.privacyApi, storage });
  assert.equal(off.ok, true);
  assert.equal(off.protected, false);
  assert.equal(mock.getPolicy(), "default");
  assert.equal(storage.store[WEBRTC_GUARD_PREF_KEY].enabled, false);
});

test("enableWebRTCProtection returns denied when user rejects optional privacy permission", async () => {
  const storage = makeMemoryStorage();
  const mock = makeMockChrome({ granted: false, grantOnRequest: false });
  const res = await enableWebRTCProtection({
    permissionsApi: mock.permissionsApi,
    privacyApi: mock.privacyApi,
    storage,
  });
  assert.equal(res.ok, false);
  assert.equal(res.denied, true);
  assert.equal(mock.getPolicy(), "default");
});

test("enableWebRTCProtection rejects when controlled by another extension or policy", async () => {
  const storage = makeMemoryStorage();
  const mock = makeMockChrome({
    granted: true,
    policyValue: "default",
    levelOfControl: "controlled_by_other_extensions",
  });
  const res = await enableWebRTCProtection({
    permissionsApi: mock.permissionsApi,
    privacyApi: mock.privacyApi,
    storage,
  });
  assert.equal(res.ok, false);
  assert.equal(res.controllable, false);
  assert.match(res.error, /其他扩展|系统策略/);
});

test("resolveEffectiveWebRTCStatus flips leaked pill to green protected pill once policy is active", () => {
  const leakedProbe = classifyWebRTCCandidates([
    "candidate:1 1 udp 2122260223 192.168.101.42 54321 typ host",
  ]);
  assert.equal(leakedProbe.status, "leaked");

  const warnStatus = resolveEffectiveWebRTCStatus(leakedProbe, { protected: false });
  assert.equal(warnStatus.status, "leaked");
  assert.equal(warnStatus.actionable, true);
  assert.match(warnStatus.title, /点击开启/);

  const warnCard = buildRouteDetailsCardData({
    host: "app.example.org",
    paired: true,
    inspectResult: { ok: true, decision: "slot", slot: { label: "US-1", exit_country: "US" } },
    webrtcStatus: warnStatus,
  });
  const warnPill = warnCard.securityItems.find((i) => i.key === "webrtc");
  assert.equal(warnPill.tone, "warn");
  assert.equal(warnPill.actionable, true);

  const okStatus = resolveEffectiveWebRTCStatus(leakedProbe, { protected: true });
  assert.equal(okStatus.status, "protected");
  assert.equal(okStatus.tone, "ok");
  assert.equal(okStatus.policyProtected, true);
  assert.equal(okStatus.actionable, false);

  const okCard = buildRouteDetailsCardData({
    host: "app.example.org",
    paired: true,
    inspectResult: { ok: true, decision: "slot", slot: { label: "US-1", exit_country: "US" } },
    webrtcStatus: okStatus,
  });
  const okPill = okCard.securityItems.find((i) => i.key === "webrtc");
  assert.equal(okPill.tone, "ok");
  assert.match(okPill.title, /防泄露/);
});
