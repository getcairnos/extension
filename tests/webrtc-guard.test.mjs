import assert from "node:assert/strict";
import { test } from "node:test";

import { buildRouteDetailsCardData, classifyWebRTCCandidates } from "../src/lib/context-menu.js";
import { probeKernelWebRTCLock } from "../src/lib/local-pairing.js";
import {
  disableWebRTCProtection,
  enableWebRTCProtection,
  isWebPageWebRTCLeakProbe,
  isWebRTCPolicyProtected,
  normalizeKernelWebRTCLock,
  readManagedKernelWebRTCLock,
  readWebRTCProtectionState,
  resolveEffectiveWebRTCStatus,
  WEBRTC_GUARD_PREF_KEY,
  WEBRTC_PROTECTED_POLICY,
} from "../src/lib/webrtc-guard.js";
import { isExemptExtensionWebRTCContext, runLocalWebRTCProbe } from "../src/lib/webrtc-probe.js";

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

test("kernel-locked WebRTC validation enforces zero-false-green session isolation and instance binding", async () => {
  // Ordinary daily browser (no isolated_vault_session / no vault_id) -> rejected even if flag set
  assert.equal(
    normalizeKernelWebRTCLock({ webrtc_kernel_locked: true, isolated_vault_session: false }).verified,
    false,
  );
  assert.equal(
    normalizeKernelWebRTCLock({ webrtc_kernel_locked: true }).verified,
    false,
  );
  // Wrong, missing, or empty policy value -> strictly rejected (P1-1 zero-false-green)
  assert.equal(
    normalizeKernelWebRTCLock({
      webrtc_kernel_locked: true,
      isolated_vault_session: true,
      webrtc_policy: "default",
    }).verified,
    false,
  );
  assert.equal(
    normalizeKernelWebRTCLock({
      webrtc_kernel_locked: true,
      isolated_vault_session: true,
    }).verified,
    false,
  );
  assert.equal(
    normalizeKernelWebRTCLock({
      webrtc_kernel_locked: true,
      isolated_vault_session: true,
      webrtc_policy: "",
    }).verified,
    false,
  );
  // Explicit isolated_vault_session: false vetoes immediately even with non-empty vault_id (P2-1)
  assert.equal(
    normalizeKernelWebRTCLock({
      webrtc_kernel_locked: true,
      webrtc_policy: "disable_non_proxied_udp",
      isolated_vault_session: false,
      vault_id: "vault-us-1",
    }).verified,
    false,
  );
  assert.equal(
    normalizeKernelWebRTCLock({
      webrtc_kernel_locked: true,
      webrtc_policy: "disable_non_proxied_udp",
      isolatedVaultSession: false,
      vaultId: "vault-us-1",
    }).verified,
    false,
  );
  // Mismatched instance_id -> rejected (prevents cross-profile bleed)
  assert.equal(
    normalizeKernelWebRTCLock(
      {
        webrtc_kernel_locked: true,
        isolated_vault_session: true,
        webrtc_policy: "disable_non_proxied_udp",
        instance_id: "inst-vault-a",
      },
      { expectedInstanceId: "inst-daily-b" },
    ).verified,
    false,
  );

  // Verified isolated vault session with matching instance_id -> accepted
  const okKernel = normalizeKernelWebRTCLock(
    {
      webrtc_kernel_locked: true,
      isolated_vault_session: true,
      webrtc_policy: "disable_non_proxied_udp",
      vault_id: "vault-us-1",
      instance_id: "inst-vault-a",
    },
    { expectedInstanceId: "inst-vault-a" },
  );
  assert.equal(okKernel.verified, true);
  assert.equal(okKernel.locked, true);
  assert.equal(okKernel.vaultId, "vault-us-1");

  // Empirical ICE leak NEVER overridden by kernel lock
  const leaked = classifyWebRTCCandidates(["candidate:1 1 udp 2122260223 192.168.123.55 54321 typ host"]);
  const stillLeaked = resolveEffectiveWebRTCStatus(leaked, { permissionGranted: false, protected: false }, okKernel);
  assert.equal(stillLeaked.status, "leaked");
  assert.equal(stillLeaked.actionable, true);

  // No leak + no privacy permission + verified kernel lock -> green kernel-locked status
  const cleanProbe = classifyWebRTCCandidates([]);
  const kernelGreen = resolveEffectiveWebRTCStatus(cleanProbe, { permissionGranted: false, protected: false }, okKernel);
  assert.equal(kernelGreen.status, "protected");
  assert.equal(kernelGreen.tone, "ok");
  assert.equal(kernelGreen.kernelLocked, true);
  assert.equal(kernelGreen.actionable, false);

  // probeKernelWebRTCLock queries /api/local/status?instance_id=<id> and verifies isolated vault session
  let seenUrl = "";
  const desktopLocked = await probeKernelWebRTCLock({
    getInstanceIdFn: async () => "inst-vault-a",
    managedStorage: { async get() { return {}; } },
    fetchImpl: async (url) => {
      seenUrl = url;
      return {
        ok: true,
        async json() {
          return {
            ok: true,
            paired: true,
            router_origin: "http://192.168.123.1",
            webrtc_kernel_locked: true,
            isolated_vault_session: true,
            webrtc_policy: "disable_non_proxied_udp",
            vault_id: "vault-us-1",
          };
        },
      };
    },
  });
  assert.equal(seenUrl, "http://127.0.0.1:18618/api/local/status?instance_id=inst-vault-a");
  assert.equal(desktopLocked.verified, true);
  assert.equal(desktopLocked.locked, true);
  assert.equal(desktopLocked.source, "desktop_local_status");

  // Managed storage policy fallback (zero extra permissions)
  const managedLocked = await readManagedKernelWebRTCLock({
    expectedInstanceId: "inst-vault-a",
    managedStorage: {
      async get() {
        return {
          webrtc_kernel_locked: true,
          webrtc_policy: "disable_non_proxied_udp",
          policy_scope: "browser_policy",
        };
      },
    },
  });
  assert.equal(managedLocked.verified, true);
  assert.equal(managedLocked.source, "managed_policy");
});

test("v4.5.9: chrome-extension:// exempt probe never produces false leaks or overrides kernel lock, while real web-page leaks still veto", async () => {
  assert.equal(isExemptExtensionWebRTCContext("chrome-extension:"), true);
  assert.equal(isExemptExtensionWebRTCContext("moz-extension:"), true);
  assert.equal(isExemptExtensionWebRTCContext("chrome:"), true);
  assert.equal(isExemptExtensionWebRTCContext("edge:"), true);
  assert.equal(isExemptExtensionWebRTCContext("https:"), false);
  assert.equal(isExemptExtensionWebRTCContext("http:"), false);

  let pcConstructed = 0;
  class AlwaysLeakingPC {
    constructor() {
      pcConstructed += 1;
      this.onicecandidate = null;
    }
    createDataChannel() {}
    async createOffer() {
      return { type: "offer", sdp: "" };
    }
    async setLocalDescription() {
      if (this.onicecandidate) {
        this.onicecandidate({
          candidate: { candidate: "candidate:1 1 udp 2122260223 192.168.123.99 54321 typ host" },
        });
      }
    }
    close() {}
  }

  // In chrome-extension:// context: must NOT run RTCPeerConnection or emit leaked=true
  const extProbe = await runLocalWebRTCProbe({
    RTCPeerConnectionCtor: AlwaysLeakingPC,
    locationProtocol: "chrome-extension:",
    timeoutMs: 80,
  });
  assert.equal(pcConstructed, 0);
  assert.equal(extProbe.status, "exempt");
  assert.equal(extProbe.exempt, true);
  assert.equal(extProbe.leaked, false);
  assert.equal(extProbe.context, "extension_exempt");

  // In real https:// web page context: real leak is strictly detected
  const webProbe = await runLocalWebRTCProbe({
    RTCPeerConnectionCtor: AlwaysLeakingPC,
    locationProtocol: "https:",
    timeoutMs: 80,
  });
  assert.equal(pcConstructed, 1);
  assert.equal(webProbe.status, "leaked");
  assert.equal(webProbe.leaked, true);

  // isWebPageWebRTCLeakProbe rejects exempt / extension contexts even if leaked=true were forced
  assert.equal(isWebPageWebRTCLeakProbe(extProbe), false);
  assert.equal(isWebPageWebRTCLeakProbe({ status: "leaked", leaked: true, context: "extension_exempt" }), false);
  assert.equal(isWebPageWebRTCLeakProbe({ status: "leaked", leaked: true, context: "popup" }), false);
  assert.equal(isWebPageWebRTCLeakProbe({ status: "leaked", leaked: true, exempt: true }), false);
  assert.equal(isWebPageWebRTCLeakProbe({ status: "leaked", leaked: true, context: "webpage" }), true);
  assert.equal(isWebPageWebRTCLeakProbe(webProbe), true);

  const okKernel = normalizeKernelWebRTCLock({
    webrtc_kernel_locked: true,
    isolated_vault_session: true,
    webrtc_policy: "disable_non_proxied_udp",
    vault_id: "vault-default",
  });

  // Exempt extension probe never vetoes verified kernel lock
  const kernelStillGreen = resolveEffectiveWebRTCStatus(extProbe, { permissionGranted: false, protected: false }, okKernel);
  assert.equal(kernelStillGreen.status, "protected");
  assert.equal(kernelStillGreen.tone, "ok");
  assert.equal(kernelStillGreen.kernelLocked, true);
  assert.equal(kernelStillGreen.actionable, false);

  // Ordinary browser (no kernel lock, no privacy permission) + exempt probe -> returns null (never false green)
  const ordinaryNoGreen = resolveEffectiveWebRTCStatus(extProbe, { permissionGranted: false, protected: false }, null);
  assert.equal(ordinaryNoGreen, null);

  // Real web-page leak STILL vetoes kernel lock (fail-closed)
  const webLeakVeto = resolveEffectiveWebRTCStatus(
    { status: "leaked", leaked: true, context: "webpage" },
    { permissionGranted: false, protected: false },
    okKernel,
  );
  assert.equal(webLeakVeto.status, "leaked");
  assert.equal(webLeakVeto.leaked, true);
  assert.equal(webLeakVeto.actionable, true);
});
