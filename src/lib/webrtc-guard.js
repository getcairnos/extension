// One-click browser WebRTC IP leak protection via Chrome's standard privacy API
// (chrome.privacy.network.webRTCIPHandlingPolicy = "disable_non_proxied_udp").
// Requests the optional "privacy" permission strictly on-demand on user gesture.

import { INSTANCE_ID_KEY, WEBRTC_GUARD_PREF_KEY } from "./storage-keys.js";

export { WEBRTC_GUARD_PREF_KEY };
export const WEBRTC_PROTECTED_POLICY = "disable_non_proxied_udp";
export const WEBRTC_PRIVACY_PERMISSION = "privacy";

function defaultPermissionsApi() {
  return typeof chrome !== "undefined" && chrome.permissions ? chrome.permissions : null;
}

function defaultPrivacyApi() {
  return typeof chrome !== "undefined" && chrome.privacy ? chrome.privacy : null;
}

function defaultStorageApi() {
  return typeof chrome !== "undefined" && chrome.storage && chrome.storage.local ? chrome.storage.local : null;
}

function defaultManagedStorageApi() {
  return typeof chrome !== "undefined" && chrome.storage && chrome.storage.managed ? chrome.storage.managed : null;
}

export function isWebRTCPolicyProtected(value) {
  return String(value || "").trim() === WEBRTC_PROTECTED_POLICY;
}

const UNVERIFIED_KERNEL_LOCK = Object.freeze({
  locked: false,
  verified: false,
  policyValue: "",
  source: "",
  vaultId: "",
  vaultName: "",
});

// normalizeKernelWebRTCLock strictly validates whether a runtime or managed-policy payload proves
// THIS browser session was launched with --force-webrtc-ip-handling-policy=disable_non_proxied_udp.
// Zero-false-green invariants:
//   1. Requires explicit boolean webrtc_kernel_locked === true.
//   2. Requires explicit webrtc_policy === "disable_non_proxied_udp" (missing/empty is rejected).
//   3. Explicit isolated_vault_session === false vetoes immediately (even with non-empty vault_id);
//      requires explicit session-isolation proof (isolated_vault_session === true, non-empty vault_id,
//      or OS-wide policy_scope === "browser_policy") so an ordinary daily browser on the same PC
//      never inherits a false green from a sibling vault window.
//   4. If payload carries instance_id / vault_instance_id and expectedInstanceId is known, they MUST match.
export function normalizeKernelWebRTCLock(raw, { expectedInstanceId = "" } = {}) {
  if (!raw || typeof raw !== "object") {
    return { ...UNVERIFIED_KERNEL_LOCK };
  }
  const kernelLocked = raw.webrtc_kernel_locked === true || raw.webrtcKernelLocked === true || raw.locked === true && raw.verified === true;
  if (!kernelLocked) {
    return { ...UNVERIFIED_KERNEL_LOCK };
  }

  const rawPolicy = String(raw.webrtc_policy ?? raw.webrtcPolicy ?? raw.policyValue ?? "").trim();
  if (!isWebRTCPolicyProtected(rawPolicy)) {
    return { ...UNVERIFIED_KERNEL_LOCK };
  }

  if (raw.isolated_vault_session === false || raw.isolatedVaultSession === false) {
    return { ...UNVERIFIED_KERNEL_LOCK };
  }

  const vaultId = String(raw.vault_id ?? raw.vaultId ?? "").trim();
  const vaultName = String(raw.vault_name ?? raw.vaultName ?? "").trim();
  const policyScope = String(raw.policy_scope ?? raw.policyScope ?? "").trim().toLowerCase();
  const isolatedSession =
    raw.isolated_vault_session === true ||
    raw.isolatedVaultSession === true ||
    Boolean(vaultId) ||
    policyScope === "browser_policy" ||
    (raw.locked === true && raw.verified === true);
  if (!isolatedSession) {
    return { ...UNVERIFIED_KERNEL_LOCK };
  }

  const expectedId = String(expectedInstanceId || "").trim();
  const payloadInstanceId = String(raw.vault_instance_id ?? raw.vaultInstanceId ?? raw.instance_id ?? raw.instanceId ?? "").trim();
  if (expectedId && payloadInstanceId && payloadInstanceId !== expectedId) {
    return { ...UNVERIFIED_KERNEL_LOCK };
  }

  return {
    locked: true,
    verified: true,
    policyValue: rawPolicy,
    source: String(raw.source || "isolated_vault_kernel").trim() || "isolated_vault_kernel",
    vaultId,
    vaultName,
  };
}

// readManagedKernelWebRTCLock checks chrome.storage.managed (covered by existing "storage" permission,
// zero new manifest permissions) for verified kernel WebRTC lock metadata. Never throws.
export async function readManagedKernelWebRTCLock({
  managedStorage = defaultManagedStorageApi(),
  expectedInstanceId = "",
} = {}) {
  if (!managedStorage || typeof managedStorage.get !== "function") {
    return { ...UNVERIFIED_KERNEL_LOCK };
  }
  try {
    const raw = await managedStorage.get([
      "webrtc_kernel_locked",
      "webrtc_policy",
      "isolated_vault_session",
      "policy_scope",
      "vault_id",
      "vault_name",
      "vault_instance_id",
      INSTANCE_ID_KEY,
    ]);
    return normalizeKernelWebRTCLock(
      raw && typeof raw === "object" ? { ...raw, source: "managed_policy" } : null,
      { expectedInstanceId },
    );
  } catch {
    return { ...UNVERIFIED_KERNEL_LOCK };
  }
}

export function isWebRTCLevelControllable(levelOfControl) {
  const lvl = String(levelOfControl || "").trim();
  return lvl !== "not_controllable" && lvl !== "controlled_by_other_extensions";
}

export async function loadWebRTCGuardPref(storage = defaultStorageApi()) {
  if (!storage || typeof storage.get !== "function") {
    return { enabled: false, userDisabled: false, updatedAt: 0 };
  }
  try {
    const got = await storage.get(WEBRTC_GUARD_PREF_KEY);
    const raw = got && got[WEBRTC_GUARD_PREF_KEY];
    if (raw && typeof raw === "object") {
      return {
        enabled: Boolean(raw.enabled),
        userDisabled: Boolean(raw.userDisabled),
        updatedAt: Number(raw.updatedAt || 0),
      };
    }
  } catch {
    /* ignore */
  }
  return { enabled: false, userDisabled: false, updatedAt: 0 };
}

export async function saveWebRTCGuardPref(enabled, storage = defaultStorageApi(), { userDisabled } = {}) {
  const next = {
    enabled: Boolean(enabled),
    userDisabled: typeof userDisabled === "boolean" ? userDisabled : !enabled,
    updatedAt: Date.now(),
  };
  if (storage && typeof storage.set === "function") {
    try {
      await storage.set({ [WEBRTC_GUARD_PREF_KEY]: next });
    } catch {
      /* ignore */
    }
  }
  return next;
}

// readWebRTCProtectionState reads the live Chrome webRTCIPHandlingPolicy state if the
// optional "privacy" permission is already granted. Never triggers a permission prompt.
export async function readWebRTCProtectionState({
  permissionsApi = defaultPermissionsApi(),
  privacyApi = defaultPrivacyApi(),
  storage = defaultStorageApi(),
} = {}) {
  const pref = await loadWebRTCGuardPref(storage);
  let permissionGranted = false;
  if (permissionsApi && typeof permissionsApi.contains === "function") {
    try {
      permissionGranted = Boolean(await permissionsApi.contains({ permissions: [WEBRTC_PRIVACY_PERMISSION] }));
    } catch {
      permissionGranted = false;
    }
  } else if (privacyApi && privacyApi.network && privacyApi.network.webRTCIPHandlingPolicy) {
    permissionGranted = true;
  }

  const setting = privacyApi && privacyApi.network && privacyApi.network.webRTCIPHandlingPolicy;
  if (!permissionGranted || !setting || typeof setting.get !== "function") {
    return {
      permissionGranted,
      policyValue: "",
      levelOfControl: "",
      protected: false,
      controllable: true,
      prefEnabled: pref.enabled,
    };
  }

  try {
    const details = await setting.get({});
    const policyValue = String((details && details.value) || "").trim();
    const levelOfControl = String((details && details.levelOfControl) || "").trim();
    return {
      permissionGranted: true,
      policyValue,
      levelOfControl,
      protected: isWebRTCPolicyProtected(policyValue),
      controllable: isWebRTCLevelControllable(levelOfControl),
      prefEnabled: pref.enabled,
    };
  } catch {
    return {
      permissionGranted,
      policyValue: "",
      levelOfControl: "",
      protected: false,
      controllable: false,
      prefEnabled: pref.enabled,
    };
  }
}

// requestWebRTCPrivacyPermission MUST be called synchronously inside a user click/change
// gesture before any await, so Chrome preserves the user gesture for chrome.permissions.request.
export function requestWebRTCPrivacyPermission(permissionsApi = defaultPermissionsApi()) {
  if (!permissionsApi || typeof permissionsApi.request !== "function") {
    return Promise.resolve(false);
  }
  try {
    return Promise.resolve(permissionsApi.request({ permissions: [WEBRTC_PRIVACY_PERMISSION] }));
  } catch {
    return Promise.resolve(false);
  }
}

// enableWebRTCProtection applies disable_non_proxied_udp after optional permission approval.
// Pass permissionPromise created synchronously in the click handler to preserve user gesture.
export async function enableWebRTCProtection({
  permissionPromise = null,
  permissionsApi = defaultPermissionsApi(),
  privacyApi = defaultPrivacyApi(),
  storage = defaultStorageApi(),
} = {}) {
  const granted = permissionPromise
    ? Boolean(await permissionPromise.catch(() => false))
    : Boolean(await requestWebRTCPrivacyPermission(permissionsApi).catch(() => false));

  if (!granted) {
    return {
      ok: false,
      denied: true,
      protected: false,
      error: "需要授予浏览器隐私设置权限才能开启 WebRTC 防泄露",
    };
  }

  // Re-resolve chrome.privacy after permission grant (Chrome exposes the namespace once granted).
  const livePrivacy = privacyApi || defaultPrivacyApi();
  const setting = livePrivacy && livePrivacy.network && livePrivacy.network.webRTCIPHandlingPolicy;
  if (!setting || typeof setting.set !== "function") {
    return {
      ok: false,
      protected: false,
      error: "当前浏览器不支持通过扩展调整 WebRTC 隐私策略",
    };
  }

  if (typeof setting.get === "function") {
    try {
      const cur = await setting.get({});
      if (cur && !isWebRTCLevelControllable(cur.levelOfControl)) {
        return {
          ok: false,
          protected: isWebRTCPolicyProtected(cur.value),
          controllable: false,
          error: "当前 WebRTC 策略已被其他扩展或系统策略接管，无法修改",
        };
      }
    } catch {
      /* proceed to set */
    }
  }

  try {
    await setting.set({ value: WEBRTC_PROTECTED_POLICY });
    await saveWebRTCGuardPref(true, storage, { userDisabled: false });
    return {
      ok: true,
      protected: true,
      policyValue: WEBRTC_PROTECTED_POLICY,
    };
  } catch (err) {
    return {
      ok: false,
      protected: false,
      error: (err && err.message) || "开启 WebRTC 防泄露失败，请重试",
    };
  }
}

// autoEnableWebRTCProtectionIfPermitted silently enables disable_non_proxied_udp without
// a permission prompt when the "privacy" permission is already granted and the user has NOT
// explicitly disabled WebRTC protection. Reversible via disableWebRTCProtection().
export async function autoEnableWebRTCProtectionIfPermitted({
  permissionsApi = defaultPermissionsApi(),
  privacyApi = defaultPrivacyApi(),
  storage = defaultStorageApi(),
} = {}) {
  const state = await readWebRTCProtectionState({ permissionsApi, privacyApi, storage });
  if (state.protected) {
    return { ok: true, autoFixed: false, protected: true, state };
  }
  const pref = await loadWebRTCGuardPref(storage);
  if (pref.userDisabled) {
    return { ok: false, skipped: "user_disabled", autoFixed: false, protected: false, state };
  }
  if (!state.permissionGranted || state.controllable === false) {
    return { ok: false, skipped: "not_permitted", autoFixed: false, protected: false, state };
  }
  const setting = privacyApi && privacyApi.network && privacyApi.network.webRTCIPHandlingPolicy;
  if (!setting || typeof setting.set !== "function") {
    return { ok: false, skipped: "unsupported", autoFixed: false, protected: false, state };
  }
  try {
    await setting.set({ value: WEBRTC_PROTECTED_POLICY });
    await saveWebRTCGuardPref(true, storage, { userDisabled: false });
    const nextState = await readWebRTCProtectionState({ permissionsApi, privacyApi, storage });
    return {
      ok: Boolean(nextState.protected),
      autoFixed: Boolean(nextState.protected),
      protected: Boolean(nextState.protected),
      state: nextState,
    };
  } catch {
    return { ok: false, skipped: "set_failed", autoFixed: false, protected: false, state };
  }
}

// disableWebRTCProtection clears the extension's WebRTC override so Chrome returns to default.
export async function disableWebRTCProtection({
  privacyApi = defaultPrivacyApi(),
  storage = defaultStorageApi(),
} = {}) {
  const setting = privacyApi && privacyApi.network && privacyApi.network.webRTCIPHandlingPolicy;
  if (setting && typeof setting.clear === "function") {
    try {
      await setting.clear({});
    } catch (err) {
      return {
        ok: false,
        protected: true,
        error: (err && err.message) || "关闭 WebRTC 防泄露失败，请重试",
      };
    }
  }
  await saveWebRTCGuardPref(false, storage, { userDisabled: true });
  return {
    ok: true,
    protected: false,
    policyValue: "default",
  };
}

// isWebPageWebRTCLeakProbe returns true ONLY for real web-page empirical ICE leak evidence.
// Extension-page probes (chrome-extension://) are intentionally exempted from Chromium's
// webRTCIPHandlingPolicy and mDNS obfuscation, so they must NEVER be treated as web-page leaks.
export function isWebPageWebRTCLeakProbe(probeResult) {
  if (!probeResult || typeof probeResult !== "object") return false;
  if (probeResult.exempt === true || probeResult.status === "exempt") return false;
  const ctx = String(probeResult.context || probeResult.originType || "").trim().toLowerCase();
  if (
    ctx === "extension_exempt" ||
    ctx === "extension" ||
    ctx === "chrome-extension" ||
    ctx === "chrome-extension:" ||
    ctx === "moz-extension" ||
    ctx === "moz-extension:" ||
    ctx === "popup" ||
    ctx === "sidepanel" ||
    ctx === "background"
  ) {
    return false;
  }
  return probeResult.leaked === true || probeResult.status === "leaked";
}

// resolveEffectiveWebRTCStatus merges live Chrome privacy policy state, real web-page ICE probe,
// and optional verified isolated-vault kernel WebRTC lock state (zero false green).
export function resolveEffectiveWebRTCStatus(probeResult, policyState, kernelLockState = null) {
  if (policyState && policyState.protected) {
    return {
      status: "protected",
      label: "WebRTC 已防护",
      title: "已开启浏览器 WebRTC 防泄露（限制非受控 UDP），未暴露本地 IP",
      tone: "ok",
      leaked: false,
      policyProtected: true,
      actionable: false,
    };
  }
  if (isWebPageWebRTCLeakProbe(probeResult)) {
    return {
      ...probeResult,
      status: "leaked",
      leaked: true,
      title: "WebRTC 暴露本地 IP，点击开启防泄露保护",
      policyProtected: false,
      actionable: true,
    };
  }
  if (!(policyState && policyState.permissionGranted)) {
    const kernel = normalizeKernelWebRTCLock(kernelLockState);
    if (kernel.verified && kernel.locked) {
      return {
        status: "protected",
        label: "WebRTC 内核级锁死",
        title: "隔离安全舱已通过内核策略锁死 WebRTC（disable_non_proxied_udp），零泄露",
        tone: "ok",
        leaked: false,
        policyProtected: true,
        kernelLocked: true,
        actionable: false,
      };
    }
  }
  if (probeResult && typeof probeResult === "object" && !probeResult.exempt && probeResult.status !== "exempt") {
    return {
      ...probeResult,
      policyProtected: false,
      actionable: false,
    };
  }
  return null;
}
