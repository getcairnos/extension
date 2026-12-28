// One-click browser WebRTC IP leak protection via Chrome's standard privacy API
// (chrome.privacy.network.webRTCIPHandlingPolicy = "disable_non_proxied_udp").
// Requests the optional "privacy" permission strictly on-demand on user gesture.

import { WEBRTC_GUARD_PREF_KEY } from "./storage-keys.js";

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

export function isWebRTCPolicyProtected(value) {
  return String(value || "").trim() === WEBRTC_PROTECTED_POLICY;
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

// resolveEffectiveWebRTCStatus merges live Chrome privacy policy state with the local ICE probe.
export function resolveEffectiveWebRTCStatus(probeResult, policyState) {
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
  if (probeResult && typeof probeResult === "object") {
    if (probeResult.status === "leaked") {
      return {
        ...probeResult,
        title: "WebRTC 暴露本地 IP，点击开启防泄露保护",
        policyProtected: false,
        actionable: true,
      };
    }
    return {
      ...probeResult,
      policyProtected: false,
      actionable: false,
    };
  }
  return null;
}
