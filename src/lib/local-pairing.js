// Same-Machine Code-Free Inherit Pairing via Local Desktop Assistant (v4.2.0).
//
// Security invariants:
// 1. Probes ONLY hardcoded loopback http://127.0.0.1:18618 with short timeout (<= 1.5s).
// 2. Never accepts arbitrary origins or redirects from untrusted input (zero SSRF).
// 3. Mints a SEPARATE, independently audited X-Ext-Token via POST /api/pairing/inherit-ext
//    after Desktop Assistant tray confirmation — never reuses Desktop Assistant's own token.

import {
  EXTENSION_VERSION,
  getOrCreateInstanceId,
  inheritExtPairing,
  isDeviceIpMismatch403,
  isReinheritableAuthError,
  normalizePairingRole,
  resolvePairNamePayload,
  savePairing,
  setSilentReinheritHandler,
} from "./router-api.js";

export { isDeviceIpMismatch403, isReinheritableAuthError };
import { formatReadableError } from "./readable-text.js";
import { REINHERIT_401_COOLDOWN_KEY } from "./storage-keys.js";
import { normalizeKernelWebRTCLock, readManagedKernelWebRTCLock } from "./webrtc-guard.js";

export const LOCAL_DESKTOP_HELPER_ORIGIN = "http://127.0.0.1:18618";
export { REINHERIT_401_COOLDOWN_KEY };
export const LOCAL_PAIRING_PROBE_TIMEOUT_MS = 900;
export const LOCAL_PAIRING_INHERIT_TIMEOUT_MS = 35000;
export const SILENT_REINHERIT_TIMEOUT_MS = 8000;
export const REINHERIT_401_COOLDOWN_MS = 30 * 1000;

// normalizeSafeLocalRouterOrigin validates that a router origin returned by a local helper
// is strictly http(s), has zero embedded credentials, and points only to a LAN/private/loopback host
// (blocks public internet domains/IPs to prevent X-Ext-Token exfiltration).
export function normalizeSafeLocalRouterOrigin(raw) {
  const s = String(raw || "").trim().replace(/\/+$/, "");
  if (!s) return "";
  try {
    const u = new URL(s);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    if (u.username || u.password) return "";
    const host = String(u.hostname || "").toLowerCase();
    if (!host) return "";
    const isLoopback = host === "localhost" || host === "127.0.0.1";
    const isPrivateV4 =
      /^192\.168\.\d{1,3}\.\d{1,3}$/.test(host) ||
      /^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host) ||
      /^172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}$/.test(host) ||
      /^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}$/.test(host);
    const isLocalHost =
      host === "router.cairnos.net" ||
      /^[a-z0-9-]+$/.test(host) ||
      /\.(?:local|lan|internal|home\.arpa)$/.test(host);
    if (!isLoopback && !isPrivateV4 && !isLocalHost) return "";
    return u.origin;
  } catch {
    return "";
  }
}

// probeLocalDesktopPairing silently detects whether a same-machine Desktop Assistant is running
// and already paired to a Cairn router. Never throws.
// When instanceId is provided, passes ?instance_id=<id> so Desktop Helper can return per-profile
// verified isolated-vault kernel hardening signals (e.g. webrtc_kernel_locked + isolated_vault_session)
// without leaking green status to ordinary daily browsers on the same machine.
export async function probeLocalDesktopPairing({
  timeoutMs = LOCAL_PAIRING_PROBE_TIMEOUT_MS,
  fetchImpl = fetch,
  instanceId = "",
} = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), Math.max(200, Math.min(2500, Number(timeoutMs) || 900)));
  const cleanId = String(instanceId || "").trim();
  const statusUrl = cleanId
    ? `${LOCAL_DESKTOP_HELPER_ORIGIN}/api/local/status?instance_id=${encodeURIComponent(cleanId)}`
    : `${LOCAL_DESKTOP_HELPER_ORIGIN}/api/local/status`;
  try {
    const resp = await fetchImpl(statusUrl, {
      method: "GET",
      headers: { Accept: "application/json", "X-Cairn-Client": "browser" },
      credentials: "omit",
      cache: "no-store",
      signal: ctrl.signal,
    });
    if (!resp.ok) return { available: false, paired: false };
    const data = await resp.json().catch(() => null);
    if (!data || data.ok === false) return { available: false, paired: false };
    const routerOrigin = normalizeSafeLocalRouterOrigin(data.router_origin || data.routerOrigin);
    const paired = Boolean((data.paired ?? Boolean(routerOrigin)) && routerOrigin);
    const kernelWebRTCLock = normalizeKernelWebRTCLock(
      { ...data, source: "desktop_local_status" },
      { expectedInstanceId: cleanId },
    );
    return {
      available: true,
      paired,
      routerOrigin,
      deviceName: String(data.device_name || data.client_name || "").trim(),
      helperVersion: String(data.version || "").trim(),
      supportsInheritPairing: Boolean(data.supports_inherit_pairing ?? true),
      webrtcKernelLocked: kernelWebRTCLock.locked,
      webrtcPolicy: kernelWebRTCLock.policyValue,
      isolatedVaultSession: Boolean(data.isolated_vault_session === true || kernelWebRTCLock.vaultId),
      vaultId: kernelWebRTCLock.vaultId,
      vaultName: kernelWebRTCLock.vaultName,
      kernelWebRTCLock,
    };
  } catch {
    return { available: false, paired: false };
  } finally {
    clearTimeout(timer);
  }
}

// probeKernelWebRTCLock checks verified isolated-vault kernel WebRTC lock status with zero new
// manifest permissions:
//   1. chrome.storage.managed (instant local check if enterprise/managed policy present)
//   2. Local Desktop Helper GET http://127.0.0.1:18618/api/local/status?instance_id=<id>
// Ordinary daily browsers receive verified=false (zero false green). Never throws.
export async function probeKernelWebRTCLock({
  timeoutMs = 450,
  fetchImpl = fetch,
  managedStorage,
  getInstanceIdFn = getOrCreateInstanceId,
} = {}) {
  let instanceId = "";
  if (typeof getInstanceIdFn === "function") {
    try {
      instanceId = String((await getInstanceIdFn()) || "").trim();
    } catch {
      instanceId = "";
    }
  }

  const managedLock = await readManagedKernelWebRTCLock({
    managedStorage,
    expectedInstanceId: instanceId,
  });
  if (managedLock.verified && managedLock.locked) {
    return managedLock;
  }

  const probe = await probeLocalDesktopPairing({ timeoutMs, fetchImpl, instanceId });
  if (probe && probe.available && probe.kernelWebRTCLock && probe.kernelWebRTCLock.verified && probe.kernelWebRTCLock.locked) {
    return probe.kernelWebRTCLock;
  }
  return normalizeKernelWebRTCLock(null);
}

// executeInheritPairing triggers Desktop Assistant tray confirmation and claims a fresh,
// independently audited X-Ext-Token via POST /api/pairing/inherit-ext.
export async function executeInheritPairing(
  {
    routerOrigin = "",
    clientName = "",
    explicitName,
    instanceId = "",
    persist = true,
    timeoutMs = LOCAL_PAIRING_INHERIT_TIMEOUT_MS,
  } = {},
  {
    fetchImpl = fetch,
    inheritViaRouterFn = inheritExtPairing,
    savePairingFn = savePairing,
    getInstanceIdFn = getOrCreateInstanceId,
  } = {},
) {
  const id = String(instanceId || "").trim() || (await getInstanceIdFn());
  const namePayload = resolvePairNamePayload(clientName, id, explicitName);

  const ctrl = new AbortController();
  const effectiveTimeout = Math.max(1000, Math.min(LOCAL_PAIRING_INHERIT_TIMEOUT_MS, Number(timeoutMs) || LOCAL_PAIRING_INHERIT_TIMEOUT_MS));
  const timer = setTimeout(() => ctrl.abort(), effectiveTimeout);
  let helperRes = null;
  try {
    const resp = await fetchImpl(`${LOCAL_DESKTOP_HELPER_ORIGIN}/api/local/pairing/inherit-ext`, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        "X-Cairn-Client": "browser",
      },
      body: JSON.stringify({
        client_type: "browser",
        client_name: namePayload.client_name,
        explicit_name: namePayload.explicit_name,
        instance_id: id,
        browser_instance_id: id,
        extension_version: EXTENSION_VERSION,
        router_origin: normalizeSafeLocalRouterOrigin(routerOrigin) || undefined,
      }),
      credentials: "omit",
      cache: "no-store",
      signal: ctrl.signal,
    });
    helperRes = await resp.json().catch(() => null);
    if (!resp.ok || !helperRes || helperRes.ok === false) {
      throw new Error(
        formatReadableError(helperRes, `电脑助手拒绝或取消了继承配对（HTTP ${resp.status}）`),
      );
    }
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error("等待电脑助手托盘确认超时，请重试或改用下方免码申请");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }

  const effectiveOrigin = normalizeSafeLocalRouterOrigin(helperRes.router_origin || helperRes.routerOrigin || routerOrigin);
  if (!effectiveOrigin) {
    throw new Error("电脑助手返回的路由器地址不合法（仅允许局域网或本机私有地址）");
  }

  // Mode A: Desktop helper already called router POST /api/pairing/inherit-ext and returned the minted token.
  let token = String(helperRes.token || helperRes.ext_token || "").trim();
  let finalClientName = String(helperRes.client_name || helperRes.label || namePayload.client_name).trim();
  let role = normalizePairingRole(helperRes.role);

  // Mode B: Desktop helper returned an inherit_token / approval_ticket for the browser to exchange directly on router.
  if (!token && (helperRes.inherit_token || helperRes.approval_ticket)) {
    const claimed = await inheritViaRouterFn(effectiveOrigin, {
      inheritToken: helperRes.inherit_token || "",
      approvalTicket: helperRes.approval_ticket || "",
      clientName: namePayload.client_name,
      explicitName: namePayload.explicit_name,
      instanceId: id,
    });
    token = String((claimed && (claimed.token || claimed.ext_token)) || "").trim();
    finalClientName = String((claimed && (claimed.client_name || claimed.label)) || finalClientName).trim();
    role = normalizePairingRole(claimed && claimed.role);
  }

  if (!token) {
    throw new Error("未能签发独立的浏览器配对令牌，请改用路由器免码授权");
  }

  const pairing = {
    routerOrigin: effectiveOrigin,
    token,
    name: finalClientName,
    clientName: finalClientName,
    role,
    pairingId: String(helperRes.pairing_id || helperRes.id || "").trim() || undefined,
    deviceIp: String(helperRes.device_ip || "").trim() || undefined,
    pairedAt: Date.now(),
    pairedVia: "desktop_inherit",
  };
  if (persist) {
    await savePairingFn(pairing);
  }
  return { ok: true, pairing };
}

// tryAutoInheritLocalPairing silently probes the local Desktop Assistant on 127.0.0.1:18618
// and, if already paired to a Cairn router, immediately mints a scoped browser X-Ext-Token
// with zero user input and zero router web approval. Never throws.
export async function tryAutoInheritLocalPairing({
  timeoutMs = LOCAL_PAIRING_PROBE_TIMEOUT_MS,
  inheritTimeoutMs = SILENT_REINHERIT_TIMEOUT_MS,
  fetchImpl = fetch,
  inheritViaRouterFn = inheritExtPairing,
  savePairingFn = savePairing,
  getInstanceIdFn = getOrCreateInstanceId,
} = {}) {
  try {
    const probe = await probeLocalDesktopPairing({ timeoutMs, fetchImpl });
    if (!probe || !probe.available || !probe.paired || !probe.routerOrigin || probe.supportsInheritPairing === false) {
      return { ok: false, reason: "unavailable" };
    }
    const res = await executeInheritPairing(
      { routerOrigin: probe.routerOrigin, persist: true, timeoutMs: inheritTimeoutMs },
      { fetchImpl, inheritViaRouterFn, savePairingFn, getInstanceIdFn },
    );
    if (res && res.ok && res.pairing) {
      return { ok: true, pairing: res.pairing, probe };
    }
    return { ok: false, reason: "inherit_failed" };
  } catch {
    return { ok: false, reason: "error" };
  }
}

// Single-flight promise & in-memory fallback timestamp for 401 silent re-inherit self-healing.
let inFlightSilentReinherit = null;
let lastSilentReinheritMemAt = 0;

export function resetSilentReinheritStateForTest() {
  inFlightSilentReinherit = null;
  lastSilentReinheritMemAt = 0;
}

async function readReinheritLastAt(storage) {
  let storedAt = 0;
  if (storage && typeof storage.get === "function") {
    try {
      const got = await storage.get(REINHERIT_401_COOLDOWN_KEY);
      const val = Number(got && got[REINHERIT_401_COOLDOWN_KEY]);
      if (Number.isFinite(val) && val > 0) storedAt = val;
    } catch {
      /* ignore storage errors */
    }
  }
  return Math.max(storedAt, lastSilentReinheritMemAt);
}

async function writeReinheritLastAt(storage, ts) {
  lastSilentReinheritMemAt = Math.max(lastSilentReinheritMemAt, ts);
  if (storage && typeof storage.set === "function") {
    try {
      await storage.set({ [REINHERIT_401_COOLDOWN_KEY]: ts });
    } catch {
      /* ignore storage errors */
    }
  }
}

// trySilentReinheritOn401 performs zero-disturbance self-healing when the router returns HTTP 401
// (e.g. after router reflash or swap) or HTTP 403 due to LAN device IP drift (cross-day Wi-Fi DHCP lease change).
//
// Loop-prevention invariants:
// 0. Strict RBAC 403 exclusion: member permission-denied 403s return { ok: false, reason: "non_reinheritable" }
//    immediately without touching loopback or arming retry loops.
// 1. Single-flight deduplication: concurrent 401/403(IP mismatch) errors share one loopback probe/inherit attempt.
// 2. Cooldown debounce (default 30s, persisted in chrome.storage.session): prevents infinite
//    retry loops even if the desktop helper is offline, unpaired, or mints a token that also fails.
// 3. Same-token rejection: if the returned token+origin matches the just-failed credential,
//    returns { ok: false, reason: "same_token" } instead of looping.
export async function trySilentReinheritOn401({
  failedToken = "",
  failedOrigin = "",
  error = null,
  now = Date.now(),
  cooldownMs = REINHERIT_401_COOLDOWN_MS,
  storage = typeof chrome !== "undefined" && chrome.storage ? chrome.storage.session : null,
  tryAutoInheritFn = tryAutoInheritLocalPairing,
  timeoutMs = LOCAL_PAIRING_PROBE_TIMEOUT_MS,
  inheritTimeoutMs = SILENT_REINHERIT_TIMEOUT_MS,
  fetchImpl = fetch,
  inheritViaRouterFn = inheritExtPairing,
  savePairingFn = savePairing,
  getInstanceIdFn = getOrCreateInstanceId,
} = {}) {
  if (error !== null && error !== undefined && !isReinheritableAuthError(error)) {
    return { ok: false, reason: "non_reinheritable" };
  }
  if (inFlightSilentReinherit) {
    return inFlightSilentReinherit;
  }

  const run = (async () => {
    const effectiveCooldown = Math.max(0, Number(cooldownMs) || 0);
    const lastAt = await readReinheritLastAt(storage);
    if (lastAt > 0 && now >= lastAt && now - lastAt < effectiveCooldown) {
      return {
        ok: false,
        reason: "cooldown",
        retryAfterMs: effectiveCooldown - (now - lastAt),
      };
    }

    // Record attempt timestamp BEFORE calling helper so even a newly minted token that
    // immediately 401s on the next request cannot trigger an infinite retry loop.
    await writeReinheritLastAt(storage, now);

    const res = await tryAutoInheritFn({
      timeoutMs,
      inheritTimeoutMs,
      fetchImpl,
      inheritViaRouterFn,
      savePairingFn,
      getInstanceIdFn,
    });
    if (!res || !res.ok || !res.pairing || !res.pairing.token) {
      return { ok: false, reason: (res && res.reason) || "unavailable" };
    }

    const prevTok = String(failedToken || "").trim();
    const prevOri = String(failedOrigin || "").trim().replace(/\/+$/, "");
    const nextTok = String(res.pairing.token || "").trim();
    const nextOri = String(res.pairing.routerOrigin || "").trim().replace(/\/+$/, "");
    if (prevTok && nextTok === prevTok && (!prevOri || nextOri === prevOri)) {
      return { ok: false, reason: "same_token" };
    }

    return { ok: true, pairing: res.pairing, probe: res.probe || null };
  })()
    .catch(() => ({ ok: false, reason: "error" }))
    .finally(() => {
      if (inFlightSilentReinherit === run) {
        inFlightSilentReinherit = null;
      }
    });

  inFlightSilentReinherit = run;
  return run;
}

export const trySilentReinheritOnAuthError = trySilentReinheritOn401;

setSilentReinheritHandler((ctx) => trySilentReinheritOn401(ctx));
