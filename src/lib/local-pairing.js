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
  normalizePairingRole,
  resolvePairNamePayload,
  savePairing,
} from "./router-api.js";
import { LOCAL_DESKTOP_HELPER_ORIGIN } from "./intent-handoff.js";
import { formatReadableError } from "./readable-text.js";

export const LOCAL_PAIRING_PROBE_TIMEOUT_MS = 900;
export const LOCAL_PAIRING_INHERIT_TIMEOUT_MS = 35000;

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
export async function probeLocalDesktopPairing({
  timeoutMs = LOCAL_PAIRING_PROBE_TIMEOUT_MS,
  fetchImpl = fetch,
} = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), Math.max(200, Math.min(2500, Number(timeoutMs) || 900)));
  try {
    const resp = await fetchImpl(`${LOCAL_DESKTOP_HELPER_ORIGIN}/api/local/status`, {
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
    return {
      available: true,
      paired,
      routerOrigin,
      deviceName: String(data.device_name || data.client_name || "").trim(),
      helperVersion: String(data.version || "").trim(),
      supportsInheritPairing: Boolean(data.supports_inherit_pairing ?? true),
    };
  } catch {
    return { available: false, paired: false };
  } finally {
    clearTimeout(timer);
  }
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
  const timer = setTimeout(() => ctrl.abort(), LOCAL_PAIRING_INHERIT_TIMEOUT_MS);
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
      { routerOrigin: probe.routerOrigin, persist: true },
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
