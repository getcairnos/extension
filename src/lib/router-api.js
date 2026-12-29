// Router API client. The token lives only in chrome.storage.local and is sent only in the
// X-Ext-Token request header, never in a URL.

import { buildLegacyFallbackHandshake, normalizeHandshakePayload } from "./client-handshake.js";
import { formatReadableError } from "./readable-text.js";
import {
  BRANDING_CACHE_KEY,
  INSTANCE_ID_KEY,
  LAST_ROUTER_ORIGIN_KEY,
  LAST_SYNCED_ROUTER_THEME_KEY,
  PAIRING_STORAGE_KEY,
} from "./storage-keys.js";

const CONFIG_KEY = PAIRING_STORAGE_KEY;
const LAST_ROUTER_KEY = LAST_ROUTER_ORIGIN_KEY;
export { INSTANCE_ID_KEY };
const TIMEOUT_MS = 8000;

export const EXTENSION_VERSION =
  typeof chrome !== "undefined" && chrome.runtime && typeof chrome.runtime.getManifest === "function"
    ? chrome.runtime.getManifest().version
    : "0.0.0";

export function normalizePairingRole(raw) {
  return String(raw || "").trim().toLowerCase() === "member" ? "member" : "admin";
}

export function isMemberRole(pairingOrRole) {
  if (typeof pairingOrRole === "string") return normalizePairingRole(pairingOrRole) === "member";
  return Boolean(pairingOrRole && normalizePairingRole(pairingOrRole.role) === "member");
}

export function formatRoleLabel(role) {
  return normalizePairingRole(role) === "member" ? "普通成员" : "管理员";
}

export function detectBrowserBrand(
  ua = typeof navigator !== "undefined" ? String(navigator.userAgent || "") : "",
  { hasBrave = typeof navigator !== "undefined" && Boolean(navigator.brave) } = {},
) {
  const s = String(ua || "");
  if (/\bEdg(?:A|iOS)?\/|\bEdge\//i.test(s)) return "Edge";
  if (/\bOPR\/|\bOpera\b/i.test(s)) return "Opera";
  if (hasBrave || /\bBrave\b/i.test(s)) return "Brave";
  if (/\bVivaldi\//i.test(s)) return "Vivaldi";
  if (/\bArc\//i.test(s)) return "Arc";
  if (/\bFirefox\//i.test(s)) return "Firefox";
  if (/\bChrome\/|\bCriOS\//i.test(s)) return "Chrome";
  return "浏览器";
}

export function defaultClientName(instanceId, brand = detectBrowserBrand()) {
  const short = String(instanceId || "")
    .replace(/[^A-Za-z0-9]/g, "")
    .slice(0, 4)
    .toUpperCase();
  const label = String(brand || "").trim() || "浏览器";
  return short ? `${label} · ${short}` : label;
}

function generateInstanceId() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function getOrCreateInstanceId(storage = chrome.storage.local) {
  const got = await storage.get(INSTANCE_ID_KEY);
  const existing = String((got && got[INSTANCE_ID_KEY]) || "").trim();
  if (existing) return existing;
  const fresh = generateInstanceId();
  await storage.set({ [INSTANCE_ID_KEY]: fresh });
  return fresh;
}

export async function loadPairing() {
  const got = await chrome.storage.local.get(CONFIG_KEY);
  const p = got[CONFIG_KEY];
  if (!p || !p.routerOrigin || !p.token) return null;
  return p;
}

export async function savePairing(p) {
  await chrome.storage.local.set({
    [CONFIG_KEY]: p,
    [LAST_ROUTER_KEY]: p && p.routerOrigin ? p.routerOrigin : "",
  });
}

export async function forgetPairing() {
  await chrome.storage.local.remove([CONFIG_KEY, BRANDING_CACHE_KEY]);
  await chrome.storage.local.remove(LAST_SYNCED_ROUTER_THEME_KEY).catch(() => {});
}

export async function loadLastRouterOrigin() {
  const got = await chrome.storage.local.get(LAST_ROUTER_KEY);
  return String(got[LAST_ROUTER_KEY] || "");
}

export async function saveLastRouterOrigin(origin) {
  if (origin) await chrome.storage.local.set({ [LAST_ROUTER_KEY]: origin });
}

export class RouterError extends Error {
  constructor(message, status, code = "") {
    const fallback = status ? `路由器返回错误（HTTP ${status}）` : "路由器请求失败，请稍后重试";
    super(formatReadableError(message, fallback));
    this.status = status;
    this.code = String(
      code ||
        (message && typeof message === "object" && (message.code || message.error_code || "")) ||
        "",
    ).trim();
  }
}

const NON_REINHERITABLE_403_CODE_RE =
  /^(?:permission_denied|forbidden_role|member_write_denied|rbac_denied|admin_required|csrf_rejected|origin_denied)$/i;
const NON_REINHERITABLE_403_MSG_RE =
  /(?:普通成员|仅管理员|需要管理员|权限不足|无权限?|只读|未授权来源|跨站请求|MCP\s*Bearer)/i;
const DEVICE_IP_MISMATCH_403_CODE_RE =
  /^(?:device_ip_mismatch|ext_device_ip_mismatch|ip_mismatch|token_device_mismatch|device_mismatch)$/i;
const DEVICE_IP_MISMATCH_403_MSG_RE =
  /(?:该令牌绑定的是另一台|绑定的是另一台(?:局域网)?设备|另一台局域网设备|令牌绑定.*设备|请在当前设备上重新配对|device[_\s-]*ip[_\s-]*mismatch|bound\s+to\s+another\s+(?:lan\s+)?device)/i;

export function isDeviceIpMismatch403(err) {
  if (!err || Number(err.status) !== 403) return false;
  const code = String(err.code || "").trim();
  const msg = String(err.message || "").trim();
  if (code && NON_REINHERITABLE_403_CODE_RE.test(code)) return false;
  if (msg && NON_REINHERITABLE_403_MSG_RE.test(msg)) return false;
  if (code && DEVICE_IP_MISMATCH_403_CODE_RE.test(code)) return true;
  if (msg && DEVICE_IP_MISMATCH_403_MSG_RE.test(msg)) return true;
  return false;
}

export function isReinheritableAuthError(err) {
  if (!err) return false;
  const status = Number(err.status);
  if (status === 401) return true;
  if (status === 403) return isDeviceIpMismatch403(err);
  return false;
}

let silentReinheritHandler = null;

export function setSilentReinheritHandler(fn) {
  silentReinheritHandler = typeof fn === "function" ? fn : null;
}

async function invokeSilentReinherit({ failedToken = "", failedOrigin = "", error = null } = {}) {
  if (!isReinheritableAuthError(error)) {
    return { ok: false, reason: "non_reinheritable" };
  }
  let handler = silentReinheritHandler;
  if (!handler) {
    try {
      const mod = await import("./local-pairing.js");
      if (mod && typeof mod.trySilentReinheritOn401 === "function") {
        handler = mod.trySilentReinheritOn401;
      }
    } catch {
      handler = null;
    }
  }
  if (typeof handler !== "function") {
    return { ok: false, reason: "no_handler" };
  }
  try {
    return (await handler({ failedToken, failedOrigin, error })) || { ok: false, reason: "empty" };
  } catch {
    return { ok: false, reason: "error" };
  }
}

export function shouldPreservePairingOnError(err) {
  if (!err) return true;
  const status = Number(err.status || 0);
  if (status === 401 || status === 403) return false;
  return true;
}

async function request(
  origin,
  path,
  { method = "GET", body, token, headers: extraHeaders, timeoutMs = TIMEOUT_MS, timeoutMessage = "连接路由器超时" } = {},
) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const headers = { Accept: "application/json", ...(extraHeaders || {}) };
  if (token) headers["X-Ext-Token"] = token;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let resp;
  try {
    resp = await fetch(origin + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "omit",
      cache: "no-store",
      signal: ctrl.signal,
    });
  } catch (err) {
    throw new RouterError(err && err.name === "AbortError" ? timeoutMessage : "无法连接路由器，请确认电脑在路由器局域网内", 0);
  } finally {
    clearTimeout(timer);
  }
  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }
  if (!resp.ok || !data || data.ok === false) {
    const fallback = `路由器返回错误（HTTP ${resp.status}）`;
    throw new RouterError(formatReadableError(data, fallback), resp.status);
  }
  return data;
}

export async function pingRouter(origin, timeoutMs = 1500) {
  const res = await request(origin, "/api/ext/ping", { method: "GET", timeoutMs });
  return !!(res && res.ok && res.product === "cairn");
}

export function resolvePairNamePayload(rawName, instanceId, explicitFlag) {
  const trimmed = String(rawName || "").trim();
  const explicit = typeof explicitFlag === "boolean" ? (explicitFlag && Boolean(trimmed)) : Boolean(trimmed);
  const effectiveName = trimmed || defaultClientName(instanceId);
  return { client_name: effectiveName, explicit_name: explicit };
}

export async function requestCodeFreePair(origin, clientName, { explicitName } = {}) {
  const instanceId = await getOrCreateInstanceId();
  const namePayload = resolvePairNamePayload(clientName, instanceId, explicitName);
  return request(origin, "/api/pairing/request", {
    method: "POST",
    body: {
      client_type: "browser",
      client_name: namePayload.client_name,
      explicit_name: namePayload.explicit_name,
      instance_id: instanceId,
      extension_version: EXTENSION_VERSION,
    },
  });
}

export async function pollCodeFreePairStatus(origin, requestId) {
  return request(origin, `/api/pairing/status?request_id=${encodeURIComponent(requestId)}`, {
    method: "GET",
  });
}

export async function exchangePairCode(origin, pairCode, clientName, { explicitName } = {}) {
  const instanceId = await getOrCreateInstanceId();
  const namePayload = resolvePairNamePayload(clientName, instanceId, explicitName);
  return request(origin, "/api/pairing/claim", {
    method: "POST",
    body: {
      pair_code: pairCode,
      client_type: "browser",
      client_name: namePayload.client_name,
      explicit_name: namePayload.explicit_name,
      instance_id: instanceId,
      extension_version: EXTENSION_VERSION,
    },
  });
}

export async function inheritExtPairing(
  origin,
  { inheritToken = "", approvalTicket = "", clientName = "", explicitName, instanceId = "" } = {},
) {
  const id = String(instanceId || "").trim() || (await getOrCreateInstanceId());
  const namePayload = resolvePairNamePayload(clientName, id, explicitName);
  return request(origin, "/api/pairing/inherit-ext", {
    method: "POST",
    headers: { "X-Cairn-Caller": "browser" },
    timeoutMs: 30000,
    timeoutMessage: "等待电脑助手确认超时，请重试",
    body: {
      client_type: "browser",
      client_name: namePayload.client_name,
      explicit_name: namePayload.explicit_name,
      instance_id: id,
      browser_instance_id: id,
      extension_version: EXTENSION_VERSION,
      inherit_token: String(inheritToken || "").trim() || undefined,
      approval_ticket: String(approvalTicket || "").trim() || undefined,
    },
  });
}

export function renameSelfPairing(name) {
  return call("/api/ext/rename", {
    method: "POST",
    body: { name: String(name || "").trim() },
  });
}

async function call(path, opts = {}) {
  const p = await loadPairing();
  if (!p) throw new RouterError("尚未与路由器配对", 401);
  const { _reinheritedOnce = false, ...reqOpts } = opts || {};
  try {
    return await request(p.routerOrigin, path, { ...reqOpts, token: p.token });
  } catch (err) {
    if (!_reinheritedOnce && isReinheritableAuthError(err)) {
      const healed = await invokeSilentReinherit({
        failedToken: p.token,
        failedOrigin: p.routerOrigin,
        error: err,
      });
      if (healed && healed.ok && healed.pairing && healed.pairing.token) {
        const nextOrigin = healed.pairing.routerOrigin || p.routerOrigin;
        return request(nextOrigin, path, { ...reqOpts, token: healed.pairing.token });
      }
    }
    throw err;
  }
}

export function inspectDomain(domain) {
  return call(`/api/ext/route-inspect?domain=${encodeURIComponent(domain)}`);
}

export async function inspectDomainsBatch(domains = []) {
  const list = Array.from(
    new Set(
      (Array.isArray(domains) ? domains : [])
        .map((d) => String(d || "").trim().toLowerCase())
        .filter(Boolean),
    ),
  );
  if (list.length === 0) return { ok: true, results: [] };
  try {
    const res = await call("/api/ext/route-inspect/batch", {
      method: "POST",
      timeoutMs: 6000,
      body: { domains: list },
    });
    const results = Array.isArray(res && res.results)
      ? res.results
      : Array.isArray(res && res.items)
        ? res.items
        : [];
    return { ...(res || {}), ok: true, results };
  } catch (err) {
    if (err instanceof RouterError && (err.status === 404 || err.status === 405)) {
      return { ok: true, results: [], unsupported: true };
    }
    throw err;
  }
}

export async function fetchRecentDomains(sinceSec = 120) {
  const sec = Math.max(10, Math.min(3600, Math.floor(Number(sinceSec) || 120)));
  try {
    const res = await call(`/api/ext/recent-domains?since_sec=${encodeURIComponent(String(sec))}`, {
      method: "GET",
      timeoutMs: 4000,
    });
    const domains = Array.isArray(res && res.domains)
      ? res.domains
      : Array.isArray(res && res.items)
        ? res.items
        : [];
    return { ...(res || {}), ok: true, domains };
  } catch (err) {
    if (err instanceof RouterError && (err.status === 404 || err.status === 405)) {
      return { ok: true, domains: [], unsupported: true };
    }
    throw err;
  }
}

export function fetchExtStatus() {
  return call("/api/ext/status", { method: "GET", timeoutMs: 5000 });
}

export async function fetchExitProfile() {
  try {
    return await call("/api/ext/exit-profile", { method: "GET", timeoutMs: 5000 });
  } catch (err) {
    if (err instanceof RouterError && (err.status === 404 || err.status === 405)) {
      const st = await fetchExtStatus();
      if (st && typeof st === "object" && st.exit_profile) {
        return { ok: true, exit_profile: st.exit_profile, source: "ext_status_fallback" };
      }
      return { ok: false, exit_profile: null, source: "ext_status_fallback" };
    }
    throw err;
  }
}

export function setDomainExit(domainOrDomains, targetSlot, scopeOrOptions = "device") {
  const isBatch = Array.isArray(domainOrDomains);
  const list = isBatch
    ? Array.from(
        new Set(
          domainOrDomains
            .map((d) => String(d || "").trim().toLowerCase())
            .filter(Boolean),
        ),
      )
    : [];
  const primaryDomain = isBatch ? list[0] || "" : String(domainOrDomains || "").trim().toLowerCase();

  let scope = "device";
  let ttlHours = 0;
  if (typeof scopeOrOptions === "string") {
    scope = scopeOrOptions.trim().toLowerCase() === "global" ? "global" : "device";
  } else if (scopeOrOptions && typeof scopeOrOptions === "object") {
    scope = String(scopeOrOptions.scope || "device").trim().toLowerCase() === "global" ? "global" : "device";
    const rawTtl = scopeOrOptions.ttlHours ?? scopeOrOptions.ttl_hours ?? 0;
    ttlHours = Math.max(0, Math.floor(Number(rawTtl) || 0));
  }

  const body = {
    domain: primaryDomain,
    target_slot: targetSlot,
    scope,
    ttl_hours: ttlHours,
    note: "AI浏览器助手指定",
  };
  if (isBatch) {
    body.domains = list;
  }

  return call("/api/ext/domain-slot-rule", {
    method: "POST",
    body,
  });
}

export function undoChange(snapshotId) {
  return call("/api/ext/rollback", { method: "POST", body: { snapshot_id: snapshotId } });
}

export function fetchNotifications() {
  return call("/api/ext/notifications", {
    method: "GET",
    headers: { "X-Cairn-Client": "browser" },
    timeoutMs: 4000,
  });
}

export function dismissNotification(id) {
  return call("/api/ext/notifications/dismiss", {
    method: "POST",
    headers: { "X-Cairn-Client": "browser" },
    body: { id },
    timeoutMs: 4000,
  });
}

export function registerExtBus({ clientName = "", version = EXTENSION_VERSION, tools = [] }) {
  return call("/api/ext/bus/register", {
    method: "POST",
    headers: { "X-Cairn-Client": "browser" },
    timeoutMs: 5000,
    body: {
      client_type: "browser",
      client_name: clientName || "AI浏览器助手",
      version,
      tools,
    },
  });
}

export function pollExtBus({ clientId = "", timeoutSec = 15, notifSeq } = {}) {
  const qs = new URLSearchParams();
  if (clientId) qs.set("client_id", clientId);
  qs.set("timeout_sec", String(timeoutSec));
  if (typeof notifSeq === "number" && notifSeq >= 0) qs.set("notif_seq", String(notifSeq));
  return call(`/api/ext/bus/poll?${qs.toString()}`, {
    method: "GET",
    headers: { "X-Cairn-Client": "browser" },
    timeoutMs: (timeoutSec + 8) * 1000,
  });
}

export function submitExtBusResult({ clientId = "", invocationId, ok, result = null, error = "" }) {
  return call("/api/ext/bus/result", {
    method: "POST",
    headers: { "X-Cairn-Client": "browser" },
    timeoutMs: 8000,
    body: {
      client_id: clientId,
      invocation_id: invocationId,
      ok: !!ok,
      result,
      error: error || "",
    },
  });
}

export function fetchGuardProtectedList() {
  return call("/api/ext/guard/protected-list", { method: "GET", timeoutMs: 3000 });
}

export function guardPreflight(domain, { relatedDomains = [], highRiskHint = false, serviceGroup = "" } = {}) {
  return call("/api/ext/guard/preflight", {
    method: "POST",
    timeoutMs: 1200,
    body: {
      domain,
      related_domains: Array.isArray(relatedDomains) ? relatedDomains : [],
      high_risk_hint: !!highRiskHint,
      service_group: serviceGroup || "",
    },
  });
}

export function guardLock({
  domain,
  includeRelated = true,
  extraDomains = [],
  scope = "device",
  targetOutbound = "",
  unlock = false,
}) {
  return call("/api/ext/guard/lock", {
    method: "POST",
    timeoutMs: 10000,
    body: {
      domain,
      include_related: !!includeRelated,
      extra_domains: Array.isArray(extraDomains) ? extraDomains : [],
      scope,
      target_outbound: targetOutbound,
      unlock: !!unlock,
    },
  });
}

export function guardAllowOnce(domain, ttlSeconds = 600) {
  return call("/api/ext/guard/allow-once", {
    method: "POST",
    timeoutMs: 4000,
    body: { domain, ttl_seconds: ttlSeconds },
  });
}

export function guardDiagnose({ url = "", domain, failedRequests = [], errorSignals = [] }) {
  return call("/api/ext/guard/diagnose", {
    method: "POST",
    timeoutMs: 10000,
    body: {
      url,
      domain,
      failed_requests: Array.isArray(failedRequests) ? failedRequests.slice(0, 20) : [],
      error_signals: Array.isArray(errorSignals) ? errorSignals.slice(0, 12) : [],
    },
  });
}

export async function fetchClientHandshake(cfg = null) {
  const exec = (path, opts) => {
    if (cfg && cfg.routerOrigin && cfg.token) {
      return request(cfg.routerOrigin, path, { ...opts, token: cfg.token });
    }
    return call(path, opts);
  };
  try {
    const raw = await exec("/api/client/handshake", {
      method: "GET",
      headers: { "X-Cairn-Caller": "browser" },
      timeoutMs: 4000,
    });
    return normalizeHandshakePayload(raw);
  } catch (err) {
    if (err instanceof RouterError && (err.status === 404 || err.status === 405 || err.status === 501)) {
      return buildLegacyFallbackHandshake({ reachable: true });
    }
    throw err;
  }
}
