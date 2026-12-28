// Router API client. The token lives only in chrome.storage.local and is sent only in the
// X-Ext-Token request header, never in a URL.

import { buildLegacyFallbackHandshake, normalizeHandshakePayload } from "./client-handshake.js";
import { sanitizeDlpAlertPayload } from "./ai-dlp.js";
import { mergeMonitorTemplates } from "./monitor-builtin-templates.js";
import { formatReadableError, formatReadableText } from "./readable-text.js";
import {
  BRANDING_CACHE_KEY,
  INSTANCE_ID_KEY,
  LAST_ROUTER_ORIGIN_KEY,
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

// detectBrowserBrand identifies the Chromium/desktop browser brand from User-Agent / Brave API.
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

// defaultClientName builds a non-colliding default browser name like "Chrome · A1B2".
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

// getOrCreateInstanceId returns a stable per-browser-profile UUID persisted in chrome.storage.local.
// It is intentionally preserved across forgetPairing() so re-pairing the same browser updates in place.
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

// isDeviceIpMismatch403 distinguishes router X-Ext-Token LAN IP drift (e.g. cross-day Wi-Fi DHCP lease change)
// from RBAC role="member" permission-denied 403 errors so member write rejections NEVER trigger re-inherit loops.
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

// isReinheritableAuthError returns true only for HTTP 401 (revoked/expired token) or HTTP 403 caused by
// device IP drift ("该令牌绑定的是另一台局域网设备..."), strictly excluding RBAC permission errors.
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

// shouldPreservePairingOnError returns true when an error is a transient network/roaming transition
// (e.g. Follow-me AI Guard encrypted tunnel virtual IP switch) so stored X-Ext-Token is never wiped.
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

// pingRouter probes whether an origin is a reachable Cairn router on the local LAN.
export async function pingRouter(origin, timeoutMs = 1500) {
  const res = await request(origin, "/api/ext/ping", { method: "GET", timeoutMs });
  return !!(res && res.ok && res.product === "cairn");
}

// resolvePairNamePayload builds the { client_name, explicit_name } pair payload.
// Only a non-empty user-entered name marks explicit_name=true; leaving the input blank sends
// the default brand+short-id name with explicit_name=false so re-pairing preserves custom names.
export function resolvePairNamePayload(rawName, instanceId, explicitFlag) {
  const trimmed = String(rawName || "").trim();
  const explicit = typeof explicitFlag === "boolean" ? (explicitFlag && Boolean(trimmed)) : Boolean(trimmed);
  const effectiveName = trimmed || defaultClientName(instanceId);
  return { client_name: effectiveName, explicit_name: explicit };
}

// requestCodeFreePair creates a pending approval request, approved in the router WebUI under
// 异地组网 → 终端配对与授权 (unified pairing, client_type "browser").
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

// pollCodeFreePairStatus polls for approval and claims the one-time X-Ext-Token.
export async function pollCodeFreePairStatus(origin, requestId) {
  return request(origin, `/api/pairing/status?request_id=${encodeURIComponent(requestId)}`, {
    method: "GET",
  });
}

// exchangePairCode trades a browser-assistant pairing code shown in the router WebUI for a token.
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

// renameSelfPairing updates this browser assistant's display name on the router (X-Ext-Token auth).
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

// fetchExtStatus retrieves the current paired caller's identity and RBAC role ("admin" | "member").
export function fetchExtStatus() {
  return call("/api/ext/status", { method: "GET", timeoutMs: 5000 });
}

// fetchExitProfile reads the router's authoritative exit profile (country, IANA timezone,
// fixed residential slot health) from GET /api/ext/exit-profile, with fallback to /api/ext/status.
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

// fetchDeviceEnv reads the router state hub's latest DeviceEnvSnapshot for this device (zero duplicate probing).
export function fetchDeviceEnv() {
  return call("/api/ext/device-env", { method: "GET", timeoutMs: 5000 });
}

export function setDomainExit(domain, targetSlot, scope) {
  return call("/api/ext/domain-slot-rule", {
    method: "POST",
    body: { domain, target_slot: targetSlot, scope, note: "AI浏览器助手指定" },
  });
}

export function undoChange(snapshotId) {
  return call("/api/ext/rollback", { method: "POST", body: { snapshot_id: snapshotId } });
}

// confirmAiPlan confirms or cancels a safe, whitelisted pending AI repair plan from Sidepanel.
export function confirmAiPlan(planId, approve = true) {
  return call("/api/ext/ai-plan/confirm", {
    method: "POST",
    timeoutMs: 30000,
    body: { plan_id: planId, approve: Boolean(approve) },
  });
}

// fetchNotifications polls unified router notifications and records browser liveness heartbeat.
export function fetchNotifications() {
  return call("/api/notifications", {
    method: "GET",
    headers: { "X-Cairn-Client": "browser" },
  });
}

// dismissNotification marks a notification dismissed across all channels via canonicalNotifyKey.
export function dismissNotification(id) {
  return call("/api/notifications/dismiss", {
    method: "POST",
    headers: { "X-Cairn-Client": "browser" },
    body: { id },
  });
}

// reportL7Signal reports passive L7 anomalies to demote degraded slots and get backup/helper options.
export function reportL7Signal({ host, signalType = "user_report", httpStatus = 0, detail = "" }) {
  return call("/api/ext/l7-signal", {
    method: "POST",
    body: {
      host,
      signal_type: signalType,
      http_status: httpStatus,
      detail,
    },
  });
}

// invokeHelperAction triggers a whitelisted OS self-heal action on the same-IP desktop helper via router.
export function invokeHelperAction({ action, host = "", args = {} }) {
  return call("/api/ext/helper-action", {
    method: "POST",
    timeoutMs: 10000,
    body: { action, host, args },
  });
}

// fetchAiStatus checks whether the router's AI brain is ready (l1_host / l2_cloud) or l3_web_only.
export function fetchAiStatus() {
  return call("/api/ext/ai-status", { method: "GET", timeoutMs: 5000 });
}

// sendAiChat sends a side-panel chat message to the router's AI brain via X-Ext-Token.
export const AI_CHAT_TIMEOUT_MS = 125000;
export const AI_CHAT_STREAM_TIMEOUT_MS = 300000;
export const AI_CHAT_TIMEOUT_MESSAGE = "AI 诊断响应超时，请稍后重试";

export function sendAiChat({
  message,
  pageContext = null,
  history = [],
  attachments = [],
  model = "",
  untrustedContent = false,
  toolMode = "",
} = {}) {
  const isUntrusted = Boolean(untrustedContent);
  const body = {
    message,
    page_context: pageContext || undefined,
    history: Array.isArray(history) ? history.slice(-12) : [],
    attachments: Array.isArray(attachments) && attachments.length > 0 ? attachments : undefined,
  };
  if (model) body.model = String(model).trim();
  if (isUntrusted) {
    // Hard isolation (ADR-044): untrusted web/DOM/archive content MUST strip all tool handles.
    body.untrusted_content = true;
    body.tool_mode = "none";
  } else if (toolMode) {
    body.tool_mode = String(toolMode).trim();
  }
  return call("/api/ext/ai-chat", {
    method: "POST",
    timeoutMs: AI_CHAT_TIMEOUT_MS,
    timeoutMessage: AI_CHAT_TIMEOUT_MESSAGE,
    body,
  });
}

// streamAiChat sends a side-panel chat message with SSE streaming enabled (stream: true).
// Emits live status/delta callbacks and resolves with the final done payload.
export async function streamAiChat({
  message,
  pageContext = null,
  history = [],
  attachments = [],
  signal = null,
  onStatus = null,
  onDelta = null,
  onReceipt = null,
  _reinheritedOnce = false,
  _overridePairing = null,
} = {}) {
  const p = _overridePairing && _overridePairing.routerOrigin && _overridePairing.token
    ? _overridePairing
    : await loadPairing();
  if (!p) throw new RouterError("尚未与路由器配对", 401);

  const ctrl = new AbortController();
  let userAborted = false;
  let timedOut = false;

  const onExternalAbort = () => {
    userAborted = true;
    ctrl.abort();
  };
  if (signal) {
    if (signal.aborted) {
      userAborted = true;
      ctrl.abort();
    } else {
      signal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }
  const timer = setTimeout(() => {
    timedOut = true;
    ctrl.abort();
  }, AI_CHAT_STREAM_TIMEOUT_MS);

  let resp;
  try {
    resp = await fetch(p.routerOrigin + "/api/ext/ai-chat", {
      method: "POST",
      headers: {
        Accept: "text/event-stream, application/json",
        "Content-Type": "application/json",
        "X-Ext-Token": p.token,
      },
      body: JSON.stringify({
        message,
        page_context: pageContext || undefined,
        history: Array.isArray(history) ? history.slice(-12) : [],
        attachments: Array.isArray(attachments) && attachments.length > 0 ? attachments : undefined,
        stream: true,
      }),
      credentials: "omit",
      cache: "no-store",
      signal: ctrl.signal,
    });
  } catch (err) {
    clearTimeout(timer);
    if (signal) signal.removeEventListener("abort", onExternalAbort);
    if (userAborted) {
      const abortErr = new Error("已停止生成");
      abortErr.name = "AbortError";
      throw abortErr;
    }
    throw new RouterError(timedOut ? AI_CHAT_TIMEOUT_MESSAGE : "无法连接路由器，请确认电脑在路由器局域网内", 0);
  }

  const ct = String(resp.headers.get("content-type") || "").toLowerCase();
  if (!resp.ok) {
    clearTimeout(timer);
    if (signal) signal.removeEventListener("abort", onExternalAbort);
    let data = null;
    try {
      data = await resp.json();
    } catch {
      data = null;
    }
    const fallback = `路由器返回错误（HTTP ${resp.status}）`;
    const authErr = new RouterError(formatReadableError(data, fallback), resp.status, data && (data.code || data.error_code));
    if (!_reinheritedOnce && isReinheritableAuthError(authErr)) {
      const healed = await invokeSilentReinherit({
        failedToken: p.token,
        failedOrigin: p.routerOrigin,
        error: authErr,
      });
      if (healed && healed.ok && healed.pairing && healed.pairing.token) {
        return streamAiChat({
          message,
          pageContext,
          history,
          attachments,
          signal,
          onStatus,
          onDelta,
          onReceipt,
          _reinheritedOnce: true,
          _overridePairing: healed.pairing,
        });
      }
    }
    throw authErr;
  }

  // Fallback for non-SSE JSON responses (e.g. older router firmware or immediate JSON fallback).
  if (!ct.includes("text/event-stream") || !resp.body) {
    try {
      const data = await resp.json();
      if (!data || data.ok === false) {
        const fallback = `路由器返回错误（HTTP ${resp.status}）`;
        throw new RouterError(formatReadableError(data, fallback), resp.status);
      }
      if (typeof onDelta === "function" && typeof data.reply === "string" && data.reply) {
        onDelta(data.reply);
      }
      return data;
    } finally {
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onExternalAbort);
    }
  }

  const reader = resp.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  let donePayload = null;
  let streamedReceipt = null;

  const processFrame = (rawFrame) => {
    const lines = rawFrame.split(/\r?\n/);
    let eventName = "message";
    const dataLines = [];
    for (const line of lines) {
      if (!line || line.startsWith(":")) continue;
      if (line.startsWith("event:")) {
        eventName = line.slice(6).trim() || "message";
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (!dataLines.length) return;
    const rawData = dataLines.join("\n").trim();
    if (!rawData || rawData === "[DONE]") return;
    let payload = null;
    try {
      payload = JSON.parse(rawData);
    } catch {
      return;
    }
    if (eventName === "status") {
      if (typeof onStatus === "function" && payload) onStatus(payload);
    } else if (eventName === "delta") {
      if (typeof onDelta === "function" && payload && typeof payload.text === "string" && payload.text) {
        onDelta(payload.text);
      }
    } else if (eventName === "receipt") {
      if (payload && typeof payload === "object") {
        streamedReceipt = payload;
        if (typeof onReceipt === "function") onReceipt(payload);
      }
    } else if (eventName === "error") {
      throw new RouterError(formatReadableError(payload, "AI 对话出错"), (payload && payload.status) || 500);
    } else if (eventName === "done") {
      donePayload = payload;
    }
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (value) {
        buffer += decoder.decode(value, { stream: true });
        let sepIdx;
        while ((sepIdx = buffer.search(/\r?\n\r?\n/)) !== -1) {
          const frame = buffer.slice(0, sepIdx);
          const sepMatch = buffer.slice(sepIdx).match(/^\r?\n\r?\n/);
          buffer = buffer.slice(sepIdx + (sepMatch ? sepMatch[0].length : 2));
          if (frame.trim()) processFrame(frame);
        }
      }
      if (done) {
        buffer += decoder.decode();
        if (buffer.trim()) processFrame(buffer);
        break;
      }
    }
  } catch (err) {
    if (userAborted || (err && err.name === "AbortError")) {
      const abortErr = new Error("已停止生成");
      abortErr.name = "AbortError";
      throw abortErr;
    }
    if (err instanceof RouterError) throw err;
    throw new RouterError(timedOut ? AI_CHAT_TIMEOUT_MESSAGE : "与路由器的流式连接意外中断，请重试", 0);
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener("abort", onExternalAbort);
    try {
      reader.releaseLock();
    } catch {
      /* ignore */
    }
  }

  const finalPayload = donePayload || { ok: true, reply: "" };
  if (streamedReceipt) {
    if (!finalPayload.whitebox_receipt && streamedReceipt.whitebox_receipt) {
      finalPayload.whitebox_receipt = streamedReceipt.whitebox_receipt;
    }
    if (!finalPayload.rollback_snapshot_id && streamedReceipt.rollback_snapshot_id) {
      finalPayload.rollback_snapshot_id = streamedReceipt.rollback_snapshot_id;
    }
  }
  return finalPayload;
}

// fetchDiagContext retrieves a strictly redacted diagnostic summary from the router for L3 web AI assist.
export function fetchDiagContext(host = "") {
  const qs = host ? `?host=${encodeURIComponent(host)}` : "";
  return call(`/api/ext/diag-context${qs}`, { method: "GET", timeoutMs: 6000 });
}

// quickBoost binds host (and optional slow sub_hosts) to the best healthy clean backup slot
// and returns a structured white-box boost report with snapshot_id for one-click rollback.
export function quickBoost({ host, subHosts = [] }) {
  return call("/api/ext/quick-boost", {
    method: "POST",
    timeoutMs: 10000,
    body: {
      host,
      sub_hosts: Array.isArray(subHosts) ? subHosts : [],
    },
  });
}

// registerExtBus registers this browser assistant on the router's Tool Bus using X-Ext-Token only.
export function registerExtBus({ clientName = "", version = EXTENSION_VERSION, tools = [] }) {
  return call("/api/ext/bus/register", {
    method: "POST",
    timeoutMs: 6000,
    body: {
      client_name: clientName,
      version,
      tools,
    },
  });
}

// extBusHeartbeat refreshes this client's LastSeen on the Tool Bus without taking invocations.
// 404 means the route or the registration is missing; the caller re-registers then.
export function extBusHeartbeat({ clientId = "" } = {}) {
  return call("/api/ext/bus/heartbeat", {
    method: "POST",
    timeoutMs: 5000,
    body: { client_id: clientId },
  });
}

// pollExtBus long-polls for pending Tool Bus invocations and real-time notification updates.
export function pollExtBus({ clientId = "", timeoutSec = 15, notifSeq } = {}) {
  const p = new URLSearchParams();
  if (clientId) p.set("client_id", clientId);
  p.set("timeout_sec", String(timeoutSec));
  if (notifSeq !== undefined && notifSeq !== null && Number.isFinite(Number(notifSeq)) && Number(notifSeq) >= 0) {
    p.set("notif_seq", String(Math.floor(Number(notifSeq))));
  }
  return call(`/api/ext/bus/poll?${p.toString()}`, {
    method: "GET",
    timeoutMs: (timeoutSec + 8) * 1000,
  });
}

// submitExtBusResult submits a Tool Bus invocation result back to the router.
export function submitExtBusResult({ clientId = "", invocationId, ok, result = null, error = "" }) {
  return call("/api/ext/bus/result", {
    method: "POST",
    timeoutMs: 6000,
    body: {
      client_id: clientId,
      invocation_id: invocationId,
      ok: !!ok,
      result: result || undefined,
      error: error || undefined,
    },
  });
}

// fetchAiUsage reads this device's AI usage today from the router's AI service ledger. The router
// only ever returns the device bound to this extension's pairing, never other devices or totals.
export function fetchAiUsage() {
  return call("/api/ext/ai-usage", { method: "GET", timeoutMs: 6000 });
}

// fetchGuardProtectedList fetches locked domains + built-in high-risk groups from the router.
export function fetchGuardProtectedList() {
  return call("/api/ext/guard/protected-list", { method: "GET", timeoutMs: 3000 });
}

// guardPreflight runs a sub-10ms in-memory pre-flight safety check on the router.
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

// guardLock atomically locks (or unlocks) a domain and its related family to a fixed residential slot.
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

// guardAllowOnce registers an ephemeral in-memory bypass token for this device + domain.
export function guardAllowOnce(domain, ttlSeconds = 600) {
  return call("/api/ext/guard/allow-once", {
    method: "POST",
    timeoutMs: 4000,
    body: { domain, ttl_seconds: ttlSeconds },
  });
}

// guardDiagnose sends strictly sanitized page anomaly signals to the router for root-cause diagnosis.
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

// ---------- Unified Web Monitor Plugin API (cairn.monitor.recipe/v1) ----------

const MONITOR_API_PREFIXES = Object.freeze([
  "/api/ext/monitor",
  "/api/plugins/native-web-monitor/ui/api",
]);

async function callMonitorApi(subPath, opts = {}, cfg = null) {
  // Use X-Cairn-Caller (allowed by router extHandler Access-Control-Allow-Headers) to avoid CORS preflight rejection.
  const mergedOpts = {
    ...opts,
    headers: { "X-Cairn-Caller": "browser", ...(opts && opts.headers ? opts.headers : {}) },
  };
  const exec = (path) => {
    if (cfg && cfg.routerOrigin && cfg.token) {
      return request(cfg.routerOrigin, path, { ...mergedOpts, token: cfg.token });
    }
    return call(path, mergedOpts);
  };
  let lastErr = null;
  for (let i = 0; i < MONITOR_API_PREFIXES.length; i += 1) {
    const prefix = MONITOR_API_PREFIXES[i];
    try {
      return await exec(`${prefix}${subPath}`);
    } catch (err) {
      lastErr = err;
      // Only fall back from /api/ext/monitor to legacy firmware path when the bridge route itself is 404.
      const isLegacy404 = err instanceof RouterError && err.status === 404;
      if (!isLegacy404 || i === MONITOR_API_PREFIXES.length - 1) {
        throw err;
      }
    }
  }
  throw lastErr || new RouterError("网页监控接口暂不可用", 404);
}

function splitMonitorCfgAndOpts(cfgOrOpts, maybeOpts) {
  if (maybeOpts !== undefined && maybeOpts !== null) {
    return { cfg: cfgOrOpts || null, opts: maybeOpts };
  }
  if (cfgOrOpts && typeof cfgOrOpts === "object" && cfgOrOpts.routerOrigin && cfgOrOpts.token) {
    return { cfg: cfgOrOpts, opts: {} };
  }
  return { cfg: null, opts: (cfgOrOpts && typeof cfgOrOpts === "object" ? cfgOrOpts : {}) };
}

export function fetchMonitorRecipes(clientId = "") {
  const qs = clientId ? `?client_id=${encodeURIComponent(clientId)}` : "";
  return callMonitorApi(`/recipes${qs}`, { method: "GET", timeoutMs: 8000 });
}

export function saveMonitorRecipe(recipe) {
  return callMonitorApi("/recipes", {
    method: "POST",
    timeoutMs: 8000,
    body: recipe,
  });
}

export function deleteMonitorRecipe(id, clientId = "") {
  const qs = clientId ? `?client_id=${encodeURIComponent(clientId)}` : "";
  return callMonitorApi(`/recipes/${encodeURIComponent(String(id || ""))}` + qs, {
    method: "DELETE",
    timeoutMs: 8000,
  });
}

export function fetchMonitorPendingTasks(clientId = "") {
  const qs = clientId ? `?client_id=${encodeURIComponent(clientId)}` : "";
  return callMonitorApi(`/tasks/pending${qs}`, { method: "GET", timeoutMs: 8000 });
}

export function reportMonitorResult(payload) {
  return callMonitorApi("/report", {
    method: "POST",
    timeoutMs: 8000,
    body: payload,
  });
}

export function fetchMonitorTemplates(cfg = null) {
  return callMonitorApi("/templates", { method: "GET", timeoutMs: 8000 }, cfg);
}

// fetchMonitorTemplatesWithFallback always returns a non-empty pure-white template list:
// router templates (if reachable with X-Ext-Token) merged with local built-in templates,
// gracefully falling back to local built-in templates on 401/403/404 or offline errors.
export async function fetchMonitorTemplatesWithFallback(cfg = null) {
  try {
    const res = await fetchMonitorTemplates(cfg);
    const routerList = Array.isArray(res && res.templates)
      ? res.templates
      : Array.isArray(res)
        ? res
        : [];
    const merged = mergeMonitorTemplates(routerList);
    return {
      ok: true,
      templates: merged.templates,
      source: merged.source,
      routerCount: merged.routerCount,
      localCount: merged.localCount,
      fallbackNotice: merged.routerCount > 0 ? "" : "已加载本地精选模板",
    };
  } catch (err) {
    const merged = mergeMonitorTemplates([]);
    return {
      ok: true,
      templates: merged.templates,
      source: "local_fallback",
      routerCount: 0,
      localCount: merged.localCount,
      fallbackStatus: err instanceof RouterError ? err.status : 0,
      fallbackNotice: "已加载本地精选模板",
    };
  }
}

export function exportMonitorRecipes(cfgOrOpts = null, maybeOpts = undefined) {
  const { cfg, opts } = splitMonitorCfgAndOpts(cfgOrOpts, maybeOpts);
  const params = new URLSearchParams();
  if (opts.clientId) params.set("client_id", String(opts.clientId));
  if (opts.id) params.set("id", String(opts.id));
  const qs = params.toString() ? `?${params.toString()}` : "";
  return callMonitorApi(`/recipes/export${qs}`, { method: "GET", timeoutMs: 8000 }, cfg);
}

export function importMonitorRecipes(cfgOrOpts = null, maybeOpts = undefined) {
  const { cfg, opts } = splitMonitorCfgAndOpts(cfgOrOpts, maybeOpts);
  return callMonitorApi(
    "/recipes/import",
    {
      method: "POST",
      timeoutMs: 12000,
      body: {
        payload: opts.payload,
        overwrite: Boolean(opts.overwrite),
        client_id: String(opts.clientId || ""),
      },
    },
    cfg,
  );
}

export function generateMonitorRecipe(cfgOrOpts = null, maybeOpts = undefined) {
  const { cfg, opts } = splitMonitorCfgAndOpts(cfgOrOpts, maybeOpts);
  return callMonitorApi(
    "/recipes/generate",
    {
      method: "POST",
      timeoutMs: 60000,
      timeoutMessage: "AI 生成监控规则超时，请稍后重试或复制提示词使用外部 AI",
      body: {
        url: String(opts.url || "").trim(),
        requirement: String(opts.requirement || "").trim(),
        visibility: opts.visibility || "team",
        auto_import: opts.autoImport !== undefined ? Boolean(opts.autoImport) : true,
        overwrite: Boolean(opts.overwrite),
        client_id: String(opts.clientId || ""),
        untrusted_content: true,
        tool_mode: "none",
      },
    },
    cfg,
  );
}

// ---------- Capability Handshake & AI DLP Collaboration (P1-2 / P1-4) ----------

// fetchClientHandshake probes GET /api/client/handshake and gracefully falls back on legacy 404 firmware.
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

async function callAiDlpApi(subPath, opts = {}, cfg = null) {
  // Use X-Cairn-Caller (allowed by router extHandler Access-Control-Allow-Headers) to avoid CORS preflight rejection.
  const mergedOpts = {
    ...opts,
    headers: { "X-Cairn-Caller": "browser", ...(opts && opts.headers ? opts.headers : {}) },
  };
  const exec = (path) => {
    if (cfg && cfg.routerOrigin && cfg.token) {
      return request(cfg.routerOrigin, path, { ...mergedOpts, token: cfg.token });
    }
    return call(path, mergedOpts);
  };
  // Standard Wave 2-A X-Ext-Token bridge endpoints: GET /api/ext/dlp/policy & POST /api/ext/dlp/alerts.
  // Never blindly hits admin-cookie-only plugin UI routes.
  return exec(`/api/ext/dlp${subPath}`);
}

// fetchAiDlpPolicy syncs DLP mode & rules from router native-ai-dlp plugin; returns null on 404/unavailable.
export async function fetchAiDlpPolicy(cfg = null) {
  try {
    return await callAiDlpApi("/policy", { method: "GET", timeoutMs: 4000 }, cfg);
  } catch (err) {
    if (err instanceof RouterError && (err.status === 404 || err.status === 405 || err.status === 501)) {
      return null;
    }
    throw err;
  }
}

// reportAiDlpAlert reports a strictly sanitized metadata-only DLP alert summary (NEVER raw text).
export async function reportAiDlpAlert(summary, cfg = null) {
  const safePayload = sanitizeDlpAlertPayload(summary);
  try {
    return await callAiDlpApi(
      "/alerts",
      {
        method: "POST",
        timeoutMs: 4000,
        body: safePayload,
      },
      cfg,
    );
  } catch (err) {
    if (err instanceof RouterError && (err.status === 404 || err.status === 405 || err.status === 501)) {
      return { ok: false, skipped: true };
    }
    throw err;
  }
}

// ---------- Router Plugin Base Seamless Linkage (v3.7.0 Feature Hub) ----------

// checkRouterPluginStatus queries GET /api/client/handshake to inspect whether a router plugin
// (such as native-web-monitor) is installed and running.
export async function checkRouterPluginStatus(pluginId = "native-web-monitor", cfg = null) {
  const pid = String(pluginId || "native-web-monitor").trim();
  const handshake = await fetchClientHandshake(cfg);
  const plugins = Array.isArray(handshake && handshake.installedPlugins)
    ? handshake.installedPlugins
    : Array.isArray(handshake && handshake.installed_plugins)
      ? handshake.installed_plugins
      : [];
  const hit = plugins.find((p) => p && String(p.id || "").trim() === pid) || null;
  return {
    ok: true,
    pluginId: pid,
    legacy: Boolean(handshake && (handshake.legacy || handshake.legacyFallback)),
    installed: Boolean(hit),
    running: Boolean(hit && hit.running),
    version: String((hit && hit.version) || "").trim(),
    handshake,
  };
}

const ALLOWED_EXT_PLUGIN_ACTIONS = new Set(["start", "stop"]);

// installRouterPlugin invokes POST /api/plugins/catalog/install with admin X-Ext-Token
// (locked to official signed getcairnos/apps catalog) and returns whitebox_receipt directly.
export async function installRouterPlugin(appId = "native-web-monitor", cfg = null) {
  const pid = String(appId || "native-web-monitor").trim();
  const exec = (path, opts) => {
    if (cfg && cfg.routerOrigin && cfg.token) {
      return request(cfg.routerOrigin, path, { ...opts, token: cfg.token });
    }
    return call(path, opts);
  };
  try {
    const res = await exec("/api/plugins/catalog/install", {
      method: "POST",
      headers: { "X-Cairn-Caller": "browser" },
      timeoutMs: 60000,
      timeoutMessage: "路由器安装插件超时，请稍后重试",
      body: {
        app_id: pid,
        id: pid,
        source_id: "official",
        source: "official",
        auto_start: true,
      },
    });
    return {
      ok: true,
      pluginId: pid,
      data: res,
      whitebox_receipt: (res && (res.whitebox_receipt || res.receipt)) || null,
      rollback_snapshot_id: String((res && (res.rollback_snapshot_id || res.snapshot_id)) || "").trim(),
    };
  } catch (err) {
    if (err instanceof RouterError && (err.status === 401 || err.status === 403)) {
      return {
        ok: false,
        pluginId: pid,
        needsAdminAuth: true,
        status: err.status,
        error: err.message || "仅管理员配对令牌可执行路由器插件安装",
        fallbackLoc: { target_tab: "plugins", target_sub_tab: "market" },
      };
    }
    throw err;
  }
}

// actionRouterPlugin invokes POST /api/plugins/action with admin X-Ext-Token.
// Strictly whitelists "start" and "stop" (blocks uninstall/restart/reset_breaker).
export async function actionRouterPlugin(pluginId = "native-web-monitor", action = "start", cfg = null) {
  const pid = String(pluginId || "native-web-monitor").trim();
  const act = String(action || "start").trim().toLowerCase();
  if (!ALLOWED_EXT_PLUGIN_ACTIONS.has(act)) {
    throw new RouterError(`浏览器插件仅允许执行 start/stop，已拦截危险动作：${act}`, 400);
  }
  const exec = (path, opts) => {
    if (cfg && cfg.routerOrigin && cfg.token) {
      return request(cfg.routerOrigin, path, { ...opts, token: cfg.token });
    }
    return call(path, opts);
  };
  try {
    const res = await exec("/api/plugins/action", {
      method: "POST",
      headers: { "X-Cairn-Caller": "browser" },
      timeoutMs: 20000,
      timeoutMessage: act === "stop" ? "停止路由器插件超时，请稍后重试" : "启动路由器插件超时，请稍后重试",
      body: { plugin_id: pid, id: pid, action: act },
    });
    return {
      ok: true,
      pluginId: pid,
      action: act,
      data: res,
      whitebox_receipt: (res && (res.whitebox_receipt || res.receipt)) || null,
      rollback_snapshot_id: String((res && (res.rollback_snapshot_id || res.snapshot_id)) || "").trim(),
    };
  } catch (err) {
    if (err instanceof RouterError && (err.status === 401 || err.status === 403)) {
      return {
        ok: false,
        pluginId: pid,
        action: act,
        needsAdminAuth: true,
        status: err.status,
        error: err.message || "仅管理员配对令牌可执行路由器插件启停",
        fallbackLoc: { target_tab: "plugins", target_sub_tab: "installed" },
      };
    }
    throw err;
  }
}

// startRouterPlugin invokes POST /api/plugins/action { action: "start" } for an installed plugin.
export function startRouterPlugin(pluginId = "native-web-monitor", cfg = null) {
  return actionRouterPlugin(pluginId, "start", cfg);
}

// stopRouterPlugin invokes POST /api/plugins/action { action: "stop" } for an installed plugin.
export function stopRouterPlugin(pluginId = "native-web-monitor", cfg = null) {
  return actionRouterPlugin(pluginId, "stop", cfg);
}

// ---------- v1.1 System Layer APIs (AI Shared Bus, Intent, Inherit Pairing, Team Recipes, Handoff) ----------

const AI_BUS_ENDPOINT_CACHE_TTL_MS = 10 * 60 * 1000;
const aiBusEndpointCache = new Map(); // routerOrigin -> { endpoint: "ai_bus" | "oai" | "ext", ts }

export function resetAiBusEndpointCache() {
  aiBusEndpointCache.clear();
}

function getCachedAiBusEndpoint(origin) {
  const key = String(origin || "").trim();
  if (!key) return "";
  const hit = aiBusEndpointCache.get(key);
  if (!hit) return "";
  if (Date.now() - hit.ts > AI_BUS_ENDPOINT_CACHE_TTL_MS) {
    aiBusEndpointCache.delete(key);
    return "";
  }
  return hit.endpoint;
}

function setCachedAiBusEndpoint(origin, endpoint) {
  const key = String(origin || "").trim();
  if (!key || !endpoint) return;
  aiBusEndpointCache.set(key, { endpoint, ts: Date.now() });
}

function clearCachedAiBusEndpoint(origin, endpoint) {
  const key = String(origin || "").trim();
  if (!key) return;
  const cur = aiBusEndpointCache.get(key);
  if (!cur || !endpoint || cur.endpoint === endpoint) {
    aiBusEndpointCache.delete(key);
  }
}

function execWithCfg(path, opts, cfg = null) {
  if (cfg && cfg.routerOrigin && cfg.token) {
    return request(cfg.routerOrigin, path, { ...opts, token: cfg.token });
  }
  return call(path, opts);
}

// normalizeAiUsage extracts finite numeric token/cost metrics from router or standard-compatible usage payloads.
export function normalizeAiUsage(raw) {
  if (!raw || typeof raw !== "object") return null;
  const toNum = (v) => {
    if (v === null || v === undefined || v === "") return null;
    const n = Number(v);
    return Number.isFinite(n) && n >= 0 ? n : null;
  };
  const promptTokens = toNum(raw.prompt_tokens ?? raw.promptTokens ?? raw.input_tokens);
  const completionTokens = toNum(raw.completion_tokens ?? raw.completionTokens ?? raw.output_tokens);
  let totalTokens = toNum(raw.total_tokens ?? raw.totalTokens);
  if (totalTokens === null && (promptTokens !== null || completionTokens !== null)) {
    totalTokens = (promptTokens || 0) + (completionTokens || 0);
  }
  const costUsd = toNum(raw.cost_usd ?? raw.costUsd);
  const estimatedCost = toNum(raw.estimated_cost ?? raw.estimatedCost);
  if (
    promptTokens === null &&
    completionTokens === null &&
    totalTokens === null &&
    costUsd === null &&
    estimatedCost === null
  ) {
    return null;
  }
  const out = {};
  if (promptTokens !== null) out.prompt_tokens = Math.floor(promptTokens);
  if (completionTokens !== null) out.completion_tokens = Math.floor(completionTokens);
  if (totalTokens !== null) out.total_tokens = Math.floor(totalTokens);
  if (costUsd !== null) out.cost_usd = costUsd;
  if (estimatedCost !== null) out.estimated_cost = estimatedCost;
  return out;
}

function parseBoolHeader(val) {
  const s = String(val || "").trim().toLowerCase();
  if (!s) return undefined;
  if (s === "hit" || s === "true" || s === "1" || s === "yes") return true;
  if (s === "miss" || s === "false" || s === "0" || s === "no" || s === "bypass") return false;
  return undefined;
}

function readHeaderSafe(headers, name) {
  if (!headers) return "";
  if (typeof headers.get === "function") {
    return String(headers.get(name) || "").trim();
  }
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (String(k).toLowerCase() === lower) return String(v || "").trim();
  }
  return "";
}

function pickNonEmptyString(...candidates) {
  for (const c of candidates) {
    if (typeof c === "string") {
      const s = c.trim();
      if (s && s !== "undefined" && s !== "null" && s !== "[object Object]") return s;
    }
  }
  return "";
}

// extractAiResponseMeta merges router HTTP response headers with JSON/SSE body metadata.
export function extractAiResponseMeta(headers = null, body = null, prev = null) {
  const base = prev && typeof prev === "object" ? { ...prev } : {};
  const hProvider = readHeaderSafe(headers, "X-Cairn-Provider");
  const hTier = readHeaderSafe(headers, "X-Cairn-Provider-Tier");
  const hCache = parseBoolHeader(readHeaderSafe(headers, "X-Cairn-Bus-Cache"));

  const b = body && typeof body === "object" ? body : {};
  const bMeta = b.meta && typeof b.meta === "object" ? b.meta : {};

  const model = pickNonEmptyString(b.model, b.actual_model, b.used_model, bMeta.model, base.model);
  const provider = pickNonEmptyString(
    b.x_cairn_provider,
    b.provider,
    bMeta.x_cairn_provider,
    bMeta.provider,
    hProvider,
    base.provider,
  );
  const providerTier = pickNonEmptyString(
    b.x_cairn_provider_tier,
    b.provider_tier,
    b.providerTier,
    bMeta.x_cairn_provider_tier,
    bMeta.provider_tier,
    bMeta.providerTier,
    hTier,
    base.providerTier,
  );

  let cacheHit = typeof base.cacheHit === "boolean" ? base.cacheHit : false;
  if (typeof hCache === "boolean") cacheHit = hCache;
  if (typeof b.cache_hit === "boolean") cacheHit = b.cache_hit;
  else if (typeof b.cacheHit === "boolean") cacheHit = b.cacheHit;
  else if (typeof bMeta.cache_hit === "boolean") cacheHit = bMeta.cache_hit;
  else if (typeof b.x_cairn_bus_cache === "string") {
    const parsed = parseBoolHeader(b.x_cairn_bus_cache);
    if (typeof parsed === "boolean") cacheHit = parsed;
  }

  const usage =
    normalizeAiUsage(b.usage) ||
    normalizeAiUsage(bMeta.usage) ||
    (base.usage ? normalizeAiUsage(base.usage) : null);

  return {
    model,
    provider,
    providerTier,
    cacheHit,
    usage,
  };
}

function attachAiMeta(target, meta) {
  const out = target && typeof target === "object" ? { ...target } : { ok: true };
  if (meta && typeof meta === "object") {
    if (meta.model) out.model = meta.model;
    if (meta.provider) out.provider = meta.provider;
    if (meta.providerTier) out.providerTier = meta.providerTier;
    out.cacheHit = Boolean(meta.cacheHit);
    if (meta.usage) out.usage = meta.usage;
    out.aiMeta = {
      model: meta.model || "",
      provider: meta.provider || "",
      providerTier: meta.providerTier || "",
      cacheHit: Boolean(meta.cacheHit),
      usage: meta.usage || null,
    };
  }
  return out;
}

// requestAiResponse supports BOTH standard JSON and SSE (text/event-stream) responses
// across /api/ai-bus/chat, /v1/chat/completions, and /api/ext/ai-chat.
async function requestAiResponse(
  origin,
  path,
  {
    body,
    token,
    headers: extraHeaders,
    timeoutMs = AI_CHAT_TIMEOUT_MS,
    timeoutMessage = AI_CHAT_TIMEOUT_MESSAGE,
    onDelta = null,
    onStatus = null,
    onMeta = null,
  } = {},
) {
  const ctrl = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    ctrl.abort();
  }, timeoutMs);

  const headers = {
    Accept: "text/event-stream, application/json",
    "Content-Type": "application/json",
    ...(extraHeaders || {}),
  };
  if (token) headers["X-Ext-Token"] = token;

  let resp;
  try {
    resp = await fetch(origin + path, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
      credentials: "omit",
      cache: "no-store",
      signal: ctrl.signal,
    });
  } catch (err) {
    clearTimeout(timer);
    throw new RouterError(
      timedOut || (err && err.name === "AbortError")
        ? timeoutMessage
        : "无法连接路由器，请确认电脑在路由器局域网内",
      0,
    );
  }

  const ct = String(readHeaderSafe(resp.headers, "content-type")).toLowerCase();

  if (!resp.ok) {
    clearTimeout(timer);
    let data = null;
    try {
      data = await resp.json();
    } catch {
      data = null;
    }
    const fallback = `路由器返回错误（HTTP ${resp.status}）`;
    throw new RouterError(formatReadableError(data, fallback), resp.status);
  }

  let currentMeta = extractAiResponseMeta(resp.headers, null, null);
  const emitMeta = (nextMeta) => {
    if (typeof onMeta !== "function") return;
    try {
      onMeta({ ...nextMeta });
    } catch {
      /* ignore UI callback errors */
    }
  };
  if (currentMeta.model || currentMeta.provider || currentMeta.providerTier || currentMeta.cacheHit) {
    emitMeta(currentMeta);
  }

  // Standard JSON response (or fallback when response has no ReadableStream body)
  if (!ct.includes("text/event-stream") || !resp.body || typeof resp.body.getReader !== "function") {
    try {
      let data = null;
      try {
        data = await resp.json();
      } catch {
        data = null;
      }
      if (!data || data.ok === false) {
        const fallback = `路由器返回错误（HTTP ${resp.status}）`;
        throw new RouterError(formatReadableError(data, fallback), resp.status);
      }
      currentMeta = extractAiResponseMeta(resp.headers, data, currentMeta);
      emitMeta(currentMeta);
      return attachAiMeta(data, currentMeta);
    } finally {
      clearTimeout(timer);
    }
  }

  // SSE text/event-stream response: supports both Cairn SSE (event: delta/done/status/error)
  // and standard compatible SSE (data: {"choices":[{"delta":{"content":"..."}}]} + data: [DONE]).
  const reader = resp.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  let streamedText = "";
  let donePayload = null;

  const updateStreamMeta = (payload) => {
    if (!payload || typeof payload !== "object") return;
    const prevKey = JSON.stringify(currentMeta);
    currentMeta = extractAiResponseMeta(null, payload, currentMeta);
    if (JSON.stringify(currentMeta) !== prevKey) {
      emitMeta(currentMeta);
    }
  };

  const emitDelta = (chunk) => {
    const piece = typeof chunk === "string" ? chunk : "";
    if (!piece) return;
    streamedText += piece;
    if (typeof onDelta === "function") {
      try {
        onDelta(piece, streamedText);
      } catch {
        /* ignore UI callback errors */
      }
    }
  };

  const processFrame = (rawFrame) => {
    const lines = rawFrame.split(/\r?\n/);
    let eventName = "message";
    const dataLines = [];
    for (const line of lines) {
      if (!line || line.startsWith(":")) continue;
      if (line.startsWith("event:")) {
        eventName = line.slice(6).trim() || "message";
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (!dataLines.length) return;
    const rawData = dataLines.join("\n").trim();
    if (!rawData || rawData === "[DONE]") return;
    let payload = null;
    try {
      payload = JSON.parse(rawData);
    } catch {
      if (eventName === "error") {
        throw new RouterError(formatReadableError(rawData, "AI 对话出错"), 500);
      }
      if (eventName === "delta") emitDelta(rawData);
      return;
    }
    if (!payload || typeof payload !== "object") return;
    updateStreamMeta(payload);

    if (eventName === "status") {
      if (typeof onStatus === "function") {
        try {
          onStatus(payload);
        } catch {
          /* ignore */
        }
      }
      return;
    }
    if (eventName === "error") {
      throw new RouterError(formatReadableError(payload, "AI 对话出错"), Number(payload.status) || 500);
    }
    if (eventName === "done") {
      donePayload = payload;
      return;
    }
    if (eventName === "delta") {
      const piece =
        typeof payload.text === "string"
          ? payload.text
          : typeof payload.content === "string"
            ? payload.content
            : typeof payload.delta === "string"
              ? payload.delta
              : "";
      emitDelta(piece);
      return;
    }
    // Generic standard compatible / AI-Bus SSE message frame
    if (Array.isArray(payload.choices) && payload.choices[0]) {
      const c0 = payload.choices[0];
      const deltaContent =
        (c0.delta && typeof c0.delta.content === "string" && c0.delta.content) ||
        (c0.message && typeof c0.message.content === "string" && c0.message.content) ||
        (typeof c0.text === "string" && c0.text) ||
        "";
      emitDelta(deltaContent);
    } else if (typeof payload.text === "string" && payload.text) {
      emitDelta(payload.text);
    } else if (typeof payload.reply === "string" && payload.reply && !donePayload) {
      donePayload = payload;
    }
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (value) {
        buffer += decoder.decode(value, { stream: true });
        let sepIdx;
        while ((sepIdx = buffer.search(/\r?\n\r?\n/)) !== -1) {
          const frame = buffer.slice(0, sepIdx);
          const sepMatch = buffer.slice(sepIdx).match(/^\r?\n\r?\n/);
          buffer = buffer.slice(sepIdx + (sepMatch ? sepMatch[0].length : 2));
          if (frame.trim()) processFrame(frame);
        }
      }
      if (done) {
        buffer += decoder.decode();
        if (buffer.trim()) processFrame(buffer);
        break;
      }
    }
  } catch (err) {
    if (err instanceof RouterError) throw err;
    throw new RouterError(
      timedOut || (err && err.name === "AbortError") ? timeoutMessage : "与路由器的流式连接意外中断，请重试",
      0,
    );
  } finally {
    clearTimeout(timer);
    try {
      reader.releaseLock();
    } catch {
      /* ignore */
    }
  }

  if (donePayload && typeof donePayload === "object") {
    const out = { ...donePayload };
    if (!out.reply && streamedText) out.reply = streamedText;
    if (out.ok === undefined) out.ok = true;
    return attachAiMeta(out, currentMeta);
  }
  return attachAiMeta(
    {
      ok: true,
      reply: streamedText,
      streamed: true,
    },
    currentMeta,
  );
}

// fetchAiBusStatus queries GET /api/ai-bus/status and falls back to /api/ext/ai-status on 404.
export async function fetchAiBusStatus(cfg = null) {
  try {
    return await execWithCfg("/api/ai-bus/status", {
      method: "GET",
      headers: { "X-Cairn-Caller": "browser" },
      timeoutMs: 5000,
    }, cfg);
  } catch (err) {
    if (err instanceof RouterError && (err.status === 404 || err.status === 405 || err.status === 501)) {
      return execWithCfg("/api/ext/ai-status", { method: "GET", timeoutMs: 5000 }, cfg);
    }
    throw err;
  }
}

function stripThinkingParams(body) {
  if (!body || typeof body !== "object") return { body, stripped: false };
  if (!("reasoning_effort" in body) && !("thinking" in body)) {
    return { body, stripped: false };
  }
  const next = { ...body };
  delete next.reasoning_effort;
  delete next.thinking;
  return { body: next, stripped: true };
}

// postAiBusChat invokes POST /api/ai-bus/chat (or compatible /v1/chat/completions / legacy /api/ext/ai-chat).
// Supports both JSON and SSE (text/event-stream) responses, extracts router AI metadata, auto-strips unsupported
// thinking/reasoning_effort params on HTTP 400, and caches the last working endpoint per routerOrigin.
export async function postAiBusChat(
  payload,
  cfg = null,
  { timeoutMs = AI_CHAT_TIMEOUT_MS, stream = false, onDelta = null, onStatus = null, onMeta = null } = {},
) {
  const safeBody = { ...(payload && typeof payload === "object" ? payload : {}) };
  if (safeBody.untrusted_content) {
    safeBody.untrusted_content = true;
    safeBody.tool_mode = "none";
  }
  const wantStream = Boolean(stream);
  const explicitCfg = Boolean(cfg && cfg.routerOrigin && cfg.token);
  const resolvedCfg = explicitCfg ? cfg : await loadPairing();
  if (!resolvedCfg || !resolvedCfg.routerOrigin || !resolvedCfg.token) {
    throw new RouterError("尚未与路由器配对", 401);
  }

  let origin = resolvedCfg.routerOrigin;
  let token = resolvedCfg.token;
  let reinheritedOnce = false;

  const buildReqFor = (endpoint) => {
    if (endpoint === "ai_bus") {
      const body = wantStream ? { ...safeBody, stream: true } : { ...safeBody };
      return {
        path: "/api/ai-bus/chat",
        headers: { "X-Cairn-Caller": "browser" },
        body,
        fallbackStatuses: new Set([404, 405, 501]),
      };
    }
    if (endpoint === "oai") {
      const messages = Array.isArray(safeBody.messages) && safeBody.messages.length > 0
        ? safeBody.messages
        : [{ role: "user", content: formatReadableText(safeBody.message, { fallback: "" }) }];
      const oaiBody = {
        model: safeBody.model || "cairn-auto",
        messages,
        stream: wantStream,
      };
      if (Number.isFinite(Number(safeBody.max_tokens)) && Number(safeBody.max_tokens) > 0) {
        oaiBody.max_tokens = Math.floor(Number(safeBody.max_tokens));
      }
      if (safeBody.reasoning_effort !== undefined) {
        oaiBody.reasoning_effort = safeBody.reasoning_effort;
      }
      if (safeBody.thinking !== undefined) {
        oaiBody.thinking = safeBody.thinking;
      }
      if (safeBody.untrusted_content) {
        oaiBody.untrusted_content = true;
        oaiBody.tool_mode = "none";
      }
      return {
        path: "/v1/chat/completions",
        headers: { "X-Cairn-Caller": "browser" },
        body: oaiBody,
        // Standard compatible gateways may reject X-Ext-Token with 401/403 or body schema with 400;
        // continue falling back to the native X-Ext-Token /api/ext/ai-chat endpoint.
        fallbackStatuses: new Set([400, 401, 403, 404, 405, 501]),
      };
    }
    // Legacy / native X-Ext-Token /api/ext/ai-chat (preserving untrusted_content + tool_mode="none")
    const lastMsg = Array.isArray(safeBody.messages) && safeBody.messages.length > 0
      ? safeBody.messages[safeBody.messages.length - 1]
      : null;
    const legacyMessage = formatReadableText(
      safeBody.message || (lastMsg && lastMsg.content) || "",
      { fallback: "" },
    );
    const extBody = {
      message: legacyMessage,
      model: safeBody.model || undefined,
      untrusted_content: safeBody.untrusted_content ? true : undefined,
      tool_mode: safeBody.untrusted_content ? "none" : (safeBody.tool_mode || undefined),
      page_context: safeBody.page_context || undefined,
    };
    if (Number.isFinite(Number(safeBody.max_tokens)) && Number(safeBody.max_tokens) > 0) {
      extBody.max_tokens = Math.floor(Number(safeBody.max_tokens));
    }
    if (wantStream) extBody.stream = true;
    return {
      path: "/api/ext/ai-chat",
      headers: {},
      body: extBody,
      fallbackStatuses: new Set([404, 405, 501]),
    };
  };

  const defaultOrder = ["ai_bus", "oai", "ext"];
  const cached = getCachedAiBusEndpoint(origin);
  const order = cached && defaultOrder.includes(cached)
    ? [cached, ...defaultOrder.filter((ep) => ep !== cached)]
    : defaultOrder;

  let lastErr = null;
  for (let i = 0; i < order.length; i += 1) {
    const ep = order[i];
    const spec = buildReqFor(ep);
    const isLast = i === order.length - 1;
    try {
      const res = await requestAiResponse(origin, spec.path, {
        body: spec.body,
        token,
        headers: spec.headers,
        timeoutMs,
        timeoutMessage: AI_CHAT_TIMEOUT_MESSAGE,
        onDelta,
        onStatus,
        onMeta,
      });
      setCachedAiBusEndpoint(origin, ep);
      if (res && typeof res === "object" && !res.endpoint) {
        return { ...res, endpoint: ep };
      }
      return res;
    } catch (err) {
      // Auto-downgrade retry: if upstream rejects reasoning_effort/thinking with HTTP 400,
      // strip those two fields and retry the same endpoint once before falling back or throwing.
      if (err instanceof RouterError && err.status === 400) {
        const cleaned = stripThinkingParams(spec.body);
        if (cleaned.stripped) {
          try {
            const retryRes = await requestAiResponse(origin, spec.path, {
              body: cleaned.body,
              token,
              headers: spec.headers,
              timeoutMs,
              timeoutMessage: AI_CHAT_TIMEOUT_MESSAGE,
              onDelta,
              onStatus,
              onMeta,
            });
            setCachedAiBusEndpoint(origin, ep);
            if (retryRes && typeof retryRes === "object" && !retryRes.endpoint) {
              return { ...retryRes, endpoint: ep, thinkingFallback: true };
            }
            return retryRes;
          } catch (retryErr) {
            err = retryErr;
          }
        }
      }
      lastErr = err;
      const canFallback =
        !isLast &&
        err instanceof RouterError &&
        spec.fallbackStatuses &&
        spec.fallbackStatuses.has(err.status);
      if (canFallback) {
        clearCachedAiBusEndpoint(origin, ep);
        continue;
      }
      if (!explicitCfg && !reinheritedOnce && isReinheritableAuthError(err)) {
        reinheritedOnce = true;
        const healed = await invokeSilentReinherit({
          failedToken: token,
          failedOrigin: origin,
          error: err,
        });
        if (healed && healed.ok && healed.pairing && healed.pairing.token) {
          origin = healed.pairing.routerOrigin || origin;
          token = healed.pairing.token;
          const retryRes = await requestAiResponse(origin, spec.path, {
            body: spec.body,
            token,
            headers: spec.headers,
            timeoutMs,
            timeoutMessage: AI_CHAT_TIMEOUT_MESSAGE,
            onDelta,
            onStatus,
            onMeta,
          });
          setCachedAiBusEndpoint(origin, ep);
          if (retryRes && typeof retryRes === "object" && !retryRes.endpoint) {
            return { ...retryRes, endpoint: ep };
          }
          return retryRes;
        }
      }
      if (err instanceof RouterError && (err.status === 404 || err.status === 405 || err.status === 501)) {
        clearCachedAiBusEndpoint(origin, ep);
      }
      throw err;
    }
  }
  throw lastErr || new RouterError(AI_CHAT_TIMEOUT_MESSAGE, 0);
}

// fetchRouterModels queries GET /v1/models on the paired router to list available AI models.
// Gracefully degrades to { ok: false, models: [], error } when unpaired or unsupported.
export async function fetchRouterModels(cfg = null) {
  const normalizeList = (raw) => {
    const arr = Array.isArray(raw)
      ? raw
      : Array.isArray(raw && raw.data)
        ? raw.data
        : Array.isArray(raw && raw.models)
          ? raw.models
          : [];
    const seen = new Set();
    const out = [];
    for (const item of arr) {
      let id = "";
      let ownedBy = "";
      if (typeof item === "string") {
        id = item.trim();
      } else if (item && typeof item === "object") {
        id = String(item.id || item.name || item.model || "").trim();
        ownedBy = String(item.owned_by || item.provider || "").trim();
      }
      if (!id || seen.has(id)) continue;
      seen.add(id);
      out.push({ id, ownedBy });
    }
    return out;
  };

  try {
    const raw = await execWithCfg(
      "/v1/models",
      {
        method: "GET",
        headers: { "X-Cairn-Caller": "browser" },
        timeoutMs: 5000,
      },
      cfg,
    );
    return { ok: true, models: normalizeList(raw) };
  } catch (err) {
    return {
      ok: false,
      models: [],
      status: (err && err.status) || 0,
      error: formatReadableError(err, "暂无法拉取路由器模型列表"),
    };
  }
}

// planAiBusIntent invokes POST /api/ai-bus/intent (cairn.intent.plan/v1) for unified 4-tier routing.
export async function planAiBusIntent({ query, pageContext = null, host = "", attachments = [] } = {}, cfg = null) {
  try {
    return await execWithCfg("/api/ai-bus/intent", {
      method: "POST",
      headers: { "X-Cairn-Caller": "browser" },
      timeoutMs: 20000,
      timeoutMessage: "意图分拣超时，已自动切回直连对话",
      body: {
        schema: "cairn.intent.plan/v1",
        client: "browser",
        query: String(query || "").trim(),
        host: String(host || "").trim(),
        page_context: pageContext || undefined,
        has_attachments: Array.isArray(attachments) && attachments.length > 0,
      },
    }, cfg);
  } catch (err) {
    if (err instanceof RouterError && (err.status === 404 || err.status === 405 || err.status === 501)) {
      return { ok: false, legacy: true, status: err.status };
    }
    throw err;
  }
}

// inheritExtPairing invokes POST /api/pairing/inherit-ext to claim an independently audited X-Ext-Token
// inherited from a same-machine authenticated Desktop Assistant.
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

// createHandoffTask posts a cross-machine or fallback task (<= 256 KiB) to POST /api/handoff/tasks.
export function createHandoffTask(taskPayload, cfg = null) {
  return execWithCfg("/api/handoff/tasks", {
    method: "POST",
    headers: { "X-Cairn-Caller": "browser" },
    timeoutMs: 15000,
    body: taskPayload,
  }, cfg);
}

// fetchHandoffTask polls GET /api/handoff/tasks?task_id=<id> for live status (including pending_approval).
export function fetchHandoffTask(taskId, cfg = null) {
  const id = String(taskId || "").trim();
  return execWithCfg(`/api/handoff/tasks?task_id=${encodeURIComponent(id)}`, {
    method: "GET",
    headers: { "X-Cairn-Caller": "browser" },
    timeoutMs: 8000,
  }, cfg);
}

// undoHandoffTask requests atomic snapshot rollback via POST /api/handoff/tasks/rollback.
export function undoHandoffTask(taskId, { action = "undo", snapshotId = "" } = {}, cfg = null) {
  const id = String(taskId || "").trim();
  const snap = String(snapshotId || "").trim();
  const body = { task_id: id, action: String(action || "undo") };
  if (snap) body.snapshot_id = snap;
  return execWithCfg("/api/handoff/tasks/rollback", {
    method: "POST",
    headers: { "X-Cairn-Caller": "browser" },
    timeoutMs: 10000,
    body,
  }, cfg);
}

// syncHandoffReceipt syncs a compact byte-sized white-box receipt after same-host direct handoff.
export function syncHandoffReceipt(receiptPayload, cfg = null) {
  return execWithCfg("/api/handoff/receipts", {
    method: "POST",
    headers: { "X-Cairn-Caller": "browser" },
    timeoutMs: 6000,
    body: receiptPayload,
  }, cfg);
}
