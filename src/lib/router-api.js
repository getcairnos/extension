// Router API client. The token lives only in chrome.storage.local and is sent only in the
// X-Ext-Token request header, never in a URL.

import { AUTH_EXPIRED_KEY, isAuthExpiredStatus } from "./preflight-guard.js";
import { buildLegacyFallbackHandshake, normalizeHandshakePayload } from "./client-handshake.js";
import { sanitizeDlpAlertPayload } from "./ai-dlp.js";

const CONFIG_KEY = "pairing";
const LAST_ROUTER_KEY = "lastRouterOrigin";
export const INSTANCE_ID_KEY = "instance_id";
const TIMEOUT_MS = 8000;

export { AUTH_EXPIRED_KEY };

export async function recordAuthExpired(status, message = "", storage = typeof chrome !== "undefined" && chrome.storage ? chrome.storage.local : null) {
  if (!storage || typeof storage.set !== "function") return null;
  const payload = {
    expired: true,
    status: Number(status) || 401,
    message: String(message || "").trim() || "配对凭证已失效或被吊销，请重新配对",
    ts: Date.now(),
  };
  await storage.set({ [AUTH_EXPIRED_KEY]: payload }).catch(() => {});
  return payload;
}

export async function clearAuthExpired(storage = typeof chrome !== "undefined" && chrome.storage ? chrome.storage.local : null) {
  if (!storage || typeof storage.remove !== "function") return;
  await storage.remove(AUTH_EXPIRED_KEY).catch(() => {});
}

export async function loadAuthExpired(storage = typeof chrome !== "undefined" && chrome.storage ? chrome.storage.local : null) {
  if (!storage || typeof storage.get !== "function") return null;
  const got = await storage.get(AUTH_EXPIRED_KEY).catch(() => ({}));
  const item = got && got[AUTH_EXPIRED_KEY];
  return item && item.expired ? item : null;
}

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
  await clearAuthExpired();
}

export async function forgetPairing() {
  await chrome.storage.local.remove(CONFIG_KEY);
}

export async function loadLastRouterOrigin() {
  const got = await chrome.storage.local.get(LAST_ROUTER_KEY);
  return String(got[LAST_ROUTER_KEY] || "");
}

export async function saveLastRouterOrigin(origin) {
  if (origin) await chrome.storage.local.set({ [LAST_ROUTER_KEY]: origin });
}

export class RouterError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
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
    throw new RouterError((data && data.error) || `路由器返回错误（HTTP ${resp.status}）`, resp.status);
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
  try {
    const res = await request(p.routerOrigin, path, { ...opts, token: p.token });
    await clearAuthExpired();
    return res;
  } catch (err) {
    if (err instanceof RouterError && isAuthExpiredStatus(err.status, err.message)) {
      await recordAuthExpired(err.status, err.message);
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

// fetchDeviceEnv reads the router state hub's latest DeviceEnvSnapshot for this device (zero duplicate probing).
export function fetchDeviceEnv() {
  return call("/api/ext/device-env", { method: "GET", timeoutMs: 5000 });
}

export function setDomainExit(domain, targetSlot, scope) {
  return call("/api/ext/domain-slot-rule", {
    method: "POST",
    body: { domain, target_slot: targetSlot, scope, note: "成蹊 AI 助手指定" },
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
// When foreground is provided, sends X-Cairn-Foreground so notifyArbiter routes popups accurately.
export function fetchNotifications({ foreground } = {}) {
  const headers = { "X-Cairn-Client": "browser" };
  if (typeof foreground === "boolean") {
    headers["X-Cairn-Foreground"] = foreground ? "true" : "false";
  }
  return call("/api/notifications", {
    method: "GET",
    headers,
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

export function sendAiChat({ message, pageContext = null, history = [], attachments = [] }) {
  return call("/api/ext/ai-chat", {
    method: "POST",
    timeoutMs: AI_CHAT_TIMEOUT_MS,
    timeoutMessage: AI_CHAT_TIMEOUT_MESSAGE,
    body: {
      message,
      page_context: pageContext || undefined,
      history: Array.isArray(history) ? history.slice(-12) : [],
      attachments: Array.isArray(attachments) && attachments.length > 0 ? attachments : undefined,
    },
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
} = {}) {
  const p = await loadPairing();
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
    const errMsg = (data && data.error) || `路由器返回错误（HTTP ${resp.status}）`;
    if (isAuthExpiredStatus(resp.status, errMsg)) {
      await recordAuthExpired(resp.status, errMsg);
    }
    throw new RouterError(errMsg, resp.status);
  }
  await clearAuthExpired();

  // Fallback for non-SSE JSON responses (e.g. older router firmware or immediate JSON fallback).
  if (!ct.includes("text/event-stream") || !resp.body) {
    try {
      const data = await resp.json();
      if (!data || data.ok === false) {
        throw new RouterError((data && data.error) || `路由器返回错误（HTTP ${resp.status}）`, resp.status);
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
      throw new RouterError((payload && payload.error) || "AI 对话出错", (payload && payload.status) || 500);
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

// pollExtBus long-polls for pending Tool Bus invocations, notification updates, and guard rule invalidations.
export function pollExtBus({ clientId = "", timeoutSec = 15, notifSeq, rulesVersion = "" } = {}) {
  const p = new URLSearchParams();
  if (clientId) p.set("client_id", clientId);
  p.set("timeout_sec", String(timeoutSec));
  if (notifSeq !== undefined && notifSeq !== null && Number.isFinite(Number(notifSeq)) && Number(notifSeq) >= 0) {
    p.set("notif_seq", String(Math.floor(Number(notifSeq))));
  }
  if (rulesVersion) {
    p.set("rules_version", String(rulesVersion));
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

async function callMonitorApi(subPath, opts = {}, cfg = null) {
  const exec = (path) => {
    if (cfg && cfg.routerOrigin && cfg.token) {
      return request(cfg.routerOrigin, path, { ...opts, token: cfg.token });
    }
    return call(path, opts);
  };
  try {
    return await exec(`/api/plugins/native-web-monitor/ui/api${subPath}`);
  } catch (err) {
    if (err instanceof RouterError && err.status === 404) {
      return exec(`/api/plugins/monitor${subPath}`);
    }
    throw err;
  }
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
      headers: { "X-Cairn-Client": "browser" },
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
  const exec = (path) => {
    if (cfg && cfg.routerOrigin && cfg.token) {
      return request(cfg.routerOrigin, path, { ...opts, token: cfg.token });
    }
    return call(path, opts);
  };
  try {
    return await exec(`/api/plugins/native-ai-dlp/ui/api${subPath}`);
  } catch (err) {
    if (err instanceof RouterError && err.status === 404) {
      return exec(`/api/plugins/ai-dlp${subPath}`);
    }
    throw err;
  }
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
  const plugins = Array.isArray(handshake && handshake.installed_plugins) ? handshake.installed_plugins : [];
  const hit = plugins.find((p) => p && String(p.id || "").trim() === pid) || null;
  return {
    ok: true,
    pluginId: pid,
    legacy: Boolean(handshake && handshake.legacy),
    installed: Boolean(hit),
    running: Boolean(hit && hit.running),
    version: String((hit && hit.version) || "").trim(),
    handshake,
  };
}

// installRouterPlugin invokes POST /api/plugins/catalog/install to install & start an official
// catalog plugin (e.g. native-web-monitor) from getcairnos/apps. If router enforces admin WebUI
// session/same-origin (401/403), returns a structured needsAdminAuth fallback instead of crashing.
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
      timeoutMs: 60000,
      timeoutMessage: "路由器安装插件超时，请稍后在路由器应用市场查看进度",
      body: { app_id: pid, id: pid },
    });
    return { ok: true, pluginId: pid, data: res };
  } catch (err) {
    if (err instanceof RouterError && (err.status === 401 || err.status === 403)) {
      return {
        ok: false,
        pluginId: pid,
        needsAdminAuth: true,
        status: err.status,
        error: err.message || "需要路由器管理员会话授权",
        fallbackLoc: { target_tab: "plugins", target_sub_tab: "market" },
      };
    }
    throw err;
  }
}

// startRouterPlugin invokes POST /api/plugins/action { action: "start" } for an installed plugin.
export async function startRouterPlugin(pluginId = "native-web-monitor", cfg = null) {
  const pid = String(pluginId || "native-web-monitor").trim();
  const exec = (path, opts) => {
    if (cfg && cfg.routerOrigin && cfg.token) {
      return request(cfg.routerOrigin, path, { ...opts, token: cfg.token });
    }
    return call(path, opts);
  };
  try {
    const res = await exec("/api/plugins/action", {
      method: "POST",
      timeoutMs: 20000,
      timeoutMessage: "启动路由器插件超时，请稍后重试",
      body: { plugin_id: pid, id: pid, action: "start" },
    });
    return { ok: true, pluginId: pid, data: res };
  } catch (err) {
    if (err instanceof RouterError && (err.status === 401 || err.status === 403)) {
      return {
        ok: false,
        pluginId: pid,
        needsAdminAuth: true,
        status: err.status,
        error: err.message || "需要路由器管理员会话授权",
        fallbackLoc: { target_tab: "plugins", target_sub_tab: "installed" },
      };
    }
    throw err;
  }
}
