// This device's AI usage today (GET /api/ext/ai-usage) and the optional default-config.json that
// the router's AI service bundles into the extension download. Pure helpers, testable in Node.

import { normalizeRouterOrigin } from "./host.js";

export const AI_USAGE_SOURCE = "路由器账本";

const REASONS = {
  ai_service_not_installed: "路由器未安装 AI 服务",
  ai_service_unavailable: "路由器 AI 服务未启动或暂时读不到账本",
  no_usage_today: "本机今天还没有经过路由器的 AI 调用",
};

function finiteNumber(v) {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

// formatMoney shows small amounts with enough digits to not read as 0.
export function formatMoney(value, symbol) {
  const n = finiteNumber(value);
  if (n === null) return "";
  const abs = Math.abs(n);
  const digits = abs > 0 && abs < 0.01 ? 4 : 2;
  return `${symbol}${n.toFixed(digits)}`;
}

export function formatHitRate(rate) {
  const n = finiteNumber(rate);
  if (n === null) return "—";
  return `${(Math.min(Math.max(n, 0), 1) * 100).toFixed(1)}%`;
}

// formatClock renders an RFC 3339 time as local HH:MM; "" when unparsable.
export function formatClock(iso) {
  const d = new Date(String(iso || ""));
  if (Number.isNaN(d.getTime())) return "";
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

// describeAiUsage turns the router payload (or a request error) into what the popup shows.
// Numbers are only returned for status "ok"; every other case carries a reason instead, so a
// missing ledger never shows up as zeros.
export function describeAiUsage(payload, error = null) {
  if (error || !payload || typeof payload !== "object") {
    const msg = error && error.message ? String(error.message) : "";
    return { ok: false, reason: msg ? `读取失败：${msg}` : "读取失败", meta: "" };
  }
  const clock = formatClock(payload.updated_at);
  const meta = `来源：${AI_USAGE_SOURCE}${clock ? ` · 更新于 ${clock}` : ""}`;
  const u = payload.usage;
  if (payload.status !== "ok" || !u || typeof u !== "object") {
    const reason = REASONS[payload.status] || String(payload.reason || "") || "暂时读不到本机用量";
    return { ok: false, reason, meta };
  }
  const usd = formatMoney(u.cost_usd, "$");
  const cny = formatMoney(u.cost_cny, "¥");
  const savedUsd = formatMoney(u.saved_usd, "$");
  const savedCny = formatMoney(u.saved_cny, "¥");
  const requests = finiteNumber(u.requests);
  return {
    ok: true,
    reason: "",
    meta,
    cost: cny ? `${cny}（${usd}）` : usd,
    requests: requests === null ? "—" : String(requests),
    hitRate: formatHitRate(u.prompt_cache_hit_rate),
    saved: savedCny ? `${savedCny}（${savedUsd}）` : savedUsd,
    partial: !!u.partial,
  };
}

// sanitizeDefaultConfig keeps only a usable router address from default-config.json. Any other
// field, tokens and keys included, is dropped and never stored.
export function sanitizeDefaultConfig(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { routerUrl: "" };
  return { routerUrl: normalizeRouterOrigin(typeof raw.routerUrl === "string" ? raw.routerUrl : "") };
}

// loadDefaultConfig reads default-config.json from the extension package when the router's AI
// service bundled one; a missing or broken file means no prefill.
export async function loadDefaultConfig(fetchFn = globalThis.fetch, url = "") {
  try {
    const target = url || chrome.runtime.getURL("default-config.json");
    const resp = await fetchFn(target, { cache: "no-store" });
    if (!resp || !resp.ok) return { routerUrl: "" };
    return sanitizeDefaultConfig(await resp.json());
  } catch {
    return { routerUrl: "" };
  }
}
