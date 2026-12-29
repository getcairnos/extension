// Pure helpers: which tab URLs the assistant inspects, router address parsing, and deep links.

const LOCAL_SUFFIXES = [".local", ".lan", ".home", ".internal", ".localhost", ".arpa"];
const RESERVED_ROUTER_HOSTS = new Set(["router.cairnos.net"]);

// @FROZEN[ADR-081]: router.cairnos.net is the single canonical LAN router admin domain.
export const COMMON_ROUTER_ORIGINS = [
  "http://router.cairnos.net",
  "http://192.168.123.1",
  "http://192.168.1.1",
  "http://192.168.100.1",
  "http://192.168.31.1",
];

function isIPLiteral(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
}

// inspectableHost returns the host name to inspect for a tab URL, or "" when the page has no
// egress to show: browser pages, files, IP literals (LAN pages, the router itself) and local names.
export function inspectableHost(rawUrl, routerOrigin = "") {
  let u;
  try {
    u = new URL(String(rawUrl || ""));
  } catch {
    return "";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return "";
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || !host.includes(".") || isIPLiteral(host) || host.startsWith("[")) return "";
  if (RESERVED_ROUTER_HOSTS.has(host) || LOCAL_SUFFIXES.some((s) => host.endsWith(s))) return "";
  if (routerOrigin) {
    try {
      if (new URL(routerOrigin).hostname.toLowerCase() === host) return "";
    } catch {
      /* ignore a malformed saved address */
    }
  }
  return host;
}

// normalizeRouterOrigin turns user input ("192.168.1.1", "http://router.example:8080/") into an
// origin, or "" when it is not a usable http(s) address.
export function normalizeRouterOrigin(raw) {
  let s = String(raw || "").trim();
  if (!s) return "";
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = "http://" + s;
  let u;
  try {
    u = new URL(s);
  } catch {
    return "";
  }
  if ((u.protocol !== "http:" && u.protocol !== "https:") || !u.hostname || u.username || u.password) return "";
  return u.origin;
}

// candidateRouterOrigins returns a deduplicated ordered list of private-LAN router origins to probe.
export function candidateRouterOrigins(preferredRaw = "", lastRaw = "", lanDomain = "") {
  const out = [];
  const push = (raw) => {
    const o = normalizeRouterOrigin(raw);
    if (o && !out.includes(o)) out.push(o);
  };
  push(preferredRaw);
  push(lastRaw);
  if (lanDomain) push(lanDomain);
  for (const o of COMMON_ROUTER_ORIGINS) push(o);
  return out;
}

// jumpURL builds the WebUI deep link that opens a tab/sub page and spotlights a selector.
export function jumpURL(routerOrigin, loc) {
  if (!routerOrigin || !loc || !loc.target_tab) return "";
  const p = new URLSearchParams();
  p.set("tab", loc.target_tab);
  if (loc.target_sub_tab) p.set("sub", loc.target_sub_tab);
  if (loc.target_selector) p.set("selector", loc.target_selector);
  return `${routerOrigin}/#jump?${p.toString()}`;
}

// aiChatURL builds the WebUI deep link that opens the router AI chat drawer with a prefilled prompt.
export function aiChatURL(routerOrigin, prompt = "") {
  if (!routerOrigin) return "";
  const clean = String(prompt || "").trim().slice(0, 500);
  if (!clean) return `${routerOrigin}/#open-ai-chat`;
  const p = new URLSearchParams();
  p.set("prompt", clean);
  return `${routerOrigin}/#open-ai-chat?${p.toString()}`;
}

// buildDiagPrompt formats a concise troubleshooting prompt from the active host, egress, and L7 signal.
export function buildDiagPrompt({ host = "", exitText = "", decision = "", signal = null } = {}) {
  const parts = [];
  if (host) parts.push(`请帮我诊断网站 ${host} 的访问异常`);
  else parts.push("请帮我诊断当前网页的访问异常");
  if (exitText) parts.push(`当前出口：${exitText}`);
  else if (decision) parts.push(`当前判定：${decision}`);
  if (signal && signal.signal_type) {
    const typeMap = {
      timeout: "加载超时/打不开",
      blocked_403: "403 拒绝访问",
      rate_limit_429: "429 频控限流",
      captcha: "频繁安全验证",
      region_mismatch: "地区限制/出口不对",
      user_report: "网页访问异常",
    };
    const label = typeMap[signal.signal_type] || signal.signal_type;
    parts.push(`最近异常：${label}${signal.detail ? `（${signal.detail}）` : ""}`);
  }
  return parts.join("；") + "。";
}

// summarizeSlowResources aggregates PerformanceResourceTiming entries by third-party host,
// returning the slowest or failing subdomains (excluding pageHost and local/IP hosts).
export function summarizeSlowResources(entries, pageHost = "", routerOrigin = "") {
  const baseHost = String(pageHost || "").trim().toLowerCase().replace(/\.$/, "");
  const buckets = new Map();
  for (const item of Array.isArray(entries) ? entries : []) {
    if (!item || !item.name) continue;
    const h = inspectableHost(item.name, routerOrigin);
    if (!h || h === baseHost) continue;
    const duration = Math.max(0, Math.round(Number(item.duration) || 0));
    const status = Number(item.responseStatus) || 0;
    const failed = status >= 400 || (duration >= 4000 && Number(item.transferSize) === 0);
    if (!failed && duration < 800) continue;
    let b = buckets.get(h);
    if (!b) {
      b = { host: h, maxDurationMs: 0, totalDurationMs: 0, count: 0, failedCount: 0 };
      buckets.set(h, b);
    }
    b.count += 1;
    b.totalDurationMs += duration;
    if (duration > b.maxDurationMs) b.maxDurationMs = duration;
    if (failed) b.failedCount += 1;
  }
  return Array.from(buckets.values())
    .map((b) => ({
      host: b.host,
      maxDurationMs: b.maxDurationMs,
      avgDurationMs: b.count > 0 ? Math.round(b.totalDurationMs / b.count) : 0,
      count: b.count,
      failedCount: b.failedCount,
    }))
    .sort((a, b) => {
      if (a.failedCount !== b.failedCount) return b.failedCount - a.failedCount;
      if (a.maxDurationMs !== b.maxDurationMs) return b.maxDurationMs - a.maxDurationMs;
      return b.count - a.count;
    })
    .slice(0, 8);
}
