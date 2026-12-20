// Pure pre-flight anti-ban guard helpers (zero network / DOM side effects, unit-testable).
// Bare hostnames only (no URLs) so manifest-guard stays strictly green.

export const GUARD_PROTECTED_CACHE_KEY = "guard_protected_list_v1";
export const GUARD_ALLOW_ONCE_KEY = "guard_allow_once_v1";
export const GUARD_VERIFIED_PASS_KEY = "guard_verified_pass_v1";
export const GUARD_PREF_KEY = "guard_preflight_pref_v1";
export const GUARD_DIAG_RESULT_KEY = "guard_last_diag_v1";
export const GUARD_ALLOW_ONCE_ALARM = "cairn_guard_allow_once_cleanup";
export const AUTH_EXPIRED_KEY = "auth_expired_state_v1";
export const DEVICE_ENV_CACHE_KEY = "device_env_latest_v1";

// Deterministic MV3 chrome.declarativeNetRequest dynamic rule ID ranges:
//   10000..19999 -> synchronous main_frame redirect to guard.html (priority 10)
//   20000..29999 -> temporary high-priority allow-once / verified-safe pass (priority 100)
export const DNR_REDIRECT_RULE_ID_BASE = 10000;
export const DNR_REDIRECT_RULE_ID_MAX = 19999;
export const DNR_ALLOW_RULE_ID_BASE = 20000;
export const DNR_ALLOW_RULE_ID_MAX = 29999;
export const DNR_REDIRECT_PRIORITY = 10;
export const DNR_ALLOW_PRIORITY = 100;

export const DEFAULT_HIGH_RISK_GROUPS = [
  {
    id: "claude",
    name: "Claude",
    domains: ["claude.ai", "anthropic.com", "claude.com"],
  },
  {
    id: "openai",
    name: "ChatGPT / OpenAI",
    domains: ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "auth0.openai.com"],
  },
  {
    id: "gemini",
    name: "Gemini / Google AI",
    domains: ["gemini.google.com", "aistudio.google.com", "accounts.google.com", "googleapis.com", "gstatic.com"],
  },
  {
    id: "discord",
    name: "Discord",
    domains: ["discord.com", "discordapp.com", "discordapp.net", "discord.gg", "click.discord.com", "discord.media"],
  },
  {
    id: "paypal",
    name: "PayPal",
    domains: ["paypal.com", "paypalobjects.com"],
  },
  {
    id: "x_twitter",
    name: "X / Twitter",
    domains: ["x.com", "twitter.com", "twimg.com", "t.co", "abs.twimg.com", "pbs.twimg.com"],
  },
  {
    id: "stripe",
    name: "Stripe",
    domains: ["stripe.com", "dashboard.stripe.com", "js.stripe.com", "m.stripe.network", "stripecdn.com"],
  },
  {
    id: "meta",
    name: "Meta / Instagram / Facebook",
    domains: [
      "instagram.com",
      "cdninstagram.com",
      "facebook.com",
      "fbcdn.net",
      "meta.com",
      "business.facebook.com",
      "graph.facebook.com",
    ],
  },
];

export const DEFAULT_HIGH_RISK_DOMAINS = Array.from(
  new Set(DEFAULT_HIGH_RISK_GROUPS.flatMap((g) => g.domains)),
);

export function normalizeDomain(host) {
  return String(host || "").trim().toLowerCase().replace(/\.$/, "");
}

export function domainMatchesPattern(host, pattern) {
  const h = normalizeDomain(host);
  const p = normalizeDomain(pattern);
  if (!h || !p) return false;
  return h === p || h.endsWith("." + p);
}

export function findHighRiskGroup(host) {
  const h = normalizeDomain(host);
  if (!h) return null;
  for (const g of DEFAULT_HIGH_RISK_GROUPS) {
    if (g.domains.some((d) => domainMatchesPattern(h, d))) {
      return g;
    }
  }
  return null;
}

export function isProtectedDomain(host, lockedDomains = [], extraHighRiskDomains = []) {
  const h = normalizeDomain(host);
  if (!h) return false;
  for (const d of lockedDomains || []) {
    if (domainMatchesPattern(h, d)) return true;
  }
  for (const d of extraHighRiskDomains || []) {
    if (domainMatchesPattern(h, d)) return true;
  }
  return DEFAULT_HIGH_RISK_DOMAINS.some((d) => domainMatchesPattern(h, d));
}

export function shouldInterceptPreflight(preflight, { strictHighRisk = true } = {}) {
  // Fail-Closed: missing, malformed, or non-ok preflight MUST intercept (never silently pass).
  if (!preflight || typeof preflight !== "object") return true;
  if (preflight.fail_closed === true || preflight.action === "block") return true;
  if (preflight.ok !== true) return true;
  if (strictHighRisk && preflight.action === "warn") {
    return (
      preflight.reason_code === "high_risk_unprotected" ||
      preflight.reason_code === "route_mismatch_airport"
    );
  }
  return false;
}

export function isAuthExpiredStatus(status, message = "") {
  const code = Number(status) || 0;
  if (code === 401) return true;
  if (code === 403) {
    const msg = String(message || "");
    if (/普通成员(?:授权|令牌)/.test(msg)) return false;
    return true;
  }
  return false;
}

export function buildFailClosedPreflight(domain, err = null, { group = null } = {}) {
  const normDomain = normalizeDomain(domain);
  const status = Number(err && err.status) || 0;
  const authExpired = isAuthExpiredStatus(status, err && err.message);
  const reasonCode = authExpired ? "auth_expired" : "preflight_failed";
  const detail = String((err && err.message) || "").trim();
  const message = authExpired
    ? `配对凭证已失效或权限受限（${detail || `HTTP ${status}`}），已按 Fail-Closed 策略拦截，请重新配对后再访问。`
    : `路由器预检超时或连接中断（${detail || "网络不可达"}），已按 Fail-Closed 策略拦截并拒绝静默放行，请检查路由器连接。`;
  return {
    ok: false,
    fail_closed: true,
    action: "block",
    reason_code: reasonCode,
    http_status: status,
    domain: normDomain,
    message,
    service_group: (group && group.name) || "",
    related_domains: group && Array.isArray(group.domains) ? [...group.domains] : [],
    matched_policy: {
      decision: "blocked",
      slot_label: authExpired ? "配对已失效" : "路由器未连通（Fail-Closed）",
      healthy: false,
    },
  };
}

export function reasonTitleForPreflight(reasonCode) {
  switch (reasonCode) {
    case "ip_drifted":
      return "固定住宅出口 IP 已漂移";
    case "residential_down":
      return "固定住宅线路不可用（已阻止回退）";
    case "ai_region_unsupported":
      return "出口位于 AI 服务不支持地区";
    case "route_mismatch_airport":
      return "即将误走共享中转节点";
    case "high_risk_unprotected":
      return "高风控网站尚未锁定固定住宅 IP";
    case "related_domain_split":
      return "关联域名分流不一致";
    case "policy_blocked":
      return "已被路由器安全策略拦截";
    case "auth_expired":
      return "路由器配对凭证已失效，请重新配对";
    case "preflight_failed":
      return "预检超时或断网（已按 Fail-Closed 拦截）";
    default:
      return "检测到潜在出口风控风险";
  }
}

function escapeRegexLiteral(s) {
  return String(s || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function domainRegexFilter(domain) {
  const d = normalizeDomain(domain);
  if (!d || !d.includes(".")) return "";
  return `^https?://([^/]+\\.)?${escapeRegexLiteral(d)}(?::\\d+)?(/.*)?$`;
}

function originPatternCoversDomain(pattern, domain) {
  const p = String(pattern || "").trim().toLowerCase();
  const d = normalizeDomain(domain);
  if (!p || !d) return false;
  if (p === "<all_urls>" || p === "https://*/*" || p === "http://*/*" || p === "*://*/*") {
    return true;
  }
  const m = p.match(/^(?:https?|\*):\/\/([^/]+)\//);
  if (!m) return false;
  const hostPat = m[1];
  if (hostPat === "*") return true;
  if (hostPat.startsWith("*.")) {
    const suffix = hostPat.slice(2);
    return d === suffix || d.endsWith(`.${suffix}`);
  }
  return d === hostPat || d.endsWith(`.${hostPat}`);
}

export function hasRedirectHostPermissionForDomain(grantedOrigins, domain) {
  if (!Array.isArray(grantedOrigins) || grantedOrigins.length === 0) return false;
  let hasHttps = false;
  for (const pat of grantedOrigins) {
    const lower = String(pat || "").trim().toLowerCase();
    if (lower.startsWith("https://") || lower.startsWith("*://") || lower === "<all_urls>") {
      if (originPatternCoversDomain(lower, domain)) {
        hasHttps = true;
        break;
      }
    }
  }
  return hasHttps;
}

// parseGuardLocationTarget safely parses guard.html's query + hash without truncating
// unencoded `&` or `#fragment` characters produced by MV3 DNR regexSubstitution (`?url=\0`).
export function parseGuardLocationTarget(search, hash = "") {
  const rawSearch = String(search || "");
  const rawHash = String(hash || "");
  if (rawSearch.startsWith("?url=")) {
    let rawTarget = rawSearch.slice(5) + rawHash;
    if (/^https?%3a/i.test(rawTarget)) {
      try {
        rawTarget = decodeURIComponent(rawTarget);
      } catch {
        /* keep rawTarget as-is */
      }
    }
    let targetUrl = "";
    let domain = "";
    try {
      const parsed = new URL(rawTarget);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        targetUrl = parsed.href;
        domain = normalizeDomain(parsed.hostname);
      }
    } catch {
      /* ignore invalid target url */
    }
    return { mode: "url", token: "", targetUrl, domain };
  }
  const params = new URLSearchParams(rawSearch);
  const token = params.get("k") || "";
  let targetUrl = "";
  const paramUrl = String(params.get("url") || "");
  if (paramUrl) {
    try {
      const parsed = new URL(paramUrl);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        targetUrl = parsed.href;
      }
    } catch {
      /* ignore invalid target url */
    }
  }
  let domain = normalizeDomain(params.get("domain") || "");
  if (!domain && targetUrl) {
    try {
      domain = normalizeDomain(new URL(targetUrl).hostname);
    } catch {
      /* ignore */
    }
  }
  return { mode: token ? "token" : "params", token, targetUrl, domain };
}

// buildDnrRedirectRules builds deterministic MV3 declarativeNetRequest interception rules
// (IDs 10000..19999, priority 10) that synchronously intercept main_frame navigations to
// protected high-risk / locked domains BEFORE any network packet leaves the browser.
// When `grantedOrigins` is provided, domains with host permission use synchronous DNR `redirect`
// to guard.html?url=\0, while domains without host permission use synchronous DNR `block`
// (which requires zero host permissions in Chrome MV3) so no packet or cookie leaks before preflight.
export function buildDnrRedirectRules(
  domains,
  guardPageUrl,
  {
    idBase = DNR_REDIRECT_RULE_ID_BASE,
    idMax = DNR_REDIRECT_RULE_ID_MAX,
    priority = DNR_REDIRECT_PRIORITY,
    grantedOrigins = null,
  } = {},
) {
  const baseUrl = String(guardPageUrl || "").trim();
  if (!baseUrl) return [];
  const uniq = Array.from(
    new Set((Array.isArray(domains) ? domains : []).map((d) => normalizeDomain(d)).filter((d) => d && d.includes("."))),
  ).sort();
  const maxRules = Math.max(0, idMax - idBase + 1);
  const checkPerms = Array.isArray(grantedOrigins);
  const rules = [];
  for (let i = 0; i < uniq.length && rules.length < maxRules; i += 1) {
    const dom = uniq[i];
    const regexFilter = domainRegexFilter(dom);
    if (!regexFilter) continue;
    const canRedirect = !checkPerms || hasRedirectHostPermissionForDomain(grantedOrigins, dom);
    rules.push({
      id: idBase + rules.length,
      priority,
      action: canRedirect
        ? {
            type: "redirect",
            redirect: {
              regexSubstitution: `${baseUrl}?url=\\0`,
            },
          }
        : {
            type: "block",
          },
      condition: {
        regexFilter,
        resourceTypes: ["main_frame"],
      },
    });
  }
  return rules;
}

// buildDnrAllowRules builds temporary high-priority MV3 declarativeNetRequest allow rules
// (IDs 20000..29999, priority 100) for active allow-once or verified-safe passes.
export function buildDnrAllowRules(
  allowMap,
  { now = Date.now(), idBase = DNR_ALLOW_RULE_ID_BASE, idMax = DNR_ALLOW_RULE_ID_MAX, priority = DNR_ALLOW_PRIORITY } = {},
) {
  const active = pruneLocalAllowOnce(allowMap, now);
  const domains = Object.keys(active).sort();
  const maxRules = Math.max(0, idMax - idBase + 1);
  const rules = [];
  for (let i = 0; i < domains.length && rules.length < maxRules; i += 1) {
    const regexFilter = domainRegexFilter(domains[i]);
    if (!regexFilter) continue;
    rules.push({
      id: idBase + rules.length,
      priority,
      action: { type: "allow" },
      condition: {
        regexFilter,
        resourceTypes: ["main_frame"],
      },
    });
  }
  return rules;
}

export function nextAllowOnceExpiryMs(allowMap, now = Date.now()) {
  const active = pruneLocalAllowOnce(allowMap, now);
  let earliest = 0;
  for (const exp of Object.values(active)) {
    const ts = Number(exp) || 0;
    if (ts > now && (!earliest || ts < earliest)) earliest = ts;
  }
  return earliest;
}

export function extractSanitizedPageErrorSignals(pageText) {
  const text = String(pageText || "");
  if (!text) return [];
  const patterns = [
    { re: /\berror\s*1015\b/i, label: "Error 1015 (Rate Limited)" },
    { re: /\berror\s*1020\b/i, label: "Error 1020 (Access Denied)" },
    { re: /\baccess\s+denied\b/i, label: "Access Denied" },
    { re: /\b403\s+forbidden\b/i, label: "403 Forbidden" },
    { re: /\btoo\s+many\s+requests\b|\bhttp\s*429\b/i, label: "Too Many Requests (429)" },
    { re: /\bnew\s+login\s+location\b/i, label: "New login location detected" },
    { re: /\bverify\s+you\s+are\s+human\b|\bchecking\s+if\s+the\s+site\s+connection\s+is\s+secure\b/i, label: "Verify you are human" },
    { re: /\bunusual\s+activity\b|\bsuspicious\s+activity\b/i, label: "Unusual activity detected" },
    { re: /\bnot\s+available\s+in\s+your\s+(?:country|region)\b/i, label: "Service unavailable in current region" },
    { re: /您所在的地区暂不支持|当前地区不可用|检测到异常登录/i, label: "地区限制或异常登录提示" },
  ];
  const found = [];
  for (const p of patterns) {
    if (p.re.test(text)) found.push(p.label);
  }
  return found;
}

export function isLocalAllowOnceActive(allowMap, host, now = Date.now()) {
  if (!allowMap || typeof allowMap !== "object") return false;
  const h = normalizeDomain(host);
  if (!h) return false;
  const exp = Number(allowMap[h] || 0);
  return exp > now;
}

export function pruneLocalAllowOnce(allowMap, now = Date.now()) {
  if (!allowMap || typeof allowMap !== "object") return {};
  const next = {};
  for (const [k, v] of Object.entries(allowMap)) {
    if (Number(v) > now) next[k] = Number(v);
  }
  return next;
}
