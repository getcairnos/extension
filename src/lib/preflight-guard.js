// Pure pre-flight anti-ban guard helpers (zero network / DOM side effects, unit-testable).
// Bare hostnames only (no URLs) so manifest-guard stays strictly green.

export const GUARD_PROTECTED_CACHE_KEY = "guard_protected_list_v1";
export const GUARD_ALLOW_ONCE_KEY = "guard_allow_once_v1";
export const GUARD_PREF_KEY = "guard_preflight_pref_v1";
export const GUARD_DIAG_RESULT_KEY = "guard_last_diag_v1";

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
  if (!preflight || preflight.ok !== true) return false;
  if (preflight.action === "block") return true;
  if (strictHighRisk && preflight.action === "warn") {
    return (
      preflight.reason_code === "high_risk_unprotected" ||
      preflight.reason_code === "route_mismatch_airport"
    );
  }
  return false;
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
    default:
      return "检测到潜在出口风控风险";
  }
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
