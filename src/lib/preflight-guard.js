// Pure pre-flight policy consistency guard & dynamic router protected-group helpers.
// Zero network / DOM side effects, 100% pure-white (zero hardcoded external domain catalogs).

import {
  GUARD_ALLOW_ONCE_KEY,
  GUARD_DIAG_RESULT_KEY,
  GUARD_PREF_KEY,
  GUARD_PROTECTED_CACHE_KEY,
} from "./storage-keys.js";

export {
  GUARD_ALLOW_ONCE_KEY,
  GUARD_DIAG_RESULT_KEY,
  GUARD_PREF_KEY,
  GUARD_PROTECTED_CACHE_KEY,
};

export function normalizeDomain(host) {
  return String(host || "")
    .trim()
    .toLowerCase()
    .replace(/^(?:\*\.|\+\.|\.)+/, "")
    .replace(/\.+$/, "");
}

export function domainMatchesPattern(host, pattern) {
  const h = normalizeDomain(host);
  const p = normalizeDomain(pattern);
  if (!h || !p) return false;
  return h === p || h.endsWith("." + p);
}

export function canonicalizeGroupId(rawId) {
  return String(rawId || "").trim().toLowerCase();
}

function normalizeRouterGroup(raw) {
  if (!raw || typeof raw !== "object") return null;
  const rawId = String(raw.id || "").trim().toLowerCase();
  const id = canonicalizeGroupId(rawId);
  const domains = Array.from(
    new Set(
      (Array.isArray(raw.domains) ? raw.domains : [])
        .map((d) => normalizeDomain(d))
        .filter(Boolean),
    ),
  );
  if (!id || domains.length === 0) return null;
  const aliases = Array.from(
    new Set(
      [
        ...(Array.isArray(raw.aliases) ? raw.aliases : []),
        ...(rawId && rawId !== id ? [rawId] : []),
      ]
        .map((a) => String(a || "").trim().toLowerCase())
        .filter((a) => a && a !== id),
    ),
  );
  const rawMainDomains = Array.isArray(raw.main_domains)
    ? raw.main_domains
    : Array.isArray(raw.mainDomains)
      ? raw.mainDomains
      : [];
  const primary = normalizeDomain(raw.primary || domains[0] || "");
  const mainDomains = Array.from(
    new Set(
      (rawMainDomains.length > 0 ? rawMainDomains : primary ? [primary] : [])
        .map((d) => normalizeDomain(d))
        .filter(Boolean),
    ),
  );
  const isAiPlatform =
    typeof raw.is_ai_platform === "boolean"
      ? raw.is_ai_platform
      : typeof raw.isAiPlatform === "boolean"
        ? raw.isAiPlatform
        : true;
  return {
    id,
    aliases,
    name: String(raw.name || raw.display_name || id).trim(),
    primary,
    isAiPlatform,
    mainDomains,
    domains,
    source: "router",
  };
}

export function extractRouterProtectedGroups(payload) {
  if (!payload || typeof payload !== "object") return [];
  if (Array.isArray(payload.high_risk_groups)) return payload.high_risk_groups;
  if (Array.isArray(payload.groups)) return payload.groups;
  return [];
}

export function mergeRouterProtectedGroups(routerGroups = null) {
  if (!Array.isArray(routerGroups) || routerGroups.length === 0) return [];
  const merged = [];
  const byId = new Map();
  for (const raw of routerGroups) {
    const norm = normalizeRouterGroup(raw);
    if (!norm) continue;
    const existing = byId.get(norm.id);
    if (existing) {
      existing.domains = Array.from(new Set([...existing.domains, ...norm.domains]));
      existing.mainDomains = Array.from(new Set([...existing.mainDomains, ...norm.mainDomains]));
      existing.aliases = Array.from(new Set([...existing.aliases, ...norm.aliases]));
    } else {
      byId.set(norm.id, norm);
      merged.push(norm);
    }
  }
  return merged;
}

export function findGroupById(id, routerGroups = null) {
  const want = canonicalizeGroupId(id);
  if (!want) return null;
  for (const g of mergeRouterProtectedGroups(routerGroups)) {
    if (canonicalizeGroupId(g.id) === want) return g;
    if (Array.isArray(g.aliases) && g.aliases.some((a) => canonicalizeGroupId(a) === want)) {
      return g;
    }
  }
  return null;
}

export function findHighRiskGroup(host, routerGroups = null) {
  const h = normalizeDomain(host);
  if (!h) return null;
  for (const g of mergeRouterProtectedGroups(routerGroups)) {
    if (Array.isArray(g.domains) && g.domains.some((d) => domainMatchesPattern(h, d))) {
      return g;
    }
  }
  return null;
}

export function isProtectedDomain(
  host,
  lockedDomains = [],
  extraHighRiskDomains = [],
  routerGroups = null,
) {
  const h = normalizeDomain(host);
  if (!h) return false;
  for (const d of lockedDomains || []) {
    if (domainMatchesPattern(h, d)) return true;
  }
  for (const d of extraHighRiskDomains || []) {
    if (domainMatchesPattern(h, d)) return true;
  }
  if (Array.isArray(routerGroups) && routerGroups.length > 0) {
    if (findHighRiskGroup(h, routerGroups)) return true;
  }
  return false;
}

export function shouldInterceptPreflight(preflight, { strictHighRisk = true } = {}) {
  if (!preflight || preflight.ok !== true) return false;
  if (preflight.action === "block") return true;
  if (strictHighRisk && preflight.action === "warn") {
    return (
      preflight.reason_code === "high_risk_unprotected" ||
      preflight.reason_code === "route_policy_mismatch"
    );
  }
  return false;
}

export function reasonTitleForPreflight(reasonCode) {
  switch (reasonCode) {
    case "ip_drifted":
      return "指定固定出口 IP 已漂移";
    case "residential_down":
      return "指定固定出口线路不可用（已阻止回退）";
    case "ai_region_unsupported":
    case "region_policy_mismatch":
      return "当前出口与路由器策略不一致";
    case "route_policy_mismatch":
      return "当前路由策略偏差（未命中指定出口）";
    case "high_risk_unprotected":
      return "受保护站点尚未绑定指定固定出口";
    case "related_domain_split":
      return "关联域名分流不一致";
    case "policy_blocked":
      return "已被路由器安全策略拦截";
    default:
      return "检测到路由策略一致性异常";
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
