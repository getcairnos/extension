// Pure pre-flight policy consistency guard helpers (zero network / DOM side effects, unit-testable).
// Dynamic protected domain matching lives in Single Source of Truth ./ai-sites-catalog.js.

import {
  DEFAULT_HIGH_RISK_DOMAINS,
  DEFAULT_HIGH_RISK_GROUPS,
  domainMatchesPattern,
  extractRouterProtectedGroups,
  findGroupById,
  findHighRiskGroup,
  isProtectedDomain,
  mergeRouterProtectedGroups,
  normalizeDomain,
} from "./ai-sites-catalog.js";
import {
  GUARD_ALLOW_ONCE_KEY,
  GUARD_DIAG_RESULT_KEY,
  GUARD_PREF_KEY,
  GUARD_PROTECTED_CACHE_KEY,
} from "./storage-keys.js";

export {
  DEFAULT_HIGH_RISK_DOMAINS,
  DEFAULT_HIGH_RISK_GROUPS,
  domainMatchesPattern,
  extractRouterProtectedGroups,
  findGroupById,
  findHighRiskGroup,
  GUARD_ALLOW_ONCE_KEY,
  GUARD_DIAG_RESULT_KEY,
  GUARD_PREF_KEY,
  GUARD_PROTECTED_CACHE_KEY,
  isProtectedDomain,
  mergeRouterProtectedGroups,
  normalizeDomain,
};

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
