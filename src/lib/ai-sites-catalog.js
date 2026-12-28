// Single Source of Truth for dynamic protected site group matching (ADR-011 / ADR-013 / ADR-061 / ADR-076).
// Pure-white architecture: ZERO hardcoded external/foreign domains in extension source code.
// All protected site groups are supplied dynamically at runtime by the paired router's
// GET /api/ext/guard/protected-list cache; returns empty collections when unpaired or unconfigured.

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

// Pure-white empty baseline: zero hardcoded third-party/foreign bare domains.
export const HIGH_RISK_SITE_GROUPS = Object.freeze([]);

export function canonicalizeGroupId(rawId) {
  return String(rawId || "").trim().toLowerCase();
}

export const DEFAULT_HIGH_RISK_GROUPS = HIGH_RISK_SITE_GROUPS;
export const DEFAULT_HIGH_RISK_DOMAINS = Object.freeze([]);
export const OVERSEAS_AI_MAIN_SITES = Object.freeze([]);
export const OVERSEAS_AI_PROTECTED_DOMAINS = Object.freeze([]);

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

// extractRouterProtectedGroups reads the router GET /api/ext/guard/protected-list group array,
// preferring canonical field "high_risk_groups" while keeping backwards compatibility with "groups".
export function extractRouterProtectedGroups(payload) {
  if (!payload || typeof payload !== "object") return [];
  if (Array.isArray(payload.high_risk_groups)) return payload.high_risk_groups;
  if (Array.isArray(payload.groups)) return payload.groups;
  return [];
}

// mergeRouterProtectedGroups normalizes ONLY router-served groups (from GET /api/ext/guard/protected-list).
// Returns [] when unpaired or when the router has not configured any protected groups (zero hardcoded fallback).
export function mergeRouterProtectedGroups(routerGroups = null) {
  if (!Array.isArray(routerGroups) || routerGroups.length === 0) {
    return [];
  }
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
  const list = mergeRouterProtectedGroups(routerGroups);
  for (const g of list) {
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
  const list = mergeRouterProtectedGroups(routerGroups);
  for (const g of list) {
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
