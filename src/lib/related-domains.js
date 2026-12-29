// Pure related-domain extraction, route-split classification, and Vault Zero-Injection fallback helpers.
// Zero DOM / Chrome side effects; 100% pure-white neutral naming.

import { shouldBlockPageInjection } from "./ai-vault.js";
import { inspectableHost } from "./host.js";
import { normalizeDomain } from "./preflight-guard.js";

export const DIRECT_TARGET_ID = "__direct__";
export const DEFAULT_TARGET_ID = "__default__";
export const MAX_OTHER_DOMAINS = 12;
export const MAX_FAILED_DOMAINS = 24;

// Normalizes a URL or bare host and excludes the active page host, IP literals, loopback,
// local suffixes, router.cairnos.net, and the paired router origin.
export function normalizeRelatedHost(rawUrlOrHost, pageHost = "", routerOrigin = "") {
  const raw = String(rawUrlOrHost || "").trim();
  if (!raw) return "";
  let candidateUrl = raw;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(candidateUrl)) {
    const cleaned = candidateUrl.replace(/^(?:\*\.|\+\.|\.)+/, "");
    if (!cleaned || /\s/.test(cleaned)) return "";
    candidateUrl = "https" + "://" + cleaned;
  }
  const host = inspectableHost(candidateUrl, routerOrigin);
  if (!host) return "";
  const baseHost = normalizeDomain(pageHost);
  if (baseHost && host === baseHost) return "";
  return host;
}

// Identifies failed or timed-out resource timing entries:
// responseStatus >= 400, or duration > 4000 && transferSize === 0.
// Under W3C Resource Timing L2, normal cross-origin 200 responses without Timing-Allow-Origin
// report responseStatus === 0 && transferSize === 0, so zero/zero without timeout is NOT failed.
export function isFailedResourceEntry(entry) {
  if (!entry || typeof entry !== "object") return false;
  if (entry.failed === true) return true;
  const status = Number(entry.responseStatus ?? entry.status ?? entry.status_code ?? 0);
  const transfer = Number(entry.transferSize ?? entry.transfer_size ?? 0);
  const duration = Number(entry.duration ?? 0);
  if (Number.isFinite(status) && status >= 400) return true;
  if (Number.isFinite(duration) && duration > 4000 && transfer === 0) return true;
  return false;
}

function buildFailureReason({ maxStatus = 0, maxDurationMs = 0, failed = false, split = false } = {}) {
  if (maxStatus >= 400) return `HTTP ${maxStatus}`;
  if (failed && maxDurationMs > 4000) return "加载超时";
  if (failed) return "连接异常";
  if (split) return "路由分裂";
  return "";
}

// Classifies page PerformanceResourceTiming entries into failedDomains (default checked)
// and otherDomains (collapsed, unchecked, deduplicated cap = 12).
export function extractRelatedDomains(
  entries,
  { pageHost = "", routerOrigin = "", maxOther = MAX_OTHER_DOMAINS } = {},
) {
  const buckets = new Map();
  for (const item of Array.isArray(entries) ? entries : []) {
    if (!item || typeof item !== "object") continue;
    const rawTarget = item.host || item.domain || item.name || item.url || "";
    const host = normalizeRelatedHost(rawTarget, pageHost, routerOrigin);
    if (!host) continue;

    const status = Math.max(0, Math.round(Number(item.responseStatus ?? item.status ?? item.status_code ?? 0) || 0));
    const duration = Math.max(0, Math.round(Number(item.duration ?? 0) || 0));
    const failed = isFailedResourceEntry(item);

    let bucket = buckets.get(host);
    if (!bucket) {
      bucket = {
        host,
        failed: false,
        split: false,
        failedCount: 0,
        count: 0,
        maxStatus: 0,
        maxDurationMs: 0,
        source: "page_resource",
      };
      buckets.set(host, bucket);
    }
    bucket.count += 1;
    if (duration > bucket.maxDurationMs) bucket.maxDurationMs = duration;
    if (status >= 400 && status > bucket.maxStatus) bucket.maxStatus = status;
    if (failed) {
      bucket.failed = true;
      bucket.failedCount += 1;
    }
  }

  const failedDomains = [];
  const otherDomains = [];
  for (const b of buckets.values()) {
    const record = {
      ...b,
      reason: buildFailureReason(b),
      defaultChecked: b.failed,
    };
    if (b.failed) failedDomains.push(record);
    else otherDomains.push(record);
  }

  failedDomains.sort((a, b) => {
    if (a.failedCount !== b.failedCount) return b.failedCount - a.failedCount;
    if (a.maxStatus !== b.maxStatus) return b.maxStatus - a.maxStatus;
    if (a.maxDurationMs !== b.maxDurationMs) return b.maxDurationMs - a.maxDurationMs;
    return a.host.localeCompare(b.host);
  });

  otherDomains.sort((a, b) => {
    if (a.count !== b.count) return b.count - a.count;
    if (a.maxDurationMs !== b.maxDurationMs) return b.maxDurationMs - a.maxDurationMs;
    return a.host.localeCompare(b.host);
  });

  const capOther = Math.max(0, Math.floor(Number(maxOther) || MAX_OTHER_DOMAINS));
  return {
    failedDomains: failedDomains.slice(0, MAX_FAILED_DOMAINS),
    otherDomains: otherDomains.slice(0, capOther),
  };
}

function normalizeDomainListItem(raw) {
  if (typeof raw === "string") {
    return { rawHost: raw, failed: false, maxStatus: 0, maxDurationMs: 0 };
  }
  if (raw && typeof raw === "object") {
    const rawHost = raw.domain || raw.host || raw.name || "";
    const status = Math.max(0, Math.round(Number(raw.status_code ?? raw.responseStatus ?? raw.status ?? 0) || 0));
    const duration = Math.max(0, Math.round(Number(raw.duration ?? 0) || 0));
    const failed = Boolean(
      raw.failed === true ||
        status >= 400 ||
        raw.decision === "blocked" ||
        raw.error === true,
    );
    return { rawHost, failed, maxStatus: status >= 400 ? status : 0, maxDurationMs: duration };
  }
  return { rawHost: "", failed: false, maxStatus: 0, maxDurationMs: 0 };
}

// Zero-Injection Vault fallback extractor (ADR-061):
// Merges preflight.split_related_domains + preflight.related_domains + router recent-domains
// without touching the web page DOM or executing scripts.
export function extractVaultFallbackDomains({
  pageHost = "",
  routerOrigin = "",
  preflight = null,
  recentDomains = [],
  maxOther = MAX_OTHER_DOMAINS,
} = {}) {
  const failedMap = new Map();
  const otherMap = new Map();

  const splitRaw = Array.isArray(preflight && preflight.split_related_domains)
    ? preflight.split_related_domains
    : [];
  for (const item of splitRaw) {
    const parsed = normalizeDomainListItem(item);
    const host = normalizeRelatedHost(parsed.rawHost, pageHost, routerOrigin);
    if (!host) continue;
    failedMap.set(host, {
      host,
      failed: false,
      split: true,
      failedCount: 1,
      count: 1,
      maxStatus: parsed.maxStatus,
      maxDurationMs: parsed.maxDurationMs,
      reason: "路由分裂",
      source: "preflight_split",
      defaultChecked: true,
    });
  }

  const relatedRaw = Array.isArray(preflight && preflight.related_domains)
    ? preflight.related_domains
    : [];
  for (const item of relatedRaw) {
    const parsed = normalizeDomainListItem(item);
    const host = normalizeRelatedHost(parsed.rawHost, pageHost, routerOrigin);
    if (!host || failedMap.has(host) || otherMap.has(host)) continue;
    otherMap.set(host, {
      host,
      failed: false,
      split: false,
      failedCount: 0,
      count: 1,
      maxStatus: 0,
      maxDurationMs: 0,
      reason: "",
      source: "preflight_related",
      defaultChecked: false,
    });
  }

  for (const item of Array.isArray(recentDomains) ? recentDomains : []) {
    const parsed = normalizeDomainListItem(item);
    const host = normalizeRelatedHost(parsed.rawHost, pageHost, routerOrigin);
    if (!host || failedMap.has(host)) continue;
    if (parsed.failed) {
      otherMap.delete(host);
      failedMap.set(host, {
        host,
        failed: true,
        split: false,
        failedCount: 1,
        count: 1,
        maxStatus: parsed.maxStatus,
        maxDurationMs: parsed.maxDurationMs,
        reason: buildFailureReason({ failed: true, maxStatus: parsed.maxStatus, maxDurationMs: parsed.maxDurationMs }),
        source: "recent_domains",
        defaultChecked: true,
      });
    } else if (!otherMap.has(host)) {
      otherMap.set(host, {
        host,
        failed: false,
        split: false,
        failedCount: 0,
        count: 1,
        maxStatus: 0,
        maxDurationMs: 0,
        reason: "",
        source: "recent_domains",
        defaultChecked: false,
      });
    }
  }

  const capOther = Math.max(0, Math.floor(Number(maxOther) || MAX_OTHER_DOMAINS));
  return {
    failedDomains: Array.from(failedMap.values()).slice(0, MAX_FAILED_DOMAINS),
    otherDomains: Array.from(otherMap.values()).slice(0, capOther),
  };
}

export function exitKeyForInspect(inspectResult) {
  if (!inspectResult || typeof inspectResult !== "object") return "";
  const dec = String(inspectResult.decision || "").trim().toLowerCase();
  if (!dec) return "";
  if (dec === "direct") return "direct";
  if (dec === "transit_direct") return "transit_direct";
  if (dec === "blocked") return "blocked";
  if (dec === "slot") {
    const slot = inspectResult.slot || {};
    const id = String(slot.id || inspectResult.target_slot || slot.label || "").trim().toLowerCase();
    return id ? `slot:${id}` : "slot";
  }
  return dec;
}

export function classifyInspectDecision(
  itemInspect,
  primaryInspect = null,
  { alreadySplit = false, failed = false } = {},
) {
  const decision = String((itemInspect && itemInspect.decision) || "").trim().toLowerCase();
  const slot = (itemInspect && itemInspect.slot) || null;
  const slotId = String((slot && slot.id) || (itemInspect && itemInspect.target_slot) || "").trim();
  const slotLabel = String((slot && slot.label) || "").trim();

  const primaryKey = exitKeyForInspect(primaryInspect);
  const itemKey = exitKeyForInspect(itemInspect);
  const mismatch = Boolean(alreadySplit || (primaryKey && itemKey && primaryKey !== itemKey));

  let baseRoute = "默认分流";
  if (decision === "direct") baseRoute = "本地直连";
  else if (decision === "slot") baseRoute = slotLabel ? `指定出口 · ${slotLabel}` : "指定出口";
  else if (decision === "transit_direct") baseRoute = "前置高速通道";
  else if (decision === "blocked") baseRoute = "已拦截";

  if (mismatch) {
    return {
      decision,
      slotId,
      slotLabel,
      mismatch: true,
      decisionLabel: "路由分裂",
      decisionTone: failed ? "error" : "warn",
      decisionDetail: `${baseRoute}，与主域出口不一致（建议同出口保持一致）`,
    };
  }
  if (decision === "direct") {
    return {
      decision,
      slotId: DIRECT_TARGET_ID,
      slotLabel: "本地直连",
      mismatch: false,
      decisionLabel: "本地直连",
      decisionTone: failed ? "error" : "muted",
      decisionDetail: "当前走本地直连",
    };
  }
  if (decision === "slot") {
    return {
      decision,
      slotId,
      slotLabel,
      mismatch: false,
      decisionLabel: "指定出口",
      decisionTone: failed ? "error" : "ok",
      decisionDetail: slotLabel ? `当前走指定出口：${slotLabel}` : "当前走指定出口",
    };
  }
  if (decision === "transit_direct") {
    return {
      decision,
      slotId,
      slotLabel,
      mismatch: false,
      decisionLabel: "前置高速通道",
      decisionTone: failed ? "error" : "warn",
      decisionDetail: "当前走前置高速通道",
    };
  }
  if (decision === "blocked") {
    return {
      decision,
      slotId,
      slotLabel,
      mismatch: false,
      decisionLabel: "已拦截",
      decisionTone: "error",
      decisionDetail: "当前已被路由器策略拦截",
    };
  }
  return {
    decision,
    slotId,
    slotLabel,
    mismatch: false,
    decisionLabel: failed ? "加载异常" : "默认分流",
    decisionTone: failed ? "error" : "muted",
    decisionDetail: failed ? "资源加载异常，建议同出口保持一致" : "按默认分流策略处理",
  };
}

function indexBatchInspectResults(batchResults) {
  const map = new Map();
  if (!batchResults) return map;
  const list = Array.isArray(batchResults)
    ? batchResults
    : Array.isArray(batchResults.results)
      ? batchResults.results
      : Array.isArray(batchResults.items)
        ? batchResults.items
        : null;
  if (list) {
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      const key = normalizeDomain(item.normalized_domain || item.domain || item.host || "");
      if (key) map.set(key, item);
    }
    return map;
  }
  if (typeof batchResults === "object") {
    for (const [k, v] of Object.entries(batchResults)) {
      const key = normalizeDomain(k);
      if (key && v && typeof v === "object") map.set(key, v);
    }
  }
  return map;
}

// Merges POST /api/ext/route-inspect/batch tags into extracted domains.
// Any domain with route split (mismatch vs primary exit) is promoted to priority checked list.
export function mergeBatchInspectIntoRelated({
  failedDomains = [],
  otherDomains = [],
  batchResults = [],
  primaryInspect = null,
  maxOther = MAX_OTHER_DOMAINS,
} = {}) {
  const byHost = indexBatchInspectResults(batchResults);
  const priorityMap = new Map();
  const restList = [];

  const enrich = (item) => {
    const host = normalizeDomain(item && item.host);
    if (!host) return null;
    const inspectItem = byHost.get(host) || null;
    const classified = classifyInspectDecision(inspectItem, primaryInspect, {
      alreadySplit: Boolean(item.split),
      failed: Boolean(item.failed),
    });
    const isPriority = Boolean(item.failed || item.split || classified.mismatch);
    const reason = item.reason || (classified.mismatch ? "路由分裂" : "");
    return {
      ...item,
      host,
      split: Boolean(item.split || classified.mismatch),
      mismatch: classified.mismatch,
      decision: classified.decision,
      slotId: classified.slotId,
      slotLabel: classified.slotLabel,
      decisionLabel: classified.decisionLabel,
      decisionTone: classified.decisionTone,
      decisionDetail: classified.decisionDetail,
      reason,
      defaultChecked: isPriority,
    };
  };

  for (const item of Array.isArray(failedDomains) ? failedDomains : []) {
    const enriched = enrich(item);
    if (enriched && !priorityMap.has(enriched.host)) {
      priorityMap.set(enriched.host, enriched);
    }
  }

  for (const item of Array.isArray(otherDomains) ? otherDomains : []) {
    const enriched = enrich(item);
    if (!enriched || priorityMap.has(enriched.host)) continue;
    if (enriched.mismatch || enriched.split) {
      priorityMap.set(enriched.host, enriched);
    } else {
      restList.push(enriched);
    }
  }

  const finalFailed = Array.from(priorityMap.values()).sort((a, b) => {
    const aScore = (a.failed ? 2 : 0) + (a.mismatch ? 1 : 0);
    const bScore = (b.failed ? 2 : 0) + (b.mismatch ? 1 : 0);
    if (aScore !== bScore) return bScore - aScore;
    if ((a.failedCount || 0) !== (b.failedCount || 0)) return (b.failedCount || 0) - (a.failedCount || 0);
    return a.host.localeCompare(b.host);
  });

  const capOther = Math.max(0, Math.floor(Number(maxOther) || MAX_OTHER_DOMAINS));
  const finalOther = restList.slice(0, capOther);
  const splitCount = finalFailed.filter((d) => d.mismatch || d.split).length;
  const failedCount = finalFailed.filter((d) => d.failed).length;

  return {
    failedDomains: finalFailed.slice(0, MAX_FAILED_DOMAINS),
    otherDomains: finalOther,
    splitCount,
    failedCount,
  };
}

// Dual-track collector flow used by background.js and unit tests:
// - Vault Zero-Injection mode: strictly skips runPageCollector, merges preflight + recent-domains + batch inspect.
// - Normal mode: invokes runPageCollector (guardedExecuteScript), merges preflight signals + batch inspect.
export async function collectRelatedDomainsFlow({
  pageHost = "",
  routerOrigin = "",
  vaultEnabled = false,
  tabUrl = "",
  preflight = null,
  primaryInspect = null,
  runPageCollector = null,
  fetchRecentDomains = null,
  inspectDomainsBatch = null,
  sinceSec = 120,
  maxOther = MAX_OTHER_DOMAINS,
} = {}) {
  const normHost = normalizeDomain(pageHost);
  if (!normHost) {
    return {
      ok: true,
      mode: "none",
      injected: false,
      degraded: false,
      host: "",
      failedDomains: [],
      otherDomains: [],
      splitCount: 0,
      failedCount: 0,
      recentDomainsUnsupported: false,
      batchUnsupported: false,
    };
  }

  const gate = shouldBlockPageInjection({ vaultEnabled: Boolean(vaultEnabled), urlOrHost: tabUrl || normHost });
  let mode = gate.blocked ? "vault_zero_injection" : "page_resource";
  let injected = false;
  let degraded = false;
  let recentDomainsUnsupported = false;
  let failedDomains = [];
  let otherDomains = [];

  if (gate.blocked) {
    let recentDomains = [];
    if (typeof fetchRecentDomains === "function") {
      try {
        const recentRes = await fetchRecentDomains(sinceSec);
        recentDomainsUnsupported = Boolean(recentRes && recentRes.unsupported);
        recentDomains = Array.isArray(recentRes)
          ? recentRes
          : Array.isArray(recentRes && recentRes.domains)
            ? recentRes.domains
            : [];
      } catch {
        recentDomains = [];
      }
    }
    const extracted = extractVaultFallbackDomains({
      pageHost: normHost,
      routerOrigin,
      preflight,
      recentDomains,
      maxOther,
    });
    failedDomains = extracted.failedDomains;
    otherDomains = extracted.otherDomains;
  } else {
    let entries = null;
    if (typeof runPageCollector === "function") {
      try {
        entries = await runPageCollector();
      } catch {
        entries = null;
      }
    }

    if (Array.isArray(entries)) {
      injected = true;
      const fromPage = extractRelatedDomains(entries, { pageHost: normHost, routerOrigin, maxOther });
      const fromPreflight = extractVaultFallbackDomains({
        pageHost: normHost,
        routerOrigin,
        preflight,
        recentDomains: [],
        maxOther,
      });
      const seenFailed = new Set(fromPage.failedDomains.map((d) => d.host));
      const seenOther = new Set(fromPage.otherDomains.map((d) => d.host));
      failedDomains = [...fromPage.failedDomains];
      for (const item of fromPreflight.failedDomains) {
        if (!seenFailed.has(item.host)) {
          seenFailed.add(item.host);
          failedDomains.push(item);
        }
      }
      otherDomains = [...fromPage.otherDomains];
      for (const item of fromPreflight.otherDomains) {
        if (!seenFailed.has(item.host) && !seenOther.has(item.host)) {
          seenOther.add(item.host);
          otherDomains.push(item);
        }
      }
      otherDomains = otherDomains.slice(0, maxOther);
    } else {
      degraded = true;
      mode = "router_fallback";
      let recentDomains = [];
      if (typeof fetchRecentDomains === "function") {
        try {
          const recentRes = await fetchRecentDomains(sinceSec);
          recentDomainsUnsupported = Boolean(recentRes && recentRes.unsupported);
          recentDomains = Array.isArray(recentRes)
            ? recentRes
            : Array.isArray(recentRes && recentRes.domains)
              ? recentRes.domains
              : [];
        } catch {
          recentDomains = [];
        }
      }
      const extracted = extractVaultFallbackDomains({
        pageHost: normHost,
        routerOrigin,
        preflight,
        recentDomains,
        maxOther,
      });
      failedDomains = extracted.failedDomains;
      otherDomains = extracted.otherDomains;
    }
  }

  const allHosts = Array.from(
    new Set([...failedDomains.map((d) => d.host), ...otherDomains.map((d) => d.host)]),
  );
  let batchResults = [];
  let batchUnsupported = false;
  if (allHosts.length > 0 && typeof inspectDomainsBatch === "function") {
    try {
      const batchRes = await inspectDomainsBatch(allHosts);
      batchUnsupported = Boolean(batchRes && batchRes.unsupported);
      batchResults = batchRes || [];
    } catch {
      batchResults = [];
    }
  }

  const merged = mergeBatchInspectIntoRelated({
    failedDomains,
    otherDomains,
    batchResults,
    primaryInspect,
    maxOther,
  });

  return {
    ok: true,
    mode,
    injected,
    degraded,
    host: normHost,
    failedDomains: merged.failedDomains,
    otherDomains: merged.otherDomains,
    splitCount: merged.splitCount,
    failedCount: merged.failedCount,
    recentDomainsUnsupported,
    batchUnsupported,
  };
}

// Parses manual extra domain input separated by commas, semicolons, spaces, or newlines.
export function parseManualDomainsInput(rawText, { pageHost = "", routerOrigin = "" } = {}) {
  const tokens = String(rawText || "")
    .split(/[\s,，;；]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  const domains = [];
  const invalid = [];
  const seen = new Set();
  for (const token of tokens) {
    const host = normalizeRelatedHost(token, pageHost, routerOrigin);
    if (!host) {
      invalid.push(token);
      continue;
    }
    if (!seen.has(host)) {
      seen.add(host);
      domains.push(host);
    }
  }
  return { domains, invalid };
}

// Builds the atomic batch domain list with primaryHost always first (list[0]).
export function buildBatchDomainList(primaryHost, selectedRelated = [], manualText = "", { routerOrigin = "" } = {}) {
  const primary = normalizeDomain(primaryHost);
  if (!primary) return [];
  const out = [primary];
  const seen = new Set([primary]);

  for (const item of Array.isArray(selectedRelated) ? selectedRelated : []) {
    const raw = typeof item === "string" ? item : item && item.host;
    const host = normalizeRelatedHost(raw, primary, routerOrigin);
    if (host && !seen.has(host)) {
      seen.add(host);
      out.push(host);
    }
  }

  const manual = parseManualDomainsInput(manualText, { pageHost: primary, routerOrigin });
  for (const host of manual.domains) {
    if (!seen.has(host)) {
      seen.add(host);
      out.push(host);
    }
  }
  return out;
}

// Normalizes the switch dropdown targets to always include:
// 1) 本地直连 (__direct__), 2) all configured fixed exit slots, 3) 恢复默认 (__default__).
export function normalizeSwitchTargets(availableTargets = [], currentInspect = null) {
  const rawList = Array.isArray(availableTargets) ? availableTargets : [];
  const rule = (currentInspect && currentInspect.matched_rule) || {};
  const isExplicitRule = rule.kind === "domain_slot_rule";
  const decision = String((currentInspect && currentInspect.decision) || "").trim().toLowerCase();
  const activeSlotId = String((currentInspect && currentInspect.slot && currentInspect.slot.id) || "").trim();

  let currentId = "";
  if (decision === "direct") {
    currentId = isExplicitRule ? DIRECT_TARGET_ID : DEFAULT_TARGET_ID;
  } else if (activeSlotId) {
    currentId = activeSlotId;
  } else if (isExplicitRule) {
    currentId = activeSlotId || DIRECT_TARGET_ID;
  } else {
    currentId = DEFAULT_TARGET_ID;
  }

  let directOpt = null;
  let defaultOpt = null;
  const slotOpts = [];
  const seenSlots = new Set();

  for (const t of rawList) {
    if (!t || typeof t !== "object") continue;
    const rawId = String(t.id || "").trim();
    const kind = String(t.kind || "").trim().toLowerCase();
    if (rawId === DIRECT_TARGET_ID || kind === "direct") {
      if (!directOpt) {
        directOpt = {
          id: DIRECT_TARGET_ID,
          kind: "direct",
          label: String(t.label || "本地直连").trim() || "本地直连",
          current: currentId === DIRECT_TARGET_ID,
        };
      }
      continue;
    }
    if (rawId === DEFAULT_TARGET_ID || rawId === "default" || kind === "default") {
      if (!defaultOpt) {
        const lbl = String(t.label || "").trim();
        defaultOpt = {
          id: DEFAULT_TARGET_ID,
          kind: "default",
          label: !lbl || lbl === "默认" ? "恢复默认" : lbl,
          current: currentId === DEFAULT_TARGET_ID,
        };
      }
      continue;
    }
    if (!rawId || seenSlots.has(rawId)) continue;
    seenSlots.add(rawId);
    slotOpts.push({
      ...t,
      id: rawId,
      kind: kind || "slot",
      label: String(t.label || rawId).trim(),
      current: currentId === rawId,
    });
  }

  if (!directOpt) {
    directOpt = {
      id: DIRECT_TARGET_ID,
      kind: "direct",
      label: "本地直连",
      current: currentId === DIRECT_TARGET_ID,
    };
  }
  if (!defaultOpt) {
    defaultOpt = {
      id: DEFAULT_TARGET_ID,
      kind: "default",
      label: "恢复默认",
      current: currentId === DEFAULT_TARGET_ID,
    };
  }

  const targets = [directOpt, ...slotOpts, defaultOpt];
  const defaultValue = targets.some((t) => t.id === currentId) ? currentId : DEFAULT_TARGET_ID;
  return { targets, currentId, defaultValue };
}

// Clamps write options to safe protocol values: non-admin roles are locked to scope="device".
export function normalizeSwitchWriteOptions({ scope = "device", ttlHours = 0, role = "admin" } = {}) {
  const isAdmin = String(role || "").trim().toLowerCase() !== "member";
  const effectiveScope = isAdmin && String(scope || "").trim().toLowerCase() === "global" ? "global" : "device";
  const numTtl = Number(ttlHours);
  const effectiveTtl = numTtl === 24 ? 24 : 0;
  return { scope: effectiveScope, ttlHours: effectiveTtl };
}

export function formatSwitchReceiptMeta({ domains = [], targetLabel = "", scope = "device", ttlHours = 0 } = {}) {
  const list = Array.isArray(domains) ? domains.filter(Boolean) : [];
  const scopeText = scope === "global" ? "全路由共享" : "仅本机";
  const ttlText = Number(ttlHours) === 24 ? "24 小时临时" : "永久";
  const countText =
    list.length > 1
      ? `共 ${list.length} 个域名（主域 + ${list.length - 1} 个关联域）`
      : "仅当前主域";
  const title =
    list.length > 1
      ? `已批量写入 ${list.length} 个域名的出口规则`
      : "已写入按域名多出口分流";
  const targetText = String(targetLabel || "").trim();
  const fallbackSummary = targetText
    ? `${list[0] || "当前主域"}${list.length > 1 ? ` 等 ${list.length} 个域名` : ""} → ${targetText}`
    : "";
  return {
    title,
    scopeText,
    ttlText,
    countText,
    fallbackSummary,
    metaLine: `生效范围：${scopeText} · 时长：${ttlText} · ${countText}`,
  };
}

// ---------- Direct-Connect Anomaly Proactive Rescue (Zero Extra Permissions) ----------

const CHROME_ERROR_URL_RE = /^(?:chrome|edge)-error:\/\//i;

export function isChromeErrorPageUrl(rawUrl) {
  return CHROME_ERROR_URL_RE.test(String(rawUrl || "").trim());
}

export function isDirectOrUnassignedRoute(inspectResult) {
  if (!inspectResult || typeof inspectResult !== "object") return false;
  const dec = String(inspectResult.decision || "").trim().toLowerCase();
  return dec === "direct" || dec === "no_slot";
}

export function pickPreferredFixedExitTarget(availableTargets = [], exitProfile = null) {
  const rawList = Array.isArray(availableTargets) ? availableTargets : [];
  const slots = rawList.filter((t) => {
    if (!t || typeof t !== "object") return false;
    const id = String(t.id || "").trim();
    const kind = String(t.kind || "").trim().toLowerCase();
    if (!id || id === DIRECT_TARGET_ID || id === DEFAULT_TARGET_ID || id === "default") return false;
    if (kind && kind !== "slot") return false;
    return true;
  });

  const profileSrc =
    exitProfile && typeof exitProfile === "object"
      ? (exitProfile.exit_profile && typeof exitProfile.exit_profile === "object"
          ? exitProfile.exit_profile
          : exitProfile)
      : null;
  const profileSlotId = String((profileSrc && (profileSrc.slot_id || profileSrc.slotId || profileSrc.outbound_id)) || "").trim();
  const profileSlotLabel = String((profileSrc && (profileSrc.slot_label || profileSrc.slotLabel || profileSrc.label)) || "").trim();
  const profileHealthy = Boolean(profileSrc && profileSrc.bound !== false && profileSrc.online !== false && !profileSrc.drifted);

  if (profileSlotId && profileHealthy) {
    const matched = slots.find((s) => s.id === profileSlotId && !s.pin_tripped && !s.expired && s.healthy !== false);
    if (matched) {
      return { id: matched.id, label: String(matched.label || matched.id).trim() };
    }
  }

  const healthySlots = slots.filter((s) => !s.pin_tripped && !s.expired && s.healthy !== false);
  const preferredHealthy =
    healthySlots.find((s) => Boolean(s.pinned || s.is_fixed || s.fixed || s.is_preferred || s.preferred)) ||
    healthySlots[0] ||
    null;
  if (preferredHealthy) {
    return { id: preferredHealthy.id, label: String(preferredHealthy.label || preferredHealthy.id).trim() };
  }

  const profileListedUnhealthy = profileSlotId && slots.some((s) => s.id === profileSlotId);
  if (profileSlotId && profileHealthy && !profileListedUnhealthy) {
    return { id: profileSlotId, label: profileSlotLabel || profileSlotId };
  }
  return null;
}

// Evaluates whether to show the compact direct-connect anomaly rescue strip at the top of Card 1.
// Strictly hidden (show: false) on normal pages, already-fixed-exit pages, locked sites, or member role.
export function evaluateDirectRescueOffer({
  host = "",
  inspectResult = null,
  tabAnomaly = null,
  failedDomains = [],
  availableTargets = null,
  exitProfile = null,
  role = "admin",
  isLocked = false,
} = {}) {
  const normHost = normalizeDomain(host);
  if (!normHost || isLocked) return { show: false };
  if (String(role || "").trim().toLowerCase() === "member") return { show: false };
  if (!isDirectOrUnassignedRoute(inspectResult)) return { show: false };

  const anomalyHost = normalizeDomain(tabAnomaly && tabAnomaly.host);
  const hasTabAnomaly = Boolean(tabAnomaly && (!anomalyHost || anomalyHost === normHost));
  const failedList = (Array.isArray(failedDomains) ? failedDomains : [])
    .map((d) => (typeof d === "string" ? normalizeDomain(d) : normalizeDomain(d && d.host)))
    .filter((h) => h && h !== normHost);
  const uniqueFailed = Array.from(new Set(failedList));

  if (!hasTabAnomaly && uniqueFailed.length === 0) {
    return { show: false };
  }

  const targets = Array.isArray(availableTargets)
    ? availableTargets
    : Array.isArray(inspectResult && inspectResult.available_targets)
      ? inspectResult.available_targets
      : [];
  const preferred = pickPreferredFixedExitTarget(targets, exitProfile);
  if (!preferred || !preferred.id) {
    return { show: false };
  }

  const domains = buildBatchDomainList(normHost, uniqueFailed);
  return {
    show: true,
    host: normHost,
    targetId: preferred.id,
    targetLabel: preferred.label,
    failedHosts: uniqueFailed,
    domains,
    message: "检测到当前页面存在直连异常，是否一键切换至固定出口并刷新？",
    reasonText:
      (hasTabAnomaly && tabAnomaly && tabAnomaly.reason) ||
      `检测到 ${uniqueFailed.length} 个异常关联域`,
    tempButtonText: "24h 临时切出口并刷新",
    permButtonText: "永久切出口并刷新",
  };
}

// Executes one-click rescue: atomically writes primary host + failed related domains to fixed exit,
// then reloads the active tab.
export async function executeDirectRescueAction({
  host = "",
  failedDomains = [],
  targetId = "",
  ttlHours = 0,
  scope = "device",
  role = "admin",
  routerOrigin = "",
  setDomainExit,
  reloadTab = null,
  tabId = null,
} = {}) {
  const normHost = normalizeDomain(host);
  const target = String(targetId || "").trim();
  if (!normHost || !target) {
    throw new Error("缺少目标域名或固定出口线路");
  }
  if (typeof setDomainExit !== "function") {
    throw new Error("缺少规则写入接口");
  }
  const writeOpts = normalizeSwitchWriteOptions({ scope, ttlHours, role });
  const domains = buildBatchDomainList(normHost, failedDomains, "", { routerOrigin });
  const payload = domains.length > 1 ? domains : normHost;
  const result = await setDomainExit(payload, target, writeOpts);
  let reloaded = false;
  if (typeof reloadTab === "function" && tabId !== null && tabId !== undefined) {
    await reloadTab(tabId);
    reloaded = true;
  }
  return {
    ok: true,
    domains,
    targetId: target,
    scope: writeOpts.scope,
    ttlHours: writeOpts.ttlHours,
    reloaded,
    result,
  };
}
