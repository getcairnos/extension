// Service worker (ADR-087 Lightweight Security Sentinel):
// Keeps toolbar country-code/circuit-breaker badges synced, enforces pre-flight navigation
// guard and Zero-Injection AI Vault Shield, manages context menus, auto-floating exit capsule,
// OEM branding, cross-client ui_theme sync, and lightweight router notifications.

import {
  AI_VAULT_EXIT_PROFILE_CACHE_KEY,
  AI_VAULT_EXT_SCAN_CACHE_KEY,
  AI_VAULT_SETTINGS_KEY,
  disableThirdPartyExtension,
  evaluateVaultHealth,
  isClearBrowserDataUrl,
  isIncognitoVaultRisk,
  loadVaultSettings,
  maybeNotifyVaultPitfall,
  normalizeExitProfile,
  saveVaultSettings,
  scanThirdPartyExtensions,
  shouldAutoEnableVaultShield,
  shouldBlockPageInjection,
  shouldShowDailyReverseGuide,
  vaultBadgeFor,
} from "./lib/ai-vault.js";
import { badgeFor, exitSummary } from "./lib/badge.js";
import {
  clearCachedBranding,
  DEFAULT_BRANDING,
  fetchRouterBranding,
  loadCachedBranding,
} from "./lib/branding.js";
import { detectPasswordFieldInPage, mountCairnCapsule } from "./lib/capsule-overlay.js";
import { shouldTriggerCapsule } from "./lib/capsule-trigger.js";
import { HANDSHAKE_CACHE_KEY } from "./lib/client-handshake.js";
import {
  buildContextMenuSpecs,
  buildRouteDetailsCardData,
  copyTextAndToastInPage,
  evaluateSafeResidentialLock,
  formatSanitizedDiagText,
  getLocalBrowserLanguage,
  getLocalBrowserTimeZone,
  MENU_COPY_DIAG,
  MENU_DIAGNOSE_PAGE,
  MENU_LOCK_RESIDENTIAL,
  MENU_ROUTE_DETAILS,
  showCairnRouteCardInPage,
  showCairnToastInPage,
} from "./lib/context-menu.js";
import {
  consistencyBadgeMeta,
  formatIpTypeLabel,
  loadAutoCapsulePref,
  recordAndEvaluateExit,
} from "./lib/exit-history.js";
import { inspectableHost, jumpURL, summarizeSlowResources } from "./lib/host.js";
import { probeKernelWebRTCLock, tryAutoInheritLocalPairing, trySilentReinheritOn401 } from "./lib/local-pairing.js";
import { effectiveMuteState, loadNotifPrefs, NOTIF_PREF_KEY, shouldShowNotifBadge } from "./lib/notif-prefs.js";
import {
  clearPendingPair,
  loadPendingPair,
  PENDING_PAIR_ALARM,
  PENDING_PAIR_ALARM_MINUTES,
  PENDING_PAIR_DEFAULT_TTL_SEC,
  PENDING_PAIR_NOTICE_KEY,
  PENDING_PAIR_POLL_MS,
  pollPendingPairOnce,
  savePendingPair,
} from "./lib/pending-pair.js";
import {
  extractRouterProtectedGroups,
  extractSanitizedPageErrorSignals,
  findHighRiskGroup,
  GUARD_ALLOW_ONCE_KEY,
  GUARD_DIAG_RESULT_KEY,
  GUARD_PROTECTED_CACHE_KEY,
  isLocalAllowOnceActive,
  isProtectedDomain,
  normalizeDomain,
  shouldInterceptPreflight,
} from "./lib/preflight-guard.js";
import { formatReadableError, formatReadableText } from "./lib/readable-text.js";
import {
  collectRelatedDomainsFlow,
  isChromeErrorPageUrl,
  isDirectOrUnassignedRoute,
} from "./lib/related-domains.js";
import {
  defaultClientName,
  EXTENSION_VERSION,
  fetchClientHandshake,
  fetchExitProfile,
  fetchExtStatus,
  fetchGuardProtectedList,
  fetchNotifications,
  fetchRecentDomains,
  getOrCreateInstanceId,
  guardDiagnose,
  guardLock,
  guardPreflight,
  inspectDomain,
  inspectDomainsBatch,
  isReinheritableAuthError,
  loadPairing,
  pingRouter,
  pollCodeFreePairStatus,
  pollExtBus,
  registerExtBus,
  requestCodeFreePair,
  RouterError,
  saveLastRouterOrigin,
  savePairing,
  submitExtBusResult,
} from "./lib/router-api.js";
import {
  CONSISTENCY_CACHE_PREFIX,
  DIRECT_ANOMALY_PREFIX,
  INSPECT_CACHE_PREFIX,
  NOTIF_STORAGE_KEY,
  PAIRING_STORAGE_KEY,
  SLOW_TAB_PREFIX,
} from "./lib/storage-keys.js";
import { loadThemePref, syncThemeFromRouterStatus } from "./lib/theme-pref.js";
import {
  autoEnableWebRTCProtectionIfPermitted,
  isWebPageWebRTCLeakProbe,
  readWebRTCProtectionState,
  resolveEffectiveWebRTCStatus,
} from "./lib/webrtc-guard.js";
import { runLocalWebRTCProbeInPage } from "./lib/webrtc-probe.js";

const CACHE_TTL_MS = 30 * 1000;
const CACHE_PREFIX = INSPECT_CACHE_PREFIX;
const CONSISTENCY_PREFIX = CONSISTENCY_CACHE_PREFIX;
const SLOW_PREFIX = SLOW_TAB_PREFIX;
const NOTIF_INTERVAL_MS = 30 * 1000;
const SLOW_LOAD_THRESHOLD_MS = 8 * 1000;
const GUARD_SYNC_TTL_MS = 60 * 1000;
const SPA_PWD_RETRY_DELAY_MS = 1500;
const HANDSHAKE_SYNC_TTL_MS = 60 * 1000;
const VAULT_EXIT_PROFILE_TTL_MS = 30 * 1000;

const preflightInflight = new Map();
const inflight = new Map();
const loadingTabs = new Map();
const deferredCapsuleTimers = new Map();
const lastTabHosts = new Map();
const DIRECT_ANOMALY_TTL_MS = 2 * 60 * 1000;

let lastNotifPollAt = 0;
let notifPollInflight = null;
let lastActiveWasRouter = false;
let extBusClientId = "";
let extBusLoopActive = false;
let extBusRetryTimer = null;
let pendingPairTimer = null;
let pendingPairPollInflight = false;
let handshakeSyncInflight = null;
let vaultExitProfileInflight = null;
let vaultManagementListenersBound = false;

async function cachedInspect(host, force) {
  const key = CACHE_PREFIX + host;
  if (!force) {
    const got = await chrome.storage.session.get(key);
    const hit = got[key];
    if (hit && Date.now() - hit.ts < CACHE_TTL_MS) return hit.result;
  }
  if (inflight.has(host)) return inflight.get(host);
  const p = (async () => {
    try {
      const result = await inspectDomain(host);
      await chrome.storage.session.set({ [key]: { ts: Date.now(), result } });
      return result;
    } finally {
      inflight.delete(host);
    }
  })();
  inflight.set(host, p);
  return p;
}

async function getCachedNotifications() {
  const got = await chrome.storage.session.get(NOTIF_STORAGE_KEY);
  return got[NOTIF_STORAGE_KEY] || null;
}

async function clearBadge(tabId, title) {
  const [notif, pref] = await Promise.all([getCachedNotifications(), loadNotifPrefs()]);
  if (shouldShowNotifBadge(notif, pref)) {
    const muteSt = effectiveMuteState(pref);
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#d97706" });
    if (chrome.action.setBadgeTextColor) await chrome.action.setBadgeTextColor({ tabId, color: "#ffffff" });
    await chrome.action.setBadgeText({ tabId, text: String(Math.min(notif.activeCount, 99)) });
    const fullTitle = muteSt.badgeOnly
      ? title || "AI浏览器助手"
      : `${title || "AI浏览器助手"} · ${notif.activeCount} 条未读告警`;
    await chrome.action.setTitle({ tabId, title: fullTitle });
    return;
  }
  await chrome.action.setBadgeText({ tabId, text: "" });
  await chrome.action.setTitle({ tabId, title: title || "AI浏览器助手" });
}

async function applyBadge(tabId, result) {
  const b = badgeFor(result);
  if (!b) return clearBadge(tabId);
  const [notif, pref] = await Promise.all([getCachedNotifications(), loadNotifPrefs()]);
  const muteSt = effectiveMuteState(pref);
  const suffix = !muteSt.muted && !muteSt.badgeOnly && shouldShowNotifBadge(notif, pref)
    ? `\n未读告警：${notif.activeCount} 条`
    : "";
  await chrome.action.setBadgeBackgroundColor({ tabId, color: b.color });
  if (chrome.action.setBadgeTextColor) await chrome.action.setBadgeTextColor({ tabId, color: "#ffffff" });
  await chrome.action.setBadgeText({ tabId, text: b.text });
  await chrome.action.setTitle({ tabId, title: b.title + suffix });
}

function hasNotifSummaryFields(res) {
  return !!(res && typeof res === "object" && (
    typeof res.notif_seq === "number" ||
    Array.isArray(res.notifications) ||
    typeof res.active_count === "number"
  ));
}

async function applyNotificationsFromServer(res, { refreshIfChangedOnly = false } = {}) {
  if (res && typeof res === "object" && res.ui_theme_explicit === true) {
    syncThemeFromRouterStatus(res).catch(() => {});
  }
  if (!hasNotifSummaryFields(res)) return null;
  const prev = await getCachedNotifications();
  const nextSeq = Number(res.notif_seq) || 0;
  const nextCount = Number(res.active_count) || 0;
  const nextSeverity = res.highest_severity || "";
  const nextList = Array.isArray(res.notifications) ? res.notifications.slice(0, 10) : [];
  const nextDispatchHint = res.notify_dispatch_hint || (prev && prev.dispatchHint) || "notify";
  const nextPeerDesktop = typeof res.peer_desktop_online === "boolean"
    ? res.peer_desktop_online
    : !!(prev && prev.peerDesktopOnline);

  const prevSeq = Number(prev && prev.notifSeq) || 0;
  const prevCount = Number(prev && prev.activeCount) || 0;
  const prevSeverity = (prev && prev.highestSeverity) || "";
  const prevIds = Array.isArray(prev && prev.notifications) ? prev.notifications.map((n) => n && n.id).join(",") : "";
  const nextIds = nextList.map((n) => n && n.id).join(",");
  const changed = !prev ||
    prevSeq !== nextSeq ||
    prevCount !== nextCount ||
    prevSeverity !== nextSeverity ||
    prevIds !== nextIds ||
    prev.dispatchHint !== nextDispatchHint;

  const payload = {
    ts: Date.now(),
    notifSeq: nextSeq,
    dispatchHint: nextDispatchHint,
    peerDesktopOnline: nextPeerDesktop,
    activeCount: nextCount,
    highestSeverity: nextSeverity,
    notifications: nextList,
  };
  lastNotifPollAt = Date.now();
  if (!refreshIfChangedOnly || changed) {
    await chrome.storage.session.set({ [NOTIF_STORAGE_KEY]: payload });
    await refreshActive(false);
  }
  return payload;
}

function isRouterTabUrl(url, routerOrigin) {
  if (!url || !routerOrigin) return false;
  try {
    return new URL(url).origin === new URL(routerOrigin).origin;
  } catch {
    return false;
  }
}

async function pollNotifications(force = false, { minIntervalMs } = {}) {
  const now = Date.now();
  const cooldownMs = typeof minIntervalMs === "number" ? minIntervalMs : (NOTIF_INTERVAL_MS - 5000);
  if (!force && now - lastNotifPollAt < cooldownMs) return null;
  const pairing = await loadPairing();
  if (!pairing) {
    await chrome.storage.session.remove(NOTIF_STORAGE_KEY).catch(() => {});
    return null;
  }
  if (notifPollInflight) return notifPollInflight;
  lastNotifPollAt = now;
  notifPollInflight = (async () => {
    try {
      const res = await fetchNotifications();
      return await applyNotificationsFromServer(res, { refreshIfChangedOnly: false });
    } catch {
      return null;
    } finally {
      notifPollInflight = null;
    }
  })();
  return notifPollInflight;
}

function clearSlowTracker(tabId) {
  const prev = loadingTabs.get(tabId);
  if (prev && prev.timer) clearTimeout(prev.timer);
  loadingTabs.delete(tabId);
}

async function markTabLoading(tabId, url) {
  clearSlowTracker(tabId);
  const pairing = await loadPairing();
  const host = pairing ? inspectableHost(url, pairing.routerOrigin) : "";
  if (!host) {
    await chrome.storage.session.remove(SLOW_PREFIX + tabId).catch(() => {});
    return;
  }
  const startedAt = Date.now();
  const timer = setTimeout(async () => {
    const cur = loadingTabs.get(tabId);
    if (!cur || cur.startedAt !== startedAt) return;
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    if (tab && tab.status === "loading" && inspectableHost(tab.url, pairing.routerOrigin) === host) {
      await chrome.storage.session.set({
        [SLOW_PREFIX + tabId]: { host, elapsedMs: Date.now() - startedAt, ts: Date.now() },
      }).catch(() => {});
      try {
        const inspectRes = await cachedInspect(host, false);
        if (isDirectOrUnassignedRoute(inspectRes)) {
          await recordDirectTabAnomaly(tabId, host, tab.url, "页面直连加载超时");
        }
      } catch {
        /* ignore inspect error on slow timer */
      }
    }
  }, SLOW_LOAD_THRESHOLD_MS);
  loadingTabs.set(tabId, { host, startedAt, timer });
}

async function hasSiteInjectPermission(rawUrl) {
  let origin = "";
  try {
    const u = new URL(String(rawUrl || ""));
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    origin = u.origin;
  } catch {
    return false;
  }
  if (!chrome.permissions || !chrome.permissions.contains) return false;
  try {
    return await chrome.permissions.contains({ origins: [`${origin}/*`] });
  } catch {
    return false;
  }
}

function buildCapsulePayload(host, result, consistency, trigger) {
  const slot = (result && result.slot) || {};
  const meta = consistencyBadgeMeta(consistency);
  let changeBanner = "";
  if (trigger.reason === "pin_tripped") {
    changeBanner = meta.detailText || "固定出口防漂移已熔断，请先核验线路";
  } else if (trigger.reason === "ip_changed") {
    changeBanner = meta.detailText || "检测到该站点出口 IP 已变化";
  }
  return {
    host,
    priority: trigger.priority,
    reason: trigger.reason,
    sticky: trigger.sticky,
    tone: meta.tone,
    decision: (result && result.decision) || "",
    country: String(slot.exit_country || "").trim().toUpperCase(),
    exitIp: String(slot.exit_ip || "").trim(),
    city: String(slot.exit_city || slot.exit_region || "").trim(),
    ipType: formatIpTypeLabel(slot),
    slotLabel: String(slot.label || "").trim(),
    latencyMs: Number(slot.latency_ms) || 0,
    statusText: meta.shortText,
    changeBanner,
    ruleLocator: (result && result.matched_rule) || null,
  };
}

function clearDeferredCapsuleRetry(tabId) {
  const prev = deferredCapsuleTimers.get(tabId);
  if (prev) {
    clearTimeout(prev);
    deferredCapsuleTimers.delete(tabId);
  }
}

// Zero-Injection Shield gate (ADR-061): EVERY scripting injection in background.js
// must pass through guardedExecuteScript so Vault Mode stays 100% invisible on protected pages.
async function guardedExecuteScript(injection, urlOrHost = "") {
  if (!chrome.scripting || !chrome.scripting.executeScript) return null;
  const vault = await loadVaultSettings(chrome.storage.local).catch(() => ({ enabled: false }));
  const gate = shouldBlockPageInjection({ vaultEnabled: vault.enabled, urlOrHost });
  if (gate.blocked) return null;
  return chrome.scripting.executeScript(injection);
}

async function mountCapsuleIfTriggered(tabId, host, result, consistency, trigger) {
  if (!trigger || !trigger.trigger) return false;
  const payload = buildCapsulePayload(host, result, consistency, trigger);
  payload.theme = await loadThemePref();
  try {
    const branding = await loadCachedBranding(chrome.storage.local);
    if (branding && branding.brand_name) payload.brandName = branding.brand_name;
  } catch {
    /* keep default brandName */
  }
  try {
    const res = await guardedExecuteScript({
      target: { tabId },
      func: mountCairnCapsule,
      args: [payload],
    }, host);
    return Boolean(res);
  } catch {
    return false;
  }
}

async function maybeShowCapsuleForTab(tab, host, result, consistency, { allowDeferredRetry = true } = {}) {
  if (!tab || typeof tab.id !== "number" || tab.id < 0 || !host || !result || result.ok !== true) return;
  clearDeferredCapsuleRetry(tab.id);
  const vault = await loadVaultSettings(chrome.storage.local).catch(() => ({ enabled: false }));
  if (shouldBlockPageInjection({ vaultEnabled: vault.enabled, urlOrHost: tab.url || host }).blocked) return;
  const pref = await loadAutoCapsulePref();
  if (!pref.enabled) return;
  const tabUrl = String(tab.url || "");
  if (!(await hasSiteInjectPermission(tabUrl))) return;
  if (!chrome.scripting || !chrome.scripting.executeScript) return;

  let trigger = shouldTriggerCapsule({ url: tabUrl, inspectResult: result, consistency, hasPasswordField: false });
  if (!trigger.trigger) {
    try {
      const probe = await guardedExecuteScript({
        target: { tabId: tab.id },
        func: detectPasswordFieldInPage,
      }, tabUrl);
      const hasPwd = Boolean(probe && probe[0] && probe[0].result === true);
      if (hasPwd) {
        trigger = shouldTriggerCapsule({ url: tabUrl, inspectResult: result, consistency, hasPasswordField: true });
      }
    } catch {
      return;
    }
  }
  if (trigger.trigger) {
    await mountCapsuleIfTriggered(tab.id, host, result, consistency, trigger);
    return;
  }

  if (allowDeferredRetry) {
    const tabId = tab.id;
    const timer = setTimeout(async () => {
      deferredCapsuleTimers.delete(tabId);
      try {
        const [latestTab, latestPref, latestPairing, latestVault] = await Promise.all([
          chrome.tabs.get(tabId).catch(() => null),
          loadAutoCapsulePref(),
          loadPairing(),
          loadVaultSettings(chrome.storage.local).catch(() => ({ enabled: false })),
        ]);
        if (!latestTab || !latestPref.enabled || !latestPairing) return;
        if (shouldBlockPageInjection({ vaultEnabled: latestVault.enabled, urlOrHost: latestTab.url }).blocked) return;
        const latestHost = inspectableHost(latestTab.url, latestPairing.routerOrigin);
        if (latestHost !== host) return;
        if (!(await hasSiteInjectPermission(latestTab.url))) return;
        const probe = await guardedExecuteScript({
          target: { tabId },
          func: detectPasswordFieldInPage,
        }, latestTab.url);
        if (!(probe && probe[0] && probe[0].result === true)) return;
        const retryTrigger = shouldTriggerCapsule({
          url: String(latestTab.url || ""),
          inspectResult: result,
          consistency,
          hasPasswordField: true,
        });
        await mountCapsuleIfTriggered(tabId, host, result, consistency, retryTrigger);
      } catch {
        /* ignore transient errors */
      }
    }, SPA_PWD_RETRY_DELAY_MS);
    deferredCapsuleTimers.set(tabId, timer);
  }
}

async function refreshTab(tab, force = false, { evaluateCapsule = false } = {}) {
  if (!tab || tab.id === undefined || tab.id < 0) return;
  const [pairing, vaultSettings] = await Promise.all([
    loadPairing(),
    loadVaultSettings(chrome.storage.local).catch(() => ({ enabled: false })),
  ]);
  if (vaultSettings.enabled) {
    await applyVaultBadgeToTab(tab.id, { pairing, forceProfile: force });
    return;
  }
  const host = pairing ? inspectableHost(tab.url, pairing.routerOrigin) : "";
  const protectedCache = pairing ? await syncGuardProtectedList(false).catch(() => null) : null;
  const routerGroups = (protectedCache && protectedCache.groups) || null;
  const reverseGuide = shouldShowDailyReverseGuide({
    settings: vaultSettings,
    urlOrHost: tab.url || host,
    routerGroups,
  });
  if (!host) {
    if (reverseGuide.show && reverseGuide.badge) {
      await flashBadge(tab.id, reverseGuide.badge.text, reverseGuide.badge.color, reverseGuide.badge.title);
      return;
    }
    return clearBadge(tab.id, pairing ? "AI浏览器助手" : "AI浏览器助手 · 尚未配对");
  }
  try {
    const result = await cachedInspect(host, force);
    const now = await chrome.tabs.get(tab.id).catch(() => null);
    if (!now || inspectableHost(now.url, pairing.routerOrigin) !== host) return;
    const isCriticalAlert =
      result &&
      (result.decision === "blocked" || (result.slot && String(result.slot.pin_tripped || "").trim() !== ""));
    if (reverseGuide.show && reverseGuide.badge && !isCriticalAlert) {
      const routeBadge = badgeFor(result);
      const badgeText =
        routeBadge && /^[A-Z]{2}$/.test(routeBadge.text) ? routeBadge.text : reverseGuide.badge.text;
      await flashBadge(tab.id, badgeText, reverseGuide.badge.color, reverseGuide.badge.title);
    } else {
      await applyBadge(tab.id, result);
    }
    const consistency = await recordAndEvaluateExit(host, result);
    await chrome.storage.session.set({ [CONSISTENCY_PREFIX + host]: { ts: Date.now(), consistency } }).catch(() => {});
    if (evaluateCapsule) {
      await maybeShowCapsuleForTab(now, host, result, consistency);
    }
  } catch (err) {
    if (reverseGuide.show && reverseGuide.badge) {
      await flashBadge(tab.id, reverseGuide.badge.text, reverseGuide.badge.color, reverseGuide.badge.title);
      return;
    }
    if (err instanceof RouterError && isReinheritableAuthError(err)) {
      const healed = await trySilentReinheritOn401({
        failedToken: pairing ? pairing.token : "",
        failedOrigin: pairing ? pairing.routerOrigin : "",
        error: err,
      }).catch(() => ({ ok: false }));
      if (healed && healed.ok && healed.pairing) {
        scheduleExtBusRestart(500);
        syncVaultShieldState({ forceProfile: true }).catch(() => {});
        return;
      }
    }
    const msg =
      err instanceof RouterError && err.status === 401
        ? "配对已失效，请重新配对"
        : (err && err.message) || "查询失败";
    await clearBadge(tab.id, `AI浏览器助手 · ${msg}`);
  }
}

async function refreshActive(force = false) {
  const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  await Promise.all(tabs.map((t) => refreshTab(t, force)));
}

async function refreshAllTabs(force = false) {
  const tabs = await chrome.tabs.query({}).catch(() => []);
  await Promise.all(tabs.map((t) => refreshTab(t, force).catch(() => {})));
}

// ---------- Persistent code-free pairing poller ----------

async function stopPendingPairPolling() {
  if (pendingPairTimer) {
    clearInterval(pendingPairTimer);
    pendingPairTimer = null;
  }
  if (chrome.alarms && chrome.alarms.clear) {
    await chrome.alarms.clear(PENDING_PAIR_ALARM).catch(() => {});
  }
}

async function runPendingPairPoll() {
  if (pendingPairPollInflight) return null;
  pendingPairPollInflight = true;
  try {
    const res = await pollPendingPairOnce({
      loadPending: () => loadPendingPair(chrome.storage.local),
      clearPending: () => clearPendingPair(chrome.storage.local),
      pollStatus: pollCodeFreePairStatus,
      savePairing,
      getInstanceId: () => getOrCreateInstanceId(chrome.storage.local),
    });
    if (res.state === "approved") {
      await stopPendingPairPolling();
      await chrome.storage.session.remove(PENDING_PAIR_NOTICE_KEY).catch(() => {});
      await refreshAllTabs(true);
      startExtBusLoop();
    } else if (res.state === "rejected" || res.state === "expired" || res.state === "error") {
      await stopPendingPairPolling();
      await chrome.storage.session
        .set({ [PENDING_PAIR_NOTICE_KEY]: { state: res.state, error: res.error || "", ts: Date.now() } })
        .catch(() => {});
    } else if (res.state === "idle") {
      await stopPendingPairPolling();
    }
    return res;
  } finally {
    pendingPairPollInflight = false;
  }
}

async function ensurePendingPairPolling() {
  const pending = await loadPendingPair(chrome.storage.local).catch(() => null);
  if (!pending) {
    await stopPendingPairPolling();
    return false;
  }
  if (chrome.alarms && chrome.alarms.create) {
    chrome.alarms.create(PENDING_PAIR_ALARM, { periodInMinutes: PENDING_PAIR_ALARM_MINUTES });
  }
  if (!pendingPairTimer) {
    pendingPairTimer = setInterval(() => {
      runPendingPairPoll().catch(() => {});
    }, PENDING_PAIR_POLL_MS);
  }
  return true;
}

async function startCodeFreePairInBackground({ candidates = [], rawName = "", explicitName = false } = {}) {
  const list = Array.isArray(candidates) ? candidates.filter(Boolean) : [];
  let foundOrigin = "";
  for (const origin of list) {
    try {
      if (await pingRouter(origin, 1500)) {
        foundOrigin = origin;
        break;
      }
    } catch {
      /* try next candidate */
    }
  }
  if (!foundOrigin) {
    const cachedBrand = await loadCachedBranding().catch(() => DEFAULT_BRANDING);
    const brandName = (cachedBrand && cachedBrand.brand_name) || DEFAULT_BRANDING.brand_name;
    return {
      ok: false,
      error: `未在常见网关探测到${brandName}路由器，请在上方输入路由器实际管理页地址后重试`,
    };
  }
  await saveLastRouterOrigin(foundOrigin);
  const trimmedName = String(rawName || "").trim();
  const isExplicit = Boolean(explicitName && trimmedName);
  const req = await requestCodeFreePair(foundOrigin, trimmedName, { explicitName: isExplicit });
  const instId = await getOrCreateInstanceId(chrome.storage.local).catch(() => "");
  const expiresIn = Number(req && req.expires_in) || PENDING_PAIR_DEFAULT_TTL_SEC;
  const startedAt = Date.now();
  const pending = {
    routerOrigin: foundOrigin,
    requestId: req.request_id,
    deviceName: trimmedName || defaultClientName(instId),
    explicitName: isExplicit,
    startedAt,
    expiresAt: startedAt + expiresIn * 1000,
    expiresIn,
  };
  await savePendingPair(pending, chrome.storage.local);
  await chrome.storage.session.remove(PENDING_PAIR_NOTICE_KEY).catch(() => {});
  await ensurePendingPairPolling();
  return { ok: true, pending };
}

if (chrome.alarms && chrome.alarms.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === PENDING_PAIR_ALARM) {
      ensurePendingPairPolling()
        .then((active) => {
          if (active) return runPendingPairPoll();
        })
        .catch(() => {});
    }
  });
}

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const [tab, pairing] = await Promise.all([
    chrome.tabs.get(tabId).catch(() => null),
    loadPairing(),
  ]);
  const isNowRouter = !!(tab && pairing && isRouterTabUrl(tab.url, pairing.routerOrigin));
  const leftRouter = lastActiveWasRouter && !isNowRouter;
  lastActiveWasRouter = isNowRouter;
  await refreshTab(tab);
  const busReady = extBusLoopActive && !!extBusClientId;
  if (!busReady) startExtBusLoop();
  if (leftRouter || !busReady) {
    pollNotifications(false, { minIntervalMs: 1500 });
  } else {
    pollNotifications(false);
  }
});

async function recordDirectTabAnomaly(tabId, host, url, reason) {
  if (typeof tabId !== "number" || tabId < 0 || !host) return;
  await chrome.storage.session
    .set({
      [DIRECT_ANOMALY_PREFIX + tabId]: {
        host,
        url: String(url || ""),
        reason: String(reason || "页面直连加载异常"),
        ts: Date.now(),
      },
    })
    .catch(() => {});
  const vault = await loadVaultSettings(chrome.storage.local).catch(() => ({ enabled: false }));
  if (!vault.enabled) {
    await flashBadge(tabId, "?", "#d97706", `检测到 ${host} 直连加载异常，点击图标可一键切换固定出口`);
  }
}

async function clearDirectTabAnomaly(tabId) {
  if (typeof tabId !== "number" || tabId < 0) return;
  await chrome.storage.session.remove(DIRECT_ANOMALY_PREFIX + tabId).catch(() => {});
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const candidateUrl = changeInfo.url || (tab && tab.url) || "";
  const pairing = await loadPairing().catch(() => null);
  if (pairing && candidateUrl) {
    if (isChromeErrorPageUrl(candidateUrl)) {
      clearSlowTracker(tabId);
      const prev = lastTabHosts.get(tabId);
      const pendingHost = tab && tab.pendingUrl ? inspectableHost(tab.pendingUrl, pairing.routerOrigin) : "";
      const failedHost =
        pendingHost || (prev && Date.now() - prev.ts < DIRECT_ANOMALY_TTL_MS ? prev.host : "");
      if (failedHost) {
        cachedInspect(failedHost, false)
          .then((inspectRes) => {
            if (isDirectOrUnassignedRoute(inspectRes)) {
              return recordDirectTabAnomaly(
                tabId,
                failedHost,
                (tab && tab.pendingUrl) || (prev && prev.url) || "",
                "页面直连加载失败或连接重置",
              );
            }
            return null;
          })
          .catch(() => {});
      }
      return;
    }
    const candidateHost = inspectableHost(candidateUrl, pairing.routerOrigin);
    if (candidateHost) {
      lastTabHosts.set(tabId, { host: candidateHost, url: candidateUrl, ts: Date.now() });
    } else if (changeInfo.url) {
      lastTabHosts.delete(tabId);
    }
  } else if (changeInfo.url && !isChromeErrorPageUrl(candidateUrl)) {
    lastTabHosts.delete(tabId);
  }
  if (changeInfo.url || changeInfo.status === "loading") {
    checkVaultPitfallForTab(tab, candidateUrl).catch(() => {});
    const blocked = await maybeRunPreflightGuard(tabId, candidateUrl);
    if (blocked) return;
  }
  if (changeInfo.status === "loading") {
    markTabLoading(tabId, candidateUrl);
  } else if (changeInfo.status === "complete") {
    clearSlowTracker(tabId);
    await chrome.storage.session.remove(SLOW_PREFIX + tabId).catch(() => {});
    if (!isChromeErrorPageUrl(candidateUrl)) {
      await clearDirectTabAnomaly(tabId);
    }
  }
  if (changeInfo.url || changeInfo.status === "complete") {
    const isComplete = changeInfo.status === "complete";
    await refreshTab(tab, isComplete, { evaluateCapsule: isComplete });
    pollNotifications(false);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  clearSlowTracker(tabId);
  clearDeferredCapsuleRetry(tabId);
  lastTabHosts.delete(tabId);
  chrome.storage.session.remove([SLOW_PREFIX + tabId, DIRECT_ANOMALY_PREFIX + tabId]).catch(() => {});
});

chrome.windows.onFocusChanged.addListener(async (windowId) => {
  if (windowId !== chrome.windows.WINDOW_ID_NONE) {
    await refreshActive();
    const busReady = extBusLoopActive && !!extBusClientId;
    if (!busReady) {
      startExtBusLoop();
      pollNotifications(false, { minIntervalMs: 1500 });
    } else {
      pollNotifications(false);
    }
  }
});

if (chrome.windows && chrome.windows.onCreated) {
  chrome.windows.onCreated.addListener(async (win) => {
    if (!win || !win.incognito) return;
    const vault = await loadVaultSettings(chrome.storage.local).catch(() => ({ enabled: false }));
    if (isIncognitoVaultRisk({ vaultEnabled: vault.enabled, incognito: win.incognito })) {
      await maybeNotifyVaultPitfall({ kind: "incognito", vaultEnabled: true }).catch(() => {});
    }
  });
}

chrome.storage.onChanged.addListener(async (changes, area) => {
  if (area === "local" && changes[PAIRING_STORAGE_KEY]) {
    const oldP = changes[PAIRING_STORAGE_KEY].oldValue || null;
    const newP = changes[PAIRING_STORAGE_KEY].newValue || null;
    const roleChanged = (oldP && oldP.role) !== (newP && newP.role);
    const credChanged = !oldP || !newP ||
      oldP.token !== newP.token ||
      oldP.routerOrigin !== newP.routerOrigin ||
      oldP.pairingId !== newP.pairingId;
    if (roleChanged || credChanged) {
      registerContextMenus(newP && newP.role ? newP.role : "admin");
    }
    if (!credChanged) return;
    if (!newP || (oldP && oldP.routerOrigin !== newP.routerOrigin)) {
      await clearCachedBranding().catch(() => {});
    }
    if (newP) {
      await clearPendingPair(chrome.storage.local).catch(() => {});
      await stopPendingPairPolling();
    }
    const all = await chrome.storage.session.get(null);
    const stale = Object.keys(all).filter(
      (k) => k.startsWith(CACHE_PREFIX) || k === NOTIF_STORAGE_KEY || k === HANDSHAKE_CACHE_KEY || k.startsWith(SLOW_PREFIX),
    );
    if (stale.length) await chrome.storage.session.remove(stale);
    lastNotifPollAt = 0;
    extBusClientId = "";
    await pollNotifications(true);
    await refreshAllTabs(true);
    startExtBusLoop();
    if (newP) {
      syncRouterHandshake(true).catch(() => {});
      syncRouterBranding({ force: true, routerOrigin: newP.routerOrigin }).catch(() => {});
      syncRouterThemeFromStatus().catch(() => {});
    }
  }
  if (area === "local" && changes[NOTIF_PREF_KEY]) {
    await refreshActive(false);
  }
  if (area === "local" && changes[AI_VAULT_SETTINGS_KEY]) {
    await syncVaultShieldState({ forceProfile: true });
  }
});

setInterval(() => {
  pollNotifications(false);
}, NOTIF_INTERVAL_MS);

pollNotifications(false);

// ---------- Context Menus (4 practical browser-native items, page context only) ----------

let contextMenuSyncSeq = 0;
let contextMenuSyncChain = Promise.resolve();

function registerContextMenus(explicitRole) {
  if (!chrome.contextMenus || !chrome.contextMenus.removeAll) return;
  const seq = ++contextMenuSyncSeq;
  contextMenuSyncChain = contextMenuSyncChain
    .then(async () => {
      if (seq !== contextMenuSyncSeq) return;
      const role =
        typeof explicitRole === "string"
          ? explicitRole
          : await loadPairing()
              .then((p) => (p && p.role) || "admin")
              .catch(() => "admin");
      if (seq !== contextMenuSyncSeq) return;
      await new Promise((resolve) => {
        chrome.contextMenus.removeAll(() => {
          if (seq !== contextMenuSyncSeq) {
            resolve();
            return;
          }
          for (const spec of buildContextMenuSpecs({ role })) {
            chrome.contextMenus.create(spec);
          }
          resolve();
        });
      });
    })
    .catch(() => {});
}

async function notifyTabToast(tabId, payload) {
  if (typeof tabId !== "number" || tabId < 0 || !chrome.scripting || !chrome.scripting.executeScript) return false;
  const theme = await loadThemePref();
  const safePayload = payload && typeof payload === "object" ? { ...payload } : {};
  if (safePayload.title !== undefined) {
    safePayload.title = formatReadableText(safePayload.title, { fallback: "AI浏览器助手", maxLen: 120 });
  }
  if (safePayload.detail !== undefined && safePayload.detail !== null && safePayload.detail !== "") {
    safePayload.detail = formatReadableError(safePayload.detail, "", { maxLen: 400 });
  }
  try {
    const res = await guardedExecuteScript({
      target: { tabId },
      func: showCairnToastInPage,
      args: [{ ...safePayload, theme }],
    });
    return Boolean(res);
  } catch {
    return false;
  }
}

async function flashBadge(tabId, text, color, title) {
  if (typeof tabId !== "number" || tabId < 0) return;
  try {
    await chrome.action.setBadgeBackgroundColor({ tabId, color });
    if (chrome.action.setBadgeTextColor) await chrome.action.setBadgeTextColor({ tabId, color: "#ffffff" });
    await chrome.action.setBadgeText({ tabId, text });
    if (title) await chrome.action.setTitle({ tabId, title });
  } catch {
    /* ignore */
  }
}

async function fetchRouteDetailsCardData(host, { pairing = null, force = true, notice = "", noticeTone = "info" } = {}) {
  const [activePairing, theme] = await Promise.all([
    pairing !== null ? Promise.resolve(pairing) : loadPairing(),
    loadThemePref(),
  ]);
  const cachedBrand = await loadCachedBranding(chrome.storage.local, {
    expectedOrigin: activePairing ? activePairing.routerOrigin : "",
  }).catch(() => DEFAULT_BRANDING);
  const brandName = (cachedBrand && cachedBrand.brand_name) || DEFAULT_BRANDING.brand_name;
  if (!activePairing) {
    return { ...buildRouteDetailsCardData({ host, paired: false, brandName, notice, noticeTone }), theme };
  }
  const domain = normalizeDomain(host);
  if (!domain) {
    return { ...buildRouteDetailsCardData({ host: "", paired: true, brandName, notice, noticeTone }), theme };
  }
  const protectedCache = await syncGuardProtectedList(false).catch(() => null);
  const routerGroups = (protectedCache && protectedCache.groups) || null;
  const grp = findHighRiskGroup(domain, routerGroups);
  let errorMessage = "";
  const [preflight, inspectRes, exitProfile, webrtcPolicy] = await Promise.all([
    guardPreflight(domain, {
      relatedDomains: grp ? grp.domains : [],
      highRiskHint: !!grp,
      serviceGroup: grp ? grp.name : "",
    }).catch((err) => {
      if (!errorMessage && err && err.message) errorMessage = err.message;
      return null;
    }),
    cachedInspect(domain, force).catch((err) => {
      if (!errorMessage && err && err.message) errorMessage = err.message;
      return null;
    }),
    syncVaultExitProfile(false).catch(() => null),
    readWebRTCProtectionState().catch(() => null),
  ]);
  const offline = !preflight && !inspectRes;
  let webrtcStatus = null;
  if (webrtcPolicy && webrtcPolicy.protected) {
    webrtcStatus = resolveEffectiveWebRTCStatus(null, webrtcPolicy);
  } else if (!(webrtcPolicy && webrtcPolicy.permissionGranted)) {
    const kernelLock = await probeKernelWebRTCLock({ timeoutMs: 350 }).catch(() => null);
    if (kernelLock && kernelLock.verified && kernelLock.locked) {
      webrtcStatus = resolveEffectiveWebRTCStatus(null, webrtcPolicy, kernelLock);
    }
  }
  return {
    ...buildRouteDetailsCardData({
      host: domain,
      paired: true,
      offline,
      errorMessage,
      preflight,
      inspectResult: inspectRes,
      exitProfile,
      lockedDomains: (protectedCache && protectedCache.lockedDomains) || [],
      routerGroups,
      brandName,
      browserTimeZone: getLocalBrowserTimeZone(),
      browserLanguage: getLocalBrowserLanguage(),
      webrtcStatus,
      notice,
      noticeTone,
    }),
    theme,
  };
}

async function runContextRouteDetailsCard(tab, host, pairing) {
  if (!tab || typeof tab.id !== "number") return;
  const cardData = await fetchRouteDetailsCardData(host, { pairing, force: true });
  let shown = false;
  if (chrome.scripting && chrome.scripting.executeScript) {
    try {
      const injected = await guardedExecuteScript({
        target: { tabId: tab.id },
        func: showCairnRouteCardInPage,
        args: [cardData],
      }, tab.url || host);
      shown = Boolean(injected && injected[0] && injected[0].result && injected[0].result.shown);
    } catch {
      shown = false;
    }
  }
  if (!shown) {
    await flashBadge(tab.id, "详", "#0f6e8c", `${cardData.domain} · ${cardData.statusBadge} · ${cardData.lineText}`);
  }
}

async function performSafeResidentialLock(host) {
  const protectedCache = await syncGuardProtectedList(false).catch(() => null);
  const routerGroups = (protectedCache && protectedCache.groups) || null;
  const grp = findHighRiskGroup(host, routerGroups);
  const [preflight, inspectRes] = await Promise.all([
    guardPreflight(host, {
      relatedDomains: grp ? grp.domains : [],
      highRiskHint: !!grp,
      serviceGroup: grp ? grp.name : "",
    }).catch(() => null),
    cachedInspect(host, false).catch(() => null),
  ]);

  const decision = evaluateSafeResidentialLock({
    host,
    preflight,
    inspectResult: inspectRes,
    lockedDomains: (protectedCache && protectedCache.lockedDomains) || [],
    routerGroups,
  });

  if (decision.action === "already_locked") {
    const tone = decision.reasonCode === "ip_drifted" || decision.reasonCode === "residential_down" ? "warn" : "ok";
    return {
      ok: true,
      alreadyLocked: true,
      tone,
      title: "该站已绑定指定固定业务出口",
      detail: decision.message,
    };
  }

  if (decision.action !== "lock") {
    return {
      ok: false,
      tone: "warn",
      title: "当前页面不支持锁定",
      error: decision.message || "仅支持对公网 HTTP/HTTPS 网站执行固定出口绑定。",
    };
  }

  try {
    const res = await guardLock({
      domain: decision.domain,
      includeRelated: true,
      extraDomains: decision.extraDomains,
      scope: "device",
      targetOutbound: decision.targetOutbound,
      unlock: false,
    });
    const count = Array.isArray(res && res.locked_domains) ? res.locked_domains.length : 1;
    const slotLabel = String((res && (res.target_slot_label || res.target_outbound)) || decision.suggestedLabel || "指定固定业务出口").trim();
    const detail = count > 1
      ? `已将 ${decision.domain} 及关联域名共 ${count} 项锁定至“${slotLabel}”，变更已记录并支持快照撤回。`
      : `已将 ${decision.domain} 锁定至“${slotLabel}”，变更已记录并支持快照撤回。`;
    syncGuardProtectedList(true).catch(() => {});
    return {
      ok: true,
      alreadyLocked: false,
      tone: "ok",
      title: "已绑定指定固定业务出口",
      detail,
    };
  } catch (err) {
    return {
      ok: false,
      tone: "error",
      title: "未能绑定指定固定业务出口",
      error: (err && err.message) || "绑定失败，请确认路由器已配置可用的固定业务出口线路",
    };
  }
}

async function runContextSafeResidentialLock(tab, host) {
  await flashBadge(tab.id, "查", "#2563eb", `正在检查 ${host} 的锁定状态...`);
  const res = await performSafeResidentialLock(host);
  if (res.ok) {
    const badgeColor = res.tone === "warn" ? "#d97706" : res.alreadyLocked ? "#0f6e8c" : "#2e8540";
    await flashBadge(tab.id, "锁", badgeColor, res.detail);
    await notifyTabToast(tab.id, {
      tone: res.tone || "ok",
      title: res.title,
      detail: res.detail,
      durationMs: 5200,
    });
    if (!res.alreadyLocked) {
      setTimeout(() => {
        refreshTab(tab, true).catch(() => {});
      }, 1500);
    }
    return;
  }
  await flashBadge(tab.id, "!", res.tone === "warn" ? "#d97706" : "#c62828", res.error);
  await notifyTabToast(tab.id, {
    tone: res.tone || "error",
    title: res.title || "未能绑定指定固定业务出口",
    detail: res.error,
    durationMs: 5200,
  });
}

async function runContextCopySanitizedDiag(tab, host, pairing) {
  const protectedCache = pairing ? await syncGuardProtectedList(false).catch(() => null) : null;
  const routerGroups = (protectedCache && protectedCache.groups) || null;
  const grp = host ? findHighRiskGroup(host, routerGroups) : null;
  const [preflightRes, inspectRes, exitProfile, telemetry] = await Promise.all([
    pairing && host
      ? guardPreflight(host, {
          relatedDomains: grp ? grp.domains : [],
          highRiskHint: !!grp,
          serviceGroup: grp ? grp.name : "",
        }).catch(() => null)
      : Promise.resolve(null),
    pairing && host ? cachedInspect(host, false).catch(() => null) : Promise.resolve(null),
    pairing ? syncVaultExitProfile(false).catch(() => null) : Promise.resolve(null),
    tab && typeof tab.id === "number"
      ? collectSanitizedTabTelemetry(tab.id).catch(() => ({ failedRequests: [], errorSignals: [] }))
      : Promise.resolve({ failedRequests: [], errorSignals: [] }),
  ]);

  const text = formatSanitizedDiagText({
    host,
    preflight: preflightRes,
    inspectResult: inspectRes,
    exitProfile,
    routerGroups,
    failedRequests: telemetry.failedRequests,
    errorSignals: telemetry.errorSignals,
    paired: Boolean(pairing),
    browserTimeZone: getLocalBrowserTimeZone(),
    browserLanguage: getLocalBrowserLanguage(),
    timestamp: new Date().toISOString().replace("T", " ").slice(0, 19),
  });

  let copied = false;
  if (tab && typeof tab.id === "number" && chrome.scripting && chrome.scripting.executeScript) {
    try {
      const injected = await guardedExecuteScript({
        target: { tabId: tab.id },
        func: copyTextAndToastInPage,
        args: [text, { title: "已复制脱敏排障信息" }],
      }, tab.url || host);
      copied = Boolean(injected && injected[0] && injected[0].result && injected[0].result.copied);
    } catch {
      copied = false;
    }
  }

  if (copied) {
    await flashBadge(tab.id, "复", "#2e8540", `已复制 ${host || "当前页面"} 的脱敏排障信息`);
    await notifyTabToast(tab.id, {
      tone: "ok",
      title: "已复制脱敏排障信息",
      detail: `已复制 ${host || "当前页面"} 的线路与失败子域摘要（零参数/零 Cookie/零正文），可直接粘贴反馈。`,
      durationMs: 3600,
    });
    setTimeout(() => {
      refreshTab(tab, false).catch(() => {});
    }, 1800);
  } else {
    await flashBadge(tab.id, "!", "#d97706", "当前页面限制剪贴板写入，请在普通网页重试");
    await notifyTabToast(tab.id, {
      tone: "warn",
      title: "未能写入剪贴板",
      detail: "浏览器受限页面不支持直接复制，请切换到普通网页后重试。",
    });
  }
}

function ensureSidePanelBehavior() {
  if (chrome.sidePanel && typeof chrome.sidePanel.setPanelBehavior === "function") {
    chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
  }
}

async function syncRouterThemeFromStatus() {
  const pairing = await loadPairing().catch(() => null);
  if (!pairing) return null;
  try {
    const st = await fetchExtStatus();
    if (st && st.ui_theme_explicit === true) {
      await syncThemeFromRouterStatus(st);
    }
    return st;
  } catch {
    return null;
  }
}

async function autoBootstrapZeroTouch() {
  ensureSidePanelBehavior();
  autoEnableWebRTCProtectionIfPermitted().catch(() => {});
  const pairing = await loadPairing().catch(() => null);
  if (!pairing) {
    const res = await tryAutoInheritLocalPairing().catch(() => null);
    if (res && res.ok && res.pairing) {
      syncRouterBranding({ force: false, routerOrigin: res.pairing.routerOrigin }).catch(() => {});
      syncRouterThemeFromStatus().catch(() => {});
      await syncVaultShieldState({ forceProfile: true }).catch(() => {});
    }
  } else if (pairing.routerOrigin) {
    syncRouterBranding({ force: false, routerOrigin: pairing.routerOrigin }).catch(() => {});
    syncRouterThemeFromStatus().catch(() => {});
  }
}

if (chrome.runtime && chrome.runtime.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => {
    registerContextMenus();
    autoBootstrapZeroTouch().catch(() => {});
  });
}
if (chrome.runtime && chrome.runtime.onStartup) {
  chrome.runtime.onStartup.addListener(() => {
    registerContextMenus();
    autoBootstrapZeroTouch().catch(() => {});
  });
}
registerContextMenus();
ensureSidePanelBehavior();

if (chrome.contextMenus && chrome.contextMenus.onClicked) {
  chrome.contextMenus.onClicked.addListener(async (info, tab) => {
    const id = info.menuItemId;
    const pairing = await loadPairing();

    if (id === MENU_ROUTE_DETAILS) {
      if (!tab || typeof tab.id !== "number") return;
      const host = inspectableHost((tab && tab.url) || info.pageUrl || "", pairing ? pairing.routerOrigin : "");
      await runContextRouteDetailsCard(tab, host, pairing);
      return;
    }

    if (id === MENU_COPY_DIAG) {
      if (!tab || typeof tab.id !== "number") return;
      const host = inspectableHost((tab && tab.url) || info.pageUrl || "", pairing ? pairing.routerOrigin : "");
      await runContextCopySanitizedDiag(tab, host, pairing);
      return;
    }

    if (!pairing) {
      if (chrome.sidePanel && chrome.sidePanel.open && tab && typeof tab.windowId === "number") {
        chrome.sidePanel.open({ windowId: tab.windowId }).catch(() => {});
      }
      return;
    }

    const host = inspectableHost((tab && tab.url) || info.pageUrl || "", pairing.routerOrigin);
    if (!host || !tab || typeof tab.id !== "number") {
      if (tab && typeof tab.id === "number") {
        await notifyTabToast(tab.id, {
          tone: "warn",
          title: "当前页面无需此操作",
          detail: "仅支持对公网 HTTP/HTTPS 网站执行页面诊断或固定出口绑定。",
        });
      }
      return;
    }

    if (id === MENU_DIAGNOSE_PAGE) {
      await runContextPageDiagnose(tab, host);
      return;
    }

    if (id === MENU_LOCK_RESIDENTIAL) {
      if (String(pairing.role || "").toLowerCase() === "member") {
        await notifyTabToast(tab.id, {
          tone: "warn",
          title: "当前为普通成员授权，仅管理员可执行此修改",
          detail: "如需绑定指定固定出口，请联系管理员操作。",
        });
        return;
      }
      await runContextSafeResidentialLock(tab, host);
    }
  });
}

// ---------- Thin ext-bus Client (3 browser-native diagnostic tools only) ----------

const EXT_BUS_TOOLS = Object.freeze([
  {
    name: "browser_get_active_tab",
    description: "获取浏览器当前活动标签页的域名、标题、路由器出口线路与慢加载状态",
    input_schema: { type: "object", properties: {} },
  },
  {
    name: "browser_inspect_page_issues",
    description: "采集当前活动网页中加载耗时较长或失败的第三方子域名（无权限时返回优雅降级提示）",
    input_schema: { type: "object", properties: {} },
  },
  {
    name: "browser_reload_tab",
    description: "刷新浏览器当前活动标签页以验证线路调整效果",
    input_schema: { type: "object", properties: {} },
  },
]);

async function getActiveTabContext(pairing) {
  const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const tab = tabs && tabs[0];
  if (!tab || typeof tab.id !== "number") return { tab: null, host: "" };
  const host = inspectableHost(tab.url || "", pairing ? pairing.routerOrigin : "");
  return { tab, host };
}

async function executeExtBusTool(toolName) {
  const pairing = await loadPairing();
  if (!pairing) return { ok: false, error: "浏览器助手尚未与路由器配对" };
  const { tab, host } = await getActiveTabContext(pairing);
  if (!tab) return { ok: false, error: "当前没有活动的浏览器标签页" };

  if (toolName === "browser_get_active_tab") {
    let decision = "";
    let exit = "";
    let slowMs = 0;
    if (host) {
      try {
        const res = await cachedInspect(host, false);
        decision = (res && res.decision) || "";
        exit = exitSummary(res && res.slot);
      } catch {
        /* ignore */
      }
      try {
        const got = await chrome.storage.session.get(SLOW_PREFIX + tab.id);
        const hit = got[SLOW_PREFIX + tab.id];
        if (hit && hit.host === host) slowMs = Number(hit.elapsedMs) || 0;
      } catch {
        /* ignore */
      }
    }
    return {
      ok: true,
      result: {
        tab_id: tab.id,
        host,
        title: String(tab.title || "").slice(0, 120),
        decision,
        exit_summary: exit,
        slow_ms: slowMs,
        inspectable: !!host,
      },
    };
  }

  if (toolName === "browser_inspect_page_issues") {
    if (!host) {
      return {
        ok: true,
        result: {
          degraded: true,
          reason: "当前页面为浏览器内部页或局域网页面，无需分析外部子域名",
          slow_sub_hosts: [],
        },
      };
    }
    try {
      const injected = await guardedExecuteScript({
        target: { tabId: tab.id },
        func: () => {
          const list = performance.getEntriesByType("resource") || [];
          return list.map((e) => ({
            name: e.name,
            duration: Math.round(e.duration || 0),
            transferSize: Number(e.transferSize) || 0,
            responseStatus: Number(e.responseStatus) || 0,
          }));
        },
      });
      const rawEntries = (injected && injected[0] && injected[0].result) || [];
      const slowSubs = summarizeSlowResources(rawEntries, host, pairing.routerOrigin);
      return {
        ok: true,
        result: {
          host,
          degraded: false,
          total_resources: rawEntries.length,
          slow_sub_hosts: slowSubs,
        },
      };
    } catch {
      return {
        ok: true,
        result: {
          host,
          degraded: true,
          reason: "当前页面尚未授予脚本读取权限，请在浏览器助手主面板点击“网页异常诊断”触发一次性授权",
          slow_sub_hosts: [],
        },
      };
    }
  }

  if (toolName === "browser_reload_tab") {
    await chrome.tabs.reload(tab.id);
    return { ok: true, result: { reloaded: true, tab_id: tab.id, host } };
  }

  return { ok: false, error: `未知浏览器工具：${toolName}` };
}

async function answerExtBusInvocation(inv) {
  const execRes = await executeExtBusTool(inv.tool).catch((err) => ({
    ok: false,
    error: (err && err.message) || "执行工具异常",
  }));
  await submitExtBusResult({
    clientId: extBusClientId,
    invocationId: inv.invocation_id,
    ok: !!execRes.ok,
    result: execRes.result || null,
    error: execRes.error || "",
  }).catch(() => {});
}

function scheduleExtBusRestart(delayMs) {
  if (extBusRetryTimer) clearTimeout(extBusRetryTimer);
  extBusRetryTimer = setTimeout(() => {
    extBusRetryTimer = null;
    startExtBusLoop();
  }, delayMs);
}

async function startExtBusLoop() {
  if (extBusLoopActive) return;
  const pairing = await loadPairing();
  if (!pairing) return;
  let lastAttemptedPairing = pairing;
  extBusLoopActive = true;
  try {
    while (extBusLoopActive) {
      const curPairing = await loadPairing();
      if (!curPairing) {
        extBusClientId = "";
        break;
      }
      lastAttemptedPairing = curPairing;
      if (!extBusClientId) {
        const reg = await registerExtBus({
          clientName: curPairing.name || "AI浏览器助手",
          version: EXTENSION_VERSION,
          tools: EXT_BUS_TOOLS,
        });
        extBusClientId = (reg && reg.client_id) || "";
        await applyNotificationsFromServer(reg, { refreshIfChangedOnly: false });
      }
      const cachedNotif = await getCachedNotifications();
      const notifSeq = cachedNotif && typeof cachedNotif.notifSeq === "number" ? cachedNotif.notifSeq : 0;
      const polled = await pollExtBus({ clientId: extBusClientId, timeoutSec: 15, notifSeq });
      await applyNotificationsFromServer(polled, { refreshIfChangedOnly: true });
      const invs = (polled && Array.isArray(polled.invocations)) ? polled.invocations : [];
      for (const inv of invs) {
        await answerExtBusInvocation(inv);
      }
    }
  } catch (err) {
    if (err instanceof RouterError && err.status === 404) {
      extBusClientId = "";
      scheduleExtBusRestart(1500);
    } else if (err instanceof RouterError && isReinheritableAuthError(err)) {
      extBusClientId = "";
      trySilentReinheritOn401({
        failedToken: lastAttemptedPairing ? lastAttemptedPairing.token : "",
        failedOrigin: lastAttemptedPairing ? lastAttemptedPairing.routerOrigin : "",
        error: err,
      })
        .then((healed) => {
          if (healed && healed.ok && healed.pairing) {
            scheduleExtBusRestart(500);
            syncVaultShieldState({ forceProfile: true }).catch(() => {});
          } else {
            scheduleExtBusRestart(8000);
          }
        })
        .catch(() => {
          scheduleExtBusRestart(8000);
        });
    } else {
      scheduleExtBusRestart(8000);
    }
  } finally {
    extBusLoopActive = false;
  }
}

// ---------- Pre-flight Route Policy Guard & Page Diagnose ----------

async function syncGuardProtectedList(force = false) {
  const pairing = await loadPairing();
  if (!pairing) return null;
  const got = await chrome.storage.session.get(GUARD_PROTECTED_CACHE_KEY);
  const cached = got && got[GUARD_PROTECTED_CACHE_KEY];
  if (!force && cached && Date.now() - Number(cached.ts || 0) < GUARD_SYNC_TTL_MS) {
    return cached;
  }
  try {
    const res = await fetchGuardProtectedList();
    const payload = {
      ts: Date.now(),
      lockedDomains: Array.isArray(res.locked_domains) ? res.locked_domains : [],
      highRiskDomains: Array.isArray(res.high_risk_domains) ? res.high_risk_domains : [],
      groups: extractRouterProtectedGroups(res),
    };
    await chrome.storage.session.set({ [GUARD_PROTECTED_CACHE_KEY]: payload });
    return payload;
  } catch {
    return cached || null;
  }
}

async function maybeRunPreflightGuard(tabId, rawUrl) {
  if (!rawUrl || rawUrl.startsWith("chrome-extension://") || rawUrl.startsWith("chrome://") || rawUrl.startsWith("edge://")) {
    return false;
  }
  const pairing = await loadPairing();
  if (!pairing) return false;
  const host = inspectableHost(rawUrl, pairing.routerOrigin);
  if (!host) return false;

  const protectedCache = await syncGuardProtectedList(false);
  const locked = (protectedCache && protectedCache.lockedDomains) || [];
  const highRisk = (protectedCache && protectedCache.highRiskDomains) || [];
  const routerGroups = (protectedCache && protectedCache.groups) || null;
  if (!isProtectedDomain(host, locked, highRisk, routerGroups)) {
    return false;
  }

  const allowGot = await chrome.storage.session.get(GUARD_ALLOW_ONCE_KEY);
  if (isLocalAllowOnceActive(allowGot && allowGot[GUARD_ALLOW_ONCE_KEY], host, Date.now())) {
    return false;
  }

  const dedupKey = `${tabId}:${rawUrl}`;
  if (preflightInflight.get(tabId) === dedupKey) return false;
  preflightInflight.set(tabId, dedupKey);
  setTimeout(() => {
    if (preflightInflight.get(tabId) === dedupKey) preflightInflight.delete(tabId);
  }, 2500);

  try {
    const grp = findHighRiskGroup(host, routerGroups);
    const pf = await guardPreflight(host, {
      relatedDomains: grp ? grp.domains : [],
      highRiskHint: !!grp,
      serviceGroup: grp ? grp.name : "",
    });
    if (!shouldInterceptPreflight(pf, { strictHighRisk: true })) {
      return false;
    }
    const token = `guard_block_${tabId}_${Date.now()}`;
    await chrome.storage.session.set({
      [token]: {
        targetUrl: rawUrl,
        domain: normalizeDomain(host),
        preflight: pf,
        ts: Date.now(),
      },
    });
    const guardUrl = chrome.runtime.getURL(`src/guard/guard.html?k=${encodeURIComponent(token)}`);
    await chrome.tabs.update(tabId, { url: guardUrl });
    return true;
  } catch {
    return false;
  }
}

async function collectSanitizedTabTelemetry(tabId) {
  try {
    const injected = await guardedExecuteScript({
      target: { tabId },
      func: () => {
        const failed = [];
        const seen = new Set();
        try {
          const entries = performance.getEntriesByType("resource") || [];
          for (const e of entries.slice(-80)) {
            let h = "";
            try {
              h = new URL(e.name).hostname.toLowerCase();
            } catch {
              continue;
            }
            if (!h || seen.has(h)) continue;
            const status = typeof e.responseStatus === "number" ? e.responseStatus : 0;
            const failedFlag = status >= 400 || (e.duration > 6000 && e.transferSize === 0);
            if (failedFlag) {
              seen.add(h);
              failed.push({
                host: h,
                status_code: status,
                error_type: status >= 400 ? `http_${status}` : "timeout",
              });
              if (failed.length >= 16) break;
            }
          }
        } catch {
          /* ignore */
        }
        const textSample = (document.body && document.body.innerText ? document.body.innerText : "").slice(0, 4000);
        return { failed, textSample };
      },
    });
    const result = (injected && injected[0] && injected[0].result) || null;
    const failedRequests = (result && Array.isArray(result.failed)) ? result.failed : [];
    const errorSignals = extractSanitizedPageErrorSignals(result && result.textSample);
    return { failedRequests, errorSignals };
  } catch {
    return { failedRequests: [], errorSignals: [] };
  }
}

async function runContextPageDiagnose(tab, host) {
  await flashBadge(tab.id, "诊", "#2563eb", `正在诊断 ${host}...`);
  const { failedRequests, errorSignals } = await collectSanitizedTabTelemetry(tab.id);
  try {
    const result = await guardDiagnose({
      url: tab.url || "",
      domain: host,
      failedRequests,
      errorSignals,
    });
    await chrome.storage.session.set({
      [GUARD_DIAG_RESULT_KEY]: {
        ts: Date.now(),
        sourceTabId: tab.id,
        errorSignals,
        result,
      },
    });
    await chrome.tabs.create({ url: chrome.runtime.getURL("src/guard/diagnose.html") });
    await flashBadge(tab.id, "好", "#2e8540", `诊断完成：${result.root_cause_title || host}`);
  } catch (err) {
    await chrome.storage.session.set({
      [GUARD_DIAG_RESULT_KEY]: {
        ts: Date.now(),
        sourceTabId: tab.id,
        errorSignals,
        result: null,
        error: (err && err.message) || "连接路由器诊断失败",
      },
    });
    await chrome.tabs.create({ url: chrome.runtime.getURL("src/guard/diagnose.html") });
    await flashBadge(tab.id, "!", "#c62828", "诊断失败，请检查路由器连接");
  }
}

async function syncRouterHandshake(force = false) {
  const pairing = await loadPairing();
  if (!pairing) return null;
  if (!force) {
    const got = await chrome.storage.session.get(HANDSHAKE_CACHE_KEY).catch(() => ({}));
    const cached = got && got[HANDSHAKE_CACHE_KEY];
    if (cached && cached.routerOrigin === pairing.routerOrigin && Date.now() - Number(cached.ts || 0) < HANDSHAKE_SYNC_TTL_MS) {
      return cached.handshake || null;
    }
  }
  if (handshakeSyncInflight) return handshakeSyncInflight;
  handshakeSyncInflight = (async () => {
    try {
      const handshake = await fetchClientHandshake(pairing);
      await chrome.storage.session.set({
        [HANDSHAKE_CACHE_KEY]: {
          ts: Date.now(),
          routerOrigin: pairing.routerOrigin,
          handshake,
        },
      }).catch(() => {});
      return handshake;
    } catch {
      return null;
    } finally {
      handshakeSyncInflight = null;
    }
  })();
  return handshakeSyncInflight;
}

// ---------- Zero-Injection AI Vault Shield Runtime (ADR-061) ----------

async function syncVaultExitProfile(force = false) {
  const pairing = await loadPairing();
  if (!pairing) {
    await chrome.storage.session.remove(AI_VAULT_EXIT_PROFILE_CACHE_KEY).catch(() => {});
    return null;
  }
  if (!force) {
    const got = await chrome.storage.session.get(AI_VAULT_EXIT_PROFILE_CACHE_KEY).catch(() => ({}));
    const cached = got && got[AI_VAULT_EXIT_PROFILE_CACHE_KEY];
    if (
      cached &&
      cached.routerOrigin === pairing.routerOrigin &&
      Date.now() - Number(cached.ts || 0) < VAULT_EXIT_PROFILE_TTL_MS
    ) {
      return cached.profile || null;
    }
  }
  if (vaultExitProfileInflight) return vaultExitProfileInflight;
  vaultExitProfileInflight = (async () => {
    try {
      const raw = await fetchExitProfile();
      const profile = normalizeExitProfile(raw);
      await chrome.storage.session
        .set({
          [AI_VAULT_EXIT_PROFILE_CACHE_KEY]: {
            ts: Date.now(),
            routerOrigin: pairing.routerOrigin,
            profile,
          },
        })
        .catch(() => {});
      return profile;
    } catch {
      return null;
    } finally {
      vaultExitProfileInflight = null;
    }
  })();
  return vaultExitProfileInflight;
}

async function refreshVaultExtensionScan() {
  try {
    const scan = await scanThirdPartyExtensions(chrome.management, chrome.runtime.id, {
      permissionsApi: chrome.permissions,
    });
    await chrome.storage.session
      .set({ [AI_VAULT_EXT_SCAN_CACHE_KEY]: { ts: Date.now(), ...scan } })
      .catch(() => {});
    return scan;
  } catch {
    return { granted: false, extensions: [], enabledCount: 0, highRiskEnabledCount: 0 };
  }
}

async function applyVaultBadgeToTab(tabId, { pairing = null, forceProfile = false } = {}) {
  const [activePairing, exitProfile, extScan] = await Promise.all([
    pairing !== null ? Promise.resolve(pairing) : loadPairing(),
    syncVaultExitProfile(forceProfile),
    refreshVaultExtensionScan(),
  ]);
  const health = evaluateVaultHealth({
    pairing: activePairing,
    exitProfile,
    browserTimeZone: getLocalBrowserTimeZone(),
    riskyExtensions: extScan.granted ? extScan.extensions : [],
  });
  const badge = vaultBadgeFor(health, exitProfile);
  if (badge) {
    await flashBadge(tabId, badge.text, badge.color, badge.title);
  }
  return { health, exitProfile, extScan };
}

function bindVaultManagementListeners() {
  if (vaultManagementListenersBound) return;
  if (!chrome.management || !chrome.management.onInstalled) return;
  vaultManagementListenersBound = true;
  const onExtEvent = () => {
    loadVaultSettings(chrome.storage.local)
      .then((settings) => {
        if (!settings.enabled) return;
        return syncVaultShieldState({ forceProfile: false });
      })
      .catch(() => {});
  };
  chrome.management.onInstalled.addListener(onExtEvent);
  chrome.management.onEnabled.addListener(onExtEvent);
  chrome.management.onDisabled.addListener(onExtEvent);
  chrome.management.onUninstalled.addListener(onExtEvent);
}

async function checkVaultPitfallForTab(tab, candidateUrl = "") {
  const url = String(candidateUrl || (tab && tab.url) || "");
  const isClearData = isClearBrowserDataUrl(url);
  const isIncognito = Boolean(tab && tab.incognito);
  if (!isClearData && !isIncognito) return;

  const vault = await loadVaultSettings(chrome.storage.local).catch(() => ({ enabled: false }));
  if (!vault.enabled) return;

  if (isClearData) {
    await maybeNotifyVaultPitfall({ kind: "clear_browser_data", vaultEnabled: true }).catch(() => {});
  }
  if (isIncognitoVaultRisk({ vaultEnabled: vault.enabled, incognito: isIncognito })) {
    await maybeNotifyVaultPitfall({ kind: "incognito", vaultEnabled: true }).catch(() => {});
  }
}

async function checkVaultIncognitoWindows(vaultEnabled) {
  if (!vaultEnabled || !chrome.windows || typeof chrome.windows.getAll !== "function") return;
  try {
    const wins = await chrome.windows.getAll();
    const hasIncognito = Array.isArray(wins) && wins.some((w) => w && w.incognito === true);
    if (hasIncognito) {
      await maybeNotifyVaultPitfall({ kind: "incognito", vaultEnabled: true }).catch(() => {});
    }
  } catch {
    /* ignore */
  }
}

async function syncVaultShieldState({ forceProfile = false } = {}) {
  bindVaultManagementListeners();
  let [settings, pairing] = await Promise.all([
    loadVaultSettings(chrome.storage.local),
    loadPairing(),
  ]);
  const [exitProfile, extScan] = await Promise.all([
    syncVaultExitProfile(forceProfile),
    refreshVaultExtensionScan(),
  ]);
  if (pairing && shouldAutoEnableVaultShield({ settings, exitProfile })) {
    settings = await saveVaultSettings({ enabled: true, userExplicitlyDisabled: false }, chrome.storage.local).catch(
      () => settings,
    );
  }
  if (settings.enabled) {
    await checkVaultIncognitoWindows(true);
  }
  const health = evaluateVaultHealth({
    pairing,
    exitProfile,
    browserTimeZone: getLocalBrowserTimeZone(),
    riskyExtensions: extScan.granted ? extScan.extensions : [],
  });
  await refreshAllTabs(false).catch(() => {});
  return { ok: true, settings, exitProfile, extScan, health };
}

if (chrome.permissions && chrome.permissions.onAdded) {
  chrome.permissions.onAdded.addListener(() => {
    bindVaultManagementListeners();
    syncVaultShieldState({ forceProfile: false }).catch(() => {});
  });
}
if (chrome.permissions && chrome.permissions.onRemoved) {
  chrome.permissions.onRemoved.addListener((removed) => {
    const perms = (removed && Array.isArray(removed.permissions)) ? removed.permissions : [];
    if (perms.includes("management")) {
      vaultManagementListenersBound = false;
    }
    syncVaultShieldState({ forceProfile: false }).catch(() => {});
  });
}

async function syncRouterBranding({ force = false, routerOrigin = "" } = {}) {
  const pairing = await loadPairing().catch(() => null);
  const origin = String(routerOrigin || (pairing && pairing.routerOrigin) || "").trim();
  if (!origin) {
    await clearCachedBranding().catch(() => {});
    return { ...DEFAULT_BRANDING };
  }
  let hasHostPerm = true;
  if (chrome.permissions && typeof chrome.permissions.contains === "function") {
    try {
      const cleanOrigin = new URL(origin).origin;
      hasHostPerm = await chrome.permissions.contains({ origins: [`${cleanOrigin}/*`] });
    } catch {
      hasHostPerm = false;
    }
  }
  if (!hasHostPerm) {
    return loadCachedBranding(chrome.storage.local, { expectedOrigin: origin }).catch(() => ({ ...DEFAULT_BRANDING }));
  }
  return fetchRouterBranding(origin, { force }).catch(() =>
    loadCachedBranding(chrome.storage.local, { expectedOrigin: origin }).catch(() => ({ ...DEFAULT_BRANDING })),
  );
}

// ---------- Unified Message Router ----------

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !sender || sender.id !== chrome.runtime.id) return false;

  if (msg.type === "inspection") {
    (async () => {
      const { tabId, host, result } = msg;
      if (host && result) {
        await chrome.storage.session.set({ [CACHE_PREFIX + host]: { ts: Date.now(), result } });
      }
      if (typeof tabId === "number") await applyBadge(tabId, result);
      sendResponse({ ok: true });
    })();
    return true;
  }
  if (msg.type === "poll-notifications") {
    (async () => {
      const payload = await pollNotifications(!!msg.force);
      sendResponse({ ok: true, payload });
    })();
    return true;
  }
  if (msg.type === "notifications-updated") {
    (async () => {
      if (msg.payload) await chrome.storage.session.set({ [NOTIF_STORAGE_KEY]: msg.payload });
      await refreshActive(false);
      sendResponse({ ok: true });
    })();
    return true;
  }
  if (msg.type === "open-router-verify") {
    (async () => {
      const pairing = await loadPairing();
      if (!pairing) {
        sendResponse({ ok: false });
        return;
      }
      const loc = (msg.loc && msg.loc.target_tab)
        ? msg.loc
        : { target_tab: "settings", target_sub_tab: "policy", target_selector: "#domainSlotRulesCard" };
      const url = jumpURL(pairing.routerOrigin, loc) || `${pairing.routerOrigin}/#overview`;
      await chrome.tabs.create({ url });
      sendResponse({ ok: true });
    })();
    return true;
  }
  if (msg.type === "capsule-check-tab") {
    (async () => {
      const tab = typeof msg.tabId === "number" ? await chrome.tabs.get(msg.tabId).catch(() => null) : null;
      if (tab) await refreshTab(tab, !!msg.force, { evaluateCapsule: true });
      sendResponse({ ok: true });
    })();
    return true;
  }
  if (msg.type === "start-code-free-pair") {
    (async () => {
      try {
        const res = await startCodeFreePairInBackground({
          candidates: msg.candidates,
          rawName: msg.rawName,
          explicitName: !!msg.explicitName,
        });
        sendResponse(res);
      } catch (err) {
        sendResponse({ ok: false, error: (err && err.message) || "发起授权失败，请重试" });
      }
    })();
    return true;
  }
  if (msg.type === "cancel-code-free-pair") {
    (async () => {
      await clearPendingPair(chrome.storage.local).catch(() => {});
      await stopPendingPairPolling();
      await chrome.storage.session.remove(PENDING_PAIR_NOTICE_KEY).catch(() => {});
      sendResponse({ ok: true });
    })();
    return true;
  }
  if (msg.type === "check-pending-pair") {
    (async () => {
      await ensurePendingPairPolling();
      const pollRes = await runPendingPairPoll();
      const [pending, pairing] = await Promise.all([
        loadPendingPair(chrome.storage.local).catch(() => null),
        loadPairing().catch(() => null),
      ]);
      sendResponse({ ok: true, pollRes, pending, pairing });
    })();
    return true;
  }
  if (msg.type === "route-card-lock") {
    (async () => {
      const pairing = await loadPairing();
      const domain = normalizeDomain(msg.domain || "");
      if (!pairing) {
        sendResponse({ ok: false, error: "浏览器助手尚未与路由器配对，请先点击工具栏图标配对。" });
        return;
      }
      if (!domain) {
        sendResponse({ ok: false, error: "当前页面不支持锁定出口线路。" });
        return;
      }
      const res = await performSafeResidentialLock(domain);
      const cardData = await fetchRouteDetailsCardData(domain, {
        pairing,
        force: true,
        notice: res.detail || res.error || "",
        noticeTone: res.ok ? (res.tone || "ok") : "error",
      });
      if (sender && sender.tab && typeof sender.tab.id === "number" && res.ok) {
        await flashBadge(sender.tab.id, "锁", res.tone === "warn" ? "#d97706" : "#2e8540", res.detail);
        setTimeout(() => {
          refreshTab(sender.tab, true).catch(() => {});
        }, 1500);
      }
      sendResponse(res.ok ? { ok: true, cardData } : { ok: false, error: res.error, cardData });
    })();
    return true;
  }
  if (msg.type === "route-card-probe-webrtc") {
    (async () => {
      const policyState = await readWebRTCProtectionState().catch(() => null);
      if (policyState && policyState.protected) {
        sendResponse({ ok: true, webrtcStatus: resolveEffectiveWebRTCStatus(null, policyState) });
        return;
      }
      const tab = sender && sender.tab ? sender.tab : null;
      const tabUrl = String((tab && tab.url) || "");
      const isHttpWebPage = /^https?:\/\//i.test(tabUrl);
      let probeRes = null;
      if (isHttpWebPage && tab && typeof tab.id === "number" && chrome.scripting && chrome.scripting.executeScript) {
        try {
          const injected = await guardedExecuteScript(
            {
              target: { tabId: tab.id },
              func: runLocalWebRTCProbeInPage,
              args: [150],
            },
            tabUrl,
          );
          probeRes = (injected && injected[0] && injected[0].result) || null;
        } catch {
          probeRes = null;
        }
      }
      const kernelLock =
        !(policyState && policyState.permissionGranted) && !isWebPageWebRTCLeakProbe(probeRes)
          ? await probeKernelWebRTCLock({ timeoutMs: 350 }).catch(() => null)
          : null;
      sendResponse({
        ok: true,
        webrtcStatus: resolveEffectiveWebRTCStatus(probeRes, policyState, kernelLock),
      });
    })();
    return true;
  }
  if (msg.type === "route-card-copy-diag") {
    (async () => {
      const pairing = await loadPairing();
      const tab = sender && sender.tab ? sender.tab : null;
      const host = normalizeDomain(msg.domain || "") ||
        (tab ? inspectableHost(tab.url || "", pairing ? pairing.routerOrigin : "") : "");
      const protectedCache = pairing ? await syncGuardProtectedList(false).catch(() => null) : null;
      const routerGroups = (protectedCache && protectedCache.groups) || null;
      const grp = host ? findHighRiskGroup(host, routerGroups) : null;
      const [preflightRes, inspectRes, exitProfile, telemetry] = await Promise.all([
        pairing && host
          ? guardPreflight(host, {
              relatedDomains: grp ? grp.domains : [],
              highRiskHint: !!grp,
              serviceGroup: grp ? grp.name : "",
            }).catch(() => null)
          : Promise.resolve(null),
        pairing && host ? cachedInspect(host, false).catch(() => null) : Promise.resolve(null),
        pairing ? syncVaultExitProfile(false).catch(() => null) : Promise.resolve(null),
        tab && typeof tab.id === "number"
          ? collectSanitizedTabTelemetry(tab.id).catch(() => ({ failedRequests: [], errorSignals: [] }))
          : Promise.resolve({ failedRequests: [], errorSignals: [] }),
      ]);
      const text = formatSanitizedDiagText({
        host,
        preflight: preflightRes,
        inspectResult: inspectRes,
        exitProfile,
        routerGroups,
        failedRequests: telemetry.failedRequests,
        errorSignals: telemetry.errorSignals,
        paired: Boolean(pairing),
        browserTimeZone: getLocalBrowserTimeZone(),
        browserLanguage: getLocalBrowserLanguage(),
        webrtcStatus: msg.webrtcStatus || null,
        timestamp: new Date().toISOString().replace("T", " ").slice(0, 19),
      });
      sendResponse({ ok: true, text });
    })();
    return true;
  }
  if (msg.type === "guard_refresh_protected") {
    syncGuardProtectedList(true)
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }
  if (msg.type === "run-page-diagnose") {
    (async () => {
      const tab = typeof msg.tabId === "number" ? await chrome.tabs.get(msg.tabId).catch(() => null) : null;
      const pairing = await loadPairing().catch(() => null);
      if (!tab || !pairing) {
        sendResponse({ ok: false });
        return;
      }
      const host = normalizeDomain(msg.host || "") || inspectableHost(tab.url || "", pairing.routerOrigin);
      if (!host) {
        sendResponse({ ok: false });
        return;
      }
      await runContextPageDiagnose(tab, host);
      sendResponse({ ok: true });
    })();
    return true;
  }
  if (msg.type === "collect-related-domains") {
    (async () => {
      try {
        const pairing = await loadPairing().catch(() => null);
        if (!pairing) {
          sendResponse({ ok: false, error: "尚未与路由器配对" });
          return;
        }
        let tab = typeof msg.tabId === "number" ? await chrome.tabs.get(msg.tabId).catch(() => null) : null;
        if (!tab) {
          const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => []);
          tab = tabs && tabs[0] ? tabs[0] : null;
        }
        const host =
          normalizeDomain(msg.host || "") ||
          (tab ? inspectableHost(tab.url || "", pairing.routerOrigin) : "");
        if (!host) {
          sendResponse({
            ok: true,
            mode: "none",
            injected: false,
            degraded: false,
            host: "",
            failedDomains: [],
            otherDomains: [],
            splitCount: 0,
            failedCount: 0,
          });
          return;
        }

        const vault = await loadVaultSettings(chrome.storage.local).catch(() => ({ enabled: false }));
        let preflight = msg.preflight || null;
        if (!preflight) {
          const protectedCache = await syncGuardProtectedList(false).catch(() => null);
          const routerGroups = (protectedCache && protectedCache.groups) || null;
          const grp = findHighRiskGroup(host, routerGroups);
          preflight = await guardPreflight(host, {
            relatedDomains: grp ? grp.domains : [],
            highRiskHint: Boolean(grp),
            serviceGroup: grp ? grp.name : "",
          }).catch(() => null);
        }
        const primaryInspect = msg.inspectResult || (await cachedInspect(host, false).catch(() => null));

        const result = await collectRelatedDomainsFlow({
          pageHost: host,
          routerOrigin: pairing.routerOrigin,
          vaultEnabled: Boolean(vault.enabled),
          tabUrl: (tab && tab.url) || "",
          preflight,
          primaryInspect,
          runPageCollector:
            tab && typeof tab.id === "number"
              ? async () => {
                  const injected = await guardedExecuteScript(
                    {
                      target: { tabId: tab.id },
                      func: () => {
                        try {
                          const entries = performance.getEntriesByType("resource") || [];
                          return entries
                            .slice(-250)
                            .map((e) => {
                              let h = "";
                              try {
                                h = new URL(e.name).hostname.toLowerCase();
                              } catch {
                                h = "";
                              }
                              return {
                                host: h,
                                responseStatus: typeof e.responseStatus === "number" ? e.responseStatus : 0,
                                transferSize: typeof e.transferSize === "number" ? e.transferSize : 0,
                                duration: Math.round(Number(e.duration) || 0),
                              };
                            })
                            .filter((item) => Boolean(item.host));
                        } catch {
                          return [];
                        }
                      },
                    },
                    tab.url || host,
                  );
                  if (!injected || !injected[0] || !Array.isArray(injected[0].result)) return null;
                  return injected[0].result;
                }
              : null,
          fetchRecentDomains: (sec) => fetchRecentDomains(sec),
          inspectDomainsBatch: (domains) => inspectDomainsBatch(domains),
          sinceSec: Number(msg.sinceSec) || 120,
        });
        if (
          tab &&
          typeof tab.id === "number" &&
          !vault.enabled &&
          isDirectOrUnassignedRoute(primaryInspect) &&
          Array.isArray(result.failedDomains) &&
          result.failedDomains.length > 0
        ) {
          await flashBadge(tab.id, "?", "#d97706", `检测到 ${host} 存在异常关联域，点击图标可一键切换固定出口`);
        }
        sendResponse(result);
      } catch (err) {
        sendResponse({ ok: false, error: (err && err.message) || "采集关联域名失败" });
      }
    })();
    return true;
  }
  if (msg.type === "branding-sync") {
    syncRouterBranding({ force: Boolean(msg.force), routerOrigin: msg.routerOrigin || "" })
      .then((branding) => sendResponse({ ok: true, branding }))
      .catch(() => sendResponse({ ok: false, branding: { ...DEFAULT_BRANDING } }));
    return true;
  }
  if (msg.type === "vault-sync") {
    syncVaultShieldState({ forceProfile: Boolean(msg.forceProfile) })
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: (err && err.message) || "同步安全舱状态失败" }));
    return true;
  }
  if (msg.type === "vault-disable-extension") {
    (async () => {
      try {
        const res = await disableThirdPartyExtension(msg.extId, chrome.management);
        if (!res.ok) {
          sendResponse(res);
          return;
        }
        const synced = await syncVaultShieldState({ forceProfile: false });
        sendResponse({ ok: true, extScan: synced.extScan, health: synced.health });
      } catch (err) {
        sendResponse({ ok: false, error: (err && err.message) || "禁用插件失败" });
      }
    })();
    return true;
  }
  return false;
});

autoBootstrapZeroTouch().catch(() => {});
startExtBusLoop();
syncGuardProtectedList(false).catch(() => {});
syncRouterHandshake(false).catch(() => {});
bindVaultManagementListeners();
syncVaultShieldState({ forceProfile: false }).catch(() => {});
ensurePendingPairPolling()
  .then((active) => {
    if (active) return runPendingPairPoll();
  })
  .catch(() => {});
