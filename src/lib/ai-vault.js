// Zero-Injection AI Vault Shield (ADR-061).
// Pure helpers + Chrome MV3 storage/management adapters.
// Pure-white architecture: ZERO hardcoded external domains and ZERO proxy-tool keyword regexes.

import {
  domainMatchesPattern,
  mergeRouterProtectedGroups,
  normalizeDomain,
  OVERSEAS_AI_MAIN_SITES,
  OVERSEAS_AI_PROTECTED_DOMAINS,
} from "./ai-sites-catalog.js";
import {
  areTimezonesEquivalent,
  canonicalizeIanaTimezone,
  parseRecommendedLanguages,
} from "./env-evaluator.js";
import {
  AI_VAULT_EXIT_PROFILE_CACHE_KEY,
  AI_VAULT_EXT_SCAN_CACHE_KEY,
  AI_VAULT_PITFALL_COOLDOWN_KEY,
  AI_VAULT_SETTINGS_KEY,
} from "./storage-keys.js";

export {
  AI_VAULT_EXIT_PROFILE_CACHE_KEY,
  AI_VAULT_EXT_SCAN_CACHE_KEY,
  AI_VAULT_PITFALL_COOLDOWN_KEY,
  AI_VAULT_SETTINGS_KEY,
  areTimezonesEquivalent,
  canonicalizeIanaTimezone,
  OVERSEAS_AI_MAIN_SITES,
  OVERSEAS_AI_PROTECTED_DOMAINS,
};
export const VAULT_PITFALL_COOLDOWN_MS = 60 * 1000;
export const VAULT_MANAGEMENT_PERMISSION = "management";

export const DEFAULT_VAULT_SETTINGS = Object.freeze({
  enabled: false,
  userExplicitlyDisabled: false,
  dailyReverseGuide: true,
  dailyReverseGuideMuteUntil: 0,
});

function defaultPermissionsApi() {
  return typeof chrome !== "undefined" && chrome.permissions ? chrome.permissions : null;
}

export function extractHostname(urlOrHost) {
  const raw = String(urlOrHost || "").trim();
  if (!raw) return "";
  if (raw.includes("://")) {
    try {
      const u = new URL(raw);
      if (u.protocol !== "http:" && u.protocol !== "https:") return "";
      return normalizeDomain(u.hostname);
    } catch {
      return "";
    }
  }
  const cleaned = raw.replace(/^[*.\s]+/, "").split(/[/?#:]/)[0];
  return normalizeDomain(cleaned);
}

export function normalizeVaultSettings(raw) {
  const src = raw && typeof raw === "object" ? raw : {};
  return {
    enabled: Boolean(src.enabled),
    userExplicitlyDisabled: Boolean(src.userExplicitlyDisabled),
    dailyReverseGuide: src.dailyReverseGuide === undefined ? true : Boolean(src.dailyReverseGuide),
    dailyReverseGuideMuteUntil: Number.isFinite(Number(src.dailyReverseGuideMuteUntil))
      ? Math.max(0, Math.floor(Number(src.dailyReverseGuideMuteUntil)))
      : 0,
  };
}

// shouldAutoEnableVaultShield returns true when connected to a healthy fixed-exit environment
// and the user has NOT explicitly turned off the AI Vault Shield manually.
export function shouldAutoEnableVaultShield({ settings = null, exitProfile = null } = {}) {
  const st = normalizeVaultSettings(settings);
  if (st.enabled || st.userExplicitlyDisabled) return false;
  const profile = normalizeExitProfile(exitProfile);
  if (!profile) return false;
  return Boolean(profile.bound && profile.online && !profile.drifted);
}

export async function loadVaultSettings(storage = chrome.storage.local) {
  if (!storage || typeof storage.get !== "function") return { ...DEFAULT_VAULT_SETTINGS };
  try {
    const got = await storage.get(AI_VAULT_SETTINGS_KEY);
    return normalizeVaultSettings(got && got[AI_VAULT_SETTINGS_KEY]);
  } catch {
    return { ...DEFAULT_VAULT_SETTINGS };
  }
}

export async function saveVaultSettings(patch, storage = chrome.storage.local) {
  const current = await loadVaultSettings(storage);
  const next = normalizeVaultSettings({ ...current, ...(patch || {}) });
  if (storage && typeof storage.set === "function") {
    await storage.set({ [AI_VAULT_SETTINGS_KEY]: next });
  }
  return next;
}

// ---------- 1. Zero-Injection Gate (ADR-061, 100% Router Dynamic List Driven) ----------

function collectDynamicMainDomains(routerGroups = null, extraDomains = []) {
  const groups = mergeRouterProtectedGroups(routerGroups);
  const out = new Set();
  for (const g of groups) {
    if (g.isAiPlatform === false) continue;
    const mains = Array.isArray(g.mainDomains) && g.mainDomains.length > 0 ? g.mainDomains : g.domains || [];
    for (const d of mains) {
      const norm = normalizeDomain(d);
      if (norm) out.add(norm);
    }
  }
  for (const d of Array.isArray(extraDomains) ? extraDomains : []) {
    const norm = normalizeDomain(d);
    if (norm) out.add(norm);
  }
  return Array.from(out);
}

function collectDynamicProtectedDomains(routerGroups = null, extraDomains = []) {
  const groups = mergeRouterProtectedGroups(routerGroups);
  const out = new Set();
  for (const g of groups) {
    for (const d of g.domains || []) {
      const norm = normalizeDomain(d);
      if (norm) out.add(norm);
    }
  }
  for (const d of Array.isArray(extraDomains) ? extraDomains : []) {
    const norm = normalizeDomain(d);
    if (norm) out.add(norm);
  }
  return Array.from(out);
}

export function isOverseasAiMainSite(urlOrHost, routerGroups = null, extraDomains = []) {
  const host = extractHostname(urlOrHost);
  if (!host) return false;
  const list = collectDynamicMainDomains(routerGroups, extraDomains);
  return list.some((d) => domainMatchesPattern(host, d));
}

export function isOverseasAiSite(urlOrHost, routerGroups = null, extraDomains = []) {
  const host = extractHostname(urlOrHost);
  if (!host) return false;
  const list = collectDynamicProtectedDomains(routerGroups, extraDomains);
  return list.some((d) => domainMatchesPattern(host, d));
}

// shouldBlockPageInjection enforces strict Zero-Injection in Vault Mode:
// - When Vault Mode is enabled, ALL page script/DOM injections into web tabs are blocked
//   (100% invisible on protected sites and all vault browsing).
// - Even outside Vault Mode, callers can pass { onlyBlockAiSites: true, routerGroups } to guard router-defined sites.
export function shouldBlockPageInjection({
  vaultEnabled = false,
  urlOrHost = "",
  onlyBlockAiSites = false,
  routerGroups = null,
  extraDomains = [],
} = {}) {
  if (!vaultEnabled) {
    return { blocked: false, reason: "" };
  }
  const host = extractHostname(urlOrHost);
  const matchedProtected = isOverseasAiSite(host, routerGroups, extraDomains);
  if (onlyBlockAiSites && host && !matchedProtected) {
    return { blocked: false, reason: "" };
  }
  return {
    blocked: true,
    reason: matchedProtected ? "vault_zero_injection_ai_site" : "vault_zero_injection_mode",
  };
}

// ---------- 2. Exit Profile Normalization & Traffic-Light Health ----------

export function normalizeExitProfile(raw) {
  if (!raw || typeof raw !== "object") return null;
  const src =
    raw.exit_profile && typeof raw.exit_profile === "object"
      ? raw.exit_profile
      : raw.profile && typeof raw.profile === "object"
        ? raw.profile
        : raw;

  const countryCode = String(src.country_code || src.countryCode || src.exit_country || src.country || "")
    .trim()
    .toUpperCase();
  const countryName = String(src.country_name || src.countryName || src.region_label || "").trim();
  const city = String(src.city || src.exit_city || src.region || "").trim();
  const ianaTimezone = String(src.iana_timezone || src.ianaTimezone || src.timezone || src.tz || "").trim();
  const recommendedLanguages = String(
    src.recommended_languages ||
      src.recommendedLanguages ||
      src.recommended_language ||
      src.recommendedLanguage ||
      src.accept_language ||
      src.language ||
      "",
  ).trim();
  const rawLangTags = Array.isArray(src.language_tags)
    ? src.language_tags
    : Array.isArray(src.languageTags)
      ? src.languageTags
      : [];
  const languageTags = parseRecommendedLanguages(recommendedLanguages, rawLangTags).tags;
  const exitIp = String(src.exit_ip || src.exitIp || src.ip || "").trim();
  const slotId = String(src.slot_id || src.slotId || src.outbound_id || src.id || "").trim();
  const slotLabel = String(src.slot_label || src.slotLabel || src.label || "").trim();
  const ipType = String(src.ip_type || src.ipType || src.attr || "").trim().toLowerCase();
  const pinTripped = String(src.pin_tripped || src.pinTripped || "").trim();
  const drifted = Boolean(src.drifted || src.drift_detected || pinTripped);
  const statusStr = String(src.status || "").trim().toLowerCase();
  const bound =
    typeof src.bound === "boolean"
      ? src.bound
      : Boolean(slotId || slotLabel || exitIp || countryCode || ianaTimezone);
  const online =
    typeof src.online === "boolean"
      ? src.online
      : typeof src.healthy === "boolean"
        ? src.healthy
        : statusStr
          ? statusStr === "ok" || statusStr === "online" || statusStr === "healthy" || statusStr === "ready"
          : bound;
  const isResidential =
    typeof src.is_residential === "boolean"
      ? src.is_residential
      : typeof src.isResidential === "boolean"
        ? src.isResidential
        : typeof src.residential === "boolean"
          ? src.residential
          : typeof src.fixed_residential === "boolean"
            ? src.fixed_residential
            : ipType === "residential" || ipType === "isp" || ipType === "static_residential";

  if (!bound && !countryCode && !ianaTimezone && !exitIp && !slotLabel && raw.ok !== true) {
    return null;
  }

  return {
    bound,
    online,
    drifted,
    pinTripped,
    isResidential,
    countryCode,
    countryName,
    city,
    ianaTimezone,
    recommendedLanguages,
    recommendedLanguage: recommendedLanguages,
    languageTags,
    exitIp,
    slotId,
    slotLabel,
    ipType,
    updatedAt: Number(src.updated_at || Date.now()) || Date.now(),
  };
}

export function formatExitProfileSummary(profile) {
  if (!profile || !profile.bound) return "未绑定指定固定出口";
  const parts = [];
  if (profile.countryCode) parts.push(profile.countryCode);
  if (profile.ianaTimezone) parts.push(profile.ianaTimezone);
  if (profile.drifted) {
    parts.push("出口已漂移");
  } else if (!profile.online) {
    parts.push("出口离线");
  } else if (profile.isResidential) {
    parts.push("指定固定出口在线");
  } else {
    parts.push("固定出口在线");
  }
  return parts.join(" · ");
}

export function evaluateVaultHealth({
  pairing = null,
  exitProfile = null,
  browserTimeZone = "",
  riskyExtensions = [],
} = {}) {
  const enabledRisky = Array.isArray(riskyExtensions)
    ? riskyExtensions.filter((e) => e && e.enabled)
    : [];
  const extClean = enabledRisky.length === 0;

  if (!pairing || !pairing.routerOrigin) {
    return {
      status: "red",
      code: "unpaired",
      headline: "未连接路由器",
      detail: "请先完成与路由器的配对，再启用安全舱护航。",
      checks: { exitOnline: false, noDrift: false, tzAligned: false, extClean },
      riskyEnabledCount: enabledRisky.length,
    };
  }

  const profile = normalizeExitProfile(exitProfile);
  if (!profile) {
    return {
      status: "red",
      code: "profile_unavailable",
      headline: "无法获取出口画像",
      detail: "路由器离线或尚未提供出口画像，请检查网络连接。",
      checks: { exitOnline: false, noDrift: false, tzAligned: false, extClean },
      riskyEnabledCount: enabledRisky.length,
    };
  }

  if (!profile.bound) {
    return {
      status: "red",
      code: "exit_unbound",
      headline: "未绑定固定出口",
      detail: "当前设备尚未绑定指定固定出口线路，请在路由器后台为本机分配线路。",
      checks: { exitOnline: false, noDrift: true, tzAligned: false, extClean },
      riskyEnabledCount: enabledRisky.length,
    };
  }

  if (!profile.online) {
    return {
      status: "red",
      code: "exit_offline",
      headline: "固定出口异常/离线",
      detail: `出口 ${profile.slotLabel || profile.countryCode || "线路"} 当前离线或不可达，已触发红灯警示。`,
      checks: { exitOnline: false, noDrift: !profile.drifted, tzAligned: false, extClean },
      riskyEnabledCount: enabledRisky.length,
      countryCode: profile.countryCode || "",
    };
  }

  if (profile.drifted) {
    return {
      status: "red",
      code: "ip_drifted",
      headline: "固定出口 IP 漂移",
      detail: "检测到指定固定出口 IP 发生漂移，请先在路由器后台核验线路。",
      checks: { exitOnline: true, noDrift: false, tzAligned: false, extClean },
      riskyEnabledCount: enabledRisky.length,
      countryCode: profile.countryCode || "",
    };
  }

  const localTz = String(browserTimeZone || "").trim();
  const tzAligned = Boolean(
    profile.ianaTimezone && localTz && areTimezonesEquivalent(profile.ianaTimezone, localTz),
  );

  if (!extClean) {
    return {
      status: "red",
      code: "risky_extensions",
      headline: `检测到 ${enabledRisky.length} 个第三方插件`,
      detail: "安全舱内存在未禁用的第三方浏览器插件，建议一键禁用以保持工作区环境隔离。",
      checks: { exitOnline: true, noDrift: true, tzAligned, extClean: false },
      riskyEnabledCount: enabledRisky.length,
      countryCode: profile.countryCode || "",
    };
  }

  if (!tzAligned) {
    return {
      status: "red",
      code: "timezone_mismatch",
      headline: "时区与出口未对齐",
      detail: `当前浏览器时区 ${localTz || "未知"} 与出口时区 ${profile.ianaTimezone || "未知"} 不一致，建议通过电脑助手启动安全舱以自动对齐原生时区。`,
      checks: { exitOnline: true, noDrift: true, tzAligned: false, extClean: true },
      riskyEnabledCount: 0,
      countryCode: profile.countryCode || "",
    };
  }

  return {
    status: "green",
    code: "ready",
    headline: "安全舱就绪",
    detail: formatExitProfileSummary(profile),
    checks: { exitOnline: true, noDrift: true, tzAligned: true, extClean: true },
    riskyEnabledCount: 0,
    countryCode: profile.countryCode || "",
  };
}

function extractTwoLetterCountryCode(health, exitProfile) {
  const profile = exitProfile ? normalizeExitProfile(exitProfile) : null;
  const raw = String(
    (health && health.countryCode) ||
      (profile && profile.countryCode) ||
      "",
  )
    .trim()
    .toUpperCase();
  return /^[A-Z]{2}$/.test(raw) ? raw : "";
}

export function vaultBadgeFor(health, exitProfile = null) {
  if (!health) return null;
  if (health.status === "green") {
    const cc = extractTwoLetterCountryCode(health, exitProfile);
    return {
      text: cc || "OK",
      color: "#2e8540",
      title: `AI 安全舱 · ${health.headline}\n${health.detail}`,
    };
  }
  return {
    text: "!",
    color: "#c62828",
    title: `AI 安全舱告警 · ${health.headline}\n${health.detail}`,
  };
}

// ---------- 3. Declarative Permission-Dimension Third-Party Extension Guard (optional chrome.management) ----------

const BROAD_HOST_PATTERNS = new Set([
  "<all_urls>",
  "*://*/*",
  "http://*/*",
  "https://*/*",
]);

// Classifies another installed browser extension strictly by its declared Chrome permissions
// and hostPermissions (zero proxy software names or brand keyword regexes).
export function classifyThirdPartyExtension(ext, selfId = "") {
  if (!ext || typeof ext !== "object") return null;
  if (ext.id && selfId && ext.id === selfId) return null;
  if (ext.type && ext.type !== "extension") return null;

  const perms = Array.isArray(ext.permissions)
    ? ext.permissions.map((p) => String(p || "").trim())
    : [];
  const hosts = Array.isArray(ext.hostPermissions)
    ? ext.hostPermissions.map((h) => String(h || "").trim())
    : [];

  const hasProxyPerm = perms.includes("proxy");
  const hasWebRequestPerm = perms.includes("webRequest") || perms.includes("webRequestBlocking");
  const hasBroadHostPerm = hosts.some((h) => BROAD_HOST_PATTERNS.has(h));

  let riskLevel = "medium";
  let riskReason = "工作区安全舱建议保持精简，避免多余第三方扩展干扰";
  const matchedDimensions = [];

  if (hasProxyPerm) matchedDimensions.push("proxy");
  if (hasWebRequestPerm) matchedDimensions.push("webRequest");
  if (hasBroadHostPerm) matchedDimensions.push("all_urls");

  if (hasProxyPerm) {
    riskLevel = "high";
    riskReason = "声明了网络配置控制权限（proxy），可能影响工作区路由策略一致性";
  } else if (hasWebRequestPerm) {
    riskLevel = "high";
    riskReason = "声明了网络请求监听/拦截权限（webRequest），可能干扰工作区连接";
  } else if (hasBroadHostPerm) {
    riskLevel = "high";
    riskReason = "声明了全站主机访问权限（<all_urls> / *://*/*），可能向工作区页面注入脚本";
  }

  return {
    id: String(ext.id || ""),
    name: String(ext.name || ext.shortName || ext.id || "未知插件").trim(),
    shortName: String(ext.shortName || ext.name || "").trim(),
    version: String(ext.version || "").trim(),
    enabled: Boolean(ext.enabled),
    mayDisable: ext.mayDisable !== false,
    riskLevel,
    riskReason,
    matchedDimensions,
  };
}

// requestManagementPermission MUST be called synchronously inside a user click gesture
// before any await so Chrome preserves the user gesture for optional "management" permission.
export function requestManagementPermission(permissionsApi = defaultPermissionsApi()) {
  if (!permissionsApi || typeof permissionsApi.request !== "function") {
    return Promise.resolve(false);
  }
  try {
    return Promise.resolve(permissionsApi.request({ permissions: [VAULT_MANAGEMENT_PERMISSION] }));
  } catch {
    return Promise.resolve(false);
  }
}

export async function hasManagementPermission(permissionsApi = defaultPermissionsApi()) {
  if (!permissionsApi || typeof permissionsApi.contains !== "function") {
    return typeof chrome !== "undefined" && Boolean(chrome.management && typeof chrome.management.getAll === "function");
  }
  try {
    return Boolean(await permissionsApi.contains({ permissions: [VAULT_MANAGEMENT_PERMISSION] }));
  } catch {
    return false;
  }
}

export async function scanThirdPartyExtensions(
  managementApi = typeof chrome !== "undefined" ? chrome.management : null,
  selfId = typeof chrome !== "undefined" && chrome.runtime ? chrome.runtime.id : "",
  { permissionsApi = null } = {},
) {
  if (permissionsApi && typeof permissionsApi.contains === "function") {
    const allowed = await hasManagementPermission(permissionsApi);
    if (!allowed) {
      return { granted: false, extensions: [], enabledCount: 0, highRiskEnabledCount: 0 };
    }
  }
  if (!managementApi || typeof managementApi.getAll !== "function") {
    return { granted: false, extensions: [], enabledCount: 0, highRiskEnabledCount: 0 };
  }
  let all;
  try {
    all = await managementApi.getAll();
  } catch {
    return { granted: false, extensions: [], enabledCount: 0, highRiskEnabledCount: 0 };
  }
  const list = (Array.isArray(all) ? all : [])
    .map((ext) => classifyThirdPartyExtension(ext, selfId))
    .filter(Boolean)
    .sort((a, b) => {
      if (a.enabled !== b.enabled) return a.enabled ? -1 : 1;
      if (a.riskLevel !== b.riskLevel) return a.riskLevel === "high" ? -1 : 1;
      return a.name.localeCompare(b.name);
    });

  const enabledCount = list.filter((e) => e.enabled).length;
  const highRiskEnabledCount = list.filter((e) => e.enabled && e.riskLevel === "high").length;
  return {
    granted: true,
    extensions: list,
    enabledCount,
    highRiskEnabledCount,
  };
}

export async function disableThirdPartyExtension(
  extId,
  managementApi = typeof chrome !== "undefined" ? chrome.management : null,
) {
  const id = String(extId || "").trim();
  if (!id || !managementApi || typeof managementApi.setEnabled !== "function") {
    return { ok: false, error: "当前浏览器未授权插件管理权限" };
  }
  await managementApi.setEnabled(id, false);
  return { ok: true, id };
}

// ---------- 4. Daily Browser Reverse Guide (Strictly Non-Injecting, Router Dynamic List Driven) ----------

export function shouldShowDailyReverseGuide({
  settings,
  urlOrHost,
  routerGroups = null,
  extraDomains = [],
  now = Date.now(),
} = {}) {
  const s = normalizeVaultSettings(settings);
  if (s.enabled) return { show: false, host: "" };
  if (!s.dailyReverseGuide) return { show: false, host: "" };
  if (s.dailyReverseGuideMuteUntil > now) return { show: false, host: "" };
  const host = extractHostname(urlOrHost);
  if (!host || !isOverseasAiMainSite(host, routerGroups, extraDomains)) return { show: false, host: "" };
  return {
    show: true,
    host,
    badge: {
      text: "!",
      color: "#d97706",
      title: `建议切换到专用 AI 安全舱访问 ${host}（点击图标查看或关闭提醒）`,
    },
  };
}

// ---------- 5. Anti-Pitfall Guardrails (Incognito & Clear Browser Data, ADR-061 #3) ----------

const CHROMIUM_INTERNAL_SCHEMES = new Set([
  "chrome:",
  "edge:",
  "brave:",
  "vivaldi:",
  "opera:",
  "chromium:",
]);

const CLEAR_DATA_SETTINGS_PATH_RE = /^\/(?:clearbrowserdata|clearbrowsingdata|privacy\/clearbrowsingdata|sitedata)(?:\/|$)/i;

export const VAULT_PITFALL_NOTIFICATIONS = Object.freeze({
  incognito: Object.freeze({
    idPrefix: "cairn-vault-incognito",
    title: "AI 安全舱 · 请勿使用无痕模式",
    message: "安全舱请勿使用无痕模式，请回到正常安全舱窗口操作，以免丢失工作区会话状态",
  }),
  clear_browser_data: Object.freeze({
    idPrefix: "cairn-vault-clear-data",
    title: "AI 安全舱 · 请勿清空浏览数据",
    message: "安全舱请勿清空 Cookie 与站点数据，清空会重置工作区本地登录态与设备环境一致性",
  }),
});

export function isClearBrowserDataUrl(rawUrl) {
  const raw = String(rawUrl || "").trim();
  if (!raw) return false;
  try {
    const u = new URL(raw);
    if (!CHROMIUM_INTERNAL_SCHEMES.has(u.protocol.toLowerCase())) return false;
    if (u.hostname.toLowerCase() !== "settings") return false;
    return CLEAR_DATA_SETTINGS_PATH_RE.test(u.pathname || "");
  } catch {
    return false;
  }
}

export function isIncognitoVaultRisk({ vaultEnabled = false, incognito = false } = {}) {
  return Boolean(vaultEnabled && incognito);
}

const pitfallNotifyLocks = new WeakMap();
let fallbackPitfallLock = Promise.resolve();

function runSerializedPitfallOp(storage, fn) {
  const useWeakMap = storage && (typeof storage === "object" || typeof storage === "function");
  const prev = useWeakMap ? pitfallNotifyLocks.get(storage) || Promise.resolve() : fallbackPitfallLock;
  const run = prev.catch(() => {}).then(fn);
  const tail = run.catch(() => {});
  if (useWeakMap) {
    pitfallNotifyLocks.set(storage, tail);
  } else {
    fallbackPitfallLock = tail;
  }
  return run;
}

export async function maybeNotifyVaultPitfall({
  kind,
  vaultEnabled = false,
  now = Date.now(),
  cooldownMs = VAULT_PITFALL_COOLDOWN_MS,
  storage = typeof chrome !== "undefined" && chrome.storage ? chrome.storage.session : null,
  notificationsApi = typeof chrome !== "undefined" ? chrome.notifications : null,
  runtimeApi = typeof chrome !== "undefined" ? chrome.runtime : null,
} = {}) {
  if (!vaultEnabled) {
    return { notified: false, reason: "vault_disabled" };
  }
  const spec = VAULT_PITFALL_NOTIFICATIONS[kind];
  if (!spec) {
    return { notified: false, reason: "unknown_kind" };
  }
  if (!notificationsApi || typeof notificationsApi.create !== "function") {
    return { notified: false, reason: "unsupported" };
  }

  return runSerializedPitfallOp(storage, async () => {
    let map = {};
    if (storage && typeof storage.get === "function") {
      try {
        const got = await storage.get(AI_VAULT_PITFALL_COOLDOWN_KEY);
        if (got && got[AI_VAULT_PITFALL_COOLDOWN_KEY] && typeof got[AI_VAULT_PITFALL_COOLDOWN_KEY] === "object") {
          map = { ...got[AI_VAULT_PITFALL_COOLDOWN_KEY] };
        }
      } catch {
        map = {};
      }
    }

    const lastAt = Number(map[kind] || 0);
    const effectiveCooldown = Math.max(0, Number(cooldownMs) || 0);
    if (lastAt > 0 && now >= lastAt && now - lastAt < effectiveCooldown) {
      return {
        notified: false,
        reason: "throttled",
        retryAfterMs: effectiveCooldown - (now - lastAt),
      };
    }

    const iconUrl =
      runtimeApi && typeof runtimeApi.getURL === "function"
        ? runtimeApi.getURL("icons/icon128.png")
        : "icons/icon128.png";

    try {
      await notificationsApi.create(`${spec.idPrefix}-${now}`, {
        type: "basic",
        iconUrl,
        title: spec.title,
        message: spec.message,
        priority: 2,
      });
    } catch (err) {
      return { notified: false, reason: "api_error", error: (err && err.message) || "notification_failed" };
    }

    const nextMap = { ...map, [kind]: now };
    if (storage && typeof storage.set === "function") {
      try {
        await storage.set({ [AI_VAULT_PITFALL_COOLDOWN_KEY]: nextMap });
      } catch {
        /* continue best-effort */
      }
    }
    return { notified: true, reason: "ok", kind, title: spec.title, message: spec.message };
  });
}

// ---------- 6. Vault Anti-Pitfall Checklist (Shared by Popup) ----------

export function buildVaultChecklistItems({
  settings = null,
  health = null,
  extScan = null,
  isIncognitoWindow = false,
  notificationsAvailable = true,
} = {}) {
  const s = normalizeVaultSettings(settings);
  const enabled = s.enabled;
  const checks = (health && health.checks) || {};

  // 1. Exit & environment alignment
  let exitTone = "muted";
  let exitText = "未开启";
  let exitTitle = "开启安全舱后自动核验指定固定出口与原生时区对齐状态";
  if (enabled) {
    if (!health || !health.checks) {
      exitTone = "muted";
      exitText = "检测中…";
      exitTitle = "正在同步指定固定出口与原生时区对齐状态";
    } else if (checks.exitOnline && checks.noDrift && checks.tzAligned) {
      exitTone = "ok";
      exitText = "出口与时区正常";
      exitTitle = (health && health.detail) || "指定固定出口在线且原生时区已对齐";
    } else {
      exitTone = "error";
      exitText = (health && health.headline) || "出口或时区异常";
      exitTitle = (health && health.detail) || "请核验指定固定出口与本机时区设置";
    }
  }

  // 2. Third-party extension cleanliness (optional chrome.management)
  const scanGranted = Boolean(extScan && extScan.granted);
  const enabledRiskCount = scanGranted ? Number(extScan.enabledCount || 0) : -1;
  let extTone = "muted";
  let extText = "待检测";
  let extTitle = "按需授权后检测并引导禁用冲突第三方插件，保持工作区环境隔离";
  if (scanGranted) {
    if (enabledRiskCount === 0) {
      extTone = "ok";
      extText = "0 个冲突插件";
      extTitle = "当前窗口未运行任何冲突第三方插件，环境洁净";
    } else {
      extTone = "error";
      extText = `${enabledRiskCount} 个运行中`;
      extTitle = `检测到 ${enabledRiskCount} 个第三方插件处于启用状态，建议一键禁用`;
    }
  } else if (enabled) {
    extTone = "warn";
    extText = "待授权检测";
    extTitle = "点击「授权插件检测」按需开启第三方扩展权限维度巡检";
  }

  // 3. Anti-incognito & anti-clear-cookie guardrail
  let pitfallTone = "muted";
  let pitfallText = "勿用无痕 / 勿清 Cookie";
  let pitfallTitle = "长期保留独立 Profile Cookie 维持工作区会话稳定性，建议避免无痕模式或频繁清空 Cookie";
  if (isIncognitoWindow) {
    pitfallTone = "error";
    pitfallText = "无痕窗口 · 请切回正常舱";
    pitfallTitle = "安全舱请勿使用无痕模式，请回到正常安全舱窗口操作，以免丢失工作区会话状态";
  } else if (enabled) {
    if (notificationsAvailable) {
      pitfallTone = "ok";
      pitfallText = "已开启 · 勿用无痕 / 勿清 Cookie";
      pitfallTitle = "已实时守护无痕模式与清除浏览数据操作，勿用无痕、勿清 Cookie";
    } else {
      pitfallTone = "warn";
      pitfallText = "护栏就绪 · 勿用无痕 / 勿清 Cookie";
      pitfallTitle = "请勿使用无痕模式或清空 Cookie，以免重置工作区会话状态";
    }
  }

  return [
    { key: "exit_env", label: "出口与环境", tone: exitTone, text: exitText, title: exitTitle },
    { key: "ext_clean", label: "插件洁净度", tone: extTone, text: extText, title: extTitle },
    { key: "pitfall_guard", label: "防无痕 / 清数据", tone: pitfallTone, text: pitfallText, title: pitfallTitle },
  ];
}
