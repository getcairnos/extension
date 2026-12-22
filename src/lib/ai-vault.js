// Zero-Injection AI Vault Shield (ADR-061).
// Pure helpers + Chrome MV3 storage/DNR/management adapters.
// Bare hostnames only (no URLs) so manifest-guard stays strictly green.

import { domainMatchesPattern, normalizeDomain } from "./preflight-guard.js";

export const AI_VAULT_SETTINGS_KEY = "ai_vault_settings_v1";
export const AI_VAULT_SESSION_ALLOW_KEY = "ai_vault_session_allow_v1";
export const AI_VAULT_EXIT_PROFILE_CACHE_KEY = "ai_vault_exit_profile_v1";
export const AI_VAULT_EXT_SCAN_CACHE_KEY = "ai_vault_ext_scan_v1";

export const VAULT_DNR_RULE_ID_MIN = 50001;
export const VAULT_DNR_RULE_ID_MAX = 50999;

export const DEFAULT_VAULT_SETTINGS = Object.freeze({
  enabled: false,
  strictWhitelistOnly: false,
  customAllowDomains: [],
  dailyReverseGuide: true,
  dailyReverseGuideMuteUntil: 0,
});

// High-value overseas AI platforms protected by Zero-Injection & Daily Reverse Guide.
export const OVERSEAS_AI_MAIN_SITES = Object.freeze([
  "claude.ai",
  "anthropic.com",
  "claude.com",
  "chatgpt.com",
  "openai.com",
  "gemini.google.com",
  "aistudio.google.com",
  "perplexity.ai",
  "grok.com",
  "x.ai",
  "poe.com",
  "cursor.com",
  "midjourney.com",
  "copilot.microsoft.com",
]);

// Overseas AI + associated auth/asset domains that must NEVER receive page DOM injection in Vault mode.
export const OVERSEAS_AI_PROTECTED_DOMAINS = Object.freeze([
  ...OVERSEAS_AI_MAIN_SITES,
  "oaistatic.com",
  "oaiusercontent.com",
  "auth0.openai.com",
  "deepmind.google",
  "makersuite.google.com",
  "accounts.google.com",
  "googleapis.com",
  "gstatic.com",
]);

// High-frequency domestic sites intercepted pre-packet in Vault Mode to prevent cross-site correlation.
export const VAULT_DOMESTIC_BLOCK_DOMAINS = Object.freeze([
  "baidu.com",
  "taobao.com",
  "tmall.com",
  "jd.com",
  "pinduoduo.com",
  "yangkeduo.com",
  "weixin.qq.com",
  "wx.qq.com",
  "qq.com",
  "weibo.com",
  "zhihu.com",
  "bilibili.com",
  "163.com",
  "126.com",
  "netease.com",
  "yeah.net",
  "dingtalk.com",
  "feishu.cn",
  "larkoffice.com",
  "xiaohongshu.com",
  "douyin.com",
  "iesdouyin.com",
  "toutiao.com",
  "alipay.com",
  "aliyun.com",
  "tencent.com",
  "csdn.net",
  "360.cn",
  "sohu.com",
  "sina.com.cn",
  "youku.com",
  "iqiyi.com",
  "meituan.com",
  "ctrip.com",
  "12306.cn",
]);

// Default allowed domains when "Strict Whitelist Only" mode is enabled:
// overseas AI services + essential OAuth / payment / captcha / static CDN domains.
export const VAULT_DEFAULT_ALLOW_DOMAINS = Object.freeze([
  ...OVERSEAS_AI_PROTECTED_DOMAINS,
  "google.com",
  "googleusercontent.com",
  "github.com",
  "githubusercontent.com",
  "githubassets.com",
  "cloudflare.com",
  "cloudflareinsights.com",
  "stripe.com",
  "stripecdn.com",
  "paypal.com",
  "paypalobjects.com",
  "apple.com",
  "icloud.com",
  "microsoft.com",
  "microsoftonline.com",
  "live.com",
  "hcaptcha.com",
  "recaptcha.net",
  "arkoselabs.com",
  "funcaptcha.com",
  "auth0.com",
  "okta.com",
]);

// Common IANA timezone aliases mapped to canonical identifiers for equivalence checks.
const IANA_TZ_ALIASES = Object.freeze({
  "us/pacific": "america/los_angeles",
  "us/mountain": "america/denver",
  "us/central": "america/chicago",
  "us/eastern": "america/new_york",
  "asia/chongqing": "asia/shanghai",
  "asia/harbin": "asia/shanghai",
  "asia/kashgar": "asia/urumqi",
  "asia/saigon": "asia/ho_chi_minh",
  "asia/calcutta": "asia/kolkata",
  "europe/kiev": "europe/kyiv",
  "etc/utc": "utc",
  "etc/gmt": "utc",
});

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

export function sanitizeDomainList(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seen = new Set();
  for (const item of list) {
    const host = extractHostname(item);
    if (!host || !/^[a-z0-9.-]+$/.test(host) || !host.includes(".")) continue;
    if (seen.has(host)) continue;
    seen.add(host);
    out.push(host);
    if (out.length >= 200) break;
  }
  return out;
}

export function normalizeVaultSettings(raw) {
  const src = raw && typeof raw === "object" ? raw : {};
  return {
    enabled: Boolean(src.enabled),
    strictWhitelistOnly: Boolean(src.strictWhitelistOnly),
    customAllowDomains: sanitizeDomainList(src.customAllowDomains),
    dailyReverseGuide: src.dailyReverseGuide === undefined ? true : Boolean(src.dailyReverseGuide),
    dailyReverseGuideMuteUntil: Number.isFinite(Number(src.dailyReverseGuideMuteUntil))
      ? Math.max(0, Math.floor(Number(src.dailyReverseGuideMuteUntil)))
      : 0,
  };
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

export async function loadSessionAllowDomains(storage = chrome.storage.session) {
  if (!storage || typeof storage.get !== "function") return [];
  try {
    const got = await storage.get(AI_VAULT_SESSION_ALLOW_KEY);
    return sanitizeDomainList(got && got[AI_VAULT_SESSION_ALLOW_KEY]);
  } catch {
    return [];
  }
}

export async function addSessionAllowDomain(urlOrHost, storage = chrome.storage.session) {
  const host = extractHostname(urlOrHost);
  if (!host) return loadSessionAllowDomains(storage);
  const current = await loadSessionAllowDomains(storage);
  const next = sanitizeDomainList([...current, host]);
  if (storage && typeof storage.set === "function") {
    await storage.set({ [AI_VAULT_SESSION_ALLOW_KEY]: next });
  }
  return next;
}

export async function addCustomAllowDomain(urlOrHost, storage = chrome.storage.local) {
  const host = extractHostname(urlOrHost);
  const current = await loadVaultSettings(storage);
  if (!host) return current;
  return saveVaultSettings({ customAllowDomains: [...current.customAllowDomains, host] }, storage);
}

export async function removeCustomAllowDomain(urlOrHost, storage = chrome.storage.local) {
  const host = extractHostname(urlOrHost);
  const current = await loadVaultSettings(storage);
  if (!host) return current;
  return saveVaultSettings(
    { customAllowDomains: current.customAllowDomains.filter((d) => d !== host) },
    storage,
  );
}

// ---------- 1. Zero-Injection Gate (ADR-061) ----------

export function isOverseasAiMainSite(urlOrHost) {
  const host = extractHostname(urlOrHost);
  if (!host) return false;
  return OVERSEAS_AI_MAIN_SITES.some((d) => domainMatchesPattern(host, d));
}

export function isOverseasAiSite(urlOrHost) {
  const host = extractHostname(urlOrHost);
  if (!host) return false;
  return OVERSEAS_AI_PROTECTED_DOMAINS.some((d) => domainMatchesPattern(host, d));
}

// shouldBlockPageInjection enforces strict Zero-Injection in Vault Mode:
// - When Vault Mode is enabled, ALL page script/DOM injections into web tabs are blocked
//   (100% invisible on overseas AI sites and all vault browsing).
// - Even outside Vault Mode, callers can pass { onlyBlockAiSites: true } to guard AI sites.
export function shouldBlockPageInjection({ vaultEnabled = false, urlOrHost = "", onlyBlockAiSites = false } = {}) {
  if (!vaultEnabled) {
    return { blocked: false, reason: "" };
  }
  const host = extractHostname(urlOrHost);
  if (onlyBlockAiSites && host && !isOverseasAiSite(host)) {
    return { blocked: false, reason: "" };
  }
  return {
    blocked: true,
    reason: isOverseasAiSite(host) ? "vault_zero_injection_ai_site" : "vault_zero_injection_mode",
  };
}

// ---------- 2. Exit Profile Normalization & Traffic-Light Health ----------

export function canonicalizeIanaTimezone(tz) {
  const raw = String(tz || "").trim();
  if (!raw) return "";
  const lower = raw.toLowerCase();
  return IANA_TZ_ALIASES[lower] || lower;
}

export function areTimezonesEquivalent(tzA, tzB) {
  const a = canonicalizeIanaTimezone(tzA);
  const b = canonicalizeIanaTimezone(tzB);
  if (!a || !b) return false;
  return a === b;
}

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
  const recommendedLanguage = String(
    src.recommended_language || src.recommendedLanguage || src.accept_language || src.language || "",
  ).trim();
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
    recommendedLanguage,
    exitIp,
    slotId,
    slotLabel,
    ipType,
    updatedAt: Number(src.updated_at || Date.now()) || Date.now(),
  };
}

export function formatExitProfileSummary(profile) {
  if (!profile || !profile.bound) return "未绑定固定住宅出口";
  const parts = [];
  if (profile.countryCode) parts.push(profile.countryCode);
  if (profile.ianaTimezone) parts.push(profile.ianaTimezone);
  if (profile.drifted) {
    parts.push("出口已漂移");
  } else if (!profile.online) {
    parts.push("出口离线");
  } else if (profile.isResidential) {
    parts.push("固定住宅在线");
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
      detail: "当前设备尚未绑定固定住宅出口线路，请在路由器后台为本机分配线路。",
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
    };
  }

  if (profile.drifted) {
    return {
      status: "red",
      code: "ip_drifted",
      headline: "固定出口 IP 漂移",
      detail: "检测到固定住宅出口 IP 发生漂移，请先在路由器后台核验线路。",
      checks: { exitOnline: true, noDrift: false, tzAligned: false, extClean },
      riskyEnabledCount: enabledRisky.length,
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
      detail: "安全舱内存在未禁用的第三方浏览器插件，建议一键禁用以防止页面注入或指纹污染。",
      checks: { exitOnline: true, noDrift: true, tzAligned, extClean: false },
      riskyEnabledCount: enabledRisky.length,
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
    };
  }

  return {
    status: "green",
    code: "ready",
    headline: "安全舱就绪",
    detail: formatExitProfileSummary(profile),
    checks: { exitOnline: true, noDrift: true, tzAligned: true, extClean: true },
    riskyEnabledCount: 0,
  };
}

export function vaultBadgeFor(health) {
  if (!health) return null;
  if (health.status === "green") {
    return {
      text: "舱",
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

// ---------- 3. Strict Whitelist Gentle Interception (DNR Rules) ----------

function escapeRegexDomain(domain) {
  return domain.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildDomainListRegex(domains) {
  const clean = sanitizeDomainList(domains);
  if (clean.length === 0) return "";
  const body = clean.map(escapeRegexDomain).join("|");
  return `^https?://([^/?#]+\\.)?(${body})(:|/|\\?|#|$)`;
}

function buildRedirectAction(blockedPageUrl, reason, canRedirect) {
  if (canRedirect && blockedPageUrl) {
    return {
      type: "redirect",
      redirect: {
        regexSubstitution: `${blockedPageUrl}?r=${encodeURIComponent(reason)}&u=\\0`,
      },
    };
  }
  return { type: "block" };
}

// buildVaultDnrRules produces deterministic MV3 declarativeNetRequest dynamic rules.
// - When vault is disabled: returns [] (clears all vault rules).
// - Domestic blocklist mode (default): blocks/redirects VAULT_DOMESTIC_BLOCK_DOMAINS on main_frame,
//   while honoring customAllowDomains + sessionAllowDomains via higher-priority allow rules.
// - Strict Whitelist Only mode: blocks/redirects all http(s) main_frame requests EXCEPT
//   VAULT_DEFAULT_ALLOW_DOMAINS + customAllowDomains + sessionAllowDomains + local/LAN/router hosts.
export function buildVaultDnrRules({
  enabled = false,
  strictWhitelistOnly = false,
  customAllowDomains = [],
  sessionAllowDomains = [],
  routerOrigin = "",
  blockedPageUrl = "",
  canRedirect = true,
} = {}) {
  if (!enabled) return [];

  const rules = [];
  let nextId = VAULT_DNR_RULE_ID_MIN;
  const allocId = () => {
    const id = nextId;
    nextId += 1;
    return id;
  };

  const userAllow = sanitizeDomainList([...(customAllowDomains || []), ...(sessionAllowDomains || [])]);
  const routerHost = extractHostname(routerOrigin);

  // Always allow local loopback & router host via urlFilter, plus RFC1918 LAN via regexFilter.
  const localUrlFilters = ["||localhost^", "||127.0.0.1^"];
  if (
    routerHost &&
    !routerHost.startsWith("192.168.") &&
    !routerHost.startsWith("10.") &&
    !/^172\.(1[6-9]|2\d|3[01])\./.test(routerHost) &&
    routerHost !== "localhost" &&
    routerHost !== "127.0.0.1"
  ) {
    localUrlFilters.push(`||${routerHost}^`);
  }

  if (strictWhitelistOnly) {
    // Priority 10: catch-all main_frame redirect to friendly blocked page.
    rules.push({
      id: allocId(),
      priority: 10,
      action: buildRedirectAction(blockedPageUrl, "not_whitelisted", canRedirect),
      condition: {
        regexFilter: "^https?://.+",
        resourceTypes: ["main_frame"],
      },
    });

    // Priority 100: single compact allow rule for all whitelisted domains (AI + auth + payment + user).
    const allowDomains = sanitizeDomainList([...VAULT_DEFAULT_ALLOW_DOMAINS, ...userAllow]);
    if (allowDomains.length > 0) {
      rules.push({
        id: allocId(),
        priority: 100,
        action: { type: "allow" },
        condition: {
          requestDomains: allowDomains,
          resourceTypes: ["main_frame"],
        },
      });
    }

    // Priority 100: allow RFC1918 private LAN & router management addresses (strict IPv4 boundaries).
    rules.push({
      id: allocId(),
      priority: 100,
      action: { type: "allow" },
      condition: {
        regexFilter:
          "^https?://(192\\.168\\.\\d{1,3}\\.\\d{1,3}|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|172\\.(1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3})(:|/|\\?|#|$)",
        resourceTypes: ["main_frame"],
      },
    });
    for (const urlFilter of localUrlFilters) {
      rules.push({
        id: allocId(),
        priority: 100,
        action: { type: "allow" },
        condition: {
          urlFilter,
          resourceTypes: ["main_frame"],
        },
      });
    }
    return rules;
  }

  // Default Vault Mode: block/redirect domestic high-frequency sites via 1 compact regex rule.
  const domesticRegex = buildDomainListRegex(VAULT_DOMESTIC_BLOCK_DOMAINS);
  if (domesticRegex) {
    rules.push({
      id: allocId(),
      priority: 20,
      action: buildRedirectAction(blockedPageUrl, "domestic", canRedirect),
      condition: {
        regexFilter: domesticRegex,
        resourceTypes: ["main_frame"],
      },
    });
  }

  // Priority 100: honor user custom + session allowlist overrides.
  if (userAllow.length > 0) {
    rules.push({
      id: allocId(),
      priority: 100,
      action: { type: "allow" },
      condition: {
        requestDomains: userAllow,
        resourceTypes: ["main_frame"],
      },
    });
  }

  return rules;
}

export async function syncVaultDnrRules({
  settings,
  sessionAllowDomains = [],
  routerOrigin = "",
  dnrApi = typeof chrome !== "undefined" ? chrome.declarativeNetRequest : null,
  runtimeApi = typeof chrome !== "undefined" ? chrome.runtime : null,
  permissionsApi = typeof chrome !== "undefined" ? chrome.permissions : null,
} = {}) {
  if (!dnrApi || typeof dnrApi.getDynamicRules !== "function" || typeof dnrApi.updateDynamicRules !== "function") {
    return { ok: false, unsupported: true, ruleCount: 0, redirectEnabled: false };
  }

  const existing = await dnrApi.getDynamicRules();
  const removeRuleIds = (existing || [])
    .filter((r) => r && r.id >= VAULT_DNR_RULE_ID_MIN && r.id <= VAULT_DNR_RULE_ID_MAX)
    .map((r) => r.id);

  let canRedirect = false;
  if (settings && settings.enabled) {
    if (permissionsApi && typeof permissionsApi.contains === "function") {
      try {
        canRedirect = await permissionsApi.contains({ origins: ["http://*/*", "https://*/*"] });
      } catch {
        canRedirect = false;
      }
    }
  }

  const blockedPageUrl =
    runtimeApi && typeof runtimeApi.getURL === "function"
      ? runtimeApi.getURL("src/guard/vault-blocked.html")
      : "";

  const addRules = buildVaultDnrRules({
    enabled: Boolean(settings && settings.enabled),
    strictWhitelistOnly: Boolean(settings && settings.strictWhitelistOnly),
    customAllowDomains: (settings && settings.customAllowDomains) || [],
    sessionAllowDomains,
    routerOrigin,
    blockedPageUrl,
    canRedirect: canRedirect && Boolean(blockedPageUrl),
  });

  await dnrApi.updateDynamicRules({ removeRuleIds, addRules });
  return {
    ok: true,
    unsupported: false,
    ruleCount: addRules.length,
    redirectEnabled: Boolean(settings && settings.enabled && canRedirect && blockedPageUrl),
  };
}

// ---------- 4. Anti-Third-Party-Extension Guard (chrome.management) ----------

const HIGH_RISK_EXT_PATTERNS = [
  { re: /翻译|translate|immersive|沉浸式|deepl|saladict|词典|dict/i, reason: "翻译/词典类插件可能向 AI 页面注入 DOM" },
  { re: /比价|购物|优惠|返利|淘宝|京东|拼多多|honey|rakuten|coupon|shopping/i, reason: "比价/购物类插件可能读取页面或关联国内账号" },
  { re: /侧边栏|sidebar|monica|sider|merlin|maxai|kimi|豆包|元宝|通义|文心/i, reason: "第三方 AI 侧边栏插件会向 AI 页面注入脚本" },
  { re: /代理|proxy|vpn|switchy|omega|clash|v2ray|shadow|smartproxy/i, reason: "代理类插件可能绕过固定住宅出口" },
];

export function classifyThirdPartyExtension(ext, selfId = "") {
  if (!ext || typeof ext !== "object") return null;
  if (ext.id && selfId && ext.id === selfId) return null;
  if (ext.type && ext.type !== "extension") return null;

  const text = `${ext.name || ""} ${ext.shortName || ""} ${ext.description || ""}`;
  let riskLevel = "medium";
  let riskReason = "安全舱建议保持零第三方插件";

  for (const p of HIGH_RISK_EXT_PATTERNS) {
    if (p.re.test(text)) {
      riskLevel = "high";
      riskReason = p.reason;
      break;
    }
  }

  if (riskLevel !== "high") {
    const perms = Array.isArray(ext.permissions) ? ext.permissions : [];
    const hosts = Array.isArray(ext.hostPermissions) ? ext.hostPermissions : [];
    if (perms.includes("proxy") || perms.includes("webRequest") || hosts.includes("<all_urls>")) {
      riskLevel = "high";
      riskReason = "拥有全站脚本或网络代理权限，可能影响 AI 账号环境";
    }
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
  };
}

export async function scanThirdPartyExtensions(
  managementApi = typeof chrome !== "undefined" ? chrome.management : null,
  selfId = typeof chrome !== "undefined" && chrome.runtime ? chrome.runtime.id : "",
) {
  if (!managementApi || typeof managementApi.getAll !== "function") {
    return { granted: false, extensions: [], enabledCount: 0, highRiskEnabledCount: 0 };
  }
  const all = await managementApi.getAll();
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

// ---------- 5. Daily Browser Reverse Guide (Strictly Non-Injecting) ----------

export function shouldShowDailyReverseGuide({ settings, urlOrHost, now = Date.now() } = {}) {
  const s = normalizeVaultSettings(settings);
  if (s.enabled) return { show: false, host: "" };
  if (!s.dailyReverseGuide) return { show: false, host: "" };
  if (s.dailyReverseGuideMuteUntil > now) return { show: false, host: "" };
  const host = extractHostname(urlOrHost);
  if (!host || !isOverseasAiMainSite(host)) return { show: false, host: "" };
  return {
    show: true,
    host,
    badge: {
      text: "舱",
      color: "#d97706",
      title: `建议切换到专用 AI 安全舱访问 ${host}（点击图标查看或关闭提醒）`,
    },
  };
}

export function isValidHttpUrl(raw) {
  try {
    const u = new URL(String(raw || "").trim());
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

// parseVaultBlockedParams safely parses vault-blocked.html?r=<reason>&u=<raw_or_encoded_url>
// without truncating unencoded '&', '#', or '+' produced by Chrome DNR regexSubstitution (\0).
export function parseVaultBlockedParams(href) {
  const full = String(href || "");
  const qIdx = full.indexOf("?");
  if (qIdx < 0) {
    return { rawUrl: "", safeUrl: "", host: "", reason: "domestic" };
  }
  const afterQ = full.slice(qIdx + 1);
  const uMatch = afterQ.match(/(?:^|&)(?:u|url)=/);
  let rawUrl = "";
  let prefixQuery = afterQ;
  if (uMatch && typeof uMatch.index === "number") {
    prefixQuery = afterQ.slice(0, uMatch.index);
    rawUrl = afterQ.slice(uMatch.index + uMatch[0].length).trim();
  }
  if (/^https?%3A%2F%2F/i.test(rawUrl)) {
    try {
      rawUrl = decodeURIComponent(rawUrl);
    } catch {
      /* keep rawUrl as-is if malformed */
    }
  }
  const prefixParams = new URLSearchParams(prefixQuery);
  const reason = String(prefixParams.get("r") || prefixParams.get("reason") || "domestic").trim();
  const safeUrl = isValidHttpUrl(rawUrl) ? rawUrl : "";
  const host = safeUrl ? extractHostname(safeUrl) : "";
  return { rawUrl, safeUrl, host, reason };
}
