// Pure context-menu specification, safe residential lock decision, inline route-details
// card model, sanitized diagnostics formatting, and self-contained page helpers.

import { exitSummary, tierLabel } from "./badge.js";
import { formatIpTypeLabel } from "./exit-history.js";
import { domainMatchesPattern, findHighRiskGroup, normalizeDomain } from "./preflight-guard.js";

export const MENU_ROOT = "cairn-root";
export const MENU_ROUTE_DETAILS = "cairn-route-details";
export const MENU_LOCK_RESIDENTIAL = "cairn-lock-residential";
export const MENU_DIAGNOSE_PAGE = "cairn-diagnose-page";
export const MENU_SEP_PRIMARY = "cairn-sep-primary";
export const MENU_COPY_DIAG = "cairn-copy-diag";
export const MENU_OPEN_SIDEPANEL = "cairn-open-sidepanel";

const DEFAULT_CONTEXTS = ["page", "selection"];

// buildContextMenuSpecs returns the ordered chrome.contextMenus.create descriptors:
// 5 in-place closed-loop actions + 1 separator directly under the root menu.
// For read-only "member" pairings, write-only MENU_LOCK_RESIDENTIAL is omitted.
export function buildContextMenuSpecs({ role = "admin" } = {}) {
  const isMember = String(role || "").trim().toLowerCase() === "member";
  const items = [
    {
      id: MENU_ROOT,
      title: "AI浏览器助手",
      contexts: [...DEFAULT_CONTEXTS],
    },
    {
      id: MENU_ROUTE_DETAILS,
      parentId: MENU_ROOT,
      title: "查看当前网站分流详情",
      contexts: [...DEFAULT_CONTEXTS],
    },
  ];
  if (!isMember) {
    items.push({
      id: MENU_LOCK_RESIDENTIAL,
      parentId: MENU_ROOT,
      title: "锁定当前站到海外住宅 IP",
      contexts: [...DEFAULT_CONTEXTS],
    });
  }
  items.push(
    {
      id: MENU_DIAGNOSE_PAGE,
      parentId: MENU_ROOT,
      title: "诊断并修复当前页面",
      contexts: [...DEFAULT_CONTEXTS],
    },
    {
      id: MENU_SEP_PRIMARY,
      parentId: MENU_ROOT,
      type: "separator",
      contexts: [...DEFAULT_CONTEXTS],
    },
    {
      id: MENU_COPY_DIAG,
      parentId: MENU_ROOT,
      title: "复制脱敏排障信息",
      contexts: [...DEFAULT_CONTEXTS],
    },
    {
      id: MENU_OPEN_SIDEPANEL,
      parentId: MENU_ROOT,
      title: "打开 AI 助手",
      contexts: [...DEFAULT_CONTEXTS],
    },
  );
  return items;
}

// evaluateSafeResidentialLock guarantees one-way safe locking from the context menu / inline card:
// it NEVER unlocks an already-locked domain and NEVER switches landing IP on drift/outage.
export function evaluateSafeResidentialLock({
  host = "",
  preflight = null,
  inspectResult = null,
  lockedDomains = [],
} = {}) {
  const domain = normalizeDomain(host);
  if (!domain) {
    return {
      action: "invalid",
      domain: "",
      message: "当前页面不支持锁定出口线路（仅支持公网 HTTP/HTTPS 网站）",
    };
  }

  const pf = preflight && typeof preflight === "object" ? preflight : null;
  const reasonCode = String((pf && pf.reason_code) || "").trim();
  const slot = (inspectResult && inspectResult.slot) || null;
  const mp = (pf && pf.matched_policy) || null;
  const slotLabel = String((mp && mp.slot_label) || (slot && (slot.label || slot.id)) || "").trim();

  const listMatched = Array.isArray(lockedDomains) && lockedDomains.some((d) => domainMatchesPattern(domain, d));
  const pfLocked = pf ? (typeof pf.is_locked === "boolean" ? pf.is_locked : pf.locked) : undefined;
  const explicitlyUnlocked = pfLocked === false;
  const isLocked = Boolean(
    pfLocked === true ||
      reasonCode === "ip_drifted" ||
      reasonCode === "residential_down" ||
      (slot && slot.pinned === true) ||
      (listMatched && !explicitlyUnlocked),
  );

  if (isLocked) {
    let message = `该站已锁定固定海外住宅 IP${slotLabel ? `（${slotLabel}）` : ""}，无需重复操作`;
    if (reasonCode === "ip_drifted") {
      message = "该站已锁定固定海外住宅 IP（检测到出口 IP 漂移，为防账号风控不自动切线或解锁）";
    } else if (reasonCode === "residential_down") {
      message = "该站已锁定固定海外住宅 IP（当前住宅线路异常，为防账号风控不自动切线或解锁）";
    }
    return {
      action: "already_locked",
      domain,
      slotLabel,
      reasonCode,
      unlock: false,
      message,
    };
  }

  const grp = findHighRiskGroup(domain);
  const relatedSet = new Set();
  for (const d of (pf && Array.isArray(pf.related_domains) ? pf.related_domains : [])) {
    const n = normalizeDomain(d);
    if (n) relatedSet.add(n);
  }
  if (grp && Array.isArray(grp.domains)) {
    for (const d of grp.domains) {
      const n = normalizeDomain(d);
      if (n) relatedSet.add(n);
    }
  }
  const extraDomains = Array.from(relatedSet);
  const suggested = (pf && pf.suggested_residential) || null;

  return {
    action: "lock",
    domain,
    includeRelated: true,
    extraDomains,
    scope: "device",
    targetOutbound: String((suggested && suggested.id) || "").trim(),
    suggestedLabel: String((suggested && suggested.label) || "").trim(),
    serviceGroup: String((pf && pf.service_group) || (grp && grp.name) || "").trim(),
    unlock: false,
  };
}

function sanitizeHostOnly(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  try {
    const u = s.includes("://") ? new URL(s) : new URL("https" + "://" + s);
    return normalizeDomain(u.hostname);
  } catch {
    return normalizeDomain(s.split(/[/?#\s]/)[0]);
  }
}

const COUNTRY_NAMES_ZH = {
  US: "美国",
  CA: "加拿大",
  GB: "英国",
  UK: "英国",
  DE: "德国",
  FR: "法国",
  NL: "荷兰",
  JP: "日本",
  SG: "新加坡",
  HK: "中国香港",
  TW: "中国台湾",
  MO: "中国澳门",
  KR: "韩国",
  AU: "澳大利亚",
  NZ: "新西兰",
  CN: "中国大陆",
  IN: "印度",
  MY: "马来西亚",
  TH: "泰国",
  VN: "越南",
  PH: "菲律宾",
  ID: "印度尼西亚",
  CH: "瑞士",
  SE: "瑞典",
  NO: "挪威",
  FI: "芬兰",
  DK: "丹麦",
  IE: "爱尔兰",
  IT: "意大利",
  ES: "西班牙",
  PT: "葡萄牙",
  PL: "波兰",
  CZ: "捷克",
  AT: "奥地利",
  BE: "比利时",
  BR: "巴西",
  MX: "墨西哥",
  AR: "阿根廷",
  CL: "智利",
  AE: "阿联酋",
  IL: "以色列",
  TR: "土耳其",
  ZA: "南非",
  RU: "俄罗斯",
};

const CITY_NAMES_ZH = {
  "los angeles": "洛杉矶",
  "san jose": "圣何塞",
  "san francisco": "旧金山",
  "new york": "纽约",
  seattle: "西雅图",
  dallas: "达拉斯",
  chicago: "芝加哥",
  ashburn: "阿什本",
  miami: "迈阿密",
  atlanta: "亚特兰大",
  phoenix: "凤凰城",
  denver: "丹佛",
  tokyo: "东京",
  osaka: "大阪",
  singapore: "新加坡",
  "hong kong": "香港",
  taipei: "台北",
  seoul: "首尔",
  london: "伦敦",
  frankfurt: "法兰克福",
  amsterdam: "阿姆斯特丹",
  paris: "巴黎",
  sydney: "悉尼",
  melbourne: "墨尔本",
  toronto: "多伦多",
  vancouver: "温哥华",
};

const AI_UNSUPPORTED_COUNTRIES = new Set(["CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU", "VE"]);

// Common exit country codes mapped to IANA timezones or prefixes (trailing "/").
const COUNTRY_TIMEZONES = {
  US: [
    "America/New_York",
    "America/Chicago",
    "America/Denver",
    "America/Los_Angeles",
    "America/Phoenix",
    "America/Anchorage",
    "America/Adak",
    "America/Detroit",
    "America/Boise",
    "America/Indiana/",
    "America/Kentucky/",
    "America/North_Dakota/",
    "America/Juneau",
    "America/Sitka",
    "America/Metlakatla",
    "America/Yakutat",
    "America/Nome",
    "Pacific/Honolulu",
    "US/",
  ],
  CA: [
    "America/Toronto",
    "America/Vancouver",
    "America/Edmonton",
    "America/Winnipeg",
    "America/Halifax",
    "America/St_Johns",
    "America/Regina",
    "America/Montreal",
    "America/Whitehorse",
    "America/Yellowknife",
    "America/Iqaluit",
    "America/Moncton",
    "America/Dawson",
    "Canada/",
  ],
  GB: ["Europe/London", "Europe/Belfast", "GB"],
  UK: ["Europe/London", "Europe/Belfast", "GB"],
  DE: ["Europe/Berlin", "Europe/Busingen"],
  FR: ["Europe/Paris"],
  NL: ["Europe/Amsterdam"],
  JP: ["Asia/Tokyo", "Japan"],
  SG: ["Asia/Singapore", "Singapore"],
  HK: ["Asia/Hong_Kong", "Hongkong"],
  TW: ["Asia/Taipei", "ROC"],
  MO: ["Asia/Macau", "Asia/Macao"],
  KR: ["Asia/Seoul", "ROK"],
  AU: ["Australia/"],
  NZ: ["Pacific/Auckland", "Pacific/Chatham", "NZ"],
  CN: ["Asia/Shanghai", "Asia/Chongqing", "Asia/Harbin", "Asia/Urumqi", "PRC"],
  IN: ["Asia/Kolkata", "Asia/Calcutta"],
  MY: ["Asia/Kuala_Lumpur", "Asia/Kuching"],
  TH: ["Asia/Bangkok"],
  VN: ["Asia/Ho_Chi_Minh", "Asia/Saigon"],
  PH: ["Asia/Manila"],
  ID: ["Asia/Jakarta", "Asia/Makassar", "Asia/Jayapura", "Asia/Pontianak"],
  CH: ["Europe/Zurich"],
  SE: ["Europe/Stockholm"],
  NO: ["Europe/Oslo"],
  FI: ["Europe/Helsinki"],
  DK: ["Europe/Copenhagen"],
  IE: ["Europe/Dublin"],
  IT: ["Europe/Rome"],
  ES: ["Europe/Madrid", "Atlantic/Canary", "Africa/Ceuta"],
  PT: ["Europe/Lisbon", "Atlantic/Madeira", "Atlantic/Azores"],
  PL: ["Europe/Warsaw"],
  AE: ["Asia/Dubai"],
  TR: ["Europe/Istanbul", "Asia/Istanbul"],
  BR: [
    "America/Sao_Paulo",
    "America/Fortaleza",
    "America/Recife",
    "America/Manaus",
    "America/Belem",
    "America/Bahia",
    "Brazil/",
  ],
  MX: ["America/Mexico_City", "America/Cancun", "America/Monterrey", "America/Tijuana", "Mexico/"],
  RU: ["Europe/Moscow", "Asia/Yekaterinburg", "Asia/Novosibirsk", "Asia/Vladivostok"],
};

// Common exit country codes mapped to expected primary BCP-47 language prefixes (lowercase).
const COUNTRY_LANGUAGES = {
  US: ["en"],
  GB: ["en"],
  UK: ["en"],
  CA: ["en", "fr"],
  AU: ["en"],
  NZ: ["en"],
  IE: ["en"],
  JP: ["ja"],
  DE: ["de"],
  AT: ["de"],
  CH: ["de", "fr", "it"],
  FR: ["fr"],
  BE: ["nl", "fr", "de"],
  NL: ["nl"],
  KR: ["ko"],
  SG: ["en", "zh", "ms", "ta"],
  HK: ["zh", "en"],
  TW: ["zh", "en"],
  MO: ["zh", "pt", "en"],
  CN: ["zh"],
  IN: ["en", "hi"],
  MY: ["ms", "en", "zh"],
  TH: ["th"],
  VN: ["vi"],
  PH: ["en", "tl", "fil"],
  ID: ["id"],
  SE: ["sv"],
  NO: ["nb", "nn", "no"],
  FI: ["fi", "sv"],
  DK: ["da"],
  IT: ["it"],
  ES: ["es"],
  PT: ["pt"],
  PL: ["pl"],
  CZ: ["cs"],
  BR: ["pt"],
  MX: ["es"],
  AR: ["es"],
  CL: ["es"],
  AE: ["ar", "en"],
  IL: ["he", "iw", "en"],
  TR: ["tr"],
  ZA: ["en", "af"],
  RU: ["ru"],
};

const HIGH_RISK_REASON_CODES = new Set([
  "high_risk_unprotected",
  "route_mismatch_airport",
  "ip_drifted",
  "residential_down",
  "ai_region_unsupported",
  "policy_blocked",
  "related_domain_split",
]);

export function determineRouteViewMode({
  decision = "",
  reasonCode = "",
  splitRelatedDomains = [],
  isLocked = false,
} = {}) {
  const dec = String(decision || "").trim();
  const rc = String(reasonCode || "").trim();
  const hasSplit = Array.isArray(splitRelatedDomains) && splitRelatedDomains.length > 0;
  if (dec === "direct" && !isLocked && !hasSplit && !HIGH_RISK_REASON_CODES.has(rc)) {
    return "domestic";
  }
  return "overseas";
}

export function formatCountryNameZh(countryCode) {
  const cc = String(countryCode || "").trim().toUpperCase();
  if (!cc) return "";
  return COUNTRY_NAMES_ZH[cc] || cc;
}

export function formatGeoAndAttrText({
  countryCode = "",
  city = "",
  ipType = "",
  ipTypeLabel = "",
  decision = "",
} = {}) {
  if (decision === "direct") return "本地网络 · 直连";
  if (decision === "blocked" || decision === "no_slot") return "—";

  const cc = String(countryCode || "").trim().toUpperCase();
  const countryZh = formatCountryNameZh(cc);

  const rawCity = String(city || "").trim();
  const cityZh = rawCity ? (CITY_NAMES_ZH[rawCity.toLowerCase()] || rawCity) : "";
  const cityRedundant =
    !cityZh ||
    cityZh === countryZh ||
    (cc === "SG" && cityZh === "新加坡") ||
    (cc === "HK" && cityZh === "香港") ||
    (cc === "MO" && cityZh === "澳门");

  const t = String(ipType || "").trim().toLowerCase();
  const rawLbl = String(ipTypeLabel || "").trim();
  let attr = "";
  if (
    t === "isp" ||
    t === "residential" ||
    t === "home" ||
    t === "native" ||
    /住宅|residential|isp|native/i.test(rawLbl)
  ) {
    attr = "原生住宅 · 低风险";
  } else if (
    t === "hosting" ||
    t === "datacenter" ||
    /机房|idc|datacenter|hosting/i.test(rawLbl)
  ) {
    attr = "机房 IP · 高风控注意";
  } else if (rawLbl) {
    attr = rawLbl;
  }

  const parts = [];
  if (countryZh) parts.push(countryZh);
  if (!cityRedundant) parts.push(cityZh);
  if (attr) parts.push(attr);
  return parts.length > 0 ? parts.join(" · ") : "待探测";
}

export function getLocalBrowserTimeZone() {
  try {
    return String(Intl.DateTimeFormat().resolvedOptions().timeZone || "").trim();
  } catch {
    return "";
  }
}

export function getLocalBrowserLanguage() {
  try {
    if (typeof navigator !== "undefined") {
      return String(navigator.language || (Array.isArray(navigator.languages) && navigator.languages[0]) || "").trim();
    }
    return "";
  } catch {
    return "";
  }
}

export function evaluateTimezoneConsistency(countryCode = "", browserTimeZone = "") {
  const cc = String(countryCode || "").trim().toUpperCase();
  const tz = String(browserTimeZone || "").trim() || getLocalBrowserTimeZone();
  if (!cc || !tz) {
    return {
      status: "unknown",
      text: tz ? `时区 ${tz}` : "时区未知",
      tone: "muted",
      timeZone: tz,
    };
  }
  const allowed = COUNTRY_TIMEZONES[cc];
  if (!allowed) {
    return {
      status: "unknown",
      text: `时区 ${tz}（${cc}）`,
      tone: "muted",
      timeZone: tz,
    };
  }
  const matched = allowed.some((entry) => (entry.endsWith("/") ? tz.startsWith(entry) : tz === entry));
  if (matched) {
    return {
      status: "match",
      text: "时区一致",
      tone: "ok",
      timeZone: tz,
    };
  }
  return {
    status: "mismatch",
    text: `时区 ${tz} ≠ ${cc}`,
    tone: "warn",
    timeZone: tz,
  };
}

export function evaluateLanguageConsistency(countryCode = "", browserLanguage = "") {
  const cc = String(countryCode || "").trim().toUpperCase();
  const lang = String(browserLanguage || "").trim() || getLocalBrowserLanguage();
  if (!cc || !lang) {
    return {
      status: "unknown",
      text: lang ? `语言 ${lang}` : "语言未知",
      tone: "muted",
      language: lang,
    };
  }
  const allowed = COUNTRY_LANGUAGES[cc];
  if (!allowed) {
    return {
      status: "unknown",
      text: `语言 ${lang}（${cc}）`,
      tone: "muted",
      language: lang,
    };
  }
  const primary = lang.toLowerCase().split(/[-_]/)[0];
  if (allowed.includes(primary)) {
    return {
      status: "match",
      text: "语言一致",
      tone: "ok",
      language: lang,
    };
  }
  return {
    status: "mismatch",
    text: `语言 ${lang} ≠ ${cc}`,
    tone: "warn",
    language: lang,
  };
}

export function evaluateEnvConsistency(
  countryCode = "",
  { browserTimeZone = "", browserLanguage = "", isHighRisk = false } = {},
) {
  const cc = String(countryCode || "").trim().toUpperCase();
  const tzEval = evaluateTimezoneConsistency(cc, browserTimeZone);
  const langEval = evaluateLanguageConsistency(cc, browserLanguage);
  const highRisk = Boolean(isHighRisk);

  if (tzEval.status === "match" && langEval.status === "match") {
    return {
      status: "match",
      text: "时区与语言一致",
      tone: "ok",
      advice: "",
      timeZone: tzEval.timeZone,
      language: langEval.language,
    };
  }
  if (tzEval.status === "mismatch" && langEval.status === "mismatch") {
    if (!highRisk) {
      return {
        status: "mismatch",
        text: `时区 ${tzEval.timeZone} · 语言 ${langEval.language}（普通站无影响）`,
        tone: "muted",
        advice: "",
        timeZone: tzEval.timeZone,
        language: langEval.language,
      };
    }
    return {
      status: "mismatch",
      text: `时区 ${tzEval.timeZone} · 语言 ${langEval.language} ≠ ${cc}`,
      tone: "warn",
      advice: "出口与系统时区差异较易触发风控，建议将系统时区对齐出口地区。",
      timeZone: tzEval.timeZone,
      language: langEval.language,
    };
  }
  if (tzEval.status === "mismatch") {
    if (!highRisk) {
      return {
        status: "mismatch",
        text: `时区 ${tzEval.timeZone} ≠ ${cc}（普通站无影响）`,
        tone: "muted",
        advice: "",
        timeZone: tzEval.timeZone,
        language: langEval.language,
      };
    }
    return {
      status: "mismatch",
      text: `时区 ${tzEval.timeZone} ≠ ${cc}`,
      tone: "warn",
      advice: "出口与系统时区差异较易触发风控，建议将系统时区对齐出口地区。",
      timeZone: tzEval.timeZone,
      language: langEval.language,
    };
  }
  if (langEval.status === "mismatch") {
    if (!highRisk) {
      const isZh = String(langEval.language || "").toLowerCase().startsWith("zh");
      return {
        status: "mismatch",
        text: isZh ? "中文界面（普通站无影响）" : `语言 ${langEval.language}（普通站无影响）`,
        tone: "muted",
        advice: "",
        timeZone: tzEval.timeZone,
        language: langEval.language,
      };
    }
    return {
      status: "mismatch",
      text: `语言 ${langEval.language} ≠ ${cc}`,
      tone: "info",
      advice: "日常使用影响较小；若新注册账号、运营内容/卖家后台或触发验证，建议切换英文界面。",
      timeZone: tzEval.timeZone,
      language: langEval.language,
    };
  }
  if (tzEval.status === "match") {
    return {
      status: "match",
      text: "时区一致",
      tone: "ok",
      advice: "",
      timeZone: tzEval.timeZone,
      language: langEval.language,
    };
  }
  if (langEval.status === "match") {
    return {
      status: "match",
      text: "语言一致",
      tone: "ok",
      advice: "",
      timeZone: tzEval.timeZone,
      language: langEval.language,
    };
  }
  const parts = [];
  if (tzEval.timeZone) parts.push(`时区 ${tzEval.timeZone}`);
  if (langEval.language) parts.push(`语言 ${langEval.language}`);
  return {
    status: "unknown",
    text: parts.length ? `${parts.join(" · ")}${cc ? `（${cc}）` : ""}` : "环境未知",
    tone: "muted",
    advice: "",
    timeZone: tzEval.timeZone,
    language: langEval.language,
  };
}

function isPlaintextWebRTCIp(addr) {
  const a = String(addr || "").trim().toLowerCase();
  if (!a || a.endsWith(".local")) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(a)) {
    return a !== "0.0.0.0" && !a.startsWith("127.");
  }
  if (a.includes(":")) {
    return a !== "::" && a !== "::1";
  }
  return false;
}

// classifyWebRTCCandidates evaluates local-only ICE candidates (iceServers: []) with zero STUN traffic.
export function classifyWebRTCCandidates(candidates = [], { supported = true, error = false } = {}) {
  if (!supported || error) {
    return { status: "disabled", label: "WebRTC 已禁用", tone: "ok", leaked: false };
  }
  const list = Array.isArray(candidates) ? candidates : [];
  for (const raw of list) {
    const line = typeof raw === "string" ? raw : String((raw && raw.candidate) || "");
    if (!line) continue;
    const parts = line.trim().split(/\s+/);
    if (parts.length >= 5 && (parts[0].startsWith("candidate:") || parts[0].startsWith("a=candidate:"))) {
      if (isPlaintextWebRTCIp(parts[4])) {
        return { status: "leaked", label: "WebRTC 暴露本地 IP", tone: "warn", leaked: true };
      }
    }
    const raddrIdx = parts.indexOf("raddr");
    if (raddrIdx > 0 && parts[raddrIdx + 1] && isPlaintextWebRTCIp(parts[raddrIdx + 1])) {
      return { status: "leaked", label: "WebRTC 暴露本地 IP", tone: "warn", leaked: true };
    }
  }
  return { status: "protected", label: "WebRTC 已防护", tone: "ok", leaked: false };
}

function normalizeWebRTCItem(
  webrtcStatus,
  { defaultLabel = "WebRTC", defaultTitle = "正在检测本地 WebRTC 状态", defaultTone = "muted" } = {},
) {
  if (webrtcStatus && typeof webrtcStatus === "object") {
    const st = String(webrtcStatus.status || "").trim();
    if (st === "disabled") {
      return { key: "webrtc", label: "WebRTC", title: "WebRTC 已禁用，未暴露本地 IP", tone: "ok" };
    }
    if (st === "protected") {
      const title = webrtcStatus.policyProtected
        ? String(webrtcStatus.title || "已开启浏览器 WebRTC 防泄露（仅允许代理 UDP），未暴露本地 IP")
        : "WebRTC 未暴露本地 IP";
      return { key: "webrtc", label: "WebRTC", title, tone: "ok" };
    }
    if (st === "leaked") {
      const item = {
        key: "webrtc",
        label: "WebRTC",
        title: String(webrtcStatus.title || "WebRTC 暴露本地 IP，存在本地地址泄露风险"),
        tone: "warn",
      };
      if (webrtcStatus.actionable) item.actionable = true;
      return item;
    }
    const label = String(webrtcStatus.label || "").trim();
    const title = String(webrtcStatus.title || label || defaultTitle).trim();
    const tone = ["ok", "warn", "error", "muted"].includes(webrtcStatus.tone) ? webrtcStatus.tone : "";
    if (label) {
      return { key: "webrtc", label, title, tone: tone || "muted" };
    }
  }
  return { key: "webrtc", label: defaultLabel, title: defaultTitle, tone: defaultTone };
}

function buildDomesticDnsStatus(preflight) {
  const pf = preflight && typeof preflight === "object" ? preflight : null;
  if (pf && typeof pf.dns_protected === "boolean") {
    const lbl = String(pf.dns_status_label || "").trim();
    if (pf.dns_protected) {
      return {
        label: lbl && lbl !== "DNS 防泄露" ? lbl : "DNS 正常接管",
        tone: "ok",
      };
    }
    return {
      label: lbl || "DNS 待加固",
      tone: "warn",
    };
  }
  return { label: "DNS 状态未知", tone: "muted" };
}

function buildSecurityItems({
  preflight = null,
  inspectResult = null,
  decision = "",
  country = "",
  pinTripped = false,
  webrtcStatus = null,
  includeWebRTC = true,
  webrtcDefaultLabel = "WebRTC",
  webrtcDefaultTitle = "正在检测本地 WebRTC 状态",
} = {}) {
  const pf = preflight && typeof preflight === "object" ? preflight : null;
  const ir = inspectResult && inspectResult.ok === true ? inspectResult : null;
  const mp = (pf && pf.matched_policy) || {};
  const slot = (ir && ir.slot) || null;
  const reasonCode = String((pf && pf.reason_code) || "").trim();

  // 1. DNS anti-leak (compact single-line pill + full hover title; status icon rendered via SVG)
  let dnsItem = { key: "dns", label: "DNS", title: "DNS 防泄露状态未知", tone: "muted" };
  if (pf && typeof pf.dns_protected === "boolean") {
    const lbl = String(pf.dns_status_label || "").trim();
    if (pf.dns_protected) {
      dnsItem = {
        key: "dns",
        label: "DNS",
        title: lbl && lbl !== "DNS 防泄露" ? lbl : "DNS 防泄露已接管",
        tone: "ok",
      };
    } else {
      const unprotected = Boolean(
        pf.dns_unprotected === true ||
          pf.dns_status === "unprotected" ||
          /未接管|未启用|泄露/i.test(lbl),
      );
      dnsItem = unprotected
        ? { key: "dns", label: "DNS", title: lbl || "DNS 未接管，存在泄露风险", tone: "error" }
        : { key: "dns", label: "DNS", title: lbl || "DNS 防泄露待加固", tone: "warn" };
    }
  }

  // 2. WebRTC local anti-leak (overseas view only; zero external STUN)
  const webrtcItem = includeWebRTC
    ? normalizeWebRTCItem(webrtcStatus, {
        defaultLabel: webrtcDefaultLabel,
        defaultTitle: webrtcDefaultTitle,
        defaultTone: "muted",
      })
    : null;

  // 3. IP stability
  const drifted = reasonCode === "ip_drifted" || pinTripped;
  const ipItem = drifted
    ? { key: "ip", label: "IP漂移", title: "出口 IP 已与基准发生漂移", tone: "error" }
    : { key: "ip", label: "IP稳定", title: "出口 IP 与基准一致无漂移", tone: "ok" };

  // 4. AI region support
  const explicitAiOk =
    typeof mp.ai_region_ok === "boolean"
      ? mp.ai_region_ok
      : slot && typeof slot.ai_region_ok === "boolean"
        ? slot.ai_region_ok
        : null;
  const cc = String(country || "").trim().toUpperCase();
  let aiItem = { key: "ai", label: "AI地区", title: "AI 地区支持状态待检测", tone: "muted" };
  if (reasonCode === "ai_region_unsupported" || explicitAiOk === false || (explicitAiOk === null && cc && AI_UNSUPPORTED_COUNTRIES.has(cc))) {
    aiItem = { key: "ai", label: "地区受限", title: "当前出口地区不支持主流 AI 服务", tone: "error" };
  } else if (explicitAiOk === true || (explicitAiOk === null && cc && !AI_UNSUPPORTED_COUNTRIES.has(cc))) {
    aiItem = { key: "ai", label: "AI地区", title: "出口地区支持 AI 服务", tone: "ok" };
  } else if (decision === "direct") {
    aiItem = { key: "ai", label: "AI地区", title: "当前为直连模式", tone: "muted" };
  }

  return webrtcItem ? [dnsItem, webrtcItem, ipItem, aiItem] : [dnsItem, ipItem, aiItem];
}

// buildRouteDetailsCardData produces the strictly sanitized, plain-object view model
// rendered by the in-page Shadow DOM route details floating card:
// - domestic view: 3 minimal rows (命中线路 / 当前策略 / 网络防护), hiding overseas risk items & lock button
// - overseas view: 6 compact rows (命中线路 / 出口 IP / 归属与属性 / 安全防护 / 环境检测 / 链路与分流)
export function buildRouteDetailsCardData({
  host = "",
  paired = true,
  offline = false,
  errorMessage = "",
  preflight = null,
  inspectResult = null,
  lockedDomains = [],
  browserTimeZone = "",
  browserLanguage = "",
  webrtcStatus = null,
  notice = "",
  noticeTone = "info",
} = {}) {
  const domain = sanitizeHostOnly(host);
  const cleanNotice = String(notice || "").trim();

  if (!paired) {
    return {
      viewMode: "overseas",
      domain: domain || "当前页面",
      riskLevel: "",
      riskBadge: "",
      statusTone: "warn",
      statusBadge: "尚未配对",
      lineText: "未连接成蹊路由器",
      exitIp: "",
      exitText: "—",
      geoAttrText: "—",
      securityItems: [{ label: "等待配对后检测", title: "等待配对后检测", tone: "muted" }],
      securityText: "等待配对后检测",
      envCheckText: "—",
      envCheckTone: "muted",
      envCheckAdvice: "",
      linkRouteText: "配对后可实时查看分流与关联域名一致性",
      linkRouteTone: "muted",
      healthText: "等待配对",
      healthTone: "muted",
      ruleText: "配对后可实时查看分流与关联域名一致性",
      ruleTone: "muted",
      splitRelatedDomains: [],
      isLocked: false,
      canLock: false,
      notice: cleanNotice || "请点击浏览器工具栏“AI浏览器助手”完成配对，普通员工无需路由器后台账密即可查看。",
      noticeTone: cleanNotice ? noticeTone : "warn",
    };
  }

  if (!domain) {
    return {
      viewMode: "overseas",
      domain: "当前页面",
      riskLevel: "",
      riskBadge: "",
      statusTone: "muted",
      statusBadge: "非公网页面",
      lineText: "本地 / 局域网访问",
      exitIp: "",
      exitText: "不经过海外出口",
      geoAttrText: "本地网络",
      securityItems: [{ label: "本地页面无需海外防护", title: "本地页面无需海外防护", tone: "muted" }],
      securityText: "本地页面无需海外防护",
      envCheckText: "本地直通",
      envCheckTone: "muted",
      envCheckAdvice: "",
      linkRouteText: "仅对公网 HTTP/HTTPS 网站展示实时分流详情",
      linkRouteTone: "muted",
      healthText: "本地直通",
      healthTone: "muted",
      ruleText: "仅对公网 HTTP/HTTPS 网站展示实时分流详情",
      ruleTone: "muted",
      splitRelatedDomains: [],
      isLocked: false,
      canLock: false,
      notice: cleanNotice,
      noticeTone,
    };
  }

  const pf = preflight && typeof preflight === "object" ? preflight : null;
  const ir = inspectResult && inspectResult.ok === true ? inspectResult : null;

  if (offline || (!pf && !ir)) {
    return {
      viewMode: "overseas",
      domain,
      riskLevel: "",
      riskBadge: "",
      statusTone: "error",
      statusBadge: "路由器离线",
      lineText: "暂无法获取线路信息",
      exitIp: "",
      exitText: "—",
      geoAttrText: "—",
      securityItems: [{ label: "连接失败", title: "未能连接到成蹊路由器", tone: "error" }],
      securityText: "连接失败",
      envCheckText: "—",
      envCheckTone: "muted",
      envCheckAdvice: "",
      linkRouteText: "请确认路由器在线且处于同一局域网",
      linkRouteTone: "error",
      healthText: "连接失败",
      healthTone: "error",
      ruleText: "请确认路由器在线且处于同一局域网",
      ruleTone: "error",
      splitRelatedDomains: [],
      isLocked: false,
      canLock: false,
      notice: cleanNotice || String(errorMessage || "").trim() || "未能连接到成蹊路由器，请检查网络连接后重试。",
      noticeTone: "error",
    };
  }

  const lockDecision = evaluateSafeResidentialLock({
    host: domain,
    preflight: pf,
    inspectResult: ir,
    lockedDomains,
  });
  const isLocked = lockDecision.action === "already_locked";
  const mp = (pf && pf.matched_policy) || {};
  const slot = (ir && ir.slot) || null;
  const decision = String((ir && ir.decision) || mp.decision || "").trim();
  const reasonCode = String((pf && pf.reason_code) || "").trim();
  const pinTripped = Boolean((slot && String(slot.pin_tripped || "").trim()) || (pf && String(pf.pin_tripped || "").trim()));

  const rawSplit = [
    ...(pf && Array.isArray(pf.split_related_domains) ? pf.split_related_domains : []),
    ...(ir && Array.isArray(ir.split_related_domains) ? ir.split_related_domains : []),
  ];
  const splitRelatedDomains = Array.from(new Set(rawSplit.map((d) => sanitizeHostOnly(d)).filter(Boolean))).slice(0, 10);

  const ruleTag = String((ir && ir.matched_rule && ir.matched_rule.rule_tag) || mp.rule_tag || "").trim();
  const viewMode = determineRouteViewMode({
    decision,
    reasonCode,
    splitRelatedDomains,
    isLocked,
  });

  if (viewMode === "domestic") {
    const dnsStatus = buildDomesticDnsStatus(pf);
    const domesticLineText = ruleTag ? `本地宽带直连 · ${ruleTag}` : "本地宽带直连";
    const policyText = "国内直连 · 零代理绕路";
    return {
      viewMode: "domestic",
      domain,
      riskLevel: "",
      riskBadge: "",
      statusTone: "ok",
      statusBadge: "国内直连 · 零绕路",
      lineText: domesticLineText,
      policyText,
      networkGuardText: dnsStatus.label,
      networkGuardTone: dnsStatus.tone,
      exitIp: "",
      exitText: "",
      geoAttrText: "",
      securityItems: [{ key: "dns", label: dnsStatus.label, title: dnsStatus.label, tone: dnsStatus.tone }],
      securityText: dnsStatus.label,
      envCheckText: "",
      envCheckTone: "muted",
      envCheckAdvice: "",
      linkRouteText: policyText,
      linkRouteTone: "ok",
      healthText: "正常 · 本地直连",
      healthTone: "ok",
      ruleText: ruleTag ? `${ruleTag} · 国内直连` : policyText,
      ruleTone: "ok",
      splitRelatedDomains: [],
      isLocked: false,
      canLock: false,
      notice: cleanNotice,
      noticeTone,
    };
  }

  const isHighRisk = Boolean((pf && pf.is_high_risk === true) || findHighRiskGroup(domain));
  const riskLevel = isHighRisk ? "high" : "normal";
  const riskBadge = isHighRisk ? "高风控" : "普通海外";

  const canLock = lockDecision.action === "lock";

  const ipTypeRaw = String((slot && slot.ip_type) || mp.ip_type || "").trim().toLowerCase();
  const ipTypeLabelRaw = String((slot && slot.ip_type_label) || mp.ip_type_label || "").trim();
  const ipTypeFormatted = ipTypeLabelRaw || formatIpTypeLabel(slot);
  const isResidential = Boolean(
    isLocked ||
      mp.kind === "residential" ||
      (slot && slot.residential === true) ||
      mp.residential === true ||
      ipTypeRaw === "residential" ||
      ipTypeRaw === "isp" ||
      ipTypeRaw === "native" ||
      /住宅|residential|isp/i.test(ipTypeFormatted),
  );

  let lineType = "共享中转";
  if (decision === "direct") lineType = "直连";
  else if (decision === "blocked") lineType = "已拦截";
  else if (decision === "no_slot") lineType = "未配置";
  else if (decision === "transit_direct") lineType = "共享中转";
  else if (isResidential) lineType = "海外住宅";

  const slotName = String((slot && (slot.label || slot.id)) || mp.slot_label || "").trim();
  let lineText = lineType;
  if (decision === "direct") {
    lineText = "本地直连";
  } else if (decision === "blocked") {
    lineText = "策略拦截";
  } else if (decision === "no_slot") {
    lineText = "尚未配置出口线路";
  } else if (slotName) {
    lineText = `${slotName} · ${lineType}`;
  }

  const exitIp = String((slot && slot.exit_ip) || (pf && pf.current_ip) || "").trim();
  const country = String((slot && slot.exit_country) || mp.country || "").trim().toUpperCase();
  const city = String((slot && slot.exit_city) || mp.city || "").trim();
  let exitText = "待探测";
  if (decision === "direct") {
    exitText = "本机宽带出口";
  } else if (reasonCode === "ip_drifted" && pf && pf.expected_ip && exitIp && pf.expected_ip !== exitIp) {
    exitText = `${exitIp}（原 ${pf.expected_ip}）`;
  } else if (exitIp) {
    exitText = exitIp;
  } else if (country) {
    exitText = `${country}（待探测 IP）`;
  }

  const geoAttrText = formatGeoAndAttrText({
    countryCode: country,
    city,
    ipType: ipTypeRaw,
    ipTypeLabel: ipTypeLabelRaw,
    decision,
  });

  const securityItems = buildSecurityItems({
    preflight: pf,
    inspectResult: ir,
    decision,
    country,
    pinTripped,
    webrtcStatus,
    includeWebRTC: true,
    webrtcDefaultLabel: "WebRTC",
    webrtcDefaultTitle: "正在检测本地 WebRTC 状态",
  });
  const securityText = securityItems.map((it) => it.label).join(" · ");

  const envEval = evaluateEnvConsistency(country, {
    browserTimeZone,
    browserLanguage,
    isHighRisk,
  });

  const latencyMs = Number((slot && slot.latency_ms) || mp.latency_ms || 0);
  const unhealthy = Boolean(
    pinTripped ||
      reasonCode === "residential_down" ||
      (slot && slot.healthy === false) ||
      mp.healthy === false,
  );
  let healthText = "健康";
  let healthShort = "健康";
  let healthTone = "ok";
  if (decision === "direct") {
    healthText = "正常 · 本地直连";
    healthShort = "正常";
    healthTone = "ok";
  } else if (unhealthy) {
    healthText = latencyMs > 0 ? `异常 · ${Math.round(latencyMs)}ms` : "线路异常";
    healthShort = latencyMs > 0 ? `异常 ${Math.round(latencyMs)}ms` : "线路异常";
    healthTone = "error";
  } else if (latencyMs > 0) {
    healthText = `健康 · ${Math.round(latencyMs)}ms`;
    healthShort = `健康 ${Math.round(latencyMs)}ms`;
    healthTone = latencyMs >= 600 ? "warn" : "ok";
  }

  let ruleText = ruleTag ? `${ruleTag} · 同组域名一致 · 零分裂` : "同组域名一致 · 零分裂";
  let ruleTone = "ok";
  let linkRouteText = `${healthShort} · 同组域名一致 · 零分裂`;
  let linkRouteTone = healthTone;
  if (splitRelatedDomains.length > 0) {
    const preview =
      splitRelatedDomains.slice(0, 2).join("、") +
      (splitRelatedDomains.length > 2 ? ` 等 ${splitRelatedDomains.length} 项` : "");
    ruleText = `关联域名分裂：${preview}`;
    ruleTone = "error";
    linkRouteText = `${healthShort} · 关联域名分裂：${preview}`;
    linkRouteTone = "error";
  } else if (reasonCode === "related_domain_split") {
    ruleText = "关联域名分流不一致";
    ruleTone = "error";
    linkRouteText = `${healthShort} · 关联域名分流不一致`;
    linkRouteTone = "error";
  }

  let statusTone = "warn";
  let statusBadge = "共享中转线路";
  if (reasonCode === "ip_drifted" || pinTripped) {
    statusTone = "error";
    statusBadge = "高风控 · IP 漂移";
  } else if (reasonCode === "residential_down") {
    statusTone = "error";
    statusBadge = "住宅线路异常";
  } else if (reasonCode === "ai_region_unsupported") {
    statusTone = "error";
    statusBadge = "高风控 · 地区受限";
  } else if (reasonCode === "policy_blocked" || decision === "blocked") {
    statusTone = "error";
    statusBadge = "策略已拦截";
  } else if (splitRelatedDomains.length > 0 || reasonCode === "related_domain_split") {
    statusTone = "error";
    statusBadge = "高风控 · 域名分裂";
  } else if (reasonCode === "route_mismatch_airport" || reasonCode === "high_risk_unprotected") {
    statusTone = "error";
    statusBadge = "高风控 · 未锁住宅";
  } else if (isLocked) {
    statusTone = "ok";
    statusBadge = "固定住宅 IP · 安全";
  } else if (decision === "direct") {
    statusTone = "ok";
    statusBadge = "本地直连";
  } else if (lineType === "海外住宅") {
    statusTone = "ok";
    statusBadge = "海外住宅线路";
  } else if (decision === "no_slot") {
    statusTone = "warn";
    statusBadge = "未配置线路";
  }

  return {
    viewMode: "overseas",
    domain,
    riskLevel,
    riskBadge,
    statusTone,
    statusBadge,
    lineText,
    exitIp: decision === "direct" ? "" : exitIp,
    exitText,
    geoAttrText,
    securityItems,
    securityText,
    envCheckText: envEval.text,
    envCheckTone: envEval.tone,
    envCheckAdvice: envEval.advice || "",
    linkRouteText,
    linkRouteTone,
    healthText,
    healthTone,
    ruleText,
    ruleTone,
    splitRelatedDomains,
    isLocked,
    canLock,
    notice: cleanNotice,
    noticeTone,
  };
}

// formatSanitizedDiagText builds a strictly redacted diagnostic summary for clipboard copy.
// Contains ONLY hostnames, router line metadata, and status/error codes — zero queries, paths,
// cookies, headers, tokens, or page body content.
export function formatSanitizedDiagText({
  host = "",
  preflight = null,
  inspectResult = null,
  failedRequests = [],
  errorSignals = [],
  paired = true,
  browserTimeZone = "",
  browserLanguage = "",
  webrtcStatus = null,
  timestamp = "",
} = {}) {
  const domain = sanitizeHostOnly(host) || "(当前页面无公网域名)";
  const lines = ["【AI浏览器助手 · 脱敏排障信息】"];
  if (timestamp) lines.push(`时间：${String(timestamp).trim()}`);
  lines.push(`主域名：${domain}`);

  const pf = preflight && typeof preflight === "object" ? preflight : null;
  const mp = (pf && pf.matched_policy) || {};

  if (!paired) {
    lines.push("路由器状态：尚未配对（仅采集浏览器侧基础信息）");
  } else if ((inspectResult && inspectResult.ok === true) || pf) {
    const ir = inspectResult && inspectResult.ok === true ? inspectResult : null;
    const slot = (ir && ir.slot) || null;
    const decision = String((ir && ir.decision) || mp.decision || "").trim();
    const reasonCode = String((pf && pf.reason_code) || "").trim();
    const isLocked = Boolean(
      (slot && slot.pinned === true) ||
        (pf && (pf.is_locked === true || pf.locked === true)),
    );
    const rawSplit = [
      ...(pf && Array.isArray(pf.split_related_domains) ? pf.split_related_domains : []),
      ...(ir && Array.isArray(ir.split_related_domains) ? ir.split_related_domains : []),
    ];
    const ruleTag = String((ir && ir.matched_rule && ir.matched_rule.rule_tag) || mp.rule_tag || "").trim();
    const viewMode = determineRouteViewMode({
      decision,
      reasonCode,
      splitRelatedDomains: rawSplit,
      isLocked,
    });

    if (viewMode === "domestic") {
      const dnsStatus = buildDomesticDnsStatus(pf);
      lines.push("当前模式：国内直连 · 零绕路");
      lines.push(`命中线路：${ruleTag ? `本地宽带直连 · ${ruleTag}` : "本地宽带直连"}`);
      lines.push("当前策略：国内直连 · 零代理绕路");
      lines.push(`网络防护：${dnsStatus.label}`);
    } else {
      const summary = exitSummary(slot);
      const tier = ir ? tierLabel(ir) : String(mp.slot_label || "").trim();
      const ipType = String((slot && slot.ip_type_label) || mp.ip_type_label || "").trim() || formatIpTypeLabel(slot);
      const lineParts = [summary || tier];
      if (ipType && !lineParts.join(" ").includes(ipType)) lineParts.push(ipType);
      const latency = Number((slot && slot.latency_ms) || mp.latency_ms || 0);
      if (latency > 0) lineParts.push(`${Math.round(latency)}ms`);
      if (isLocked) {
        lineParts.push("已锁定固定出口");
      }
      const pinTripped = Boolean((slot && String(slot.pin_tripped || "").trim()) || (pf && String(pf.pin_tripped || "").trim()));
      if (pinTripped) lineParts.push("防漂移熔断");
      lines.push(`命中线路：${lineParts.filter(Boolean).join(" · ") || "未知"}`);
      if (decision && decision !== "slot" && tier) {
        lines.push(`分流判定：${tier}`);
      }
      const country = String((slot && slot.exit_country) || mp.country || "").trim().toUpperCase();
      const city = String((slot && slot.exit_city) || mp.city || "").trim();
      const geoAttr = formatGeoAndAttrText({
        countryCode: country,
        city,
        ipType: String((slot && slot.ip_type) || mp.ip_type || "").trim(),
        ipTypeLabel: String((slot && slot.ip_type_label) || mp.ip_type_label || "").trim(),
        decision,
      });
      if (geoAttr && geoAttr !== "—" && geoAttr !== "待探测") {
        lines.push(`归属与属性：${geoAttr}`);
      }
      const isHighRisk = Boolean((pf && pf.is_high_risk === true) || findHighRiskGroup(domain));
      const secItems = buildSecurityItems({
        preflight: pf,
        inspectResult: ir,
        decision,
        country,
        pinTripped,
        webrtcStatus,
        includeWebRTC: true,
        webrtcDefaultLabel: "WebRTC",
        webrtcDefaultTitle: "WebRTC 未检测",
      });
      lines.push(`安全防护：${secItems.map((it) => it.title || it.label).join(" · ")}`);
      const envEval = evaluateEnvConsistency(country, {
        browserTimeZone,
        browserLanguage,
        isHighRisk,
      });
      if (envEval.text) {
        lines.push(`环境检测：${envEval.text}`);
      }
      if (ruleTag) lines.push(`命中规则：${ruleTag}`);
    }
  } else {
    lines.push("命中线路：未获取到路由器线路信息");
  }

  const cleanFailed = [];
  const seenFailed = new Set();
  for (const item of Array.isArray(failedRequests) ? failedRequests : []) {
    if (!item) continue;
    const fh = sanitizeHostOnly(item.host);
    if (!fh) continue;
    const code = Number(item.status_code) || 0;
    const errType = String(item.error_type || "").replace(/[^a-zA-Z0-9_:-]/g, "").slice(0, 32);
    const label = code >= 400 ? `HTTP ${code}` : errType || "timeout";
    const key = `${fh}|${label}`;
    if (seenFailed.has(key)) continue;
    seenFailed.add(key);
    cleanFailed.push(`${fh} (${label})`);
    if (cleanFailed.length >= 10) break;
  }
  lines.push(`最近失败子域：${cleanFailed.length ? cleanFailed.join("、") : "无"}`);

  const cleanSignals = Array.from(
    new Set(
      (Array.isArray(errorSignals) ? errorSignals : [])
        .map((s) => String(s || "").replace(/[\r\n]+/g, " ").trim().slice(0, 64))
        .filter(Boolean),
    ),
  ).slice(0, 6);
  if (cleanSignals.length) {
    lines.push(`页面异常特征：${cleanSignals.join("、")}`);
  }

  lines.push("说明：已严格脱敏，不含 URL 参数、Cookie、请求头与页面正文。");
  return lines.join("\n");
}

// Self-contained Shadow DOM floating route details card injected into the active tab.
// IMPORTANT: Must not reference any outer closures or imports.
export function showCairnRouteCardInPage(initialPayload) {
  if (!initialPayload || !document || !document.documentElement) return { shown: false };
  const HOST_ID = "cairn-route-details-card-host";
  let hostEl = document.getElementById(HOST_ID);
  if (!hostEl) {
    hostEl = document.createElement("div");
    hostEl.id = HOST_ID;
    hostEl.style.cssText = [
      "position: fixed !important",
      "top: 16px !important",
      "right: 16px !important",
      "z-index: 2147483647 !important",
      "width: 368px !important",
      "max-width: calc(100vw - 32px) !important",
      "pointer-events: auto !important",
      "margin: 0 !important",
      "padding: 0 !important",
      "border: 0 !important",
      "background: transparent !important",
    ].join("; ");
    document.documentElement.appendChild(hostEl);
  }
  if (typeof hostEl.__cairnCleanup === "function") {
    hostEl.__cairnCleanup();
  }

  const shadow = hostEl.shadowRoot || hostEl.attachShadow({ mode: "open" });
  let disposed = false;
  let latestWebRTC = null;

  const removeCard = () => {
    disposed = true;
    if (typeof hostEl.__cairnCleanup === "function") {
      hostEl.__cairnCleanup();
    }
    hostEl.remove();
  };

  const onKeyDown = (ev) => {
    if (ev && ev.key === "Escape") removeCard();
  };
  document.addEventListener("keydown", onKeyDown, true);
  hostEl.__cairnCleanup = () => {
    disposed = true;
    document.removeEventListener("keydown", onKeyDown, true);
    hostEl.__cairnCleanup = null;
  };

  // Zero-STUN local-only WebRTC leak probe (overseas view only, hard 150ms cleanup).
  const runLocalWebRTCProbe = () =>
    new Promise((resolve) => {
      const RTCPeer = typeof window !== "undefined" && (window.RTCPeerConnection || window.webkitRTCPeerConnection);
      if (typeof RTCPeer !== "function") {
        resolve({ status: "disabled", label: "WebRTC", title: "WebRTC 已禁用，未暴露本地 IP", tone: "ok" });
        return;
      }
      let pc = null;
      let settled = false;
      let leaked = false;
      let timer = null;
      const finish = (res) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        if (pc) {
          try {
            pc.onicecandidate = null;
            pc.close();
          } catch {
            /* ignore */
          }
          pc = null;
        }
        resolve(res);
      };
      const isPlaintextIp = (addr) => {
        const a = String(addr || "").trim().toLowerCase();
        if (!a || a.endsWith(".local")) return false;
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(a)) {
          return a !== "0.0.0.0" && !a.startsWith("127.");
        }
        if (a.includes(":")) {
          return a !== "::" && a !== "::1";
        }
        return false;
      };
      const inspectCandidateLine = (line) => {
        const parts = String(line || "").trim().split(/\s+/);
        if (parts.length >= 5 && (parts[0].startsWith("candidate:") || parts[0].startsWith("a=candidate:"))) {
          if (isPlaintextIp(parts[4])) return true;
        }
        const raddrIdx = parts.indexOf("raddr");
        if (raddrIdx > 0 && parts[raddrIdx + 1] && isPlaintextIp(parts[raddrIdx + 1])) return true;
        return false;
      };
      timer = setTimeout(() => {
        finish(
          leaked
            ? { status: "leaked", label: "WebRTC", title: "WebRTC 暴露本地 IP，存在本地地址泄露风险", tone: "warn" }
            : { status: "protected", label: "WebRTC", title: "WebRTC 未暴露本地 IP", tone: "ok" },
        );
      }, 150);
      try {
        pc = new RTCPeer({ iceServers: [] });
        pc.createDataChannel("c");
        pc.onicecandidate = (ev) => {
          if (ev && ev.candidate && ev.candidate.candidate) {
            if (inspectCandidateLine(ev.candidate.candidate)) {
              leaked = true;
              finish({ status: "leaked", label: "WebRTC", title: "WebRTC 暴露本地 IP，存在本地地址泄露风险", tone: "warn" });
            }
          } else if (ev && ev.candidate === null) {
            finish(
              leaked
                ? { status: "leaked", label: "WebRTC", title: "WebRTC 暴露本地 IP，存在本地地址泄露风险", tone: "warn" }
                : { status: "protected", label: "WebRTC", title: "WebRTC 未暴露本地 IP", tone: "ok" },
            );
          }
        };
        pc.createOffer()
          .then((offer) => (pc ? pc.setLocalDescription(offer) : null))
          .catch(() => finish({ status: "disabled", label: "WebRTC", title: "WebRTC 已禁用，未暴露本地 IP", tone: "ok" }));
      } catch {
        finish({ status: "disabled", label: "WebRTC", title: "WebRTC 已禁用，未暴露本地 IP", tone: "ok" });
      }
    });

  const copyTextLocally = async (text) => {
    const str = String(text || "");
    if (!str) return false;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(str);
        return true;
      }
    } catch {
      /* fallback below */
    }
    try {
      const ta = document.createElement("textarea");
      ta.value = str;
      ta.setAttribute("readonly", "");
      ta.style.cssText = "position:fixed;left:-9999px;top:0;opacity:0;";
      (document.body || document.documentElement).appendChild(ta);
      ta.focus();
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  };

  const render = (data) => {
    const themePref = data && (data.theme === "light" || data.theme === "dark") ? data.theme : "auto";
    if (themePref === "light" || themePref === "dark") {
      hostEl.setAttribute("data-theme", themePref);
    } else {
      hostEl.removeAttribute("data-theme");
    }
    shadow.innerHTML = "";
    const lightRules = `
        .card {
          background: rgba(255, 255, 255, 0.96);
          border-color: #e2e8f0;
          box-shadow: 0 10px 30px -6px rgba(9, 9, 11, 0.16), 0 4px 12px rgba(9, 9, 11, 0.08);
          color: #0f172b;
        }
        .brand, .label, .close-x, .btn.ghost { color: #526075; }
        .domain { color: #0f172b; }
        .val { color: #2d384d; }
        .close-x:hover, .btn.ghost:hover { color: #0f172b; background: #f8fafc; }
        .rows { border-color: #e2e8f0; }
        .pill.ok { background: rgba(4, 120, 87, 0.12); color: #047857; border-color: rgba(4, 120, 87, 0.28); }
        .pill.warn { background: rgba(255, 178, 36, 0.16); color: #b45309; border-color: rgba(180, 83, 9, 0.28); }
        .pill.error { background: rgba(229, 72, 77, 0.12); color: #b91c1c; border-color: rgba(229, 72, 77, 0.30); }
        .pill.muted { background: #f8fafc; color: #526075; border-color: #e2e8f0; }
        .pill.muted .dot { background: #526075; }
        .risk-tag.high { background: rgba(255, 178, 36, 0.16); color: #b45309; border-color: rgba(180, 83, 9, 0.30); }
        .risk-tag.normal { background: #f8fafc; color: #526075; border-color: #e2e8f0; }
        .val.ok { color: #047857; }
        .val.info { color: #b45309; }
        .val.warn { color: #b45309; }
        .val.error { color: #b91c1c; }
        .val.muted { color: #526075; }
        .env-info-btn:hover { background: #f1f5f9; }
        .env-advice.info { background: rgba(255, 178, 36, 0.12); border-color: rgba(180, 83, 9, 0.24); color: #b45309; }
        .env-advice.warn { background: rgba(255, 178, 36, 0.16); border-color: rgba(180, 83, 9, 0.30); color: #b45309; }
        .seg { background: #f8fafc; border-color: #e2e8f0; color: #526075; }
        .seg.ok { background: rgba(4, 120, 87, 0.12); border-color: rgba(4, 120, 87, 0.28); color: #047857; }
        .seg.warn { background: rgba(255, 178, 36, 0.16); border-color: rgba(180, 83, 9, 0.28); color: #b45309; }
        .seg.error { background: rgba(229, 72, 77, 0.12); border-color: rgba(229, 72, 77, 0.30); color: #b91c1c; }
        .seg.muted { background: #f8fafc; border-color: #e2e8f0; color: #526075; }
        .copy-chip { background: #f8fafc; border-color: #e2e8f0; color: #526075; }
        .copy-chip.copied { background: rgba(4, 120, 87, 0.12); border-color: rgba(4, 120, 87, 0.28); color: #047857; }
        .notice { background: rgba(37, 99, 235, 0.11); border-color: rgba(37, 99, 235, 0.28); color: #1d4ed8; }
        .notice.ok { background: rgba(4, 120, 87, 0.12); border-color: rgba(4, 120, 87, 0.28); color: #047857; }
        .notice.warn { background: rgba(255, 178, 36, 0.16); border-color: rgba(180, 83, 9, 0.28); color: #b45309; }
        .notice.error { background: rgba(229, 72, 77, 0.12); border-color: rgba(229, 72, 77, 0.30); color: #b91c1c; }
        .btn {
          background: #f8fafc;
          border-color: #cbd5e1;
          color: #0f172b;
        }
        .btn:hover:not(:disabled) { background: #e2e8f0; }
        .btn.primary { background: #2563eb; border-color: transparent; color: #ffffff; }
        .btn.primary:hover:not(:disabled) { background: #1d4ed8; }
    `;
    const style = document.createElement("style");
    style.textContent = `
      :host {
        all: initial;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans SC", system-ui, sans-serif;
        color-scheme: light dark;
      }
      .card {
        box-sizing: border-box;
        width: 100%;
        padding: 12px 14px;
        border-radius: 10px;
        background: rgba(17, 19, 24, 0.94);
        backdrop-filter: blur(16px);
        -webkit-backdrop-filter: blur(16px);
        border: 1px solid #283042;
        box-shadow: 0 14px 36px -6px rgba(0, 0, 0, 0.56), 0 4px 12px rgba(0, 0, 0, 0.36);
        color: #ffffff;
        font-size: 12px;
        line-height: 1.45;
        -webkit-font-smoothing: antialiased;
      }
      .top {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 8px;
        margin-bottom: 10px;
      }
      .title-wrap {
        min-width: 0;
        flex: 1;
      }
      .brand {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        font-size: 11px;
        font-weight: 500;
        color: #b4bed2;
        letter-spacing: 0.01em;
        margin-bottom: 4px;
      }
      .brand-mark {
        width: 16px;
        height: 16px;
        border-radius: 4px;
        flex: none;
        display: block;
      }
      .domain-row {
        display: flex;
        align-items: center;
        gap: 6px;
        min-width: 0;
      }
      .domain {
        font-size: 14px;
        font-weight: 600;
        letter-spacing: -0.01em;
        color: #ffffff;
        min-width: 0;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }
      .risk-tag {
        flex: none;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        height: 20px;
        padding: 0 7px;
        border-radius: 999px;
        font-size: 11px;
        font-weight: 500;
        line-height: 1;
        white-space: nowrap;
      }
      .risk-tag.high {
        background: rgba(255, 178, 36, 0.16);
        color: #ffc53d;
        border: 1px solid rgba(255, 197, 61, 0.36);
      }
      .risk-tag.normal {
        background: #191d26;
        color: #b4bed2;
        border: 1px solid #283042;
      }
      .top-right {
        display: flex;
        align-items: center;
        gap: 6px;
        flex: none;
      }
      .pill {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        height: 22px;
        padding: 0 8px;
        border-radius: 999px;
        font-size: 11px;
        font-weight: 500;
        line-height: 1;
        white-space: nowrap;
      }
      .pill .dot {
        width: 6px;
        height: 6px;
        border-radius: 999px;
        flex: none;
      }
      .pill.ok { background: rgba(48, 164, 108, 0.16); color: #57c26c; border: 1px solid rgba(87, 194, 108, 0.32); }
      .pill.ok .dot { background: #30a46c; }
      .pill.warn { background: rgba(255, 178, 36, 0.16); color: #ffc53d; border: 1px solid rgba(255, 197, 61, 0.34); }
      .pill.warn .dot { background: #ffb224; }
      .pill.error { background: rgba(229, 72, 77, 0.16); color: #ff6369; border: 1px solid rgba(255, 99, 105, 0.36); }
      .pill.error .dot { background: #e5484d; }
      .pill.muted { background: #191d26; color: #b4bed2; border: 1px solid #283042; }
      .pill.muted .dot { background: #b4bed2; }
      .close-x {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        width: 24px;
        height: 24px;
        border: 0;
        background: transparent;
        color: #b4bed2;
        cursor: pointer;
        font-size: 16px;
        line-height: 1;
        padding: 0;
        border-radius: 6px;
      }
      .close-x:hover { color: #ffffff; background: rgba(255, 255, 255, 0.08); }
      .rows {
        display: flex;
        flex-direction: column;
        gap: 4px;
        padding: 8px 0;
        border-top: 1px solid #283042;
        border-bottom: 1px solid #283042;
      }
      .row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        min-height: 28px;
      }
      .label {
        flex: none;
        width: 64px;
        color: #b4bed2;
        font-size: 12px;
        font-weight: 400;
      }
      .val {
        flex: 1;
        min-width: 0;
        text-align: right;
        font-size: 12px;
        font-weight: 500;
        color: #e2e8f0;
        font-variant-numeric: tabular-nums;
        word-break: break-word;
      }
      .val.segments {
        display: flex;
        align-items: center;
        justify-content: flex-end;
        gap: 4px;
        font-size: 11px;
        line-height: 1;
        white-space: nowrap;
        overflow: hidden;
      }
      .val.ok { color: #57c26c; }
      .val.info { color: #ffc53d; }
      .val.warn { color: #ffc53d; }
      .val.error { color: #ff6369; font-weight: 500; }
      .val.muted { color: #b4bed2; }
      .seg-sep { display: none; }
      .seg {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 3px;
        height: 22px;
        padding: 0 7px;
        border-radius: 999px;
        font-size: 11px;
        font-weight: 500;
        line-height: 1;
        white-space: nowrap;
        cursor: help;
        border: 1px solid #283042;
        background: #191d26;
        color: #b4bed2;
        box-sizing: border-box;
        flex-shrink: 0;
      }
      .seg-ico {
        width: 10px;
        height: 10px;
        flex: none;
      }
      .seg.ok { background: rgba(48, 164, 108, 0.16); border-color: rgba(87, 194, 108, 0.32); color: #57c26c; }
      .seg.warn { background: rgba(255, 178, 36, 0.16); border-color: rgba(255, 197, 61, 0.34); color: #ffc53d; }
      .seg.error { background: rgba(229, 72, 77, 0.16); border-color: rgba(255, 99, 105, 0.36); color: #ff6369; }
      .seg.muted { background: #191d26; border-color: #283042; color: #b4bed2; }
      .env-val-wrap {
        display: inline-flex;
        align-items: center;
        justify-content: flex-end;
        gap: 4px;
        max-width: 100%;
      }
      .env-info-btn {
        flex: none;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        width: 18px;
        height: 18px;
        margin-right: -2px;
        border: 0;
        background: transparent;
        color: inherit;
        opacity: 0.85;
        cursor: pointer;
        font-size: 12px;
        line-height: 1;
        padding: 0;
        border-radius: 4px;
        transition: opacity 0.14s ease, background 0.14s ease;
      }
      .env-info-btn:hover { opacity: 1; background: rgba(255, 255, 255, 0.08); }
      .env-advice {
        font-size: 11px;
        line-height: 1.45;
        border-radius: 6px;
        overflow: hidden;
        max-height: 0;
        opacity: 0;
        margin-top: 0;
        padding: 0 9px;
        border: 0 solid transparent;
        transition: max-height 0.18s ease, opacity 0.16s ease, padding 0.18s ease, margin-top 0.18s ease;
      }
      .env-advice.open {
        max-height: 88px;
        opacity: 1;
        margin-top: -2px;
        padding: 6px 9px;
        border-width: 1px;
      }
      .env-advice.info {
        background: rgba(255, 178, 36, 0.11);
        border-color: rgba(255, 197, 61, 0.28);
        color: #ffc53d;
      }
      .env-advice.warn {
        background: rgba(255, 178, 36, 0.16);
        border-color: rgba(255, 197, 61, 0.36);
        color: #ffc53d;
      }
      .copy-ip-btn {
        display: inline-flex;
        align-items: center;
        justify-content: flex-end;
        gap: 6px;
        border: 0;
        background: transparent;
        color: inherit;
        font: inherit;
        padding: 0;
        cursor: pointer;
        border-radius: 5px;
      }
      .ip-text {
        font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Monaco, Consolas, monospace;
        font-variant-numeric: tabular-nums;
      }
      .copy-ip-btn:hover .ip-text { text-decoration: underline; text-underline-offset: 2px; }
      .copy-chip {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        height: 20px;
        padding: 0 7px;
        border-radius: 999px;
        font-size: 11px;
        font-weight: 500;
        line-height: 1;
        background: #191d26;
        border: 1px solid #283042;
        color: #b4bed2;
      }
      .copy-chip.copied {
        background: rgba(48, 164, 108, 0.16);
        border-color: rgba(87, 194, 108, 0.32);
        color: #57c26c;
      }
      .notice {
        margin-top: 8px;
        padding: 8px 10px;
        border-radius: 8px;
        font-size: 12px;
        line-height: 1.45;
        background: rgba(77, 142, 255, 0.16);
        border: 1px solid rgba(77, 142, 255, 0.34);
        color: #e2e8f0;
        word-break: break-word;
      }
      .notice.ok { background: rgba(48, 164, 108, 0.16); border-color: rgba(87, 194, 108, 0.32); color: #57c26c; }
      .notice.warn { background: rgba(255, 178, 36, 0.16); border-color: rgba(255, 197, 61, 0.34); color: #ffc53d; }
      .notice.error { background: rgba(229, 72, 77, 0.16); border-color: rgba(255, 99, 105, 0.36); color: #ff6369; }
      .actions {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: flex-end;
        gap: 8px;
        margin-top: 10px;
      }
      .btn {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        height: 34px;
        border: 1px solid #374158;
        background: #1c212c;
        color: #ffffff;
        border-radius: 8px;
        padding: 0 12px;
        font-size: 12.5px;
        font-weight: 500;
        cursor: pointer;
        transition: background 0.14s ease, opacity 0.14s ease, border-color 0.14s ease;
      }
      .btn:hover:not(:disabled) { background: #272e3d; }
      .btn:disabled { opacity: 0.62; cursor: default; }
      .btn.primary {
        border-color: transparent;
        background: #2f71e3;
        color: #ffffff;
        margin-right: auto;
      }
      .btn.primary:hover:not(:disabled) { background: #4d8eff; }
      .btn.ghost {
        background: transparent;
        border-color: transparent;
        color: #b4bed2;
        padding: 0 10px;
      }
      .btn.ghost:hover { color: #ffffff; background: rgba(255, 255, 255, 0.06); }
      ${themePref === "light" ? lightRules : themePref === "dark" ? "" : `@media (prefers-color-scheme: light) {${lightRules}}`}
    `;

    const card = document.createElement("div");
    card.className = "card";
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-label", "当前网站分流详情");

    const top = document.createElement("div");
    top.className = "top";
    const titleWrap = document.createElement("div");
    titleWrap.className = "title-wrap";
    const brand = document.createElement("div");
    brand.className = "brand";
    const brandTpl = document.createElement("template");
    brandTpl.innerHTML =
      '<svg class="brand-mark" viewBox="0 0 512 512" fill="none" aria-hidden="true">' +
      '<defs>' +
      '<linearGradient id="cm-a2-bg" x1="88" y1="24" x2="424" y2="488" gradientUnits="userSpaceOnUse">' +
      '<stop offset="0%" stop-color="#22201E"/><stop offset="100%" stop-color="#0C0B0A"/></linearGradient>' +
      '<linearGradient id="cm-a2-top" x1="84" y1="84" x2="428" y2="177" gradientUnits="userSpaceOnUse">' +
      '<stop offset="0%" stop-color="#FEF08A"/><stop offset="50%" stop-color="#FBBF24"/><stop offset="100%" stop-color="#F59E0B"/></linearGradient>' +
      '<linearGradient id="cm-a2-mid" x1="84" y1="205" x2="428" y2="307" gradientUnits="userSpaceOnUse">' +
      '<stop offset="0%" stop-color="#E7E5E4"/><stop offset="100%" stop-color="#A8A29E"/></linearGradient>' +
      '<linearGradient id="cm-a2-bot" x1="84" y1="335" x2="428" y2="428" gradientUnits="userSpaceOnUse">' +
      '<stop offset="0%" stop-color="#A8A29E"/><stop offset="100%" stop-color="#78716C"/></linearGradient>' +
      '</defs>' +
      '<rect width="512" height="512" rx="112" fill="url(#cm-a2-bg)"/>' +
      '<rect x="2" y="2" width="508" height="508" rx="110" stroke="#FFFFFF" stroke-opacity="0.08" stroke-width="4"/>' +
      '<g transform="translate(256 256) scale(0.88) translate(-256 -256)">' +
      '<path d="M 140 84 L 372 84 C 377 84 382 86 385 90 L 422 127 C 426 130 428 135 428 140 L 428 168 C 428 173 424 177 419 177 L 93 177 C 88 177 84 173 84 168 L 84 140 C 84 135 86 130 90 127 L 127 90 C 130 86 135 84 140 84 Z" fill="url(#cm-a2-top)"/>' +
      '<rect x="84" y="205" width="140" height="102" rx="9" fill="url(#cm-a2-mid)"/>' +
      '<rect x="288" y="205" width="140" height="102" rx="9" fill="url(#cm-a2-mid)"/>' +
      '<path d="M 93 335 L 215 335 C 220 335 224 339 224 344 L 224 419 C 224 424 220 428 215 428 L 140 428 C 135 428 130 426 127 422 L 90 385 C 86 382 84 377 84 372 L 84 344 C 84 339 88 335 93 335 Z" fill="url(#cm-a2-bot)"/>' +
      '<path d="M 297 335 L 419 335 C 424 335 428 339 428 344 L 428 372 C 428 377 426 382 422 385 L 385 422 C 382 426 377 428 372 428 L 297 428 C 292 428 288 424 288 419 L 288 344 C 288 339 292 335 297 335 Z" fill="url(#cm-a2-bot)"/>' +
      '</g></svg>';
    brand.appendChild(brandTpl.content.firstChild);
    const brandTxt = document.createElement("span");
    brandTxt.textContent = "AI浏览器助手 · 分流详情";
    brand.appendChild(brandTxt);
    const isDomestic = data.viewMode === "domestic";
    const domainRow = document.createElement("div");
    domainRow.className = "domain-row";
    const domainEl = document.createElement("div");
    domainEl.className = "domain";
    domainEl.textContent = String(data.domain || "当前页面");
    domainEl.title = String(data.domain || "");
    domainRow.appendChild(domainEl);
    if (!isDomestic && data.riskBadge) {
      const riskTag = document.createElement("span");
      riskTag.className = data.riskLevel === "high" ? "risk-tag high" : "risk-tag normal";
      riskTag.textContent = String(data.riskBadge);
      riskTag.title = data.riskLevel === "high" ? "高风控站点，建议保持出口 IP、时区与环境稳定" : "普通海外站点";
      domainRow.appendChild(riskTag);
    }
    titleWrap.append(brand, domainRow);

    const topRight = document.createElement("div");
    topRight.className = "top-right";
    const pill = document.createElement("span");
    const tone = ["ok", "warn", "error", "muted"].includes(data.statusTone) ? data.statusTone : "muted";
    pill.className = `pill ${tone}`;
    const dot = document.createElement("span");
    dot.className = "dot";
    const badgeText = document.createElement("span");
    badgeText.textContent = String(data.statusBadge || "状态未知");
    pill.append(dot, badgeText);

    const closeX = document.createElement("button");
    closeX.className = "close-x";
    closeX.type = "button";
    closeX.title = "关闭 (Esc)";
    closeX.textContent = "×";
    closeX.addEventListener("click", removeCard);

    topRight.append(pill, closeX);
    top.append(titleWrap, topRight);
    card.appendChild(top);

    const rowsEl = document.createElement("div");
    rowsEl.className = "rows";
    const rowSpecs = isDomestic
      ? [
          { label: "命中线路", kind: "text", value: data.lineText || "本地宽带直连", tone: "" },
          { label: "当前策略", kind: "text", value: data.policyText || "国内直连 · 零代理绕路", tone: "ok" },
          {
            label: "网络防护",
            kind: "text",
            value: data.networkGuardText || data.securityText || "DNS 状态未知",
            tone: data.networkGuardTone || "muted",
          },
        ]
      : [
          { label: "命中线路", kind: "text", value: data.lineText || "—", tone: "" },
          { label: "出口 IP", kind: "ip", value: data.exitText || "—", copyValue: data.exitIp || "" },
          { label: "归属与属性", kind: "text", value: data.geoAttrText || "—", tone: "" },
          { label: "安全防护", kind: "segments", items: Array.isArray(data.securityItems) ? data.securityItems : [] },
          {
            label: "环境检测",
            kind: "env",
            value: data.envCheckText || "—",
            tone: data.envCheckTone || "",
            advice: String(data.envCheckAdvice || "").trim(),
          },
          { label: "链路与分流", kind: "text", value: data.linkRouteText || data.ruleText || "—", tone: data.linkRouteTone || data.ruleTone || "" },
        ];
    const makeSegIcon = (tone) => {
      const tpl = document.createElement("template");
      if (tone === "ok") {
        tpl.innerHTML =
          '<svg class="seg-ico" viewBox="0 0 12 12" fill="none" aria-hidden="true">' +
          '<path d="M2.2 6.2L4.8 8.8L9.8 3.4" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>' +
          "</svg>";
      } else if (tone === "warn") {
        tpl.innerHTML =
          '<svg class="seg-ico" viewBox="0 0 12 12" fill="none" aria-hidden="true">' +
          '<path d="M6 1.8L10.6 9.8H1.4L6 1.8Z" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round"/>' +
          '<path d="M6 4.7V7.1M6 8.6V8.7" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>' +
          "</svg>";
      } else if (tone === "error") {
        tpl.innerHTML =
          '<svg class="seg-ico" viewBox="0 0 12 12" fill="none" aria-hidden="true">' +
          '<path d="M3 3L9 9M9 3L3 9" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>' +
          "</svg>";
      } else {
        tpl.innerHTML =
          '<svg class="seg-ico" viewBox="0 0 12 12" fill="none" aria-hidden="true">' +
          '<circle cx="3" cy="6" r="1" fill="currentColor"/>' +
          '<circle cx="6" cy="6" r="1" fill="currentColor"/>' +
          '<circle cx="9" cy="6" r="1" fill="currentColor"/>' +
          "</svg>";
      }
      return tpl.content.firstChild;
    };

    const setSegContent = (spanEl, seg) => {
      const sTone = ["ok", "warn", "error", "muted"].includes(seg.tone) ? seg.tone : "muted";
      spanEl.className = `seg ${sTone}`;
      spanEl.title = String(seg.title || seg.label || "");
      spanEl.textContent = "";
      if (seg.key) {
        spanEl.appendChild(makeSegIcon(sTone));
      }
      const txt = document.createElement("span");
      txt.textContent = String(seg.label || "");
      spanEl.appendChild(txt);
    };

    let webrtcSpanEl = null;
    for (const r of rowSpecs) {
      const row = document.createElement("div");
      row.className = "row";
      const lbl = document.createElement("span");
      lbl.className = "label";
      lbl.textContent = r.label;
      const val = document.createElement("span");
      val.className = r.kind === "segments" ? "val segments" : r.tone ? `val ${r.tone}` : "val";

      if (r.kind === "ip" && r.copyValue) {
        const ipBtn = document.createElement("button");
        ipBtn.type = "button";
        ipBtn.className = "copy-ip-btn";
        ipBtn.title = "点击复制出口 IP";
        const ipSpan = document.createElement("span");
        ipSpan.className = "ip-text";
        ipSpan.textContent = String(r.value);
        const chip = document.createElement("span");
        chip.className = "copy-chip";
        chip.textContent = "复制";
        ipBtn.append(ipSpan, chip);
        let resetTimer = null;
        ipBtn.addEventListener("click", async () => {
          const ok = await copyTextLocally(r.copyValue);
          if (resetTimer) clearTimeout(resetTimer);
          chip.textContent = ok ? "已复制" : "失败";
          chip.className = ok ? "copy-chip copied" : "copy-chip";
          resetTimer = setTimeout(() => {
            chip.textContent = "复制";
            chip.className = "copy-chip";
          }, 1600);
        });
        val.appendChild(ipBtn);
      } else if (r.kind === "segments") {
        const segs = r.items.length ? r.items : [{ label: "—", title: "", tone: "muted" }];
        segs.forEach((seg, idx) => {
          if (idx > 0) {
            const sep = document.createElement("span");
            sep.className = "seg-sep";
            sep.textContent = "·";
            val.appendChild(sep);
          }
          const span = document.createElement("span");
          setSegContent(span, seg);
          if (seg.key === "webrtc") {
            span.dataset.secKey = "webrtc";
            webrtcSpanEl = span;
          }
          val.appendChild(span);
        });
      } else if (r.kind === "env" && r.advice) {
        const wrap = document.createElement("span");
        wrap.className = "env-val-wrap";
        const txt = document.createElement("span");
        txt.textContent = String(r.value);
        const infoBtn = document.createElement("button");
        infoBtn.type = "button";
        infoBtn.className = "env-info-btn";
        infoBtn.textContent = "ⓘ";
        infoBtn.title = "点击查看建议";
        infoBtn.setAttribute("aria-expanded", "false");
        wrap.append(txt, infoBtn);
        val.appendChild(wrap);

        const adviceEl = document.createElement("div");
        adviceEl.className = `env-advice ${r.tone === "warn" ? "warn" : "info"}`;
        adviceEl.textContent = r.advice;
        infoBtn.addEventListener("click", () => {
          const open = adviceEl.classList.toggle("open");
          infoBtn.setAttribute("aria-expanded", open ? "true" : "false");
        });

        row.append(lbl, val);
        rowsEl.append(row, adviceEl);
        continue;
      } else {
        val.textContent = String(r.value);
      }

      row.append(lbl, val);
      rowsEl.appendChild(row);
    }
    card.appendChild(rowsEl);

    let noticeEl = null;
    const setNotice = (text, nTone = "info") => {
      if (!text) {
        if (noticeEl) {
          noticeEl.remove();
          noticeEl = null;
        }
        return;
      }
      if (!noticeEl) {
        noticeEl = document.createElement("div");
        card.insertBefore(noticeEl, actionsEl);
      }
      noticeEl.className = nTone && nTone !== "info" ? `notice ${nTone}` : "notice";
      noticeEl.textContent = String(text);
    };

    const actionsEl = document.createElement("div");
    actionsEl.className = "actions";

    if (!isDomestic && data.canLock && typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
      const lockBtn = document.createElement("button");
      lockBtn.className = "btn primary";
      lockBtn.type = "button";
      lockBtn.textContent = "锁定到海外住宅 IP";
      lockBtn.addEventListener("click", async () => {
        lockBtn.disabled = true;
        lockBtn.textContent = "锁定中...";
        try {
          const res = await chrome.runtime.sendMessage({
            type: "route-card-lock",
            domain: data.domain,
          });
          if (res && res.ok && res.cardData) {
            render(res.cardData);
            return;
          }
          setNotice((res && res.error) || "未能完成锁定，请确认路由器已配置海外住宅线路。", "error");
        } catch {
          setNotice("扩展通信失败，请刷新页面后重试。", "error");
        }
        lockBtn.disabled = false;
        lockBtn.textContent = "锁定到海外住宅 IP";
      });
      actionsEl.appendChild(lockBtn);
    }

    if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
      const copyBtn = document.createElement("button");
      copyBtn.className = "btn";
      copyBtn.type = "button";
      copyBtn.textContent = "复制脱敏排障信息";
      copyBtn.addEventListener("click", async () => {
        copyBtn.disabled = true;
        try {
          const res = await chrome.runtime.sendMessage({
            type: "route-card-copy-diag",
            domain: data.domain,
            webrtcStatus: isDomestic ? null : latestWebRTC,
          });
          const ok = res && res.ok && res.text ? await copyTextLocally(res.text) : false;
          copyBtn.textContent = ok ? "已复制" : "复制失败";
          setTimeout(() => {
            copyBtn.textContent = "复制脱敏排障信息";
            copyBtn.disabled = false;
          }, 2000);
        } catch {
          copyBtn.textContent = "复制失败";
          setTimeout(() => {
            copyBtn.textContent = "复制脱敏排障信息";
            copyBtn.disabled = false;
          }, 2000);
        }
      });
      actionsEl.appendChild(copyBtn);
    }

    const closeBtn = document.createElement("button");
    closeBtn.className = "btn ghost";
    closeBtn.type = "button";
    closeBtn.textContent = "关闭";
    closeBtn.addEventListener("click", removeCard);
    actionsEl.appendChild(closeBtn);

    card.appendChild(actionsEl);
    if (data.notice) {
      setNotice(data.notice, data.noticeTone || "info");
    }

    shadow.append(style, card);

    if (!isDomestic && webrtcSpanEl) {
      if (latestWebRTC) {
        setSegContent(webrtcSpanEl, { key: "webrtc", ...latestWebRTC });
      } else {
        runLocalWebRTCProbe().then((res) => {
          latestWebRTC = res;
          if (disposed || !webrtcSpanEl || !webrtcSpanEl.isConnected) return;
          setSegContent(webrtcSpanEl, { key: "webrtc", ...res });
        });
      }
    }
  };

  render(initialPayload);
  return { shown: true };
}

// Self-contained function injected into the active tab via chrome.scripting.executeScript.
// IMPORTANT: Must not reference any outer closures or imports.
export function showCairnToastInPage(payload) {
  if (!payload || !document || !document.documentElement) return { shown: false };
  const HOST_ID = "cairn-action-toast-host";
  let hostEl = document.getElementById(HOST_ID);
  if (!hostEl) {
    hostEl = document.createElement("div");
    hostEl.id = HOST_ID;
    hostEl.style.cssText = [
      "position: fixed !important",
      "top: 16px !important",
      "right: 16px !important",
      "z-index: 2147483647 !important",
      "pointer-events: auto !important",
      "margin: 0 !important",
      "padding: 0 !important",
      "border: 0 !important",
      "background: transparent !important",
    ].join("; ");
    document.documentElement.appendChild(hostEl);
  }
  const shadow = hostEl.shadowRoot || hostEl.attachShadow({ mode: "open" });
  const themePref = payload.theme === "light" || payload.theme === "dark" ? payload.theme : "auto";
  if (themePref === "light" || themePref === "dark") {
    hostEl.setAttribute("data-theme", themePref);
  } else {
    hostEl.removeAttribute("data-theme");
  }
  const tone = String(payload.tone || "info");
  const accent =
    tone === "ok" ? "#30a46c" : tone === "warn" ? "#ffb224" : tone === "error" ? "#e5484d" : "#4d8eff";
  const border =
    tone === "ok"
      ? "rgba(87, 194, 108, 0.36)"
      : tone === "warn"
        ? "rgba(255, 197, 61, 0.40)"
        : tone === "error"
          ? "rgba(255, 99, 105, 0.42)"
          : "rgba(77, 142, 255, 0.38)";
  const lightBorder =
    tone === "ok"
      ? "rgba(4, 120, 87, 0.30)"
      : tone === "warn"
        ? "rgba(180, 83, 9, 0.30)"
        : tone === "error"
          ? "rgba(229, 72, 77, 0.34)"
          : "rgba(37, 99, 235, 0.30)";

  shadow.innerHTML = "";
  const toastLightRules = `
      .box {
        background: rgba(255, 255, 255, 0.96);
        border-color: ${lightBorder};
        color: #0f172b;
        box-shadow: 0 10px 30px -6px rgba(9, 9, 11, 0.16), 0 4px 12px rgba(9, 9, 11, 0.08);
      }
      .close { color: #526075; }
      .close:hover { color: #0f172b; background: #f8fafc; }
      .detail { color: #526075; }
  `;
  const style = document.createElement("style");
  style.textContent = `
    :host {
      all: initial;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans SC", system-ui, sans-serif;
      color-scheme: light dark;
    }
    .box {
      display: flex; flex-direction: column; gap: 6px;
      min-width: 248px; max-width: 368px; padding: 12px 14px;
      border-radius: 10px; border: 1px solid ${border};
      background: rgba(17, 19, 24, 0.94); color: #ffffff;
      backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px);
      box-shadow: 0 14px 36px -6px rgba(0, 0, 0, 0.56), 0 4px 12px rgba(0, 0, 0, 0.36);
      font-size: 12.5px; line-height: 1.45;
      -webkit-font-smoothing: antialiased;
    }
    .head { display: flex; align-items: center; gap: 8px; font-weight: 600; }
    .dot { width: 8px; height: 8px; border-radius: 999px; background: ${accent}; flex: none; }
    .title { flex: 1; }
    .close {
      border: 0; background: transparent; color: #b4bed2; cursor: pointer;
      font-size: 15px; line-height: 1; padding: 2px 4px; border-radius: 5px;
    }
    .close:hover { color: #ffffff; background: rgba(255, 255, 255, 0.08); }
    .detail { color: #b4bed2; font-size: 12px; word-break: break-word; }
    ${themePref === "light" ? toastLightRules : themePref === "dark" ? "" : `@media (prefers-color-scheme: light) {${toastLightRules}}`}
  `;
  const box = document.createElement("div");
  box.className = "box";

  const head = document.createElement("div");
  head.className = "head";
  const dot = document.createElement("span");
  dot.className = "dot";
  const safeText = (v, fallback, cap) => {
    const pick = (val, depth) => {
      if (val === null || val === undefined || depth > 5) return "";
      if (typeof val === "string") {
        const s = val.trim();
        return s && !/^\[object\s+[A-Za-z0-9_]+\]$/.test(s) ? s : "";
      }
      if (typeof val === "number" || typeof val === "boolean") return String(val);
      if (Array.isArray(val)) return val.map((it) => pick(it, depth + 1)).filter(Boolean).join("\n").trim();
      if (typeof val === "object") {
        for (const k of ["message", "detail", "error", "reason", "text", "content", "summary"]) {
          if (val[k] !== undefined && val[k] !== null) {
            const sub = pick(val[k], depth + 1);
            if (sub) return sub;
          }
        }
        try {
          const j = JSON.stringify(val);
          if (j && j !== "{}" && j !== "[]") return j.slice(0, 240);
        } catch {
          /* ignore */
        }
      }
      return "";
    };
    const out = pick(v, 0) || fallback;
    return String(out || "").slice(0, cap);
  };

  const titleEl = document.createElement("span");
  titleEl.className = "title";
  titleEl.textContent = safeText(payload.title, "AI浏览器助手", 120);
  const closeBtn = document.createElement("button");
  closeBtn.className = "close";
  closeBtn.type = "button";
  closeBtn.textContent = "×";
  closeBtn.addEventListener("click", () => hostEl.remove());
  head.append(dot, titleEl, closeBtn);
  box.appendChild(head);

  if (payload.detail) {
    const detailText = safeText(payload.detail, "", 400);
    if (detailText) {
      const detailEl = document.createElement("div");
      detailEl.className = "detail";
      detailEl.textContent = detailText;
      box.appendChild(detailEl);
    }
  }

  shadow.append(style, box);
  if (window.__cairnToastTimer) clearTimeout(window.__cairnToastTimer);
  const ttl = Number(payload.durationMs) > 0 ? Number(payload.durationMs) : 4200;
  window.__cairnToastTimer = setTimeout(() => {
    const el = document.getElementById(HOST_ID);
    if (el) el.remove();
  }, ttl);
  return { shown: true };
}

// Self-contained clipboard copy + lightweight toast helper injected into the active tab.
// IMPORTANT: Must not reference any outer closures or imports.
export async function copyTextAndToastInPage(text, toastPayload) {
  const str = String(text || "");
  let copied = false;
  if (str) {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(str);
        copied = true;
      }
    } catch {
      copied = false;
    }
    if (!copied) {
      try {
        const ta = document.createElement("textarea");
        ta.value = str;
        ta.setAttribute("readonly", "");
        ta.style.cssText = "position:fixed;left:-9999px;top:0;opacity:0;";
        (document.body || document.documentElement).appendChild(ta);
        ta.focus();
        ta.select();
        copied = document.execCommand("copy");
        ta.remove();
      } catch {
        copied = false;
      }
    }
  }
  return { copied, toastTitle: copied ? (toastPayload && toastPayload.title) || "已复制脱敏排障信息" : "复制失败" };
}
