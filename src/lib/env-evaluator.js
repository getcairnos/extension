// Single Source of Truth for browser timezone, language, and locale consistency evaluation
// across #siteCard (context-menu.js), #vaultCard (ai-vault.js), and #envSelfCheckCard (env-selfcheck.js).
// Always prefers the router's authoritative /api/ext/exit-profile (iana_timezone + recommended_languages)
// before falling back to coarse country tables, eliminating cross-card split-brain verdicts (ADR-012 / ADR-061).

// Common IANA timezone aliases mapped to canonical lowercase identifiers.
export const IANA_TZ_ALIASES = Object.freeze({
  "us/pacific": "america/los_angeles",
  "us/mountain": "america/denver",
  "us/central": "america/chicago",
  "us/eastern": "america/new_york",
  "us/alaska": "america/anchorage",
  "us/hawaii": "pacific/honolulu",
  "asia/chongqing": "asia/shanghai",
  "asia/harbin": "asia/shanghai",
  "asia/kashgar": "asia/urumqi",
  "asia/saigon": "asia/ho_chi_minh",
  "asia/calcutta": "asia/kolkata",
  "europe/kiev": "europe/kyiv",
  "etc/utc": "utc",
  "etc/gmt": "utc",
  "japan": "asia/tokyo",
  "singapore": "asia/singapore",
  "hongkong": "asia/hong_kong",
  "roc": "asia/taipei",
  "rok": "asia/seoul",
  "prc": "asia/shanghai",
  "gb": "europe/london",
  "nz": "pacific/auckland",
});

// Coarse country -> IANA timezone list used ONLY when router has not supplied exact iana_timezone.
export const COUNTRY_TIMEZONES = Object.freeze({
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
});

// Coarse country -> primary BCP-47 language prefixes used ONLY when router has not supplied recommended_languages.
export const COUNTRY_LANGUAGES = Object.freeze({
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
});

export function getLocalBrowserTimeZone() {
  try {
    return String(Intl.DateTimeFormat().resolvedOptions().timeZone || "").trim();
  } catch {
    return "";
  }
}

export function getLocalBrowserLocale() {
  try {
    return String(Intl.DateTimeFormat().resolvedOptions().locale || "").trim();
  } catch {
    return "";
  }
}

export function getLocalBrowserLanguage() {
  try {
    if (typeof navigator === "undefined") return "";
    return String(
      navigator.language || (Array.isArray(navigator.languages) && navigator.languages[0]) || "",
    ).trim();
  } catch {
    return "";
  }
}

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

export function parseLocaleParts(tag) {
  const cleaned = String(tag || "").trim().replace(/_/g, "-");
  if (!cleaned) return { raw: "", lang: "", region: "" };
  const parts = cleaned.split("-").filter(Boolean);
  const lang = (parts[0] || "").toLowerCase();
  let region = "";
  for (let i = 1; i < parts.length; i += 1) {
    const p = parts[i];
    if (p.length === 1) break; // Stop before BCP 47 extension singletons (-u-, -t-, -x-)
    if (/^[a-zA-Z]{2}$/.test(p) || /^\d{3}$/.test(p)) {
      region = p.toUpperCase();
      break;
    }
  }
  return { raw: cleaned, lang, region };
}

export function parseRecommendedLanguages(recommendedLanguages = "", languageTags = []) {
  const tags = [];
  const seen = new Set();
  const pushTag = (raw) => {
    const cleaned = String(raw || "").split(";")[0].trim().replace(/_/g, "-");
    if (!cleaned) return;
    const key = cleaned.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    tags.push(cleaned);
  };
  if (Array.isArray(languageTags)) {
    for (const t of languageTags) pushTag(t);
  }
  if (typeof recommendedLanguages === "string" && recommendedLanguages.trim()) {
    for (const part of recommendedLanguages.split(",")) pushTag(part);
  } else if (Array.isArray(recommendedLanguages)) {
    for (const part of recommendedLanguages) pushTag(part);
  }
  const primaryLangs = Array.from(
    new Set(tags.map((t) => parseLocaleParts(t).lang).filter(Boolean)),
  );
  return { tags, primaryLangs };
}

export function extractExpectedEnvFromExitProfile(rawProfile) {
  if (!rawProfile || typeof rawProfile !== "object") {
    return { countryCode: "", ianaTimezone: "", recommendedLanguages: "", languageTags: [] };
  }
  const src =
    rawProfile.exit_profile && typeof rawProfile.exit_profile === "object"
      ? rawProfile.exit_profile
      : rawProfile.profile && typeof rawProfile.profile === "object"
        ? rawProfile.profile
        : rawProfile;

  const countryCode = String(
    src.country_code || src.countryCode || src.exit_country || src.country || "",
  )
    .trim()
    .toUpperCase();
  const ianaTimezone = String(
    src.iana_timezone || src.ianaTimezone || src.timezone || src.tz || "",
  ).trim();
  const recommendedLanguages = String(
    src.recommended_languages ||
      src.recommendedLanguages ||
      src.recommended_language ||
      src.recommendedLanguage ||
      src.accept_language ||
      src.language ||
      "",
  ).trim();
  const rawTags = Array.isArray(src.language_tags)
    ? src.language_tags
    : Array.isArray(src.languageTags)
      ? src.languageTags
      : [];
  const slotId = String(src.slot_id || src.slotId || src.outbound_id || src.id || "").trim();
  const parsed = parseRecommendedLanguages(recommendedLanguages, rawTags);
  return {
    countryCode,
    slotId,
    ianaTimezone,
    recommendedLanguages,
    languageTags: parsed.tags,
  };
}

function normalizeCountryCode(cc) {
  const norm = String(cc || "").trim().toUpperCase();
  return norm === "UK" ? "GB" : norm;
}

// Only inherit device-level exitProfile timezone/language when the site's actual country
// (and slotId, if both are known) agrees with the device's exitProfile — prevents a JP-routed
// site from mistakenly inheriting a US-West device default exitProfile.
function canInheritExitProfileEnv(countryCode, profileEnv, slotId = "") {
  if (!profileEnv || typeof profileEnv !== "object") return false;
  const siteCC = normalizeCountryCode(countryCode);
  const profCC = normalizeCountryCode(profileEnv.countryCode);
  if (siteCC && profCC && siteCC !== profCC) {
    return false;
  }
  const siteSlot = String(slotId || "").trim();
  const profSlot = String(profileEnv.slotId || "").trim();
  if (siteSlot && profSlot && siteSlot !== profSlot) {
    return false;
  }
  return true;
}

// Compare navigator.language against Intl.DateTimeFormat().resolvedOptions().locale.
// Catches mismatches such as en-US vs zh-CN with clear plain-language guidance.
export function compareLanguageAndLocale(browserLanguage = "", browserLocale = "") {
  const nav = parseLocaleParts(browserLanguage);
  const intl = parseLocaleParts(browserLocale);

  if (!nav.raw && !intl.raw) {
    return {
      status: "warn",
      shortValue: "未能读取语言",
      reason: "浏览器未返回语言与区域格式信息，请刷新页面后重试。",
      detail: "navigator.language 与 Intl Locale 均为空",
    };
  }
  if (!nav.raw || !intl.raw) {
    const present = nav.raw || intl.raw;
    return {
      status: "ok",
      shortValue: `${present} 一致`,
      reason: "",
      detail: `当前浏览器语言环境：${present}`,
    };
  }
  if (nav.lang !== intl.lang) {
    return {
      status: "error",
      shortValue: `${nav.raw} ≠ ${intl.raw}`,
      reason: `浏览器界面语言（${nav.raw}）与区域格式（${intl.raw}）冲突，容易触发环境异常校验，建议保持语言与系统区域一致。`,
      detail: `navigator.language=${nav.raw} · Intl.locale=${intl.raw}`,
    };
  }
  if (nav.region && intl.region && nav.region !== intl.region) {
    return {
      status: "warn",
      shortValue: `${nav.raw} / ${intl.raw}`,
      reason: `语言与区域地区后缀略有差异（${nav.raw} vs ${intl.raw}），建议在系统或安全舱中统一地区设置。`,
      detail: `navigator.language=${nav.raw} · Intl.locale=${intl.raw}`,
    };
  }
  return {
    status: "ok",
    shortValue: nav.raw === intl.raw ? `${nav.raw} 一致` : `${nav.raw} / ${intl.raw}`,
    reason: "",
    detail: `浏览器语言（${nav.raw}）与区域格式（${intl.raw}）一致`,
  };
}

// Unified timezone alignment check:
//   1. If router /api/ext/exit-profile provides exact iana_timezone -> strict IANA equivalence check
//      (so America/Los_Angeles exit vs America/New_York browser ALWAYS flags mismatch across all cards!).
//   2. Otherwise falls back to coarse COUNTRY_TIMEZONES[countryCode].
export function evaluateTimezoneConsistency(
  countryCode = "",
  browserTimeZone = "",
  { exitTimezone = "", exitProfile = null, slotId = "" } = {},
) {
  const profileEnv = extractExpectedEnvFromExitProfile(exitProfile);
  const inheritProfile = canInheritExitProfileEnv(countryCode, profileEnv, slotId);
  const cc = String(countryCode || (inheritProfile ? profileEnv.countryCode : "") || "").trim().toUpperCase();
  const targetTz = String(exitTimezone || (inheritProfile ? profileEnv.ianaTimezone : "") || "").trim();
  const tz = String(browserTimeZone || "").trim() || getLocalBrowserTimeZone();

  if (targetTz) {
    if (!tz) {
      return {
        status: "unknown",
        matched: false,
        text: "时区未知",
        tone: "muted",
        timeZone: "",
        targetTimezone: targetTz,
        mode: "iana_exact",
      };
    }
    if (areTimezonesEquivalent(tz, targetTz)) {
      return {
        status: "match",
        matched: true,
        text: "时区一致",
        tone: "ok",
        timeZone: tz,
        targetTimezone: targetTz,
        mode: "iana_exact",
      };
    }
    return {
      status: "mismatch",
      matched: false,
      text: `时区 ${tz} ≠ ${targetTz}`,
      tone: "warn",
      timeZone: tz,
      targetTimezone: targetTz,
      mode: "iana_exact",
    };
  }

  if (!cc || !tz) {
    return {
      status: "unknown",
      matched: false,
      text: tz ? `时区 ${tz}` : "时区未知",
      tone: "muted",
      timeZone: tz,
      targetTimezone: "",
      mode: "country_fallback",
    };
  }
  const allowed = COUNTRY_TIMEZONES[cc];
  if (!allowed) {
    return {
      status: "unknown",
      matched: false,
      text: `时区 ${tz}（${cc}）`,
      tone: "muted",
      timeZone: tz,
      targetTimezone: "",
      mode: "country_fallback",
    };
  }
  const canonicalTz = canonicalizeIanaTimezone(tz);
  const matched = allowed.some((entry) =>
    entry.endsWith("/")
      ? tz.startsWith(entry) || canonicalTz.startsWith(entry.toLowerCase())
      : tz === entry || areTimezonesEquivalent(tz, entry),
  );
  if (matched) {
    return {
      status: "match",
      matched: true,
      text: "时区一致",
      tone: "ok",
      timeZone: tz,
      targetTimezone: "",
      mode: "country_fallback",
    };
  }
  return {
    status: "mismatch",
    matched: false,
    text: `时区 ${tz} ≠ ${cc}`,
    tone: "warn",
    timeZone: tz,
    targetTimezone: "",
    mode: "country_fallback",
  };
}

// Unified language alignment check:
//   1. If router /api/ext/exit-profile provides recommended_languages / language_tags -> check against those.
//   2. Otherwise falls back to COUNTRY_LANGUAGES[countryCode].
export function evaluateLanguageConsistency(
  countryCode = "",
  browserLanguage = "",
  { recommendedLanguages = "", languageTags = [], exitProfile = null, slotId = "" } = {},
) {
  const profileEnv = extractExpectedEnvFromExitProfile(exitProfile);
  const inheritProfile = canInheritExitProfileEnv(countryCode, profileEnv, slotId);
  const cc = String(countryCode || (inheritProfile ? profileEnv.countryCode : "") || "").trim().toUpperCase();
  const lang = String(browserLanguage || "").trim() || getLocalBrowserLanguage();
  const recParsed = parseRecommendedLanguages(
    recommendedLanguages || (inheritProfile ? profileEnv.recommendedLanguages : ""),
    languageTags && languageTags.length > 0
      ? languageTags
      : inheritProfile
        ? profileEnv.languageTags
        : [],
  );

  if (!lang) {
    return {
      status: "unknown",
      matched: false,
      text: "语言未知",
      tone: "muted",
      language: "",
      recommendedPrimary: recParsed.tags[0] || "",
    };
  }

  const primary = parseLocaleParts(lang).lang;
  if (recParsed.primaryLangs.length > 0) {
    if (recParsed.primaryLangs.includes(primary)) {
      return {
        status: "match",
        matched: true,
        text: "语言一致",
        tone: "ok",
        language: lang,
        recommendedPrimary: recParsed.tags[0] || "",
      };
    }
    return {
      status: "mismatch",
      matched: false,
      text: `语言 ${lang} ≠ ${recParsed.tags[0] || cc}`,
      tone: "warn",
      language: lang,
      recommendedPrimary: recParsed.tags[0] || "",
    };
  }

  if (!cc) {
    return {
      status: "unknown",
      matched: false,
      text: `语言 ${lang}`,
      tone: "muted",
      language: lang,
      recommendedPrimary: "",
    };
  }
  const allowed = COUNTRY_LANGUAGES[cc];
  if (!allowed) {
    return {
      status: "unknown",
      matched: false,
      text: `语言 ${lang}（${cc}）`,
      tone: "muted",
      language: lang,
      recommendedPrimary: "",
    };
  }
  if (allowed.includes(primary)) {
    return {
      status: "match",
      matched: true,
      text: "语言一致",
      tone: "ok",
      language: lang,
      recommendedPrimary: "",
    };
  }
  return {
    status: "mismatch",
    matched: false,
    text: `语言 ${lang} ≠ ${cc}`,
    tone: "warn",
    language: lang,
    recommendedPrimary: "",
  };
}

// Unified environment consistency evaluator consumed by #siteCard and sanitized diagnostics.
export function evaluateEnvConsistency(
  countryCode = "",
  {
    browserTimeZone = "",
    browserLanguage = "",
    isHighRisk = false,
    exitTimezone = "",
    recommendedLanguages = "",
    languageTags = [],
    exitProfile = null,
    slotId = "",
  } = {},
) {
  const profileEnv = extractExpectedEnvFromExitProfile(exitProfile);
  const inheritProfile = canInheritExitProfileEnv(countryCode, profileEnv, slotId);
  const cc = String(countryCode || (inheritProfile ? profileEnv.countryCode : "") || "").trim().toUpperCase();
  const tzEval = evaluateTimezoneConsistency(cc, browserTimeZone, {
    exitTimezone,
    exitProfile,
    slotId,
  });
  const langEval = evaluateLanguageConsistency(cc, browserLanguage, {
    recommendedLanguages,
    languageTags,
    exitProfile,
    slotId,
  });
  const highRisk = Boolean(isHighRisk);
  const tzTarget = tzEval.targetTimezone || cc;
  const langTarget = langEval.recommendedPrimary || cc;

  if (tzEval.status === "match" && langEval.status === "match") {
    return {
      status: "match",
      text: "时区与语言一致",
      tone: "ok",
      advice: "",
      timeZone: tzEval.timeZone,
      language: langEval.language,
      targetTimezone: tzEval.targetTimezone,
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
        targetTimezone: tzEval.targetTimezone,
      };
    }
    return {
      status: "mismatch",
      text: `时区 ${tzEval.timeZone} · 语言 ${langEval.language} ≠ ${tzTarget}`,
      tone: "warn",
      advice: "出口与系统时区差异可能导致环境一致性异常，建议将系统时区对齐出口地区。",
      timeZone: tzEval.timeZone,
      language: langEval.language,
      targetTimezone: tzEval.targetTimezone,
    };
  }
  if (tzEval.status === "mismatch") {
    if (!highRisk) {
      return {
        status: "mismatch",
        text: `时区 ${tzEval.timeZone} ≠ ${tzTarget}（普通站无影响）`,
        tone: "muted",
        advice: "",
        timeZone: tzEval.timeZone,
        language: langEval.language,
        targetTimezone: tzEval.targetTimezone,
      };
    }
    return {
      status: "mismatch",
      text: `时区 ${tzEval.timeZone} ≠ ${tzTarget}`,
      tone: "warn",
      advice: "出口与系统时区差异可能导致环境一致性异常，建议将系统时区对齐出口地区。",
      timeZone: tzEval.timeZone,
      language: langEval.language,
      targetTimezone: tzEval.targetTimezone,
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
        targetTimezone: tzEval.targetTimezone,
      };
    }
    return {
      status: "mismatch",
      text: `语言 ${langEval.language} ≠ ${langTarget}`,
      tone: "info",
      advice: "日常使用影响较小；若新注册账号、运营内容/卖家后台或触发验证，建议切换英文界面。",
      timeZone: tzEval.timeZone,
      language: langEval.language,
      targetTimezone: tzEval.targetTimezone,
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
      targetTimezone: tzEval.targetTimezone,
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
      targetTimezone: tzEval.targetTimezone,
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
    targetTimezone: tzEval.targetTimezone,
  };
}
