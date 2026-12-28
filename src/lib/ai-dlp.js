// Local-only AI DLP (Data Loss Prevention) engine for browser-side collaboration with native-ai-dlp.
// Security invariants:
//   1. Never decrypts HTTPS; 100% local in-memory detection, masking, and streaming restoration.
//   2. Session placeholder mappings stay strictly in memory (never persisted or uploaded).
//   3. Router alert payloads NEVER contain raw sensitive text, chat prompts, or snippets.

import { DLP_POLICY_KEY, DLP_POLICY_STORAGE_KEY } from "./storage-keys.js";

export { DLP_POLICY_KEY, DLP_POLICY_STORAGE_KEY };

export const DLP_MODES = Object.freeze({
  OFF: "off",
  WARN_ONLY: "warn_only",
  AUTO_MASK: "auto_mask",
  STRICT_BLOCK: "strict_block",
});

export const DEFAULT_DLP_POLICY = Object.freeze({
  enabled: true,
  mode: DLP_MODES.AUTO_MASK,
  categories: Object.freeze({
    api_key: true,
    private_key: true,
    bank_card: true,
    cn_id_card: true,
    phone: true,
    custom_term: true,
  }),
  customTerms: Object.freeze([]),
  source: "local_default",
});

const PLACEHOLDER_RE = /\{\{(SECRET|CLIENT)_(\d+)\}\}/g;
const MAX_PLACEHOLDER_PREFIX_LEN = 24; // e.g. "{{SECRET_999999}}"

export function normalizeDlpMode(raw, { defaultMode = DLP_MODES.AUTO_MASK } = {}) {
  const s = String(raw || "").trim().toLowerCase();
  if (s === DLP_MODES.OFF || s === "disabled" || s === "none" || s === "false") {
    return DLP_MODES.OFF;
  }
  if (s === DLP_MODES.WARN_ONLY || s === "warn") return DLP_MODES.WARN_ONLY;
  if (s === DLP_MODES.STRICT_BLOCK || s === "block" || s === "strict") return DLP_MODES.STRICT_BLOCK;
  if (s === DLP_MODES.AUTO_MASK || s === "mask") return DLP_MODES.AUTO_MASK;
  return defaultMode;
}

export function normalizeCustomTerms(rawList) {
  let items = [];
  if (Array.isArray(rawList)) {
    items = rawList;
  } else if (typeof rawList === "string" && rawList.trim()) {
    items = rawList.replace(/[，、;；\r\n]+/g, ",").split(",");
  } else {
    return [];
  }
  const seen = new Set();
  const out = [];
  for (const item of items) {
    const term = typeof item === "string"
      ? item.trim()
      : (item && typeof item === "object" ? String(item.term || item.keyword || item.pattern || "").trim() : "");
    if (term.length < 2) continue;
    const key = term.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(term);
    if (out.length >= 200) break;
  }
  // Longer terms first so overlapping confidential phrases match greedily.
  out.sort((a, b) => b.length - a.length);
  return out;
}

function buildDisabledPolicy({
  source = "router",
  installed = false,
  running = false,
  unreachable = false,
  syncError = false,
  legacyUnsupported = false,
} = {}) {
  const out = {
    enabled: false,
    mode: DLP_MODES.OFF,
    unreachable: Boolean(unreachable),
    syncError: Boolean(syncError),
    legacyUnsupported: Boolean(legacyUnsupported),
    userExplicitlyEnabled: false,
    categories: {
      api_key: false,
      private_key: false,
      bank_card: false,
      cn_id_card: false,
      phone: false,
      custom_term: false,
    },
    customTerms: [],
    allowedDomains: [],
    source,
  };
  if (installed !== undefined) out.installed = Boolean(installed);
  if (running !== undefined) out.running = Boolean(running);
  return out;
}

// normalizeDlpPolicy supports BOTH:
//   - native-ai-dlp canonical PolicyExport (wrapped by GET /api/ext/dlp/policy or bare):
//     { installed, running, policy: { mode, secret_asset_guard, privacy_biz_mask, custom_confidential_terms, ... } }
//   - internal browser extension policy shape:
//     { enabled, mode, categories: { api_key, private_key, bank_card, cn_id_card, phone, custom_term }, customTerms }
// Never fakes "auto_mask" when installed === false, running === false, syncError, legacyUnsupported, or mode === "off".
export function normalizeDlpPolicy(raw, fallbackSource = "local") {
  if (!raw || typeof raw !== "object") {
    return buildDisabledPolicy({ source: fallbackSource, installed: false, running: false });
  }

  if (raw.syncError === true) {
    return buildDisabledPolicy({
      source: String(raw.source || "router_unreachable"),
      installed: undefined,
      running: undefined,
      unreachable: true,
      syncError: true,
    });
  }
  if (raw.legacyUnsupported === true) {
    return buildDisabledPolicy({
      source: String(raw.source || "router_legacy"),
      installed: undefined,
      running: undefined,
      legacyUnsupported: true,
    });
  }

  const hasInstalled = typeof raw.installed === "boolean";
  const hasRunning = typeof raw.running === "boolean";
  const unreachable = Boolean(raw.unreachable);
  const rawInner =
    raw.policy && typeof raw.policy === "object"
      ? raw.policy
      : raw.data && typeof raw.data === "object"
        ? raw.data
        : null;
  const inner = rawInner || raw;

  const installed = hasInstalled
    ? raw.installed
    : typeof inner.installed === "boolean"
      ? inner.installed
      : undefined;
  const running = hasRunning
    ? raw.running
    : typeof inner.running === "boolean"
      ? inner.running
      : undefined;

  // Router explicitly reported plugin not installed, stopped, unreachable, or null policy payload.
  if (
    installed === false ||
    running === false ||
    unreachable ||
    (raw.policy === null && (hasInstalled || hasRunning))
  ) {
    return buildDisabledPolicy({
      source: String(inner.source || raw.source || fallbackSource),
      installed: installed === true,
      running: false,
      unreachable,
    });
  }

  const rawMode = inner.mode ?? inner.action;
  const mode = normalizeDlpMode(rawMode, { defaultMode: DLP_MODES.AUTO_MASK });
  const explicitlyOff = inner.enabled === false || mode === DLP_MODES.OFF;
  if (explicitlyOff) {
    return {
      ...buildDisabledPolicy({
        source: String(inner.source || raw.source || fallbackSource),
        installed: installed === undefined ? true : Boolean(installed),
        running: running === undefined ? false : Boolean(running),
      }),
      customTerms: normalizeCustomTerms(
        inner.custom_confidential_terms ??
          inner.custom_terms ??
          inner.customTerms ??
          inner.keywords ??
          [],
      ),
    };
  }

  const catsRaw =
    inner.categories && typeof inner.categories === "object"
      ? inner.categories
      : inner.rules && typeof inner.rules === "object"
        ? inner.rules
        : {};

  // Map native-ai-dlp PolicyExport group toggles onto fine-grained categories.
  const hasSecretGuard = typeof inner.secret_asset_guard === "boolean";
  const hasPrivacyMask = typeof inner.privacy_biz_mask === "boolean";
  const secretDefault = hasSecretGuard ? inner.secret_asset_guard : true;
  const privacyDefault = hasPrivacyMask ? inner.privacy_biz_mask : true;

  const catEnabled = (name, groupDefault) => {
    if (typeof catsRaw[name] === "boolean") return catsRaw[name];
    return groupDefault;
  };

  const categories = {
    api_key: catEnabled("api_key", secretDefault),
    private_key: catEnabled("private_key", secretDefault),
    bank_card: catEnabled("bank_card", secretDefault),
    cn_id_card: catEnabled("cn_id_card", privacyDefault),
    phone: catEnabled("phone", privacyDefault),
    custom_term: catEnabled("custom_term", privacyDefault),
  };

  const anyCategoryEnabled = Object.values(categories).some(Boolean);
  if (!anyCategoryEnabled) {
    return buildDisabledPolicy({
      source: String(inner.source || raw.source || fallbackSource),
      installed: installed === undefined ? true : Boolean(installed),
      running: running === undefined ? true : Boolean(running),
    });
  }

  const out = {
    enabled: true,
    mode,
    categories,
    customTerms: normalizeCustomTerms(
      inner.custom_confidential_terms ??
        inner.custom_terms ??
        inner.customTerms ??
        inner.keywords ??
        [],
    ),
    source: String(inner.source || raw.source || fallbackSource),
  };
  if (installed !== undefined) out.installed = Boolean(installed);
  if (running !== undefined) out.running = Boolean(running);
  if (typeof inner.userExplicitlyEnabled === "boolean") {
    out.userExplicitlyEnabled = inner.userExplicitlyEnabled;
  }
  if (typeof inner.revision === "number") out.revision = inner.revision;
  if (typeof inner.zero_body_retention === "boolean") {
    out.zeroBodyRetention = inner.zero_body_retention;
  }
  if (typeof inner.no_https_mitm === "boolean") {
    out.noHttpsMitm = inner.no_https_mitm;
  }
  if (Array.isArray(inner.allowed_domains)) {
    out.allowedDomains = inner.allowed_domains.map((d) => String(d || "").trim().toLowerCase()).filter(Boolean);
  }
  return out;
}

// mergeDlpPolicies prefers router native-ai-dlp authoritative state when present.
// When router explicitly reports installed=false / running=false / mode="off", it NEVER fakes
// an active auto_mask policy unless the user explicitly opted into local-only protection.
export function mergeDlpPolicies(routerPolicy, localPolicy) {
  const hasLocal = Boolean(localPolicy && typeof localPolicy === "object");
  const local = hasLocal
    ? normalizeDlpPolicy(localPolicy, String(localPolicy.source || "local"))
    : buildDisabledPolicy({ source: "local_unset", installed: false, running: false });

  if (!routerPolicy || typeof routerPolicy !== "object") {
    return local;
  }

  const remote = normalizeDlpPolicy(routerPolicy, "router");
  if (!remote.enabled) {
    if (local.userExplicitlyEnabled && local.enabled) {
      return {
        ...local,
        installed: remote.installed,
        running: remote.running,
      };
    }
    return remote;
  }

  return {
    ...remote,
    categories: { ...remote.categories },
    customTerms: normalizeCustomTerms([...remote.customTerms, ...local.customTerms]),
    source: "router",
  };
}

// formatDlpGuardPillState computes the honest Popup hero pill state for AI sidepanel DLP.
// Guarantees zero false-green when policy is missing, unreachable, legacy, uninstalled, stopped, or off.
export function formatDlpGuardPillState(dlpPolicy) {
  if (!dlpPolicy || typeof dlpPolicy !== "object") {
    return {
      active: false,
      tone: "muted",
      className: "guard-pill muted",
      text: "侧栏隐私防护检测中…",
      title: "正在同步路由器 AI 防泄露（DLP）策略，作用范围：AI 侧栏对话",
    };
  }
  if (dlpPolicy.syncError && !dlpPolicy.userExplicitlyEnabled) {
    return {
      active: false,
      tone: "muted",
      className: "guard-pill muted",
      text: "侧栏隐私防护暂无法同步",
      title: "路由器离线或网络异常，暂无法同步 AI 防泄露（DLP）策略（作用范围：AI 侧栏对话），请检查路由器连接后重试",
    };
  }
  if (dlpPolicy.legacyUnsupported && !dlpPolicy.userExplicitlyEnabled) {
    return {
      active: false,
      tone: "muted",
      className: "guard-pill muted",
      text: "侧栏隐私防护待升级",
      title: "当前路由器固件暂不支持同步 AI 防泄露（DLP）策略（作用范围：AI 侧栏对话），升级路由器固件后即可自动同步",
    };
  }
  if (dlpPolicy.installed === false && !dlpPolicy.userExplicitlyEnabled) {
    return {
      active: false,
      tone: "muted",
      className: "guard-pill muted",
      text: "侧栏隐私防护未启用",
      title: "路由器未安装 AI 防泄露插件（native-ai-dlp），AI 侧栏对话隐私脱敏当前未启用；可在设置页查看状态或前往路由器安装",
    };
  }
  if (dlpPolicy.running === false && !dlpPolicy.userExplicitlyEnabled) {
    return {
      active: false,
      tone: "muted",
      className: "guard-pill muted",
      text: "侧栏隐私防护未运行",
      title: "路由器 AI 防泄露插件（native-ai-dlp）当前未运行，AI 侧栏对话隐私脱敏未启用；可前往路由器应用市场启动",
    };
  }
  const mode = normalizeDlpMode(dlpPolicy.mode, { defaultMode: DLP_MODES.OFF });
  if (!dlpPolicy.enabled || mode === DLP_MODES.OFF) {
    return {
      active: false,
      tone: "muted",
      className: "guard-pill muted",
      text: "侧栏隐私防护已关闭",
      title: "AI 侧栏对话隐私防护当前已关闭；可在路由器 AI 防泄露插件中重新开启",
    };
  }
  if (mode === DLP_MODES.WARN_ONLY) {
    return {
      active: true,
      tone: "warn",
      className: "guard-pill warn",
      text: "侧栏隐私提醒中",
      title: "AI 侧栏对话隐私防护（仅提醒模式）：发包前检测到密钥、身份证号、手机号、银行卡等敏感信息时提示确认",
    };
  }
  if (mode === DLP_MODES.STRICT_BLOCK) {
    return {
      active: true,
      tone: "ok",
      className: "guard-pill ok",
      text: "🛡️ 侧栏隐私严格拦截",
      title: "AI 侧栏对话隐私防护（严格拦截模式）：发包前检测到敏感信息直接拦截发送并仅上报脱敏计数",
    };
  }
  return {
    active: true,
    tone: "ok",
    className: "guard-pill ok",
    text: "🛡️ 侧栏隐私脱敏保护中",
    title: "AI 侧栏对话隐私防护（自动脱敏模式）：发包前自动脱敏 API 密钥、身份证号、手机号、银行卡等，收到回复后本地还原",
  };
}

// Luhn checksum reduces false positives on payment card numbers.
export function passesLuhnCheck(digits) {
  const clean = String(digits || "").replace(/\D/g, "");
  if (clean.length < 13 || clean.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = clean.length - 1; i >= 0; i -= 1) {
    let n = clean.charCodeAt(i) - 48;
    if (n < 0 || n > 9) return false;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

// isValidBankCardPrefix restricts Luhn matches to genuine payment card IIN/BIN ranges
// (Visa 4, Mastercard 51-55 / 2221-2720, UnionPay 62, Discover 6011/644-649/65, Amex 34/37, JCB 3528-3589, Diners 300-305/36/38)
// so ordinary order IDs, tracking numbers, and Chinese 18-digit ID cards are not misclassified.
export function isValidBankCardPrefix(digits) {
  const clean = String(digits || "").replace(/\D/g, "");
  if (clean.length < 13 || clean.length > 19) return false;
  if (/^4\d{12}(?:\d{3})?(?:\d{3})?$/.test(clean)) return true; // Visa (13/16/19)
  if (/^(?:5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$/.test(clean)) return true; // Mastercard (16)
  if (/^62\d{14,17}$/.test(clean)) return true; // UnionPay (16-19)
  if (/^6(?:011|5\d{2}|4[4-9]\d)\d{12,15}$/.test(clean)) return true; // Discover (16-19)
  if (/^3[47]\d{13}$/.test(clean)) return true; // Amex (15)
  if (/^35(?:2[89]|[3-8]\d)\d{12,15}$/.test(clean)) return true; // JCB (16-19)
  if (/^3(?:0[0-5]|[68]\d)\d{11,13}$/.test(clean)) return true; // Diners Club (14-16)
  return false;
}

const CN_ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const CN_ID_CHECK_CHARS = "10X98765432";

// isValidCnIdCard validates an 18-character Chinese resident ID card per GB 11643-1999
// (area prefix, valid calendar birth date, and weighted modulo-11 check digit).
export function isValidCnIdCard(raw) {
  const id = String(raw || "").trim();
  if (!/^[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx]$/.test(id)) {
    return false;
  }
  const year = Number(id.slice(6, 10));
  const month = Number(id.slice(10, 12));
  const day = Number(id.slice(12, 14));
  const dt = new Date(Date.UTC(year, month - 1, day));
  if (
    dt.getUTCFullYear() !== year ||
    dt.getUTCMonth() !== month - 1 ||
    dt.getUTCDate() !== day
  ) {
    return false;
  }
  let sum = 0;
  for (let i = 0; i < 17; i += 1) {
    sum += (id.charCodeAt(i) - 48) * CN_ID_WEIGHTS[i];
  }
  const want = CN_ID_CHECK_CHARS[sum % 11];
  const got = id[17].toUpperCase();
  return got === want;
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function findNonOverlappingMatches(text, policy) {
  const src = String(text || "");
  if (!src) return [];
  const p = normalizeDlpPolicy(policy);
  if (!p.enabled) return [];

  const candidates = [];
  const pushMatches = (re, category, ruleId, prefix, validator = null) => {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(src)) !== null) {
      const value = m[0];
      if (!value) {
        re.lastIndex += 1;
        continue;
      }
      if (validator && !validator(value)) continue;
      candidates.push({
        start: m.index,
        end: m.index + value.length,
        value,
        category,
        ruleId,
        prefix,
      });
    }
  };

  if (p.categories.private_key) {
    pushMatches(
      /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g,
      "private_key",
      "builtin:private_key_pem",
      "SECRET",
    );
  }

  if (p.categories.api_key) {
    pushMatches(
      /\b(?:sk-(?:proj-|ant-(?:api\d+-)?|live-|test-)?[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|xox[baprs]-[A-Za-z0-9\-]{12,})\b/g,
      "api_key",
      "builtin:api_key",
      "SECRET",
    );
  }

  // Run cn_id_card BEFORE bank_card so 18-digit ID cards starting with 62/65 (e.g. Gansu/Xinjiang)
  // are never misclassified as UnionPay/Discover bank cards when they also pass Luhn.
  if (p.categories.cn_id_card) {
    pushMatches(
      /(?<![0-9A-Za-z])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx](?![0-9A-Za-z])/g,
      "cn_id_card",
      "builtin:cn_id_card",
      "SECRET",
      (raw) => isValidCnIdCard(raw),
    );
  }

  if (p.categories.bank_card) {
    pushMatches(
      /(?<![0-9A-Za-z])[2-6]\d(?:[ -]?\d){11,17}(?![0-9A-Za-z])/g,
      "bank_card",
      "builtin:bank_card_luhn",
      "SECRET",
      (raw) => {
        if (raw.length === 18 && isValidCnIdCard(raw)) return false;
        const digits = raw.replace(/\D/g, "");
        return isValidBankCardPrefix(digits) && passesLuhnCheck(digits);
      },
    );
  }

  if (p.categories.phone) {
    pushMatches(
      /(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)/g,
      "phone",
      "builtin:cn_mobile",
      "SECRET",
    );
  }

  if (p.categories.custom_term && p.customTerms.length > 0) {
    for (let i = 0; i < p.customTerms.length; i += 1) {
      const term = p.customTerms[i];
      const re = new RegExp(escapeRegExp(term), "gi");
      pushMatches(re, "custom_term", `custom:term_${i + 1}`, "CLIENT");
    }
  }

  if (candidates.length === 0) return [];

  // Prefer earlier start; on tie, prefer longer match.
  candidates.sort((a, b) => (a.start - b.start) || (b.end - a.end));
  const accepted = [];
  let cursor = 0;
  for (const c of candidates) {
    if (c.start < cursor) continue;
    accepted.push(c);
    cursor = c.end;
  }
  return accepted;
}

// DlpSessionVault keeps deterministic placeholder <-> raw mappings strictly in local memory.
export class DlpSessionVault {
  constructor() {
    this.rawToPlaceholder = new Map();
    this.placeholderToRaw = new Map();
    this.counters = { SECRET: 0, CLIENT: 0 };
  }

  getOrCreatePlaceholder(rawValue, prefix = "SECRET") {
    const key = String(rawValue);
    if (this.rawToPlaceholder.has(key)) {
      return this.rawToPlaceholder.get(key);
    }
    const bucket = prefix === "CLIENT" ? "CLIENT" : "SECRET";
    this.counters[bucket] = (this.counters[bucket] || 0) + 1;
    const placeholder = `{{${bucket}_${this.counters[bucket]}}}`;
    this.rawToPlaceholder.set(key, placeholder);
    this.placeholderToRaw.set(placeholder, key);
    return placeholder;
  }

  resolve(placeholder) {
    return this.placeholderToRaw.get(String(placeholder));
  }

  size() {
    return this.placeholderToRaw.size;
  }

  clear() {
    this.rawToPlaceholder.clear();
    this.placeholderToRaw.clear();
    this.counters = { SECRET: 0, CLIENT: 0 };
  }
}

const CATEGORY_LABELS = Object.freeze({
  api_key: "API 密钥",
  private_key: "私钥内容",
  bank_card: "银行卡号",
  cn_id_card: "身份证号",
  phone: "手机号",
  custom_term: "自定义保密词",
});

const HIGH_RISK_CATEGORIES = new Set(["api_key", "private_key", "bank_card", "cn_id_card"]);

function formatCategoriesLabel(categories) {
  return categories.map((c) => CATEGORY_LABELS[c] || c).join("、");
}

// sanitizeDlpAlertPayload enforces the zero-raw-content reporting invariant:
// ONLY metadata (domain, action, risk_level, rule_category, categories, count, rule_ids, timestamp)
// can ever leave the browser — aligned 1:1 with router POST /api/ext/dlp/alerts.
export function sanitizeDlpAlertPayload(input = {}) {
  const mode = normalizeDlpMode(input.mode);
  const rawHost = String(input.domain || input.site_host || input.siteHost || input.host || "").trim().toLowerCase();
  let safeHost = "";
  if (rawHost) {
    try {
      safeHost = rawHost.includes("://")
        ? new URL(rawHost).hostname.toLowerCase()
        : rawHost.split("/")[0].split("?")[0].split("#")[0];
    } catch {
      safeHost = rawHost.replace(/[^a-z0-9.-]/g, "").slice(0, 128);
    }
  }
  const allowedCats = new Set(["api_key", "private_key", "bank_card", "cn_id_card", "phone", "custom_term"]);
  const rawCats = input.matched_categories || input.matchedCategories || input.categories;
  const categories = [
    ...new Set(
      (Array.isArray(rawCats) ? rawCats : [])
        .map((c) => String(c || "").trim().toLowerCase())
        .filter((c) => allowedCats.has(c)),
    ),
  ];
  const ruleIds = [
    ...new Set(
      (Array.isArray(input.rule_ids || input.ruleIds) ? (input.rule_ids || input.ruleIds) : [])
        .map((r) => String(r || "").trim())
        .filter((r) => /^(?:builtin|custom):[a-z0-9_]+$/i.test(r)),
    ),
  ].slice(0, 20);

  const count = Math.max(0, Math.floor(Number(input.match_count ?? input.matched_count ?? input.matchedCount ?? 0) || 0));
  const eventType = ["dlp_blocked", "dlp_masked", "dlp_warned"].includes(String(input.event_type || input.eventType))
    ? String(input.event_type || input.eventType)
    : mode === DLP_MODES.STRICT_BLOCK
      ? "dlp_blocked"
      : mode === DLP_MODES.AUTO_MASK
        ? "dlp_masked"
        : "dlp_warned";
  const action =
    eventType === "dlp_blocked"
      ? "blocked"
      : eventType === "dlp_masked"
        ? "masked"
        : "warned";
  const riskLevel = categories.some((c) => HIGH_RISK_CATEGORIES.has(c)) ? "high" : "medium";

  return {
    // Canonical router POST /api/ext/dlp/alerts contract fields
    domain: safeHost,
    action,
    risk_level: riskLevel,
    rule_category: categories[0] || "unspecified",
    categories,
    rule_id: ruleIds[0] || "",
    match_count: count,
    source: "browser_extension",
    // Extension-side structured metadata aliases
    event_type: eventType,
    mode,
    site_host: safeHost,
    matched_categories: categories,
    matched_count: count,
    rule_ids: ruleIds,
    client_type: "browser",
    timestamp: new Date().toISOString(),
  };
}

// evaluateDlpBeforeSend inspects outgoing prompt text locally and executes the configured mode:
//   - off / disabled: allows original text without modification
//   - warn_only: non-blocking warning banner, allows original text
//   - auto_mask: replaces hits with deterministic {{SECRET_N}} / {{CLIENT_N}} placeholders in local vault
//   - strict_block: blocks sending and returns a zero-raw-text alert summary for router reporting
export function evaluateDlpBeforeSend(rawText, policy = DEFAULT_DLP_POLICY, vault = null, { siteHost = "" } = {}) {
  const text = String(rawText || "");
  const normPolicy = normalizeDlpPolicy(policy);
  if (!normPolicy.enabled || normPolicy.mode === DLP_MODES.OFF) {
    return {
      action: "allow",
      mode: DLP_MODES.OFF,
      blocked: false,
      matched: false,
      sanitizedText: text,
      hits: [],
      replacements: [],
      banner: null,
      alertSummary: null,
    };
  }

  const matches = findNonOverlappingMatches(text, normPolicy);
  if (matches.length === 0) {
    return {
      action: "allow",
      mode: normPolicy.mode,
      blocked: false,
      matched: false,
      sanitizedText: text,
      hits: [],
      replacements: [],
      banner: null,
      alertSummary: null,
    };
  }

  const categories = [...new Set(matches.map((m) => m.category))];
  const ruleIds = [...new Set(matches.map((m) => m.ruleId))];
  const hits = matches.map((m) => ({
    category: m.category,
    ruleId: m.ruleId,
    start: m.start,
    end: m.end,
  }));
  const catText = formatCategoriesLabel(categories);

  if (normPolicy.mode === DLP_MODES.WARN_ONLY) {
    return {
      action: "warn",
      mode: normPolicy.mode,
      blocked: false,
      matched: true,
      sanitizedText: text,
      hits,
      replacements: [],
      banner: {
        level: "warn",
        title: "检测到敏感信息（仅提醒）",
        detail: `包含 ${catText}（共 ${matches.length} 处），当前为仅提醒模式，已放行发送。`,
      },
      alertSummary: null,
    };
  }

  if (normPolicy.mode === DLP_MODES.STRICT_BLOCK) {
    return {
      action: "block",
      mode: normPolicy.mode,
      blocked: true,
      matched: true,
      sanitizedText: "",
      hits,
      replacements: [],
      banner: {
        level: "block",
        title: "已拦截敏感信息发送",
        detail: `检测到 ${catText}（共 ${matches.length} 处），严格拦截模式已阻止发送并仅上报脱敏摘要。`,
      },
      alertSummary: sanitizeDlpAlertPayload({
        event_type: "dlp_blocked",
        mode: normPolicy.mode,
        site_host: siteHost,
        matched_categories: categories,
        matched_count: matches.length,
        rule_ids: ruleIds,
      }),
    };
  }

  // auto_mask
  const activeVault = vault instanceof DlpSessionVault ? vault : new DlpSessionVault();
  let cursor = 0;
  const parts = [];
  const replacements = [];
  for (const m of matches) {
    parts.push(text.slice(cursor, m.start));
    const placeholder = activeVault.getOrCreatePlaceholder(m.value, m.prefix);
    parts.push(placeholder);
    replacements.push({
      category: m.category,
      ruleId: m.ruleId,
      placeholder,
    });
    cursor = m.end;
  }
  parts.push(text.slice(cursor));
  const sanitizedText = parts.join("");

  return {
    action: "mask",
    mode: normPolicy.mode,
    blocked: false,
    matched: true,
    sanitizedText,
    hits,
    replacements,
    banner: {
      level: "info",
      title: "已自动本地脱敏",
      detail: `已将 ${catText}（共 ${matches.length} 处）替换为本地占位符，AI 回复将自动实时还原。`,
    },
    alertSummary: sanitizeDlpAlertPayload({
      event_type: "dlp_masked",
      mode: normPolicy.mode,
      site_host: siteHost,
      matched_categories: categories,
      matched_count: matches.length,
      rule_ids: ruleIds,
    }),
  };
}

// restoreDlpText replaces known placeholders in a complete string using local session vault.
export function restoreDlpText(text, vault) {
  const src = String(text || "");
  if (!src || !vault || typeof vault.resolve !== "function" || vault.size() === 0) {
    return src;
  }
  return src.replace(PLACEHOLDER_RE, (full) => {
    const restored = vault.resolve(full);
    return restored === undefined ? full : restored;
  });
}

function isPossiblePlaceholderPrefix(tail) {
  if (!tail || tail.length > MAX_PLACEHOLDER_PREFIX_LEN) return false;
  // Matches any valid strict prefix of "{{SECRET_<digits>}}" or "{{CLIENT_<digits>}}".
  if (tail === "{") return true;
  if (!tail.startsWith("{{")) return false;
  const body = tail.slice(2);
  if (body === "") return true;
  if ("SECRET_".startsWith(body) || "CLIENT_".startsWith(body)) return true;
  if (/^(?:SECRET|CLIENT)_\d+$/.test(body)) return true;
  if (/^(?:SECRET|CLIENT)_\d+\}$/.test(body)) return true;
  return false;
}

// createDlpStreamRestorer returns a cross-chunk state machine that restores {{SECRET_N}} / {{CLIENT_N}}
// placeholders in streaming AI responses without dropping or corrupting split tokens.
export function createDlpStreamRestorer(vault) {
  let pending = "";

  const push = (chunk) => {
    const incoming = String(chunk || "");
    if (!incoming) return "";
    if (!vault || typeof vault.resolve !== "function" || vault.size() === 0) {
      return incoming;
    }
    const buf = pending + incoming;
    pending = "";

    // Find the last '{' within MAX_PLACEHOLDER_PREFIX_LEN of the end that could begin an incomplete placeholder.
    let holdFrom = buf.length;
    const searchStart = Math.max(0, buf.length - MAX_PLACEHOLDER_PREFIX_LEN);
    for (let i = buf.length - 1; i >= searchStart; i -= 1) {
      if (buf.charCodeAt(i) === 123 /* '{' */) {
        const tail = buf.slice(i);
        if (isPossiblePlaceholderPrefix(tail)) {
          holdFrom = i;
        }
      }
    }

    const ready = buf.slice(0, holdFrom);
    pending = buf.slice(holdFrom);
    return restoreDlpText(ready, vault);
  };

  const flush = () => {
    if (!pending) return "";
    const out = restoreDlpText(pending, vault);
    pending = "";
    return out;
  };

  return { push, flush };
}

export async function loadLocalDlpPolicy(storage = typeof chrome !== "undefined" ? chrome.storage.local : null) {
  if (!storage || typeof storage.get !== "function") {
    return buildDisabledPolicy({ source: "local_unset", installed: false, running: false });
  }
  try {
    const got = await storage.get(DLP_POLICY_KEY);
    const stored = got && got[DLP_POLICY_KEY];
    if (!stored || typeof stored !== "object") {
      return buildDisabledPolicy({ source: "local_unset", installed: false, running: false });
    }
    return normalizeDlpPolicy(stored, "local");
  } catch {
    return buildDisabledPolicy({ source: "local_unset", installed: false, running: false });
  }
}

export async function saveLocalDlpPolicy(policy, storage = typeof chrome !== "undefined" ? chrome.storage.local : null) {
  const norm = normalizeDlpPolicy(policy, "local");
  if (storage && typeof storage.set === "function") {
    await storage.set({ [DLP_POLICY_KEY]: norm });
  }
  return norm;
}
