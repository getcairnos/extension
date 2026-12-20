// Local-only AI DLP (Data Loss Prevention) engine for browser-side collaboration with native-ai-dlp.
// Security invariants:
//   1. Never decrypts HTTPS; 100% local in-memory detection, masking, and streaming restoration.
//   2. Session placeholder mappings stay strictly in memory (never persisted or uploaded).
//   3. Router alert payloads NEVER contain raw sensitive text, chat prompts, or snippets.

export const DLP_POLICY_STORAGE_KEY = "ai_dlp_policy_v1";

export const DLP_MODES = Object.freeze({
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
    phone: true,
    custom_term: true,
  }),
  customTerms: Object.freeze([]),
  source: "local_default",
});

const PLACEHOLDER_RE = /\{\{(SECRET|CLIENT)_(\d+)\}\}/g;
const MAX_PLACEHOLDER_PREFIX_LEN = 24; // e.g. "{{SECRET_999999}}"

export function normalizeDlpMode(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (s === DLP_MODES.WARN_ONLY || s === "warn") return DLP_MODES.WARN_ONLY;
  if (s === DLP_MODES.STRICT_BLOCK || s === "block" || s === "strict") return DLP_MODES.STRICT_BLOCK;
  if (s === DLP_MODES.AUTO_MASK || s === "mask") return DLP_MODES.AUTO_MASK;
  return DLP_MODES.AUTO_MASK;
}

export function normalizeCustomTerms(rawList) {
  if (!Array.isArray(rawList)) return [];
  const seen = new Set();
  const out = [];
  for (const item of rawList) {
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

export function normalizeDlpPolicy(raw, fallbackSource = "local") {
  if (!raw || typeof raw !== "object") {
    return {
      enabled: DEFAULT_DLP_POLICY.enabled,
      mode: DEFAULT_DLP_POLICY.mode,
      categories: { ...DEFAULT_DLP_POLICY.categories },
      customTerms: [],
      source: fallbackSource,
    };
  }
  const inner = (raw.policy && typeof raw.policy === "object")
    ? raw.policy
    : (raw.data && typeof raw.data === "object" ? raw.data : raw);

  const catsRaw = (inner.categories && typeof inner.categories === "object")
    ? inner.categories
    : (inner.rules && typeof inner.rules === "object" ? inner.rules : {});

  const catEnabled = (name) => {
    if (typeof catsRaw[name] === "boolean") return catsRaw[name];
    return true;
  };

  return {
    enabled: inner.enabled === undefined ? true : Boolean(inner.enabled),
    mode: normalizeDlpMode(inner.mode || inner.action),
    categories: {
      api_key: catEnabled("api_key"),
      private_key: catEnabled("private_key"),
      bank_card: catEnabled("bank_card"),
      phone: catEnabled("phone"),
      custom_term: catEnabled("custom_term"),
    },
    customTerms: normalizeCustomTerms(inner.custom_terms || inner.customTerms || inner.keywords || []),
    source: String(inner.source || fallbackSource),
  };
}

// mergeDlpPolicies prefers router native-ai-dlp mode/rules when present and unions local custom terms.
export function mergeDlpPolicies(routerPolicy, localPolicy) {
  const local = normalizeDlpPolicy(localPolicy, "local");
  if (!routerPolicy || typeof routerPolicy !== "object") {
    return local;
  }
  const remote = normalizeDlpPolicy(routerPolicy, "router");
  return {
    enabled: remote.enabled,
    mode: remote.mode,
    categories: { ...remote.categories },
    customTerms: normalizeCustomTerms([...remote.customTerms, ...local.customTerms]),
    source: "router",
  };
}

// Luhn checksum reduces false positives on arbitrary 13-19 digit numbers.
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
      /\b(?:sk-(?:proj-|ant-api\d+-|live-|test-)?[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|xox[baprs]-[A-Za-z0-9\-]{16,})\b/g,
      "api_key",
      "builtin:api_key",
      "SECRET",
    );
  }

  if (p.categories.bank_card) {
    pushMatches(
      /(?<![0-9A-Za-z])\d(?:[ -]?\d){12,18}(?![0-9A-Za-z])/g,
      "bank_card",
      "builtin:bank_card_luhn",
      "SECRET",
      (raw) => {
        const digits = raw.replace(/\D/g, "");
        return digits.length >= 13 && digits.length <= 19 && passesLuhnCheck(digits);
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
  phone: "手机号",
  custom_term: "自定义保密词",
});

function formatCategoriesLabel(categories) {
  return categories.map((c) => CATEGORY_LABELS[c] || c).join("、");
}

// sanitizeDlpAlertPayload enforces the zero-raw-content reporting invariant:
// ONLY metadata (mode, host, categories, count, rule_ids, timestamp) can ever leave the browser.
export function sanitizeDlpAlertPayload(input = {}) {
  const mode = normalizeDlpMode(input.mode);
  const rawHost = String(input.site_host || input.siteHost || input.host || "").trim().toLowerCase();
  let safeHost = "";
  if (rawHost) {
    try {
      safeHost = rawHost.includes("://") ? new URL(rawHost).hostname.toLowerCase() : rawHost.split("/")[0].split("?")[0].split("#")[0];
    } catch {
      safeHost = rawHost.replace(/[^a-z0-9.-]/g, "").slice(0, 128);
    }
  }
  const allowedCats = new Set(["api_key", "private_key", "bank_card", "phone", "custom_term"]);
  const categories = [...new Set(
    (Array.isArray(input.matched_categories || input.matchedCategories) ? (input.matched_categories || input.matchedCategories) : [])
      .map((c) => String(c || "").trim().toLowerCase())
      .filter((c) => allowedCats.has(c)),
  )];
  const ruleIds = [...new Set(
    (Array.isArray(input.rule_ids || input.ruleIds) ? (input.rule_ids || input.ruleIds) : [])
      .map((r) => String(r || "").trim())
      .filter((r) => /^(?:builtin|custom):[a-z0-9_]+$/i.test(r)),
  )].slice(0, 20);

  const count = Math.max(0, Math.floor(Number(input.matched_count ?? input.matchedCount ?? 0) || 0));
  const eventType = ["dlp_blocked", "dlp_masked", "dlp_warned"].includes(String(input.event_type || input.eventType))
    ? String(input.event_type || input.eventType)
    : (mode === DLP_MODES.STRICT_BLOCK ? "dlp_blocked" : mode === DLP_MODES.AUTO_MASK ? "dlp_masked" : "dlp_warned");

  return {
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
//   - warn_only: non-blocking red warning banner, allows original text
//   - auto_mask: replaces hits with deterministic {{SECRET_N}} / {{CLIENT_N}} placeholders in local vault
//   - strict_block: blocks sending and returns a zero-raw-text alert summary for router reporting
export function evaluateDlpBeforeSend(rawText, policy = DEFAULT_DLP_POLICY, vault = null, { siteHost = "" } = {}) {
  const text = String(rawText || "");
  const normPolicy = normalizeDlpPolicy(policy);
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
    return normalizeDlpPolicy(DEFAULT_DLP_POLICY, "local_default");
  }
  try {
    const got = await storage.get(DLP_POLICY_STORAGE_KEY);
    return normalizeDlpPolicy(got && got[DLP_POLICY_STORAGE_KEY], "local");
  } catch {
    return normalizeDlpPolicy(DEFAULT_DLP_POLICY, "local_default");
  }
}

export async function saveLocalDlpPolicy(policy, storage = typeof chrome !== "undefined" ? chrome.storage.local : null) {
  const norm = normalizeDlpPolicy(policy, "local");
  if (storage && typeof storage.set === "function") {
    await storage.set({ [DLP_POLICY_STORAGE_KEY]: norm });
  }
  return norm;
}
