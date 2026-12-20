// Unified web monitoring recipe protocol (cairn.monitor.recipe/v1):
// - Strict schema validator with sensitive header blacklist
// - 100% MV3-compliant pure-JS declarative extraction engine (HTML / JSON / RSS, zero eval)
// - Self-contained sanitized DOM skeleton sampler (<= 8KB, zero cookie/storage/form reads)
// - AI recipe prompt builder and JSON reply parser

export const MONITOR_RECIPE_SCHEMA = "cairn.monitor.recipe/v1";
export const MONITOR_BUNDLE_SCHEMA = "cairn.monitor.bundle/v1";
export const MONITOR_IMPORT_MAX_COUNT = 50;

export const MONITOR_CATEGORIES = Object.freeze(["usage", "update", "price", "custom"]);
export const MONITOR_VISIBILITIES = Object.freeze(["team", "private"]);
export const MONITOR_MODES = Object.freeze(["router", "browser"]);
export const MONITOR_BROWSER_STRATEGIES = Object.freeze(["fetch", "silent_tab"]);
export const MONITOR_SOURCE_TYPES = Object.freeze(["html", "json", "rss"]);
export const MONITOR_METHODS = Object.freeze(["GET", "POST"]);
export const MONITOR_HTML_ATTRS = Object.freeze(["text", "href", "src", "datetime"]);
export const MONITOR_VALUE_TYPES = Object.freeze(["string", "number", "boolean"]);
export const MONITOR_ALERT_OPS = Object.freeze(["<", "<=", ">", ">=", "==", "!=", "contains"]);
export const MONITOR_ALERT_LEVELS = Object.freeze(["info", "warn", "critical"]);

const SENSITIVE_HEADER_RE =
  /cookie|authorization|api-?key|auth-?token|access-?token|ext-?token|csrf-?token|xsrf-?token|session-?id|session-?token|private-?key|token|secret|password|passwd|credential/i;

const RECIPE_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const FIELD_KEY_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const CRON_FIELD_RE = /^[\d*/,-]+$/;

export function isSensitiveHeaderName(name) {
  return SENSITIVE_HEADER_RE.test(String(name || "").trim());
}

export function isValidCronExpression(expr) {
  const parts = String(expr || "").trim().split(/\s+/).filter(Boolean);
  if (parts.length !== 5) return false;
  return parts.every((part) => CRON_FIELD_RE.test(part));
}

function isPlainObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

export function validateMonitorRecipe(raw) {
  const errors = [];
  if (!isPlainObject(raw)) {
    return { ok: false, errors: ["规则必须是 JSON 对象"] };
  }

  if (raw.schema !== MONITOR_RECIPE_SCHEMA) {
    errors.push(`schema 必须为 "${MONITOR_RECIPE_SCHEMA}"`);
  }

  // meta
  const meta = raw.meta;
  if (!isPlainObject(meta)) {
    errors.push("缺少 meta 对象");
  } else {
    if (!RECIPE_ID_RE.test(String(meta.id || ""))) {
      errors.push("meta.id 仅允许小写字母、数字和短横线（1-64 字符）");
    }
    if (!String(meta.name || "").trim() || String(meta.name).trim().length > 120) {
      errors.push("meta.name 不能为空且不超过 120 字符");
    }
    if (!MONITOR_CATEGORIES.includes(meta.category)) {
      errors.push(`meta.category 必须是 ${MONITOR_CATEGORIES.join(" / ")}`);
    }
    if (!MONITOR_VISIBILITIES.includes(meta.visibility)) {
      errors.push(`meta.visibility 必须是 ${MONITOR_VISIBILITIES.join(" / ")}`);
    }
    if (meta.visibility === "private" && !String(meta.owner_client || "").trim()) {
      errors.push("meta.visibility 为 private 时必须提供 meta.owner_client");
    }
    if (meta.owner_client !== undefined && meta.owner_client !== null && typeof meta.owner_client !== "string") {
      errors.push("meta.owner_client 必须是字符串");
    }
    if (meta.enabled !== undefined && typeof meta.enabled !== "boolean") {
      errors.push("meta.enabled 必须是布尔值");
    }
  }

  // runner
  const runner = raw.runner;
  if (!isPlainObject(runner)) {
    errors.push("缺少 runner 对象");
  } else {
    if (!MONITOR_MODES.includes(runner.mode)) {
      errors.push(`runner.mode 必须是 ${MONITOR_MODES.join(" / ")}`);
    }
    if (!isValidCronExpression(runner.schedule)) {
      errors.push("runner.schedule 必须是标准 5 段 Cron 表达式");
    }
    if (runner.mode === "browser") {
      const strategy = runner.browser_strategy || "fetch";
      if (!MONITOR_BROWSER_STRATEGIES.includes(strategy)) {
        errors.push(`runner.browser_strategy 必须是 ${MONITOR_BROWSER_STRATEGIES.join(" / ")}`);
      }
    } else if (runner.browser_strategy !== undefined && runner.browser_strategy !== null && !MONITOR_BROWSER_STRATEGIES.includes(runner.browser_strategy)) {
      errors.push(`runner.browser_strategy 必须是 ${MONITOR_BROWSER_STRATEGIES.join(" / ")}`);
    }
    if (runner.wait_selector !== undefined && runner.wait_selector !== null && typeof runner.wait_selector !== "string") {
      errors.push("runner.wait_selector 必须是字符串");
    }
    if (runner.assigned_client !== undefined && runner.assigned_client !== null && typeof runner.assigned_client !== "string") {
      errors.push("runner.assigned_client 必须是字符串");
    }
  }

  // source
  const source = raw.source;
  if (!isPlainObject(source)) {
    errors.push("缺少 source 对象");
  } else {
    const rawUrl = String(source.url || "").trim();
    let parsedUrl = null;
    try {
      parsedUrl = new URL(rawUrl);
    } catch {
      parsedUrl = null;
    }
    if (!parsedUrl || (parsedUrl.protocol !== "https:" && parsedUrl.protocol !== "http:")) {
      errors.push("source.url 必须是合法的 http(s) URL");
    } else if (parsedUrl.username || parsedUrl.password) {
      errors.push("source.url 禁止包含账号或密码凭据");
    }
    const method = String(source.method || "GET").toUpperCase();
    if (!MONITOR_METHODS.includes(method)) {
      errors.push(`source.method 必须是 ${MONITOR_METHODS.join(" / ")}`);
    }
    if (!MONITOR_SOURCE_TYPES.includes(source.type)) {
      errors.push(`source.type 必须是 ${MONITOR_SOURCE_TYPES.join(" / ")}`);
    }
    if (source.headers !== undefined && source.headers !== null) {
      if (!isPlainObject(source.headers)) {
        errors.push("source.headers 必须是对象");
      } else {
        for (const hName of Object.keys(source.headers)) {
          if (isSensitiveHeaderName(hName)) {
            errors.push(`source.headers 禁止包含敏感请求头：${hName}`);
          }
        }
      }
    }
  }

  // extract
  const extract = raw.extract;
  const extractKeys = new Set();
  if (!Array.isArray(extract) || extract.length === 0) {
    errors.push("extract 必须是非空数组");
  } else {
    extract.forEach((item, idx) => {
      if (!isPlainObject(item)) {
        errors.push(`extract[${idx}] 必须是对象`);
        return;
      }
      const key = String(item.key || "").trim();
      if (!FIELD_KEY_RE.test(key)) {
        errors.push(`extract[${idx}].key 不合法`);
      } else if (extractKeys.has(key)) {
        errors.push(`extract[${idx}].key 重复：${key}`);
      } else {
        extractKeys.add(key);
      }
      if (!String(item.label || "").trim()) {
        errors.push(`extract[${idx}].label 不能为空`);
      }
      if (!String(item.selector || "").trim()) {
        errors.push(`extract[${idx}].selector 不能为空`);
      }
      if (item.attr !== undefined && item.attr !== null && !MONITOR_HTML_ATTRS.includes(item.attr)) {
        errors.push(`extract[${idx}].attr 必须是 ${MONITOR_HTML_ATTRS.join(" / ")}`);
      }
      if (item.regex !== undefined && item.regex !== null && item.regex !== "") {
        if (typeof item.regex !== "string") {
          errors.push(`extract[${idx}].regex 必须是字符串`);
        } else {
          try {
            // Validate regex syntax without executing arbitrary code.
            new RegExp(item.regex);
          } catch {
            errors.push(`extract[${idx}].regex 不是合法的正则表达式`);
          }
        }
      }
      if (!MONITOR_VALUE_TYPES.includes(item.value_type)) {
        errors.push(`extract[${idx}].value_type 必须是 ${MONITOR_VALUE_TYPES.join(" / ")}`);
      }
    });
  }

  // trigger
  const trigger = raw.trigger;
  if (!isPlainObject(trigger)) {
    errors.push("缺少 trigger 对象");
  } else {
    if (!Array.isArray(trigger.diff_keys)) {
      errors.push("trigger.diff_keys 必须是数组");
    }
    if (trigger.alert_rules !== undefined) {
      if (!Array.isArray(trigger.alert_rules)) {
        errors.push("trigger.alert_rules 必须是数组");
      } else {
        trigger.alert_rules.forEach((rule, idx) => {
          if (!isPlainObject(rule)) {
            errors.push(`trigger.alert_rules[${idx}] 必须是对象`);
            return;
          }
          if (!String(rule.key || "").trim()) {
            errors.push(`trigger.alert_rules[${idx}].key 不能为空`);
          }
          if (!MONITOR_ALERT_OPS.includes(rule.op)) {
            errors.push(`trigger.alert_rules[${idx}].op 不合法`);
          }
          if (!MONITOR_ALERT_LEVELS.includes(rule.level)) {
            errors.push(`trigger.alert_rules[${idx}].level 必须是 ${MONITOR_ALERT_LEVELS.join(" / ")}`);
          }
        });
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  const normalized = {
    schema: MONITOR_RECIPE_SCHEMA,
    meta: {
      id: String(meta.id).trim(),
      name: String(meta.name).trim(),
      category: meta.category,
      visibility: meta.visibility,
      ...(meta.owner_client ? { owner_client: String(meta.owner_client).trim() } : {}),
      enabled: meta.enabled !== false,
    },
    runner: {
      mode: runner.mode,
      schedule: String(runner.schedule).trim(),
      ...(runner.mode === "browser" ? { browser_strategy: runner.browser_strategy || "fetch" } : {}),
      ...(runner.wait_selector ? { wait_selector: String(runner.wait_selector).trim() } : {}),
      ...(runner.assigned_client ? { assigned_client: String(runner.assigned_client).trim() } : {}),
    },
    source: {
      url: String(source.url).trim(),
      method: String(source.method || "GET").toUpperCase(),
      type: source.type,
      ...(isPlainObject(source.headers) && Object.keys(source.headers).length > 0 ? { headers: { ...source.headers } } : {}),
      ...(source.body !== undefined && source.body !== null ? { body: String(source.body) } : {}),
    },
    extract: extract.map((item) => ({
      key: String(item.key).trim(),
      label: String(item.label).trim(),
      selector: String(item.selector).trim(),
      ...(item.attr ? { attr: item.attr } : {}),
      ...(item.regex ? { regex: item.regex } : {}),
      value_type: item.value_type,
      ...(item.unit ? { unit: String(item.unit).trim() } : {}),
    })),
    trigger: {
      diff_keys: trigger.diff_keys.map((k) => String(k || "").trim()).filter(Boolean),
      alert_rules: Array.isArray(trigger.alert_rules) ? trigger.alert_rules.map((r) => ({ ...r })) : [],
      ai_on_change: Boolean(trigger.ai_on_change),
      ...(trigger.ai_prompt ? { ai_prompt: String(trigger.ai_prompt).trim() } : {}),
    },
  };

  return { ok: true, recipe: normalized, errors: [] };
}

// ---------- Declarative Extraction Engine (100% pure JS, zero eval) ----------

export function applyExtractRegex(raw, regexStr) {
  if (raw === null || raw === undefined) return null;
  const text = String(raw);
  if (!regexStr) return text;
  let re;
  try {
    re = new RegExp(regexStr);
  } catch {
    return null;
  }
  const m = text.match(re);
  if (!m) return null;
  return m[1] !== undefined ? m[1] : m[0];
}

export function coerceExtractedValue(raw, valueType = "string") {
  if (raw === null || raw === undefined) return null;
  if (valueType === "number") {
    if (typeof raw === "number") return Number.isFinite(raw) ? raw : null;
    const cleaned = String(raw).replace(/[,，\s$¥€£]/g, "");
    const m = cleaned.match(/[-+]?\d+(?:\.\d+)?/);
    if (!m) return null;
    const num = Number(m[0]);
    return Number.isFinite(num) ? num : null;
  }
  if (valueType === "boolean") {
    if (typeof raw === "boolean") return raw;
    const s = String(raw).trim().toLowerCase();
    if (!s) return null;
    if (["true", "1", "yes", "on", "active", "enabled", "ok", "正常", "已开启"].includes(s)) return true;
    if (["false", "0", "no", "off", "inactive", "disabled", "异常", "已关闭"].includes(s)) return false;
    return Boolean(s);
  }
  const str = String(raw).replace(/\s+/g, " ").trim();
  return str ? str.slice(0, 500) : null;
}

function finalizeFieldValue(raw, rule) {
  if (raw === null || raw === undefined) return null;
  const afterRegex = rule.regex ? applyExtractRegex(raw, rule.regex) : raw;
  if (afterRegex === null || afterRegex === undefined) return null;
  return coerceExtractedValue(afterRegex, rule.value_type || "string");
}

export function extractFromDocument(doc, extractRules) {
  const values = {};
  if (!doc || typeof doc.querySelector !== "function" || !Array.isArray(extractRules)) {
    return values;
  }
  for (const rule of extractRules) {
    if (!rule || !rule.key || !rule.selector) continue;
    let el = null;
    try {
      el = doc.querySelector(rule.selector);
    } catch {
      el = null;
    }
    if (!el) {
      values[rule.key] = null;
      continue;
    }
    const attr = rule.attr || "text";
    let raw = null;
    if (attr === "text") {
      raw = el.textContent !== undefined && el.textContent !== null ? el.textContent : el.innerText || "";
    } else if (attr === "href") {
      raw = typeof el.getAttribute === "function" ? el.getAttribute("href") : el.href;
    } else if (attr === "src") {
      raw = typeof el.getAttribute === "function" ? el.getAttribute("src") : el.src;
    } else if (attr === "datetime") {
      raw =
        (typeof el.getAttribute === "function" && (el.getAttribute("datetime") || el.getAttribute("dateTime"))) ||
        el.textContent ||
        "";
    }
    values[rule.key] = finalizeFieldValue(raw, rule);
  }
  return values;
}

// --- Lightweight pure-JS HTML DOM parser for fetch() HTML responses ---

const VOID_TAGS = new Set([
  "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr",
]);

function decodeHtmlEntities(str) {
  return String(str || "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : "";
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const code = parseInt(dec, 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : "";
    });
}

function parseTagAttributes(attrStr) {
  const attrs = Object.create(null);
  const re = /([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(attrStr)) !== null) {
    const name = m[1].toLowerCase();
    const val = m[2] !== undefined ? m[2] : m[3] !== undefined ? m[3] : m[4] !== undefined ? m[4] : "";
    attrs[name] = decodeHtmlEntities(val);
  }
  return attrs;
}

function createLiteNode(tag, attrs = Object.create(null), parent = null) {
  return {
    type: tag ? "element" : "root",
    tagName: tag ? tag.toUpperCase() : "#DOCUMENT",
    tag: tag ? tag.toLowerCase() : "",
    attrs,
    children: [],
    textParts: [],
    parent,
    getAttribute(name) {
      const k = String(name || "").toLowerCase();
      return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
    },
    get textContent() {
      const parts = [];
      const walk = (n) => {
        if (n.type === "text") {
          parts.push(n.text);
          return;
        }
        if (n.tag === "script" || n.tag === "style") return;
        for (const c of n.children) walk(c);
      };
      walk(this);
      return parts.join("");
    },
  };
}

function parseHtmlToLiteDom(html) {
  const cleaned = String(html || "")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, "");

  const root = createLiteNode("", Object.create(null), null);
  const stack = [root];
  const tokenRe = /<(\/?)([a-zA-Z][a-zA-Z0-9:-]*)([^>]*)>|([^<]+)/g;
  let m;
  while ((m = tokenRe.exec(cleaned)) !== null) {
    const cur = stack[stack.length - 1];
    if (m[4] !== undefined) {
      const text = decodeHtmlEntities(m[4]);
      if (text) cur.children.push({ type: "text", text, parent: cur });
      continue;
    }
    const isClose = m[1] === "/";
    const tag = m[2].toLowerCase();
    const rawAttr = m[3] || "";
    const selfClosing = rawAttr.trimEnd().endsWith("/") || VOID_TAGS.has(tag);

    if (isClose) {
      for (let i = stack.length - 1; i >= 1; i -= 1) {
        if (stack[i].tag === tag) {
          stack.length = i;
          break;
        }
      }
      continue;
    }

    const attrs = parseTagAttributes(selfClosing ? rawAttr.replace(/\/\s*$/, "") : rawAttr);
    const el = createLiteNode(tag, attrs, cur);
    cur.children.push(el);
    if (!selfClosing) {
      stack.push(el);
    }
  }

  const elementChildren = (node) => node.children.filter((c) => c.type === "element");

  const matchSimple = (el, simple) => {
    if (!el || el.type !== "element") return false;
    let rest = simple.trim();
    if (!rest || rest === "*") return true;

    // Extract pseudo-classes
    const pseudos = [];
    rest = rest.replace(/:([a-z-]+)(?:\(([^)]+)\))?/gi, (_, name, arg) => {
      pseudos.push({ name: name.toLowerCase(), arg: arg ? arg.trim() : "" });
      return "";
    });

    // Extract attribute selectors
    const attrChecks = [];
    rest = rest.replace(/\[([^\]=~^$*|]+)(?:([~^$*|]?=)["']?([^\]"']*)["']?)?\]/g, (_, name, op, val) => {
      attrChecks.push({ name: name.trim().toLowerCase(), op: op || "", val: val ?? "" });
      return "";
    });

    // Extract #id and .class
    let expectedId = "";
    const expectedClasses = [];
    rest = rest.replace(/#([a-zA-Z0-9_-]+)/g, (_, id) => {
      expectedId = id;
      return "";
    });
    rest = rest.replace(/\.([a-zA-Z0-9_-]+)/g, (_, cls) => {
      expectedClasses.push(cls);
      return "";
    });

    const expectedTag = rest.trim().toLowerCase();
    if (expectedTag && expectedTag !== "*" && el.tag !== expectedTag) return false;
    if (expectedId && el.getAttribute("id") !== expectedId) return false;
    if (expectedClasses.length > 0) {
      const clsList = String(el.getAttribute("class") || "").split(/\s+/).filter(Boolean);
      for (const c of expectedClasses) {
        if (!clsList.includes(c)) return false;
      }
    }
    for (const a of attrChecks) {
      const actual = el.getAttribute(a.name);
      if (actual === null) return false;
      if (a.op === "=" && actual !== a.val) return false;
      if (a.op === "^=" && !actual.startsWith(a.val)) return false;
      if (a.op === "$=" && !actual.endsWith(a.val)) return false;
      if (a.op === "*=" && !actual.includes(a.val)) return false;
      if (a.op === "~=" && !actual.split(/\s+/).includes(a.val)) return false;
    }
    for (const p of pseudos) {
      const siblings = el.parent ? elementChildren(el.parent) : [el];
      const idx = siblings.indexOf(el);
      if (p.name === "first-child" && idx !== 0) return false;
      if (p.name === "last-child" && idx !== siblings.length - 1) return false;
      if (p.name === "nth-child") {
        const n = parseInt(p.arg, 10);
        if (!Number.isFinite(n) || idx + 1 !== n) return false;
      }
      if (p.name === "first-of-type" || p.name === "last-of-type" || p.name === "nth-of-type") {
        const sameTag = siblings.filter((s) => s.tag === el.tag);
        const tIdx = sameTag.indexOf(el);
        if (p.name === "first-of-type" && tIdx !== 0) return false;
        if (p.name === "last-of-type" && tIdx !== sameTag.length - 1) return false;
        if (p.name === "nth-of-type") {
          const n = parseInt(p.arg, 10);
          if (!Number.isFinite(n) || tIdx + 1 !== n) return false;
        }
      }
    }
    return true;
  };

  const matchSelectorChain = (el, chain) => {
    // Parse tokens with combinators (' ', '>', '+')
    const tokens = [];
    const re = /\s*([>+])\s*|\s+|([^\s>+]+)/g;
    let tok;
    let pendingComb = "";
    while ((tok = re.exec(chain.trim())) !== null) {
      if (tok[1]) {
        pendingComb = tok[1];
      } else if (tok[2]) {
        if (tokens.length > 0) tokens.push(pendingComb || " ");
        tokens.push(tok[2]);
        pendingComb = "";
      }
    }
    if (tokens.length === 0) return false;
    const matchAt = (node, idx) => {
      if (!matchSimple(node, tokens[idx])) return false;
      if (idx === 0) return true;
      const comb = tokens[idx - 1];
      const prevIdx = idx - 2;
      if (comb === ">") {
        return Boolean(node.parent && node.parent.type === "element" && matchAt(node.parent, prevIdx));
      }
      if (comb === "+") {
        if (!node.parent) return false;
        const sibs = elementChildren(node.parent);
        const pos = sibs.indexOf(node);
        return pos > 0 && matchAt(sibs[pos - 1], prevIdx);
      }
      // Descendant combinator
      let p = node.parent;
      while (p && p.type === "element") {
        if (matchAt(p, prevIdx)) return true;
        p = p.parent;
      }
      return false;
    };
    return matchAt(el, tokens.length - 1);
  };

  const allElements = [];
  const collect = (node) => {
    for (const c of node.children) {
      if (c.type === "element") {
        allElements.push(c);
        collect(c);
      }
    }
  };
  collect(root);

  root.querySelector = (selector) => {
    const groups = String(selector || "").split(",").map((s) => s.trim()).filter(Boolean);
    for (const el of allElements) {
      for (const g of groups) {
        if (matchSelectorChain(el, g)) return el;
      }
    }
    return null;
  };

  return root;
}

export function extractFromHtmlText(html, extractRules) {
  const doc = parseHtmlToLiteDom(html);
  return extractFromDocument(doc, extractRules);
}

// --- JSONPath extractor (pure JS, supports $.a.b[0].c and ['key']) ---

export function resolveJsonPath(data, pathExpr) {
  if (data === null || data === undefined) return undefined;
  let expr = String(pathExpr || "").trim();
  if (!expr) return undefined;
  if (expr === "$") return data;
  if (expr.startsWith("$.")) expr = expr.slice(2);
  else if (expr.startsWith("$")) expr = expr.slice(1);

  const tokens = [];
  const tokenRe = /\.?([^.[\]]+)|\[(\d+)\]|\[['"]([^'"]+)['"]\]/g;
  let m;
  while ((m = tokenRe.exec(expr)) !== null) {
    if (m[1] !== undefined) tokens.push(m[1]);
    else if (m[2] !== undefined) tokens.push(Number(m[2]));
    else if (m[3] !== undefined) tokens.push(m[3]);
  }
  let cur = data;
  for (const t of tokens) {
    if (cur === null || cur === undefined) return undefined;
    cur = cur[t];
  }
  return cur;
}

export function extractFromJson(dataOrText, extractRules) {
  const values = {};
  let parsed = dataOrText;
  if (typeof dataOrText === "string") {
    try {
      parsed = JSON.parse(dataOrText);
    } catch {
      parsed = null;
    }
  }
  if (!Array.isArray(extractRules)) return values;
  for (const rule of extractRules) {
    if (!rule || !rule.key || !rule.selector) continue;
    const raw = parsed !== null && parsed !== undefined ? resolveJsonPath(parsed, rule.selector) : undefined;
    values[rule.key] = raw === undefined ? null : finalizeFieldValue(raw, rule);
  }
  return values;
}

// --- RSS / Atom XML extractor (pure JS) ---

function unwrapCdata(text) {
  const s = String(text || "").trim();
  const m = s.match(/^<!\[CDATA\[([\s\S]*?)\]\]>$/);
  return decodeHtmlEntities(m ? m[1] : s).trim();
}

function readXmlTag(block, tagName) {
  const re = new RegExp(`<${tagName}\\b([^>]*)>([\\s\\S]*?)<\\/${tagName}>`, "i");
  const m = block.match(re);
  if (m) {
    const inner = unwrapCdata(m[2]);
    if (inner) return inner;
    if (tagName.toLowerCase() === "link") {
      const href = m[1].match(/\bhref\s*=\s*["']([^"']+)["']/i);
      if (href) return decodeHtmlEntities(href[1]);
    }
  }
  if (tagName.toLowerCase() === "link") {
    const selfClose = block.match(/<link\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*\/?>/i);
    if (selfClose) return decodeHtmlEntities(selfClose[1]);
  }
  return "";
}

function parseRssOrAtom(xmlText) {
  const src = String(xmlText || "");
  const isAtom = /<feed\b/i.test(src) && !/<channel\b/i.test(src);
  const itemTag = isAtom ? "entry" : "item";
  const itemRe = new RegExp(`<${itemTag}\\b[^>]*>([\\s\\S]*?)<\\/${itemTag}>`, "gi");
  const items = [];
  let m;
  while ((m = itemRe.exec(src)) !== null) {
    const body = m[1];
    items.push({
      title: readXmlTag(body, "title"),
      link: readXmlTag(body, "link"),
      pubDate: readXmlTag(body, "pubDate") || readXmlTag(body, "published") || readXmlTag(body, "updated"),
      updated: readXmlTag(body, "updated") || readXmlTag(body, "pubDate"),
      description: readXmlTag(body, "description") || readXmlTag(body, "summary") || readXmlTag(body, "content"),
      guid: readXmlTag(body, "guid") || readXmlTag(body, "id"),
    });
  }
  const headSrc = src.replace(itemRe, "");
  const channel = {
    title: readXmlTag(headSrc, "title"),
    link: readXmlTag(headSrc, "link"),
    description: readXmlTag(headSrc, "description") || readXmlTag(headSrc, "subtitle"),
    updated: readXmlTag(headSrc, "lastBuildDate") || readXmlTag(headSrc, "updated"),
  };
  return { channel, items };
}

export function extractFromRss(xmlText, extractRules) {
  const parsed = parseRssOrAtom(xmlText);
  return extractFromJson(parsed, extractRules);
}

export function runDeclarativeExtract({ type = "html", doc = null, text = "", json = undefined, extract = [] } = {}) {
  let values = {};
  if (type === "json") {
    values = extractFromJson(json !== undefined ? json : text, extract);
  } else if (type === "rss") {
    values = extractFromRss(text, extract);
  } else if (doc && typeof doc.querySelector === "function") {
    values = extractFromDocument(doc, extract);
  } else {
    values = extractFromHtmlText(text, extract);
  }
  const totalCount = Array.isArray(extract) ? extract.length : 0;
  let matchedCount = 0;
  for (const val of Object.values(values)) {
    if (val !== null && val !== undefined && val !== "") matchedCount += 1;
  }
  return { values, matchedCount, totalCount };
}

// ---------- Safe Sanitized Page Skeleton Sampler (self-contained for executeScript) ----------
// SECURITY INVARIANT: NEVER touches document.cookie, localStorage, sessionStorage, or form values.

export function sampleSanitizedPageSkeleton(maxBytes = 8192) {
  const cap = Math.max(1024, Math.min(Number(maxBytes) || 8192, 8192));
  const redact = (raw) =>
    String(raw || "")
      .replace(/\b(?:sk|pk|rk|ak|ghp|gho|glpat|xoxb|xoxp|AIza)[-_A-Za-z0-9]{10,}\b/g, "[REDACTED_KEY]")
      .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED_TOKEN]")
      .replace(/\b(?:token|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*["']?[A-Za-z0-9._~+/=-]{6,}["']?/gi, "[REDACTED_SECRET]")
      .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[REDACTED_EMAIL]")
      .replace(/\b(?:\+?86[-\s]?)?1[3-9]\d{9}\b/g, "[REDACTED_PHONE]")
      .replace(/\b(?:\d[ -]?){15,19}\b/g, "[REDACTED_CARD]");

  const sanitizeUrl = (rawUrl) => {
    try {
      const u = new URL(String(rawUrl || ""));
      const cleanParams = new URLSearchParams();
      for (const [k, v] of u.searchParams.entries()) {
        if (/token|key|secret|auth|session|sig|code/i.test(k)) continue;
        cleanParams.append(k, redact(v).slice(0, 60));
      }
      const qs = cleanParams.toString();
      return `${u.origin}${u.pathname}${qs ? `?${qs}` : ""}`;
    } catch {
      return "";
    }
  };

  const skipTags = new Set([
    "SCRIPT", "STYLE", "NOSCRIPT", "SVG", "IFRAME", "CANVAS", "VIDEO", "AUDIO",
    "INPUT", "TEXTAREA", "SELECT", "OPTION", "TEMPLATE", "HEAD", "META", "LINK",
  ]);
  const interestingTags = new Set([
    "MAIN", "ARTICLE", "SECTION", "HEADER", "NAV", "ASIDE", "H1", "H2", "H3", "H4",
    "P", "SPAN", "DIV", "A", "TIME", "TABLE", "TR", "TH", "TD", "UL", "OL", "LI", "DL", "DT", "DD", "STRONG", "EM",
  ]);

  const url = sanitizeUrl(typeof location !== "undefined" ? location.href : "");
  const title = redact(typeof document !== "undefined" ? document.title || "" : "").slice(0, 120);

  const lines = [];
  let usedBytes = 0;
  let authCueCount = 0;

  if (/\/(?:billing|usage|credits|account|console|dashboard|settings|workspace|admin|portal)\b/i.test(url) ||
      /^(?:https?:\/\/)?(?:console|platform|dashboard|billing|portal|admin|studio|one)\./i.test(url)) {
    authCueCount += 2;
  }

  const root = (typeof document !== "undefined" && (document.querySelector("main") || document.body)) || null;

  const directText = (el) => {
    if (!el || !el.childNodes) return "";
    let buf = "";
    for (const n of el.childNodes) {
      if (n && n.nodeType === 3 && n.nodeValue) buf += ` ${n.nodeValue}`;
    }
    return redact(buf.replace(/\s+/g, " ").trim()).slice(0, 120);
  };

  const visit = (el, depth) => {
    if (!el || usedBytes >= cap || depth > 8) return;
    const tag = String(el.tagName || "").toUpperCase();
    if (!tag || skipTags.has(tag)) return;
    if (el.hidden || (typeof el.getAttribute === "function" && el.getAttribute("aria-hidden") === "true")) return;

    const text = directText(el);
    if (text && /(?:sign\s*out|log\s*out|退出登录|剩余额度|账单|充值余额|billing|credits|quota)/i.test(text)) {
      authCueCount += 1;
    }

    const id = typeof el.getAttribute === "function" ? String(el.getAttribute("id") || "").trim() : "";
    const clsRaw = typeof el.getAttribute === "function" ? String(el.getAttribute("class") || "").trim() : "";
    const clsList = clsRaw
      .split(/\s+/)
      .filter((c) => c && /^[a-zA-Z_-][a-zA-Z0-9_-]{1,36}$/.test(c))
      .slice(0, 2);
    const href = tag === "A" && typeof el.getAttribute === "function" ? sanitizeUrl(el.getAttribute("href") || "") : "";
    const dt = tag === "TIME" && typeof el.getAttribute === "function" ? String(el.getAttribute("datetime") || "").slice(0, 40) : "";

    if (interestingTags.has(tag) && (text || id || clsList.length > 0 || href || dt)) {
      let sel = tag.toLowerCase();
      if (id && /^[a-zA-Z_-][a-zA-Z0-9_-]{0,40}$/.test(id)) sel += `#${id}`;
      if (clsList.length) sel += `.${clsList.join(".")}`;
      const extras = [];
      if (href) extras.push(`href="${href.slice(0, 100)}"`);
      if (dt) extras.push(`datetime="${dt}"`);
      const line = `${" ".repeat(Math.min(depth, 4))}<${sel}${extras.length ? ` ${extras.join(" ")}` : ""}>${text ? ` ${text}` : ""}`;
      const lineBytes = line.length + 1;
      if (usedBytes + lineBytes <= cap) {
        lines.push(line);
        usedBytes += lineBytes;
      } else {
        usedBytes = cap;
        return;
      }
    }

    const children = el.children || [];
    for (let i = 0; i < children.length && usedBytes < cap; i += 1) {
      visit(children[i], depth + 1);
    }
  };

  if (root) visit(root, 0);

  let skeleton = lines.join("\n");
  while (new TextEncoder().encode(skeleton).length > cap && skeleton.length > 0) {
    skeleton = skeleton.slice(0, Math.floor(skeleton.length * 0.9));
  }

  return {
    url,
    title,
    skeleton,
    suggestedMode: authCueCount >= 2 ? "browser" : "router",
  };
}

// ---------- AI Prompt Builder & Reply Parser ----------

export function buildMonitorRecipePrompt({ sample, userGoal, visibility = "team", clientId = "", mode = "" } = {}) {
  const safeSample = sample || {};
  const effectiveMode = MONITOR_MODES.includes(mode) ? mode : MONITOR_MODES.includes(safeSample.suggestedMode) ? safeSample.suggestedMode : "router";
  const effectiveVis = MONITOR_VISIBILITIES.includes(visibility) ? visibility : "team";
  const goal = String(userGoal || "").trim() || "监控该页面的核心数值或最新内容变化";
  const strategyHint = effectiveMode === "browser" ? `"browser_strategy": "silent_tab", "assigned_client": "${clientId || "browser-client"}",` : "";

  return [
    `请根据以下脱敏网页骨架与用户需求，生成一个严格符合 \`${MONITOR_RECIPE_SCHEMA}\` 协议的 JSON 规则。`,
    "要求：",
    "1. 只输出一个 ```json ... ``` 代码块，不要输出额外解释。",
    "2. 只能使用网页骨架中真实存在的 CSS 选择器，严禁编造不存在的选择器。",
    "3. source.headers 严禁包含 Cookie、Authorization、X-Api-Key 等敏感请求头。",
    "4. 不要输出 runtime 字段。",
    "",
    `目标 URL：${safeSample.url || "https://example.com/"}`,
    `页面标题：${safeSample.title || ""}`,
    `用户监控需求：${goal}`,
    `建议执行轨道：${effectiveMode}（${effectiveMode === "browser" ? "需复用浏览器登录态" : "公开页路由器直采"}）`,
    `可见性：${effectiveVis}${effectiveVis === "private" && clientId ? `（owner_client: ${clientId}）` : ""}`,
    "",
    "协议示例结构：",
    "```json",
    "{",
    `  "schema": "${MONITOR_RECIPE_SCHEMA}",`,
    `  "meta": { "id": "example-monitor", "name": "示例监控", "category": "usage", "visibility": "${effectiveVis}", "owner_client": "${clientId || ""}", "enabled": true },`,
    `  "runner": { "mode": "${effectiveMode}", ${strategyHint} "schedule": "*/30 * * * *" },`,
    `  "source": { "url": "${safeSample.url || "https://example.com/"}", "method": "GET", "type": "html" },`,
    '  "extract": [{ "key": "main_value", "label": "核心指标", "selector": ".amount", "attr": "text", "value_type": "string" }],',
    '  "trigger": { "diff_keys": ["main_value"], "alert_rules": [], "ai_on_change": false }',
    "}",
    "```",
    "",
    "脱敏网页骨架：",
    safeSample.skeleton || "(empty)",
  ].join("\n");
}

function slugifyRecipeId(name, url) {
  const base = String(name || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  if (base && RECIPE_ID_RE.test(base)) return base;
  try {
    const host = new URL(String(url || "")).hostname.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 24);
    if (host) return `mon-${host}-${Date.now().toString(36).slice(-4)}`.replace(/[^a-z0-9-]/g, "");
  } catch {
    /* ignore */
  }
  return `mon-${Date.now().toString(36)}`;
}

export function parseRecipeFromAiReply(replyText, defaults = {}) {
  const text = String(replyText || "").trim();
  if (!text) return { ok: false, errors: ["AI 返回内容为空"] };

  let jsonStr = "";
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenced) {
    jsonStr = fenced[1].trim();
  } else {
    const start = text.indexOf("{");
    const end = text.lastIndexOf("}");
    if (start !== -1 && end > start) {
      jsonStr = text.slice(start, end + 1);
    }
  }
  if (!jsonStr) {
    return { ok: false, errors: ["未在 AI 回复中找到有效的 JSON 规则代码块"] };
  }

  let parsed;
  try {
    parsed = JSON.parse(jsonStr);
  } catch (err) {
    return { ok: false, errors: [`AI 返回的 JSON 解析失败：${err.message}`] };
  }

  if (!isPlainObject(parsed)) {
    return { ok: false, errors: ["AI 返回的规则不是 JSON 对象"] };
  }

  // Strip read-only runtime field if AI emitted it.
  delete parsed.runtime;

  // Apply safe defaults from caller context.
  parsed.schema = parsed.schema || MONITOR_RECIPE_SCHEMA;
  parsed.meta = isPlainObject(parsed.meta) ? { ...parsed.meta } : {};
  if (!parsed.meta.id || !RECIPE_ID_RE.test(String(parsed.meta.id))) {
    parsed.meta.id = slugifyRecipeId(parsed.meta.name, defaults.url || (parsed.source && parsed.source.url));
  }
  if (!parsed.meta.category || !MONITOR_CATEGORIES.includes(parsed.meta.category)) {
    parsed.meta.category = "custom";
  }
  if (defaults.visibility && MONITOR_VISIBILITIES.includes(defaults.visibility)) {
    parsed.meta.visibility = defaults.visibility;
  } else if (!MONITOR_VISIBILITIES.includes(parsed.meta.visibility)) {
    parsed.meta.visibility = "team";
  }
  if (defaults.clientId && !parsed.meta.owner_client) {
    parsed.meta.owner_client = defaults.clientId;
  }
  if (typeof parsed.meta.enabled !== "boolean") {
    parsed.meta.enabled = true;
  }

  parsed.runner = isPlainObject(parsed.runner) ? { ...parsed.runner } : {};
  if (defaults.mode && MONITOR_MODES.includes(defaults.mode)) {
    parsed.runner.mode = defaults.mode;
  } else if (!MONITOR_MODES.includes(parsed.runner.mode)) {
    parsed.runner.mode = "router";
  }
  if (!isValidCronExpression(parsed.runner.schedule)) {
    parsed.runner.schedule = "*/30 * * * *";
  }
  if (parsed.runner.mode === "browser") {
    if (!MONITOR_BROWSER_STRATEGIES.includes(parsed.runner.browser_strategy)) {
      parsed.runner.browser_strategy = "silent_tab";
    }
    if (defaults.clientId && !parsed.runner.assigned_client) {
      parsed.runner.assigned_client = defaults.clientId;
    }
  }

  parsed.source = isPlainObject(parsed.source) ? { ...parsed.source } : {};
  if (!parsed.source.url && defaults.url) parsed.source.url = defaults.url;
  if (!parsed.source.method) parsed.source.method = "GET";
  if (!parsed.source.type) parsed.source.type = "html";

  parsed.trigger = isPlainObject(parsed.trigger) ? { ...parsed.trigger } : {};
  if (!Array.isArray(parsed.trigger.diff_keys)) {
    parsed.trigger.diff_keys = Array.isArray(parsed.extract)
      ? parsed.extract.map((e) => e && e.key).filter(Boolean)
      : [];
  }
  if (!Array.isArray(parsed.trigger.alert_rules)) {
    parsed.trigger.alert_rules = [];
  }

  return validateMonitorRecipe(parsed);
}

// ---------- Phase 2: selector_broken AI One-Click Repair (strict extract-only) ----------

export function isSameMonitorTargetUrl(tabUrl, recipeUrl) {
  try {
    const a = new URL(String(tabUrl || ""));
    const b = new URL(String(recipeUrl || ""));
    if (a.origin !== b.origin) return false;
    const pathA = a.pathname.replace(/\/+$/, "") || "/";
    const pathB = b.pathname.replace(/\/+$/, "") || "/";
    return pathA === pathB;
  } catch {
    return false;
  }
}

export function buildMonitorRepairPrompt({ recipe, sample } = {}) {
  const safeRecipe = isPlainObject(recipe) ? recipe : {};
  const safeSample = isPlainObject(sample) ? sample : {};
  const oldExtract = Array.isArray(safeRecipe.extract)
    ? safeRecipe.extract.map((item) => ({
        key: item.key,
        label: item.label,
        selector: item.selector,
        ...(item.attr ? { attr: item.attr } : {}),
        ...(item.regex ? { regex: item.regex } : {}),
        value_type: item.value_type,
        ...(item.unit ? { unit: item.unit } : {}),
      }))
    : [];

  return [
    `网页改版导致监控规则「${(safeRecipe.meta && safeRecipe.meta.name) || ""}」的 CSS 选择器失效（selector_broken）。`,
    "请根据下方最新的脱敏 DOM 骨架，仅修复 `extract` 数组中的选择器（selector / attr / regex），保持原有字段的 key、label、value_type 与 unit 不变。",
    "严格要求：",
    "1. 只输出一个 ```json ... ``` 代码块，内容为修复后的 `extract` JSON 数组（或 `{\"extract\": [...]}`），不要输出额外解释。",
    "2. 严禁修改 meta、runner、source、trigger 或添加任何请求头。",
    "3. 只能使用新页面脱敏骨架中真实存在的 CSS 选择器，严禁编造。",
    "",
    `目标 URL：${safeSample.url || (safeRecipe.source && safeRecipe.source.url) || ""}`,
    `页面标题：${safeSample.title || ""}`,
    "",
    "旧的 extract 提取规则（已失效）：",
    "```json",
    JSON.stringify(oldExtract, null, 2),
    "```",
    "",
    "最新页面脱敏 DOM 骨架（<= 8KB）：",
    safeSample.skeleton || "(empty)",
  ].join("\n");
}

function extractJsonBlockFromReply(replyText) {
  const text = String(replyText || "").trim();
  if (!text) return "";
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenced) return fenced[1].trim();
  const arrStart = text.indexOf("[");
  const objStart = text.indexOf("{");
  if (arrStart !== -1 && (objStart === -1 || arrStart < objStart)) {
    const arrEnd = text.lastIndexOf("]");
    if (arrEnd > arrStart) return text.slice(arrStart, arrEnd + 1);
  }
  if (objStart !== -1) {
    const objEnd = text.lastIndexOf("}");
    if (objEnd > objStart) return text.slice(objStart, objEnd + 1);
  }
  return "";
}

// SECURITY INVARIANT: strictly replaces ONLY `extract` on a clone of originalRecipe.
// Any AI attempt to alter schema, meta, runner, source, headers, or trigger is silently discarded.
export function mergeRepairedExtractFromAiReply(originalRecipe, replyText) {
  const origCheck = validateMonitorRecipe(originalRecipe);
  if (!origCheck.ok) {
    return { ok: false, errors: [`原规则校验失败：${origCheck.errors.join("；")}`] };
  }
  const base = origCheck.recipe;

  const jsonStr = extractJsonBlockFromReply(replyText);
  if (!jsonStr) {
    return { ok: false, errors: ["未在 AI 回复中找到有效的 extract JSON 代码块"] };
  }

  let parsed;
  try {
    parsed = JSON.parse(jsonStr);
  } catch (err) {
    return { ok: false, errors: [`AI 修复结果 JSON 解析失败：${err.message}`] };
  }

  let candidateExtract = null;
  if (Array.isArray(parsed)) {
    candidateExtract = parsed;
  } else if (isPlainObject(parsed) && Array.isArray(parsed.extract)) {
    candidateExtract = parsed.extract;
  }

  if (!Array.isArray(candidateExtract) || candidateExtract.length === 0) {
    return { ok: false, errors: ["AI 返回的 extract 必须是非空数组"] };
  }
  if (candidateExtract.length > 32) {
    return { ok: false, errors: ["AI 返回的 extract 数量不能超过 32 条"] };
  }

  // Deep-clone immutable base fields and ONLY replace `extract`.
  const merged = {
    schema: base.schema,
    meta: { ...base.meta },
    runner: { ...base.runner },
    source: {
      ...base.source,
      ...(base.source.headers ? { headers: { ...base.source.headers } } : {}),
    },
    extract: candidateExtract.map((item) => (isPlainObject(item) ? { ...item } : item)),
    trigger: {
      ...base.trigger,
      diff_keys: [...base.trigger.diff_keys],
      alert_rules: base.trigger.alert_rules.map((r) => ({ ...r })),
    },
  };

  return validateMonitorRecipe(merged);
}

// ---------- Phase 3: Custom Rule Prompt, Strict Import Parser & Sanitized Export Bundle ----------

export function buildCustomRulePrompt({ url = "", requirement = "", visibility = "team" } = {}) {
  const safeUrl = String(url || "").trim() || "https://example.com/news";
  const safeReq = String(requirement || "").trim() || "监控该页面的核心数值或最新内容更新并生成中文摘要";
  const safeVis = MONITOR_VISIBILITIES.includes(visibility) ? visibility : "team";

  return [
    `请根据以下监控目标，生成一个严格符合 \`${MONITOR_RECIPE_SCHEMA}\` 协议的纯声明式 JSON 监控规则。`,
    "严格要求：",
    "1. 只输出一个 ```json ... ``` 代码块，不要输出额外解释，严禁输出任何 JavaScript 代码或脚本。",
    "2. 仅使用纯声明式规则字段（schema / meta / runner / source / extract / trigger）。",
    "3. source.headers 严禁包含 Cookie、Authorization、X-Api-Key、Token、Secret、Password 等任何敏感请求头。",
    "4. 严禁输出 runtime 字段。",
    "5. meta.id 仅允许小写字母、数字和短横线（1-64 字符）；runner.schedule 必须是标准 5 段 Cron 表达式。",
    "",
    `目标网站链接：${safeUrl}`,
    `监控需求：${safeReq}`,
    `可见性：${safeVis}（${safeVis === "private" ? "仅自己可见" : "团队共享"}）`,
    "",
    "协议示例结构：",
    "```json",
    "{",
    `  "schema": "${MONITOR_RECIPE_SCHEMA}",`,
    `  "meta": { "id": "custom-web-monitor", "name": "自定义网页监控", "category": "update", "visibility": "${safeVis}", "enabled": true },`,
    '  "runner": { "mode": "router", "schedule": "0 */2 * * *" },',
    `  "source": { "url": "${safeUrl}", "method": "GET", "type": "html" },`,
    '  "extract": [{ "key": "latest_title", "label": "最新标题", "selector": "article h2", "attr": "text", "value_type": "string" }],',
    '  "trigger": { "diff_keys": ["latest_title"], "alert_rules": [], "ai_on_change": true, "ai_prompt": "用简洁中文总结最新变化" }',
    "}",
    "```",
  ].join("\n");
}

function deepCloneJson(value) {
  return JSON.parse(JSON.stringify(value));
}

export function parseMonitorImportPayload(rawText, { defaultClientId = "" } = {}) {
  let parsed = null;
  if (typeof rawText === "string") {
    const trimmed = rawText.trim();
    if (!trimmed) {
      return { ok: false, recipes: [], errors: ["导入内容不能为空"] };
    }
    const jsonStr = extractJsonBlockFromReply(trimmed);
    if (!jsonStr) {
      return { ok: false, recipes: [], errors: ["未找到有效的 JSON 内容（支持纯 JSON 或 ```json 代码块）"] };
    }
    try {
      parsed = JSON.parse(jsonStr);
    } catch (err) {
      return { ok: false, recipes: [], errors: [`JSON 解析失败：${err.message}`] };
    }
  } else if (rawText && typeof rawText === "object") {
    try {
      parsed = deepCloneJson(rawText);
    } catch (err) {
      return { ok: false, recipes: [], errors: [`规则对象序列化失败：${err.message}`] };
    }
  } else {
    return { ok: false, recipes: [], errors: ["导入内容格式无效"] };
  }

  let rawList = null;
  if (Array.isArray(parsed)) {
    rawList = parsed;
  } else if (isPlainObject(parsed)) {
    if (parsed.schema === MONITOR_BUNDLE_SCHEMA || Array.isArray(parsed.recipes)) {
      if (!Array.isArray(parsed.recipes)) {
        return { ok: false, recipes: [], errors: ["规则包中的 recipes 必须是数组"] };
      }
      rawList = parsed.recipes;
    } else {
      rawList = [parsed];
    }
  } else {
    return { ok: false, recipes: [], errors: ["导入内容必须是规则对象、规则数组或 cairn.monitor.bundle/v1 规则包"] };
  }

  if (rawList.length === 0) {
    return { ok: false, recipes: [], errors: ["导入内容不包含任何监控规则"] };
  }
  if (rawList.length > MONITOR_IMPORT_MAX_COUNT) {
    return {
      ok: false,
      recipes: [],
      errors: [`单次最多导入 ${MONITOR_IMPORT_MAX_COUNT} 条规则（当前 ${rawList.length} 条）`],
    };
  }

  const recipes = [];
  const errors = [];
  const safeClientId = String(defaultClientId || "").trim();

  rawList.forEach((entry, idx) => {
    const prefix = `第 ${idx + 1} 条`;
    if (!isPlainObject(entry)) {
      errors.push(`${prefix}：规则必须是 JSON 对象`);
      return;
    }
    const candidate = deepCloneJson(entry);
    // Always strip read-only runtime state on import.
    delete candidate.runtime;

    if (
      safeClientId &&
      isPlainObject(candidate.meta) &&
      candidate.meta.visibility === "private" &&
      !String(candidate.meta.owner_client || "").trim()
    ) {
      candidate.meta.owner_client = safeClientId;
    }

    const res = validateMonitorRecipe(candidate);
    if (!res.ok) {
      const label = isPlainObject(candidate.meta) && candidate.meta.id ? `（${candidate.meta.id}）` : "";
      errors.push(`${prefix}${label}：${res.errors.join("；")}`);
      return;
    }
    recipes.push(res.recipe);
  });

  if (errors.length > 0) {
    return { ok: false, recipes: [], errors };
  }
  return { ok: true, recipes, errors: [] };
}

export function buildMonitorExportBundle(recipes) {
  const list = Array.isArray(recipes) ? recipes : isPlainObject(recipes) ? [recipes] : [];
  const sanitized = [];

  for (const item of list) {
    if (!isPlainObject(item)) continue;
    const clone = deepCloneJson(item);
    delete clone.runtime;

    if (isPlainObject(clone.meta)) {
      delete clone.meta.owner_client;
    }
    if (isPlainObject(clone.runner)) {
      delete clone.runner.assigned_client;
    }
    if (isPlainObject(clone.source) && isPlainObject(clone.source.headers)) {
      const cleanHeaders = {};
      for (const [k, v] of Object.entries(clone.source.headers)) {
        if (!isSensitiveHeaderName(k)) {
          cleanHeaders[k] = v;
        }
      }
      if (Object.keys(cleanHeaders).length > 0) {
        clone.source.headers = cleanHeaders;
      } else {
        delete clone.source.headers;
      }
    }
    sanitized.push(clone);
  }

  return {
    schema: MONITOR_BUNDLE_SCHEMA,
    exported_at: new Date().toISOString(),
    count: sanitized.length,
    recipes: sanitized,
  };
}

export function normalizeMonitorImportResult(rawRes) {
  const res = isPlainObject(rawRes) ? rawRes : {};
  let imported = [];
  if (Array.isArray(res.imported)) {
    imported = res.imported.map((x) => String(x || "").trim()).filter(Boolean);
  } else if (Array.isArray(res.imported_ids)) {
    imported = res.imported_ids.map((x) => String(x || "").trim()).filter(Boolean);
  } else if (typeof res.imported === "number" && res.imported > 0) {
    imported = Array.from({ length: Math.floor(res.imported) }, (_, i) => `item-${i + 1}`);
  }

  const skipped = Array.isArray(res.skipped)
    ? res.skipped.map((item) => {
        if (typeof item === "string") return { id: item, reason: "规则已存在" };
        if (isPlainObject(item)) {
          return {
            id: String(item.id || item.recipe_id || "").trim(),
            reason: String(item.reason || item.message || "规则已存在").trim(),
          };
        }
        return { id: "", reason: "规则已存在" };
      })
    : [];

  const errors = Array.isArray(res.errors)
    ? res.errors.map((item) => {
        if (typeof item === "string") return { id: "", error: item };
        if (isPlainObject(item)) {
          return {
            id: String(item.id || item.recipe_id || "").trim(),
            error: String(item.error || item.message || item.reason || "导入失败").trim(),
          };
        }
        return { id: "", error: "导入失败" };
      })
    : [];

  return { imported, skipped, errors };
}
