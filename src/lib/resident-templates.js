// Resident-node read-only templates (Issue #403 PR-R2).
//
// The whitelist below is the only thing a resident node will ever open. The router sends a
// template id and nothing else: no URL, script, selector or click travels over the bus, and
// neither the router's AI, a chat nor a web page can add a template. Each template reads the
// page's visible text (document.body.innerText) and pulls numbers out with the regular
// expressions below. It never types, submits or changes anything in the console, and never reads
// cookies, storage or passwords.
//
// View-only clicks (owner decision 2026-12-18, #403): some consoles only show today's figures
// after picking a time range, and offer no API for them. A template may therefore list `steps`:
// clicks on controls that only change what is shown (time-range presets, opening a dropdown,
// clearing filters). Each step names the control's exact visible text; RESIDENT_CLICK_DENY is a
// second guard so a control that recharges, edits, deletes, exports or signs out can never be
// clicked even if a template were written wrong.
//
// Pure data and pure functions only, so the rules can be tested in Node.

export const RESIDENT_TOOL_NAME = "resident.read_template";
export const RESIDENT_MAX_RUN_MS = 60 * 1000;
export const RESIDENT_TEXT_LIMIT = 200;
// How much page text one read takes; enough for the figures, never shipped anywhere.
export const RESIDENT_READ_CHARS = 20000;

// Visible text of controls that must never be clicked (matched anywhere in the control's text).
export const RESIDENT_CLICK_DENY = [
  "充值", "购买", "支付", "付款", "删除", "移除", "创建", "新建", "添加", "编辑", "修改", "保存", "提交",
  "确认", "确定", "导出", "下载", "上传", "设置", "退出", "登出", "注销", "撤销", "吊销", "重置", "复制", "分享",
  "邀请", "升级", "订阅", "取消",
  "top up", "buy", "purchase", "pay", "delete", "remove", "create", "new key", "add", "edit", "save",
  "submit", "confirm", "export", "download", "upload", "setting", "log out", "logout", "sign out",
  "revoke", "reset", "copy", "share", "invite", "upgrade", "subscribe", "cancel",
].join("|");

export const RESIDENT_STATUSES = Object.freeze([
  "ok",
  "need_login",
  "need_human",
  "not_authorized",
  "page_changed",
  "timeout",
  "not_refreshed",
  "error",
]);

export const RESIDENT_STATUS_LABELS = Object.freeze({
  ok: "成功",
  need_login: "需要人工登录",
  need_human: "需要人工处理验证",
  not_authorized: "未授权",
  page_changed: "页面变了，没读到",
  timeout: "超时",
  not_refreshed: "数据可能未刷新",
  error: "出错",
});

// Shared rules for "a person has to step in" pages (captcha, bot check, risk control).
const HUMAN_CHECK_TEXTS = [
  "人机验证",
  "安全验证",
  "请完成验证",
  "拖动滑块",
  "向右滑动",
  "访问异常",
  "Verify you are human",
  "Checking your browser",
  "Just a moment",
  "captcha",
];

const MONEY_CNY = "¥\\s*(-?[\\d,]+(?:\\.\\d+)?)";
const MONEY_USD = "(?:US)?\\$\\s*(-?[\\d,]+(?:\\.\\d+)?)";
const COUNT = "^\\s*([\\d,]+(?:\\.\\d+)?)\\s*(万|亿|[KkMB])?";

const CLAUDE_LOGIN_TEXTS = Object.freeze(["使用电子邮箱继续", "Continue with email", "使用 Google 继续", "Continue with Google"]);
const GOOGLE_LOGIN_ORIGINS = Object.freeze(["https://accounts.google.com"]);
const GOOGLE_LOGIN_TEXTS = Object.freeze(["使用您的 Google 账号", "Sign in with Google", "登录 Google", "Sign in to Google"]);

// Template fields:
//   origin              the only origin the tab may be read on
//   permissionOrigins   optional host permissions requested when the owner clicks 允许
//   pathPrefixes        paths on origin that may be read
//   loginPathPrefixes   paths on origin that mean "signed out"
//   loginOrigins        other origins a signed-out visit is sent to (never read)
//   url                 the page opened (always inside origin + pathPrefixes)
//   readyTexts          wait condition: one of these must be in the page text before anything else
//   steps               view-only clicks, in order: {text, prefix?, optional?, expect}
//                       text    exact visible text of the control (prefix: starts with it)
//                       expect  regex the page text must match after the click
//   requiredTexts       regexes that must all match before parsing (checks the view is right)
//   loginTexts          visible text that means a sign-in page is shown in place
//   humanTexts          visible text that means a captcha / risk-control page
//   fields              anchor regex + value regex within `window` chars after the anchor
export const RESIDENT_TEMPLATES = Object.freeze([
  Object.freeze({
    id: "deepseek_usage_today",
    name: "DeepSeek 今日用量",
    site: "DeepSeek 开放平台",
    origin: "https://platform.deepseek.com",
    permissionOrigins: Object.freeze(["https://platform.deepseek.com/*"]),
    pathPrefixes: Object.freeze(["/usage"]),
    loginPathPrefixes: Object.freeze(["/sign_in", "/sign_up", "/login"]),
    loginOrigins: Object.freeze([]),
    url: "https://platform.deepseek.com/usage",
    // Same-origin path prefixes of the figures' data requests. Only a request on these paths,
    // sent and finished after a click, lets an unchanged figure count as refreshed.
    dataPaths: Object.freeze(["/api/v0/usage/"]),
    readyTexts: Object.freeze(["累计消费金额"]),
    // The site remembers the last filter, so every run resets it and picks 今天.
    steps: Object.freeze([
      Object.freeze({ text: "清除筛选条件", optional: true, expect: "项目\\s*\\n\\s*全部" }),
      Object.freeze({ text: "时间维度", prefix: true, expect: "今天\\s*\\n\\s*昨天" }),
      // data: the figures must be confirmed refreshed after this click before they are read.
      Object.freeze({ text: "今天", expect: "时间维度\\s*\\n\\s*今天", data: true }),
    ]),
    requiredTexts: Object.freeze(["时间维度\\s*\\n\\s*今天", "项目\\s*\\n\\s*全部", "API Key\\s*\\n\\s*全部"]),
    loginTexts: Object.freeze(["验证码登录", "密码登录", "登录 / 注册"]),
    humanTexts: Object.freeze(HUMAN_CHECK_TEXTS),
    fields: Object.freeze([
      // "消费金额" at the start of a line is the summary card; "累计消费金额" is a separate card.
      { key: "cost_today", label: "今日消费", unit: "CNY", anchor: "(?:^|\\n)消费金额\\s*\\n", value: MONEY_CNY, window: 40 },
      { key: "requests_today", label: "今日请求次数", unit: "次", anchor: "API 请求次数\\s*\\n", value: COUNT, window: 40 },
      { key: "tokens_today", label: "今日 Tokens", unit: "tokens", anchor: "(?:^|\\n)Tokens\\s*\\n", value: COUNT, window: 40 },
      { key: "cost_total", label: "累计消费", unit: "CNY", anchor: "累计消费金额\\s*\\n", value: MONEY_CNY, window: 40 },
    ]),
  }),
  Object.freeze({
    id: "anthropic_console_cost",
    name: "Claude 控制台本月花费",
    site: "Claude 控制台",
    origin: "https://platform.claude.com",
    permissionOrigins: Object.freeze(["https://platform.claude.com/*"]),
    pathPrefixes: Object.freeze(["/spending/cost"]),
    loginPathPrefixes: Object.freeze(["/login", "/sign-in", "/signin"]),
    loginOrigins: Object.freeze([]),
    dataPaths: Object.freeze([]),
    // range=mtd selects 本月至今 without a click.
    url: "https://platform.claude.com/spending/cost?range=mtd",
    readyTexts: Object.freeze(["总费用", "Total cost"]),
    steps: Object.freeze([]),
    requiredTexts: Object.freeze(["(?:范围\\s*\\n\\s*本月至今|Month to date)"]),
    loginTexts: CLAUDE_LOGIN_TEXTS,
    humanTexts: Object.freeze(HUMAN_CHECK_TEXTS),
    fields: Object.freeze([
      { key: "cost_month", label: "本月至今总费用", unit: "USD", anchor: "(?:^|\\n)(?:总费用|Total cost)\\s*\\n", value: MONEY_USD, window: 40 },
      { key: "token_cost_month", label: "本月 Token 费用", unit: "USD", anchor: "Token (?:总费用|cost)\\s*\\n", value: MONEY_USD, window: 40 },
    ]),
  }),
  Object.freeze({
    id: "anthropic_console_credits",
    name: "Claude 控制台额度余额",
    site: "Claude 控制台",
    origin: "https://platform.claude.com",
    permissionOrigins: Object.freeze(["https://platform.claude.com/*"]),
    pathPrefixes: Object.freeze(["/spending/billing", "/settings/billing"]),
    loginPathPrefixes: Object.freeze(["/login", "/sign-in", "/signin"]),
    loginOrigins: Object.freeze([]),
    url: "https://platform.claude.com/spending/billing",
    dataPaths: Object.freeze([]),
    readyTexts: Object.freeze(["额度余额", "Credit balance"]),
    steps: Object.freeze([]),
    requiredTexts: Object.freeze([]),
    loginTexts: CLAUDE_LOGIN_TEXTS,
    humanTexts: Object.freeze(HUMAN_CHECK_TEXTS),
    fields: Object.freeze([
      // The side bar shows the total; the billing card splits purchased and promotional credit.
      { key: "credit_balance", label: "额度余额", unit: "USD", anchor: "(?:^|\\n)(?:额度余额|Credit balance)\\s*\\n(?=\\s*(?:US)?\\$)", value: MONEY_USD, window: 30 },
      { key: "credit_purchased", label: "购买额度余额", unit: "USD", anchor: "(?:购买的额度可用于|Purchased credits)[^\\n]*\\n", value: MONEY_USD, window: 40 },
      { key: "credit_promo", label: "可用促销抵扣金", unit: "USD", anchor: "(?:可用促销抵扣金|promotional credit)", value: MONEY_USD, window: 30 },
    ]),
  }),
  Object.freeze({
    id: "google_one_ai_credits",
    name: "Google One AI 点数",
    site: "Google One",
    origin: "https://one.google.com",
    permissionOrigins: Object.freeze(["https://one.google.com/*"]),
    pathPrefixes: Object.freeze(["/ai/activity"]),
    loginPathPrefixes: Object.freeze(["/about"]),
    loginOrigins: GOOGLE_LOGIN_ORIGINS,
    url: "https://one.google.com/ai/activity",
    dataPaths: Object.freeze([]),
    readyTexts: Object.freeze(["AI 点数", "AI credits"]),
    steps: Object.freeze([]),
    requiredTexts: Object.freeze([]),
    loginTexts: GOOGLE_LOGIN_TEXTS,
    humanTexts: Object.freeze(HUMAN_CHECK_TEXTS),
    fields: Object.freeze([
      { key: "ai_credits", label: "AI 点数余额", unit: "点", anchor: "(?:^|\\n)(?:AI 点数|AI credits)\\s*\\n", value: COUNT, window: 30 },
    ]),
  }),
  Object.freeze({
    id: "google_aistudio_spend",
    name: "Google AI Studio 支出",
    site: "Google AI Studio",
    origin: "https://aistudio.google.com",
    permissionOrigins: Object.freeze(["https://aistudio.google.com/*"]),
    pathPrefixes: Object.freeze(["/spend"]),
    loginPathPrefixes: Object.freeze(["/welcome"]),
    loginOrigins: GOOGLE_LOGIN_ORIGINS,
    url: "https://aistudio.google.com/spend",
    dataPaths: Object.freeze([]),
    readyTexts: Object.freeze(["总费用", "Total cost"]),
    steps: Object.freeze([]),
    requiredTexts: Object.freeze([]),
    loginTexts: GOOGLE_LOGIN_TEXTS,
    humanTexts: Object.freeze(HUMAN_CHECK_TEXTS),
    fields: Object.freeze([
      { key: "spend_month", label: "本月支出", unit: "USD", anchor: "(?:每月支出上限|Monthly spend cap)", value: MONEY_USD, window: 80 },
      { key: "cost_28d", label: "近 28 天费用", unit: "USD", anchor: "(?:^|\\n)(?:费用|Cost)\\s*\\n", value: MONEY_USD, window: 30 },
      { key: "saved_28d", label: "近 28 天节省", unit: "USD", anchor: "(?:节省的费用|Savings)\\s*\\n", value: MONEY_USD, window: 30 },
      { key: "net_28d", label: "近 28 天净费用", unit: "USD", anchor: "(?:^|\\n)(?:总费用|Total cost)\\s*\\n", value: MONEY_USD, window: 30 },
    ]),
  }),
]);

const TEMPLATE_BY_ID = new Map(RESIDENT_TEMPLATES.map((t) => [t.id, t]));

export function getResidentTemplate(id) {
  return TEMPLATE_BY_ID.get(String(id || "")) || null;
}

export function clampText(s, limit = RESIDENT_TEXT_LIMIT) {
  const str = String(s == null ? "" : s).replace(/\s+/g, " ").trim();
  return [...str].slice(0, limit).join("");
}

function startsWithPrefix(path, prefixes) {
  return prefixes.some((p) => path === p || path.startsWith(p.endsWith("/") ? p : `${p}/`) || path.startsWith(`${p}?`));
}

// classifyResidentUrl says where a tab currently is, relative to the template:
//   "allowed"  on the template origin under an allowed path prefix
//   "login"    on the template origin under a sign-in path, or on one of its sign-in origins
//   "pending"  nothing loaded yet (empty / about:blank)
//   "off"      anywhere else (other origin, other path, other scheme)
export function classifyResidentUrl(template, url) {
  const raw = String(url || "");
  if (!raw || raw === "about:blank") return "pending";
  let u;
  try {
    u = new URL(raw);
  } catch {
    return "off";
  }
  if (u.username || u.password) return "off";
  if (u.origin !== template.origin) return template.loginOrigins.includes(u.origin) ? "login" : "off";
  if (startsWithPrefix(u.pathname, template.loginPathPrefixes)) return "login";
  if (startsWithPrefix(u.pathname, template.pathPrefixes)) return "allowed";
  return "off";
}

// shortUrl keeps origin + path only (no query or fragment) for a note.
export function shortUrl(url) {
  try {
    const u = new URL(String(url || ""));
    return clampText(`${u.origin}${u.pathname}`, 120);
  } catch {
    return "";
  }
}

function includesAny(text, needles) {
  const lower = text.toLowerCase();
  return needles.some((n) => lower.includes(String(n).toLowerCase()));
}

export function clickTextDenied(text) {
  return new RegExp(RESIDENT_CLICK_DENY, "i").test(String(text || ""));
}

const MULTIPLIERS = { 万: 1e4, 亿: 1e8, K: 1e3, k: 1e3, M: 1e6, B: 1e9 };

export function parseResidentNumber(digits, suffix) {
  const n = Number(String(digits || "").replace(/,/g, ""));
  if (!Number.isFinite(n)) return null;
  const mul = suffix ? MULTIPLIERS[suffix] || 1 : 1;
  return Math.round(n * mul * 1e6) / 1e6;
}

// parseResidentFields runs every field rule over the page text.
export function parseResidentFields(template, text) {
  const values = [];
  const missing = [];
  const body = String(text || "");
  for (const f of template.fields) {
    const anchor = new RegExp(f.anchor).exec(body);
    if (!anchor) {
      missing.push(f.key);
      continue;
    }
    const start = anchor.index + anchor[0].length;
    const slice = body.slice(start, start + f.window);
    const m = new RegExp(f.value).exec(slice);
    const value = m ? parseResidentNumber(m[1], m[2]) : null;
    if (value === null) {
      missing.push(f.key);
      continue;
    }
    values.push({
      key: f.key,
      label: f.label,
      value,
      unit: f.unit,
      raw: clampText(`${anchor[0]} ${m[0]}`),
    });
  }
  return { values, missing };
}

// gateResidentPage decides whether an allowed-URL page can be worked on yet:
//   need_human  a captcha / risk-control page
//   need_login  a sign-in page rendered in place
//   wait        not rendered yet (wait condition not met)
//   ready       rendered
export function gateResidentPage(template, text) {
  const body = String(text || "");
  if (includesAny(body, template.humanTexts)) return "need_human";
  const ready = includesAny(body, template.readyTexts);
  if (!ready && includesAny(body, template.loginTexts)) return "need_login";
  return ready ? "ready" : "wait";
}

export function missingRequiredTexts(template, text) {
  const body = String(text || "");
  return template.requiredTexts.filter((re) => !new RegExp(re).test(body));
}

// evaluateResidentPage parses a rendered page (after any steps):
//   need_human / need_login / wait   as gateResidentPage
//   page_changed  the view is not the expected one, or no figure could be parsed
//   ok            at least one figure parsed (missing ones are listed in `missing`)
export function evaluateResidentPage(template, text) {
  const gate = gateResidentPage(template, text);
  if (gate !== "ready") return { status: gate, values: [], missing: [], wrongView: [] };
  const wrongView = missingRequiredTexts(template, text);
  if (wrongView.length) return { status: "page_changed", values: [], missing: [], wrongView };
  const { values, missing } = parseResidentFields(template, text);
  if (!values.length) return { status: "page_changed", values: [], missing, wrongView: [] };
  return { status: "ok", values, missing, wrongView: [] };
}

// buildResidentResult shapes what goes back over the bus, enforcing the text limits.
// --- Redaction (pure) ---

// redactResidentText masks credentials and personal data in page text before it leaves the
// extension: key-like tokens keep 4 characters at each end, card numbers (Luhn) keep the last 4,
// phone numbers and e-mail names are masked. Returns {text, count}.
export function redactResidentText(input) {
  let count = 0;
  let s = String(input == null ? "" : input);
  const keep = (tok) => {
    count += 1;
    return tok.length <= 10 ? "****" : `${tok.slice(0, 4)}…${tok.slice(-4)}`;
  };
  s = s.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/g, () => {
    count += 1;
    return "Bearer ****";
  });
  s = s.replace(/\b(?:sk-ant-|sk-|AIza|ghp_|gho_|github_pat_|xox[abpr]-)[A-Za-z0-9_-]{6,}/g, keep);
  s = s.replace(/\b[A-Fa-f0-9]{32,}\b|\b[A-Za-z0-9+/_-]{40,}={0,2}/g, keep);
  s = s.replace(/\b\d(?:[ -]?\d){12,18}\b/g, (m) => {
    const digits = m.replace(/\D/g, "");
    if (!luhnOk(digits)) return m;
    count += 1;
    return `**** ${digits.slice(-4)}`;
  });
  s = s.replace(/(?<!\d)(1[3-9]\d)\d{4}(\d{4})(?!\d)/g, (m, a, b) => {
    count += 1;
    return `${a}****${b}`;
  });
  s = s.replace(/\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g, (m, a, d) => {
    count += 1;
    return `${a}***@${d}`;
  });
  return { text: s, count };
}

function luhnOk(digits) {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

export const RESIDENT_TARGET_LIMIT = 60;

// describeResidentTarget is the audit label of a clicked control: redacted, at most 60 chars.
export function describeResidentTarget(text) {
  return clampText(`“${redactResidentText(text).text}”`, RESIDENT_TARGET_LIMIT);
}

const STEP_RESULTS = new Set(["ok", "skipped", "not_found", "refused", "not_refreshed", "page_changed"]);

function cleanSteps(steps) {
  return (Array.isArray(steps) ? steps : []).slice(0, 8).map((st) => {
    const out = {
      op: "click",
      target: describeResidentTarget(st && st.text),
      result: STEP_RESULTS.has(st && st.result) ? st.result : "page_changed",
    };
    if (st && st.settle) {
      out.settle = {
        changed: !!st.settle.changed,
        requests: Math.max(0, Math.min(99, Number(st.settle.requests) || 0)),
        ms: Math.max(0, Math.min(60000, Math.round(Number(st.settle.ms) || 0))),
      };
    }
    return out;
  });
}

export function buildResidentResult({ status, templateId, runId = "", readAt = "", values = [], pageTitle = "", note = "", steps = [] }) {
  const st = RESIDENT_STATUSES.includes(status) ? status : "error";
  const out = {
    status: st,
    template_id: clampText(templateId, 64),
    read_at: String(readAt || ""),
    values: st === "ok" ? values.map((v) => ({ ...v, raw: clampText(v.raw) })) : [],
    page_title: clampText(pageTitle, 120),
    note: clampText(note),
  };
  if (runId) out.run_id = clampText(runId, 64);
  const cleaned = cleanSteps(steps);
  if (cleaned.length) out.steps = cleaned;
  return out;
}

// --- Site profiles for interactive inspection (#415) ---
//
// resident.inspect_site may only work inside these profiles, written into the extension: the
// router or the AI can pick a path inside a profile, never add a site. A new site needs a new
// extension release. Sign-in and captcha rules come from the site's templates above.

export const RESIDENT_INSPECT_TOOL_NAME = "resident.inspect_site";

function siteFromTemplates(origin, extra) {
  const tpl = RESIDENT_TEMPLATES.find((t) => t.origin === origin);
  return Object.freeze({
    origin,
    permissionOrigins: Object.freeze([`${origin}/*`]),
    loginPathPrefixes: tpl.loginPathPrefixes,
    loginOrigins: tpl.loginOrigins,
    loginTexts: tpl.loginTexts,
    humanTexts: tpl.humanTexts,
    ...extra,
    readPrefixes: Object.freeze(extra.readPrefixes),
    forbiddenPrefixes: Object.freeze(extra.forbiddenPrefixes),
    dataPaths: Object.freeze(extra.dataPaths || []),
  });
}

export const RESIDENT_SITES = Object.freeze([
  siteFromTemplates("https://platform.deepseek.com", {
    name: "DeepSeek 开放平台",
    readPrefixes: ["/usage", "/transactions"],
    forbiddenPrefixes: ["/api_keys", "/api-keys", "/top_up", "/topup", "/settings", "/billing/payment", "/profile"],
    // Only requests on these paths, sent and finished after a click, count as a data refresh.
    dataPaths: ["/api/v0/usage/"],
  }),
  siteFromTemplates("https://platform.claude.com", {
    name: "Claude 控制台",
    readPrefixes: ["/spending", "/usage"],
    forbiddenPrefixes: ["/settings", "/api-keys", "/keys", "/spending/limits", "/billing/payment", "/workspaces"],
  }),
  siteFromTemplates("https://one.google.com", {
    name: "Google One",
    readPrefixes: ["/ai"],
    forbiddenPrefixes: ["/settings", "/storage/management", "/plans", "/payment"],
  }),
  siteFromTemplates("https://aistudio.google.com", {
    name: "Google AI Studio",
    readPrefixes: ["/spend", "/usage", "/rate-limit"],
    forbiddenPrefixes: ["/api-keys", "/apikey", "/billing", "/settings", "/prompts", "/app"],
  }),
]);

const SITE_BY_ORIGIN = new Map(RESIDENT_SITES.map((s) => [s.origin, s]));

export function getResidentSite(origin) {
  return SITE_BY_ORIGIN.get(String(origin || "").toLowerCase().replace(/\/+$/, "")) || null;
}

export function normalizeInspectSites(list) {
  const seen = new Set();
  for (const o of Array.isArray(list) ? list : []) {
    const site = getResidentSite(o);
    if (site) seen.add(site.origin);
  }
  return RESIDENT_SITES.map((s) => s.origin).filter((o) => seen.has(o));
}

// sitePathAllowed: inside a readable prefix and not in a forbidden one (forbidden wins).
export function sitePathAllowed(site, path) {
  const p = String(path || "");
  if (!p.startsWith("/")) return false;
  if (startsWithPrefix(p, site.forbiddenPrefixes) || startsWithPrefix(p, site.loginPathPrefixes)) return false;
  return startsWithPrefix(p, site.readPrefixes);
}

// classifyInspectUrl: "allowed" | "pending" | "login" | "forbidden" (same origin, not readable)
// | "off" (another origin).
export function classifyInspectUrl(site, url) {
  const raw = String(url || "");
  if (!raw || raw === "about:blank") return "pending";
  let u;
  try {
    u = new URL(raw);
  } catch {
    return "off";
  }
  if (u.username || u.password) return "off";
  if (u.origin !== site.origin) return site.loginOrigins.includes(u.origin) ? "login" : "off";
  if (startsWithPrefix(u.pathname, site.loginPathPrefixes)) return "login";
  return sitePathAllowed(site, u.pathname) ? "allowed" : "forbidden";
}

// gateInspectPage: captcha and sign-in pages stop the run; an empty page is still loading.
export function gateInspectPage(site, text) {
  const body = String(text || "");
  if (includesAny(body, site.humanTexts)) return "need_human";
  if (includesAny(body, site.loginTexts)) return "need_login";
  return body.trim() ? "ready" : "wait";
}

// Extra words refused on top of RESIDENT_CLICK_DENY for interactive inspection: limits, keys,
// secrets, invitations. ("API Key" filters on usage pages stay usable: "key" alone is not here.)
export const RESIDENT_INSPECT_DENY_EXTRA = ["限额", "额度上限", "密钥", "邀请", "secret",
  // 行操作菜单（“…”）里常见的改后台操作：守卫会把弹层里的菜单项当查看选项，这些词必须先拦下。
  "停用", "禁用", "启用", "归档", "重新生成", "转账", "提现", "授权", "批准", "解绑", "绑定",
  "\\b(?:disable|enable|archive|regenerate|rotate|transfer|withdraw|authori[sz]e|approve|unlink)\\b", "\\blimits?\\b", "\\b(?:new|create|add|delete|revoke|copy|rotate)\\s+(?:api\\s+)?keys?\\b"].join("|");

export function inspectToolDef(origins) {
  const sites = normalizeInspectSites(origins);
  return {
    name: RESIDENT_INSPECT_TOOL_NAME,
    description:
      "常驻节点交互查看：在已授权站点内按封闭动作（navigate / click / select / wait / read）只读查看官方后台页面；点击只限查看类控件，不填写、不提交、不读 Cookie，页面文字脱敏后回传并标为不可信数据",
    input_schema: {
      type: "object",
      properties: {
        run_id: { type: "string" },
        origin: { type: "string", enum: sites },
        start_path: { type: "string" },
        actions: { type: "array", minItems: 1, maxItems: 8, items: { type: "object" } },
      },
      required: ["origin", "start_path", "actions"],
    },
    authorized_sites: sites,
  };
}

// --- Authorization helpers (pure) ---

export function normalizeAuthorizedIds(list) {
  const seen = new Set();
  for (const id of Array.isArray(list) ? list : []) {
    if (TEMPLATE_BY_ID.has(id)) seen.add(id);
  }
  return RESIDENT_TEMPLATES.map((t) => t.id).filter((id) => seen.has(id));
}

// neededOrigins: host patterns still used by the authorized templates and inspection sites.
export function neededOrigins(authorizedIds, inspectSites, skipTemplate = "", skipSite = "") {
  const out = new Set();
  for (const id of normalizeAuthorizedIds(authorizedIds)) {
    if (id === skipTemplate) continue;
    for (const o of getResidentTemplate(id).permissionOrigins) out.add(o);
  }
  for (const origin of normalizeInspectSites(inspectSites)) {
    if (origin === skipSite) continue;
    for (const o of getResidentSite(origin).permissionOrigins) out.add(o);
  }
  return out;
}

// originsToRelease lists the host patterns that can be dropped when `templateId` is revoked:
// patterns still needed by another authorized template or an inspection site stay.
export function originsToRelease(templateId, authorizedIds, inspectSites = []) {
  const tpl = getResidentTemplate(templateId);
  if (!tpl) return [];
  const stillNeeded = neededOrigins(authorizedIds, inspectSites, templateId, "");
  return tpl.permissionOrigins.filter((o) => !stillNeeded.has(o));
}

// siteOriginsToRelease: the same when inspection of `origin` is revoked.
export function siteOriginsToRelease(origin, authorizedIds, inspectSites = []) {
  const site = getResidentSite(origin);
  if (!site) return [];
  const stillNeeded = neededOrigins(authorizedIds, inspectSites, "", site.origin);
  return site.permissionOrigins.filter((o) => !stillNeeded.has(o));
}

// residentToolDef is the extra bus tool registered only while resident mode is on.
export function residentToolDef(authorizedIds) {
  const ids = normalizeAuthorizedIds(authorizedIds);
  return {
    name: RESIDENT_TOOL_NAME,
    description:
      "常驻节点：按扩展内置白名单模板，在后台标签页打开官方后台页面，只点模板写死的查看类控件（如时间范围），读出页面上的数字（不改动、不填写、不读 Cookie）",
    input_schema: {
      type: "object",
      properties: {
        template_id: { type: "string", enum: ids },
        run_id: { type: "string" },
      },
      required: ["template_id"],
    },
    authorized_templates: ids,
  };
}
