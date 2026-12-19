// resident.inspect_site (#415 PR-b): read-only interactive inspection of an authorized site.
//
// The router (AI butler or admin page) sends a closed list of actions; this file validates it the
// same way the router does (#417 parseResidentInspectArgs), keeps the run inside the site profile
// and drives the shared engine. Page work (locate, read-only guard, click, read) happens in
// resident-page.js inside the tab.
//
// deps = the engine deps (createTab, getTab, removeTab, readPage, trackTab, untrackTab, now,
// sleep) plus:
//   isSiteAuthorized(site) -> bool
//   navigate(tabId, url)
//   act(tabId, action, cfg) -> {result, reason, kind, href, label}
//   readRegion(tabId, region, maxChars) -> {result, reason, href, title, headings, text, truncated, hidden}

import { createResidentSession, dataRequestsSeenOn } from "./resident-engine.js";
import {
  clampText,
  classifyInspectUrl,
  gateInspectPage,
  getResidentSite,
  redactResidentText,
  RESIDENT_CLICK_DENY,
  RESIDENT_INSPECT_DENY_EXTRA,
  RESIDENT_MAX_RUN_MS,
  RESIDENT_TARGET_LIMIT,
  RESIDENT_TEXT_LIMIT,
  sitePathAllowed,
} from "./resident-templates.js";

export const INSPECT_MAX_STEPS = 8;
export const INSPECT_MAX_PAGES = 3;
export const INSPECT_MAX_READS = 2;
export const INSPECT_MAX_WAIT_MS = 10000;
export const INSPECT_DEFAULT_WAIT_MS = 8000;
export const INSPECT_MAX_READ_CHARS = 4000;
export const INSPECT_MAX_TEXT = 4000;
export const INSPECT_MAX_HEADINGS = 20;
export const INSPECT_STEP_WAIT_MS = 8000;
export const INSPECT_LOAD_WAIT_MS = 15000;
export const INSPECT_QUIET_MS = 600;
export const INSPECT_CONTENT_TRUST = "untrusted_page_text";

export const INSPECT_STATUSES = Object.freeze(["ok", "need_login", "need_human", "not_authorized", "page_changed", "timeout", "error", "not_refreshed", "refused", "bad_request"]);
export const INSPECT_STEP_RESULTS = Object.freeze(["ok", "refused", "not_found", "ambiguous", "not_refreshed", "skipped"]);

const OPS = new Set(["navigate", "click", "select", "wait", "read"]);
const ORIGIN_RE = /^https:\/\/[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:[0-9]{1,5})?$/;
const PATH_RE = /^\/[A-Za-z0-9._~\-/%]*$/;
const ROLE_RE = /^[a-z]{2,32}$/;
const SELECTOR_RE = /^[A-Za-z0-9_\-.#[\]="' >]+$/;
const REASON_RE = /^[a-z][a-z0-9_]{0,39}$/;
const NAME_MAX = 80;
const SELECTOR_MAX = 120;
const PATH_MAX = 200;

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const onlyKeys = (m, ...allowed) => Object.keys(m).every((k) => allowed.includes(k));

export function inspectPathOk(p) {
  if (typeof p !== "string" || !p || p.length > PATH_MAX || !PATH_RE.test(p)) return false;
  return !(p.startsWith("//") || p.includes("/../") || p.endsWith("/..") || p.includes("\\"));
}

function shortText(v, limit = NAME_MAX) {
  if (typeof v !== "string") return null;
  const s = v.trim();
  if (!s || [...s].length > limit || /[\r\n\t\0]/.test(s)) return null;
  return s;
}

const selectorOk = (s) => typeof s === "string" && s && s.length <= SELECTOR_MAX && SELECTOR_RE.test(s);

function checkTarget(raw, forSelect) {
  if (!isObj(raw) || !Object.keys(raw).length) return { error: "target 必须是对象" };
  if (!onlyKeys(raw, "role", "name", "match", "text", "selector", "near_heading")) return { error: "target 含有不支持的字段" };
  const out = {};
  if ("role" in raw) {
    if (typeof raw.role !== "string" || !ROLE_RE.test(raw.role)) return { error: "target.role 不合规" };
    if (forSelect && raw.role !== "option" && raw.role !== "menuitemradio") return { error: "select 只能选 option 或 menuitemradio" };
    out.role = raw.role;
  }
  for (const k of ["name", "text", "near_heading"]) {
    if (k in raw) {
      const s = shortText(raw[k]);
      if (s === null) return { error: `target.${k} 不合规` };
      out[k] = s;
    }
  }
  if ("match" in raw) {
    if (raw.match !== "exact" && raw.match !== "prefix") return { error: "target.match 只能是 exact 或 prefix" };
    out.match = raw.match;
  }
  if ("selector" in raw) {
    if (!selectorOk(raw.selector)) return { error: "target.selector 只接受标签、类、id、[attr=value] 和后代组合" };
    out.selector = raw.selector;
  }
  if (!(out.role && out.name) && !out.text && !out.selector) return { error: "target 需要 role+name、text 或 selector 之一" };
  return { target: out };
}

// validateInspectArgs mirrors the router's parseResidentInspectArgs: unknown fields, words outside
// the closed vocabulary and anything over the limits reject the whole call.
export function validateInspectArgs(raw) {
  const bad = (note) => ({ ok: false, note });
  if (!isObj(raw)) return bad("缺少参数");
  if (!onlyKeys(raw, "run_id", "origin", "start_path", "actions")) return bad("参数里有不支持的字段");
  const runId = typeof raw.run_id === "string" ? raw.run_id.slice(0, 64) : "";
  const origin = String(typeof raw.origin === "string" ? raw.origin : "").trim().replace(/\/+$/, "").toLowerCase();
  if (!ORIGIN_RE.test(origin)) return bad("origin 必须是 https 站点地址（协议加主机名），不能带路径");
  if (!inspectPathOk(raw.start_path)) return bad("start_path 必须以 / 开头，只能是站内路径");
  const list = raw.actions;
  if (!Array.isArray(list) || !list.length) return bad("actions 至少一步");
  if (list.length > INSPECT_MAX_STEPS) return bad(`最多 ${INSPECT_MAX_STEPS} 步`);
  let pages = 1;
  let reads = 0;
  const actions = [];
  for (let i = 0; i < list.length; i++) {
    const n = i + 1;
    const a = list[i];
    if (!isObj(a)) return bad(`第 ${n} 步不是对象`);
    if (!OPS.has(a.op)) return bad(`第 ${n} 步动作不在允许范围内（只有 navigate/click/select/wait/read）`);
    const out = { op: a.op };
    if (a.op === "navigate") {
      if (!onlyKeys(a, "op", "path")) return bad(`第 ${n} 步 navigate 只收 path`);
      if (!inspectPathOk(a.path)) return bad(`第 ${n} 步 path 必须是站内路径`);
      out.path = a.path;
      pages += 1;
    } else if (a.op === "click" || a.op === "select") {
      if (!onlyKeys(a, "op", "target")) return bad(`第 ${n} 步 ${a.op} 只收 target`);
      const t = checkTarget(a.target, a.op === "select");
      if (t.error) return bad(`第 ${n} 步：${t.error}`);
      out.target = t.target;
    } else if (a.op === "wait") {
      if (!onlyKeys(a, "op", "for", "max_ms")) return bad(`第 ${n} 步 wait 只收 for 和 max_ms`);
      const f = a.for;
      if (!isObj(f) || Object.keys(f).length !== 1 || !onlyKeys(f, "text", "gone")) return bad(`第 ${n} 步 wait.for 只能是 text 或 gone 之一`);
      const [k] = Object.keys(f);
      const s = shortText(f[k]);
      if (s === null) return bad(`第 ${n} 步 wait.for.${k} 不合规`);
      out.for = { [k]: s };
      if ("max_ms" in a) {
        if (!Number.isInteger(a.max_ms) || a.max_ms <= 0 || a.max_ms > INSPECT_MAX_WAIT_MS) return bad(`第 ${n} 步 max_ms 须在 1~${INSPECT_MAX_WAIT_MS}`);
        out.max_ms = a.max_ms;
      }
    } else {
      if (!onlyKeys(a, "op", "region", "max_chars")) return bad(`第 ${n} 步 read 只收 region 和 max_chars`);
      if ("region" in a) {
        const rg = a.region;
        if (!isObj(rg) || Object.keys(rg).length !== 1 || !onlyKeys(rg, "heading", "selector")) return bad(`第 ${n} 步 region 只能是 heading 或 selector 之一`);
        if ("heading" in rg) {
          const s = shortText(rg.heading);
          if (s === null) return bad(`第 ${n} 步 region.heading 不合规`);
          out.region = { heading: s };
        } else {
          if (!selectorOk(rg.selector)) return bad(`第 ${n} 步 region.selector 不合规`);
          out.region = { selector: rg.selector };
        }
      }
      if ("max_chars" in a) {
        if (!Number.isInteger(a.max_chars) || a.max_chars <= 0 || a.max_chars > INSPECT_MAX_READ_CHARS) return bad(`第 ${n} 步 max_chars 须在 1~${INSPECT_MAX_READ_CHARS}`);
        out.max_chars = a.max_chars;
      }
      reads += 1;
    }
    actions.push(out);
  }
  if (pages > INSPECT_MAX_PAGES) return bad(`最多 ${INSPECT_MAX_PAGES} 个页面（含起始页）`);
  if (reads > INSPECT_MAX_READS) return bad(`read 最多 ${INSPECT_MAX_READS} 次`);
  return { ok: true, req: { runId, origin, startPath: raw.start_path, actions } };
}

// describeInspectTarget is the audit label of an action (same shape as the router's).
export function describeInspectTarget(a) {
  switch (a && a.op) {
    case "navigate":
      return a.path || "";
    case "wait":
      if (a.for && a.for.text) return `出现“${a.for.text}”`;
      if (a.for && a.for.gone) return `消失“${a.for.gone}”`;
      return "";
    case "read":
      if (a.region && a.region.heading) return `区块“${a.region.heading}”`;
      if (a.region && a.region.selector) return a.region.selector;
      return "当前页";
    case "click":
    case "select": {
      const t = a.target || {};
      if (t.name) return `${t.role || ""}“${t.name}”`;
      if (t.text) return `“${t.text}”`;
      return t.selector || "";
    }
    default:
      return "";
  }
}

// cleanTarget: redacted, at most 60 characters (#415 revision 2).
export function cleanTarget(s) {
  return clampText(redactResidentText(s).text, RESIDENT_TARGET_LIMIT);
}

// buildInspectResult shapes the bus answer. Page text only travels on ok, always redacted,
// capped and marked as untrusted.
export function buildInspectResult({ status, origin, runId = "", readAt = "", finalPath = "", steps = [], page = null, note = "" }) {
  const st = INSPECT_STATUSES.includes(status) ? status : "error";
  const n = redactResidentText(note);
  const out = {
    status: st,
    origin: String(origin || ""),
    read_at: String(readAt || ""),
    content_trust: INSPECT_CONTENT_TRUST,
    note: clampText(n.text, RESIDENT_TEXT_LIMIT),
    steps: (Array.isArray(steps) ? steps : []).slice(0, INSPECT_MAX_STEPS).map((s) => {
      const o = { op: OPS.has(s.op) ? s.op : "read", target: cleanTarget(s.target), result: INSPECT_STEP_RESULTS.includes(s.result) ? s.result : "refused" };
      if (s.reason && REASON_RE.test(s.reason)) o.reason = s.reason;
      if (s.settle) {
        o.settle = {
          changed: !!s.settle.changed,
          requests: Math.max(0, Math.min(99, Number(s.settle.requests) || 0)),
          ms: Math.max(0, Math.min(60000, Math.round(Number(s.settle.ms) || 0))),
        };
      }
      return o;
    }),
  };
  if (runId) out.run_id = clampText(runId, 64);
  if (inspectPathOk(finalPath)) out.final_path = finalPath;
  if (st === "ok" && page) {
    let redactions = Number(page.redactions) || 0;
    const t = redactResidentText(page.text || "");
    redactions += t.count;
    const chars = [...t.text];
    const title = redactResidentText(page.title || "");
    redactions += title.count;
    const headings = [];
    for (const h of Array.isArray(page.headings) ? page.headings : []) {
      const r = redactResidentText(h);
      redactions += r.count;
      const c = clampText(r.text, NAME_MAX);
      if (c) headings.push(c);
      if (headings.length >= INSPECT_MAX_HEADINGS) break;
    }
    out.page = {
      title: clampText(title.text, 120),
      headings,
      text: chars.slice(0, INSPECT_MAX_TEXT).join(""),
      truncated: !!page.truncated || chars.length > INSPECT_MAX_TEXT,
      redactions,
    };
  }
  return out;
}

const normText = (s) => String(s || "").replace(/\s+/g, " ").trim();

function pathOf(url) {
  try {
    return new URL(url).pathname;
  } catch {
    return "";
  }
}

export async function runResidentInspect(args, deps) {
  const startedAt = deps.now();
  const deadline = startedAt + RESIDENT_MAX_RUN_MS;
  const steps = [];
  let origin = isObj(args) && typeof args.origin === "string" ? args.origin.trim().replace(/\/+$/, "").toLowerCase() : "";
  let runId = isObj(args) && typeof args.run_id === "string" ? args.run_id : "";
  let finalPath = "";
  const finish = (status, { note = "", page = null } = {}) =>
    buildInspectResult({ status, origin, runId, readAt: new Date(deps.now()).toISOString(), finalPath, steps, page, note });

  const v = validateInspectArgs(args);
  if (!v.ok) return finish("bad_request", { note: v.note });
  ({ origin, runId } = v.req);
  const { startPath, actions } = v.req;
  for (const a of actions) steps.push({ op: a.op, target: describeInspectTarget(a), result: "skipped" });
  const skipRest = (from) => {
    for (let i = from; i < steps.length; i++) if (steps[i].result !== "skipped") steps[i].result = "skipped";
  };

  const site = getResidentSite(origin);
  if (!site) return finish("not_authorized", { note: "这个站点不在扩展内置的交互查看站点里" });
  let authorized = false;
  try {
    authorized = !!(await deps.isSiteAuthorized(site));
  } catch {
    authorized = false;
  }
  if (!authorized) return finish("not_authorized", { note: `本机未允许交互查看“${site.name}”，请在扩展设置页点“允许交互查看”` });

  // Paths are checked against the site profile before any tab opens.
  const badPath = [startPath, ...actions.filter((a) => a.op === "navigate").map((a) => a.path)].find((p) => !sitePathAllowed(site, p));
  if (badPath !== undefined) {
    const idx = badPath === startPath ? -1 : actions.findIndex((a) => a.op === "navigate" && a.path === badPath);
    if (idx >= 0) Object.assign(steps[idx], { result: "refused", reason: "forbidden_path" });
    return finish("refused", { note: `路径 ${badPath} 不在“${site.name}”允许查看的范围内` });
  }

  const cfg = {
    denySource: `${RESIDENT_CLICK_DENY}|${RESIDENT_INSPECT_DENY_EXTRA}`,
    readPrefixes: [...site.readPrefixes],
    forbiddenPrefixes: [...site.forbiddenPrefixes],
    loginPathPrefixes: [...site.loginPathPrefixes],
  };
  const session = createResidentSession(deps, {
    classify: (url) => classifyInspectUrl(site, url),
    gate: (text) => gateInspectPage(site, text),
    deadline,
  });
  const settled = (st) => !st.busy && !(typeof st.quietMs === "number" && st.quietMs < INSPECT_QUIET_MS);
  const reads = [];
  let pages = 1;

  // stop ends the run at step i: that step gets `result` / `reason`, later steps stay skipped.
  const stop = (i, status, { result, reason, note }) => {
    if (i >= 0 && i < steps.length) {
      steps[i].result = result;
      if (reason) steps[i].reason = reason;
      skipRest(i + 1);
    }
    return finish(status, { note });
  };
  const terminalAt = (i, t) => stop(i, t.status, { result: i >= 0 ? "refused" : "skipped", reason: t.reason, note: t.note });
  const notePath = () => {
    const p = session.lastPage ? pathOf(session.lastPage.href) : "";
    if (p) finalPath = p;
  };
  // loadAt waits for a page at `path` that has rendered and settled.
  const loadAt = async (i, path) => {
    const r = await session.readWhen(deps.now() + INSPECT_LOAD_WAIT_MS, (text, st, page) => pathOf(page.href) === path && settled(st));
    if (r.terminal) return terminalAt(i, r.terminal);
    if (r.expired) {
      const here = session.lastPage && pathOf(session.lastPage.href) === path;
      if (!here) return stop(i, "timeout", { result: "not_refreshed", reason: "load_timeout", note: `${path} 没有在限时内加载出来` });
    }
    notePath();
    return null;
  };

  try {
    const opened = await session.open(`${site.origin}${startPath}`);
    if (opened) return terminalAt(-1, opened.terminal);
    const first = await loadAt(-1, startPath);
    if (first) return first;

    for (let i = 0; i < actions.length; i++) {
      if (deps.now() >= deadline) return stop(i, "timeout", { result: "not_refreshed", reason: "run_timeout", note: "60 秒内没有完成全部动作" });
      const a = actions[i];
      const rec = steps[i];
      rec.result = "ok";

      if (a.op === "navigate") {
        await deps.navigate(session.tabId, `${site.origin}${a.path}`);
        pages += 1;
        const r = await loadAt(i, a.path);
        if (r) return r;
        continue;
      }

      if (a.op === "wait") {
        const want = normText(a.for.text || a.for.gone);
        const until = deps.now() + (a.max_ms || INSPECT_DEFAULT_WAIT_MS);
        const r = await session.readWhen(until, (text) => (a.for.text ? normText(text).includes(want) : !normText(text).includes(want)));
        if (r.terminal) return terminalAt(i, r.terminal);
        if (r.expired) return stop(i, "not_refreshed", { result: "not_refreshed", reason: "wait_timeout", note: `等待“${want}”${a.for.text ? "出现" : "消失"}超时` });
        notePath();
        continue;
      }

      if (a.op === "read") {
        let got = null;
        try {
          got = await deps.readRegion(session.tabId, a.region || null, a.max_chars || INSPECT_MAX_READ_CHARS);
        } catch {
          got = null;
        }
        if (!got) return stop(i, "error", { result: "not_found", reason: "read_failed", note: "读取页面失败" });
        if (got.href) {
          const left = session.check(got.href, got.title);
          if (left) return terminalAt(i, left.terminal);
          finalPath = pathOf(got.href) || finalPath;
        }
        if (got.result !== "ok") {
          return stop(i, "page_changed", { result: got.result === "ambiguous" ? "ambiguous" : "not_found", reason: got.reason, note: `没找到要读取的区块（${describeInspectTarget(a)}）` });
        }
        reads.push(got);
        continue;
      }

      // click / select
      const before = session.lastPage ? normText(session.lastPage.text) : "";
      const clickedAt = deps.now();
      let res = null;
      try {
        res = await deps.act(session.tabId, a, cfg);
      } catch {
        res = null;
      }
      if (!res) return stop(i, "error", { result: "not_found", reason: "inject_failed", note: "页面脚本没有执行" });
      if (res.label) rec.target = `${res.label}`;
      if (res.result === "refused") return stop(i, "refused", { result: "refused", reason: res.reason, note: `不是可点的查看类控件，已拒绝（${res.reason}）` });
      if (res.result === "not_found" || res.result === "ambiguous") {
        return stop(i, "page_changed", {
          result: res.result,
          reason: res.reason,
          note: res.result === "ambiguous" ? "目标匹配到多个元素，没有点击" : "页面上没找到目标，没有点击",
        });
      }
      if (res.href) {
        const left = session.check(res.href, session.lastTitle);
        if (left) return terminalAt(i, left.terminal);
      }
      const startPathNow = session.lastPage ? pathOf(session.lastPage.href) : "";
      let changed = false;
      let requests = 0;
      const r = await session.readWhen(deps.now() + INSPECT_STEP_WAIT_MS, (text, st) => {
        changed = normText(text) !== before;
        requests = dataRequestsSeenOn(site.dataPaths, st.requests);
        return settled(st) && (changed || requests > 0);
      });
      rec.settle = { changed, requests, ms: deps.now() - clickedAt };
      if (r.terminal) return terminalAt(i, r.terminal);
      if (r.expired) {
        if (deps.now() >= deadline) return stop(i, "timeout", { result: "not_refreshed", reason: "run_timeout", note: "60 秒内没有完成全部动作" });
        return stop(i, "not_refreshed", { result: "not_refreshed", reason: "no_change", note: `点了 ${rec.target} 后 ${INSPECT_STEP_WAIT_MS / 1000} 秒内没确认页面刷新，数据可能未刷新` });
      }
      const pathNow = session.lastPage ? pathOf(session.lastPage.href) : "";
      if (pathNow && startPathNow && pathNow !== startPathNow) {
        pages += 1;
        if (pages > INSPECT_MAX_PAGES) return stop(i, "refused", { result: "refused", reason: "page_limit", note: `一次最多查看 ${INSPECT_MAX_PAGES} 个页面` });
      }
      notePath();
    }

    const page = { title: session.lastTitle, headings: [], text: "", truncated: false, redactions: 0 };
    if (reads.length) {
      page.title = reads[reads.length - 1].title || page.title;
      const hs = [];
      for (const rd of reads) for (const h of rd.headings || []) if (!hs.includes(h)) hs.push(h);
      page.headings = hs.slice(0, INSPECT_MAX_HEADINGS);
      page.text = reads.map((rd) => rd.text || "").join("\n\n");
      page.truncated = reads.some((rd) => rd.truncated);
      page.redactions = reads.reduce((n, rd) => n + (Number(rd.hidden) || 0), 0);
    }
    return finish("ok", { page });
  } catch (err) {
    return finish("error", { note: (err && err.message) || "执行异常" });
  } finally {
    await session.close();
  }
}
