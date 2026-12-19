// Tests for resident.inspect_site (#415 PR-b): argument validation (same rules as the router's
// #417 parseResidentInspectArgs), the runner (fake browser + fake clock), the in-page read-only
// guard (fake DOM shaped like the DeepSeek usage page as read on 2026-12-18) and redaction.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  buildInspectResult,
  describeInspectTarget,
  INSPECT_CONTENT_TRUST,
  INSPECT_MAX_TEXT,
  runResidentInspect,
  validateInspectArgs,
} from "../src/lib/resident-inspect.js";
import {
  classifyInspectUrl,
  getResidentSite,
  inspectToolDef,
  originsToRelease,
  RESIDENT_CLICK_DENY,
  RESIDENT_INSPECT_DENY_EXTRA,
  RESIDENT_INSPECT_TOOL_NAME,
  RESIDENT_SITES,
  RESIDENT_TEMPLATES,
  sitePathAllowed,
  siteOriginsToRelease,
} from "../src/lib/resident-templates.js";
import { describeResidentStatus } from "../src/lib/resident-state.js";
import "../src/lib/resident-page.js";

const PAGE = globalThis.__cairnResidentPage;
const DS = "https://platform.deepseek.com";
const DS_SITE = getResidentSite(DS);
const DENY = `${RESIDENT_CLICK_DENY}|${RESIDENT_INSPECT_DENY_EXTRA}`;
const CFG = { denySource: DENY, readPrefixes: [...DS_SITE.readPrefixes], forbiddenPrefixes: [...DS_SITE.forbiddenPrefixes], loginPathPrefixes: [...DS_SITE.loginPathPrefixes] };

const args = (actions, extra = {}) => ({ run_id: "r1", origin: DS, start_path: "/usage", actions, ...extra });
const CLICK_DIM = { op: "click", target: { role: "button", name: "时间维度", match: "prefix" } };
const SELECT_TODAY = { op: "select", target: { text: "今天" } };
const READ = { op: "read" };

// --- Site profiles ---

test("site profiles: one https origin each, readable and forbidden prefixes, only usage data paths", () => {
  assert.deepEqual(
    RESIDENT_SITES.map((s) => s.origin),
    ["https://platform.deepseek.com", "https://platform.claude.com", "https://one.google.com", "https://aistudio.google.com"],
  );
  for (const s of RESIDENT_SITES) {
    assert.ok(Object.isFrozen(s) && Object.isFrozen(s.readPrefixes) && Object.isFrozen(s.forbiddenPrefixes));
    assert.deepEqual([...s.permissionOrigins], [`${s.origin}/*`]);
    assert.ok(s.readPrefixes.length > 0 && s.forbiddenPrefixes.length > 0);
    assert.ok(s.loginTexts.length > 0 && s.humanTexts.length > 0);
    // Every template's page is readable inside its site profile.
    for (const t of RESIDENT_TEMPLATES.filter((t) => t.origin === s.origin)) {
      assert.equal(classifyInspectUrl(s, t.url), "allowed", `${t.id} page must be readable for ${s.origin}`);
    }
  }
  assert.deepEqual([...DS_SITE.dataPaths], ["/api/v0/usage/"]);
  for (const s of RESIDENT_SITES.filter((x) => x.origin !== DS)) assert.deepEqual([...s.dataPaths], []);
});

test("site paths: forbidden prefixes win, login and other origins are classified", () => {
  assert.equal(sitePathAllowed(DS_SITE, "/usage"), true);
  assert.equal(sitePathAllowed(DS_SITE, "/usage/detail"), true);
  for (const p of ["/api_keys", "/top_up", "/settings", "/sign_in", "/chat", "usage", "/usagex"]) assert.equal(sitePathAllowed(DS_SITE, p), false, p);
  assert.equal(classifyInspectUrl(DS_SITE, "https://platform.deepseek.com/api_keys"), "forbidden");
  assert.equal(classifyInspectUrl(DS_SITE, "https://platform.deepseek.com/sign_in"), "login");
  assert.equal(classifyInspectUrl(DS_SITE, "https://evil.example/usage"), "off");
  assert.equal(classifyInspectUrl(DS_SITE, "about:blank"), "pending");
  const g1 = getResidentSite("https://one.google.com");
  assert.equal(classifyInspectUrl(g1, "https://accounts.google.com/signin"), "login");
  assert.equal(getResidentSite("https://platform.deepseek.com/"), DS_SITE);
  assert.equal(getResidentSite("https://example.com"), null);
});

test("tool definition lists only known authorized sites", () => {
  const def = inspectToolDef(["https://platform.claude.com", "https://evil.example", "https://platform.deepseek.com/"]);
  assert.equal(def.name, RESIDENT_INSPECT_TOOL_NAME);
  assert.equal(RESIDENT_INSPECT_TOOL_NAME, "resident.inspect_site");
  assert.deepEqual(def.authorized_sites, ["https://platform.deepseek.com", "https://platform.claude.com"]);
  assert.deepEqual(def.input_schema.properties.origin.enum, def.authorized_sites);
  assert.deepEqual(def.input_schema.required, ["origin", "start_path", "actions"]);
});

test("revoking keeps a host permission still used by the other feature", () => {
  assert.deepEqual(originsToRelease("deepseek_usage_today", ["deepseek_usage_today"], [DS]), []);
  assert.deepEqual(originsToRelease("deepseek_usage_today", ["deepseek_usage_today"], []), [`${DS}/*`]);
  assert.deepEqual(siteOriginsToRelease(DS, ["deepseek_usage_today"], [DS]), []);
  assert.deepEqual(siteOriginsToRelease(DS, [], [DS]), [`${DS}/*`]);
  assert.deepEqual(siteOriginsToRelease("https://evil.example", [], []), []);
});

// --- Argument validation (same as the router) ---

test("valid arguments are normalized", () => {
  const v = validateInspectArgs(args([CLICK_DIM, SELECT_TODAY, { op: "wait", for: { text: "时间维度 今天" }, max_ms: 8000 }, { op: "read", region: { heading: "用量信息" }, max_chars: 3000 }], { origin: "HTTPS://platform.deepseek.com/" }));
  assert.equal(v.ok, true, v.note);
  assert.equal(v.req.origin, DS);
  assert.equal(v.req.actions.length, 4);
  assert.deepEqual(v.req.actions[0], { op: "click", target: { role: "button", name: "时间维度", match: "prefix" } });
});

test("anything outside the closed vocabulary or over the limits rejects the whole call", () => {
  const cases = [
    [null, /缺少参数/],
    [{ ...args([READ]), script: "x" }, /不支持的字段/],
    [args([READ], { origin: "http://platform.deepseek.com" }), /origin/],
    [args([READ], { origin: "https://platform.deepseek.com/usage" }), /origin/],
    [args([READ], { start_path: "usage" }), /start_path/],
    [args([READ], { start_path: "//evil.example/x" }), /start_path/],
    [args([READ], { start_path: "/usage/../api_keys" }), /start_path/],
    [args([READ], { start_path: "/usage?x=1" }), /start_path/],
    [args([]), /至少一步/],
    [args(Array(9).fill(READ)), /最多 8 步/],
    [args([{ op: "eval", code: "1" }]), /不在允许范围内/],
    [args([{ op: "type", target: { text: "a" }, value: "x" }]), /不在允许范围内/],
    [args([{ op: "click", target: { text: "今天" }, script: "x" }]), /只收 target/],
    [args([{ op: "click", target: { text: "今天", onclick: "x" } }]), /不支持的字段/],
    [args([{ op: "click", target: { role: "button" } }]), /role\+name、text 或 selector/],
    [args([{ op: "click", target: { role: "Button!", name: "x" } }]), /role 不合规/],
    [args([{ op: "click", target: { selector: "button:has(span)" } }]), /selector/],
    [args([{ op: "click", target: { selector: "a, button" } }]), /selector/],
    [args([{ op: "click", target: { selector: "x".repeat(121) } }]), /selector/],
    [args([{ op: "click", target: { text: "a\nb" } }]), /text 不合规/],
    [args([{ op: "click", target: { text: "长".repeat(81) } }]), /text 不合规/],
    [args([{ op: "select", target: { role: "button", name: "今天" } }]), /select 只能选/],
    [args([{ op: "click", target: { role: "button", name: "x", match: "regex" } }]), /match/],
    [args([{ op: "wait", for: { text: "a", gone: "b" } }]), /wait.for/],
    [args([{ op: "wait", for: { text: "a" }, max_ms: 10001 }]), /max_ms/],
    [args([{ op: "wait", for: { text: "a" }, max_ms: 1.5 }]), /max_ms/],
    [args([{ op: "read", max_chars: 4001 }]), /max_chars/],
    [args([{ op: "read", region: { heading: "a", selector: "b" } }]), /region/],
    [args([{ op: "navigate", path: "/usage", url: "https://evil.example" }]), /只收 path/],
    [args([{ op: "navigate", path: "https://evil.example" }]), /站内路径/],
    [args([{ op: "navigate", path: "/usage" }, { op: "navigate", path: "/usage" }, { op: "navigate", path: "/usage" }]), /最多 3 个页面/],
    [args([READ, READ, READ]), /read 最多 2 次/],
  ];
  for (const [raw, re] of cases) {
    const v = validateInspectArgs(raw);
    assert.equal(v.ok, false, JSON.stringify(raw));
    assert.match(v.note, re, JSON.stringify(raw));
  }
});

test("router validation rules match: limits and patterns are the same numbers as #417", () => {
  const go = (() => {
    try {
      return readFileSync(new URL("../../../internal/webui/ai_butler_resident_inspect.go", import.meta.url), "utf8");
    } catch {
      return "";
    }
  })();
  if (!go) return; // the router side lands separately (#417); the numbers below are its constants
  for (const [name, value] of [["residentInspectMaxSteps", 8], ["residentInspectMaxPages", 3], ["residentInspectMaxReads", 2], ["residentInspectMaxWaitMs", 10000], ["residentInspectMaxReadChars", 4000], ["residentInspectTargetLimit", 60]]) {
    assert.match(go, new RegExp(`${name}\\s*=\\s*${value}\\b`), name);
  }
});

// --- Runner (fake browser) ---

const DS_TEXT = "用量信息\n时间维度\n近 30 天\n消费金额\n¥10.00\nAPI 请求次数\n500";
const DS_TODAY = "用量信息\n时间维度\n今天\n消费金额\n¥5.60\nAPI 请求次数\n66\n密钥 sk-abcdefghijklmnopqrstuv 联系 13812345678";
const QUIET = { busy: false, quietMs: 5000, requests: [] };

function fakeBrowser({ url = `${DS}/usage`, text = DS_TEXT, title = "DeepSeek 开放平台", authorized = true, acts = {}, regions = {}, loadingMs = 0, settle = QUIET } = {}) {
  let clock = 1_000_000;
  const start = clock;
  const state = { url, text, title, settle: { ...settle } };
  const log = { created: [], removed: [], acts: [], navigations: [], reads: 0, untracked: [] };
  const timeline = [];
  let open = false;
  const tick = () => {
    for (const t of timeline) {
      if (!t.done && clock >= t.at) {
        Object.assign(state, t.patch);
        t.done = true;
      }
    }
  };
  return {
    log,
    state,
    now: () => clock,
    sleep: async (ms) => {
      clock += ms;
      tick();
    },
    isSiteAuthorized: async () => authorized,
    createTab: async (u) => {
      log.created.push(u);
      open = true;
      state.url = u;
      return { id: 9 };
    },
    getTab: async (id) => (open && id === 9 ? { url: state.url, status: clock - start < loadingMs ? "loading" : "complete", title: state.title } : null),
    readPage: async () => {
      log.reads += 1;
      return { href: state.url, title: state.title, text: state.text, settle: { ...state.settle } };
    },
    navigate: async (id, u) => {
      log.navigations.push(u);
      state.url = u;
    },
    act: async (id, action, cfg) => {
      assert.equal(cfg.denySource, DENY);
      const key = describeInspectTarget(action);
      log.acts.push(key);
      const a = acts[key];
      if (!a) return { result: "not_found", reason: "no_match", href: state.url };
      if (a.throws) throw new Error("inject");
      if (a.result && a.result !== "ok") return { result: a.result, reason: a.reason, href: state.url, label: a.label };
      if (a.url) state.url = a.url;
      if (a.text !== undefined) state.text = a.text;
      if (a.settle) state.settle = { ...a.settle };
      for (const l of a.later || []) timeline.push({ at: clock + l.after, patch: l.patch });
      return { result: "ok", kind: a.kind || "option", href: state.url, label: a.label || key };
    },
    readRegion: async (id, region, max) => {
      const key = region ? region.heading || region.selector : "";
      const r = regions[key];
      if (r) return { href: state.url, ...r };
      return { result: "ok", href: state.url, title: state.title, headings: ["用量信息"], text: state.text.slice(0, max), truncated: state.text.length > max, hidden: 0 };
    },
    removeTab: async (id) => {
      log.removed.push(id);
      open = false;
    },
    trackTab: async () => {},
    untrackTab: async (id) => log.untracked.push(id),
  };
}

const HAPPY_ACTS = {
  "button“时间维度”": { text: `${DS_TEXT}\n今天\n昨天`, label: "button“时间维度 近 30 天”", kind: "expand" },
  "“今天”": { text: DS_TODAY, settle: { busy: false, quietMs: 5000, requests: ["/api/v0/usage/by_api_key/amount"] }, label: "button“今天”" },
};

test("happy path: click, select, read; page text redacted, untrusted, tab closed", async () => {
  const b = fakeBrowser({ acts: HAPPY_ACTS });
  const r = await runResidentInspect(args([CLICK_DIM, SELECT_TODAY, { op: "wait", for: { text: "时间维度 今天" } }, READ]), b);
  assert.equal(r.status, "ok", r.note);
  assert.equal(r.origin, DS);
  assert.equal(r.run_id, "r1");
  assert.equal(r.final_path, "/usage");
  assert.equal(r.content_trust, INSPECT_CONTENT_TRUST);
  assert.equal(r.content_trust, "untrusted_page_text");
  assert.deepEqual(r.steps.map((s) => [s.op, s.result]), [["click", "ok"], ["select", "ok"], ["wait", "ok"], ["read", "ok"]]);
  assert.equal(r.steps[0].target, "button“时间维度 近 30 天”");
  assert.equal(r.steps[1].settle.requests, 1);
  assert.match(r.page.text, /¥5\.60/);
  assert.doesNotMatch(r.page.text, /abcdefghijklmnop|13812345678/);
  assert.match(r.page.text, /sk-a…stuv/);
  assert.ok(r.page.redactions >= 2);
  assert.deepEqual(r.page.headings, ["用量信息"]);
  assert.deepEqual(b.log.created, [`${DS}/usage`]);
  assert.deepEqual(b.log.removed, [9]);
  assert.deepEqual(b.log.untracked, [9]);
});

test("unauthorized or unknown sites and bad arguments never open a tab", async () => {
  for (const [a, opts, status] of [
    [args([READ]), { authorized: false }, "not_authorized"],
    [args([READ], { origin: "https://example.com" }), {}, "not_authorized"],
    [args([{ op: "eval" }]), {}, "bad_request"],
    [args([READ], { start_path: "/api_keys" }), {}, "refused"],
    [args([READ], { start_path: "/chat" }), {}, "refused"],
    [args([{ op: "navigate", path: "/top_up" }, READ]), {}, "refused"],
  ]) {
    const b = fakeBrowser(opts);
    const r = await runResidentInspect(a, b);
    assert.equal(r.status, status, JSON.stringify(a));
    assert.deepEqual(b.log.created, [], JSON.stringify(a));
    assert.equal(r.page, undefined);
  }
  const r = await runResidentInspect(args([{ op: "navigate", path: "/top_up" }, READ]), fakeBrowser());
  assert.deepEqual(r.steps.map((s) => [s.result, s.reason]), [["refused", "forbidden_path"], ["skipped", undefined]]);
});

test("a refused control stops the run: no page text, later steps skipped", async () => {
  const b = fakeBrowser({ acts: { "“去充值”": { result: "refused", reason: "danger_text", label: "button“去充值”" } } });
  const r = await runResidentInspect(args([{ op: "click", target: { text: "去充值" } }, READ]), b);
  assert.equal(r.status, "refused");
  assert.deepEqual(r.steps.map((s) => [s.result, s.reason]), [["refused", "danger_text"], ["skipped", undefined]]);
  assert.equal(r.page, undefined);
  assert.deepEqual(b.log.removed, [9]);
});

test("target not found or ambiguous: page_changed, nothing clicked", async () => {
  const b1 = fakeBrowser();
  const r1 = await runResidentInspect(args([{ op: "click", target: { text: "不存在" } }, READ]), b1);
  assert.equal(r1.status, "page_changed");
  assert.equal(r1.steps[0].result, "not_found");
  const b2 = fakeBrowser({ acts: { "“今天”": { result: "ambiguous", reason: "many_matches" } } });
  const r2 = await runResidentInspect(args([SELECT_TODAY]), b2);
  assert.equal(r2.status, "page_changed");
  assert.equal(r2.steps[0].result, "ambiguous");
});

test("leaving the origin, entering a forbidden path or a sign-in page stops at once", async () => {
  for (const [to, status, reason] of [
    ["https://evil.example/x", "page_changed", "left_origin"],
    [`${DS}/api_keys`, "page_changed", "forbidden_path"],
    [`${DS}/sign_in`, "need_login", "login_page"],
  ]) {
    const b = fakeBrowser({ acts: { "“详情”": { url: to, text: "x" } } });
    const r = await runResidentInspect(args([{ op: "click", target: { text: "详情" } }, READ]), b);
    assert.equal(r.status, status, to);
    assert.equal(r.steps[0].reason, reason, to);
    assert.equal(r.steps[1].result, "skipped");
    assert.equal(r.page, undefined);
    assert.deepEqual(b.log.removed, [9]);
  }
});

test("captcha or sign-in text on the start page: need_human / need_login, no action runs", async () => {
  const b = fakeBrowser({ text: "请完成安全验证" });
  const r = await runResidentInspect(args([CLICK_DIM, READ]), b);
  assert.equal(r.status, "need_human");
  assert.deepEqual(b.log.acts, []);
  assert.ok(r.steps.every((s) => s.result === "skipped"));
  const b2 = fakeBrowser({ text: "验证码登录\n密码登录" });
  assert.equal((await runResidentInspect(args([READ]), b2)).status, "need_login");
});

test("click with no change and no data request: not_refreshed; unrelated requests do not count", async () => {
  for (const settle of [QUIET, { busy: false, quietMs: 5000, requests: ["/api/v0/users/get_api_keys", "/gator/list"] }]) {
    const b = fakeBrowser({ acts: { "“今天”": { settle } } });
    const r = await runResidentInspect(args([SELECT_TODAY, READ]), b);
    assert.equal(r.status, "not_refreshed", JSON.stringify(settle));
    assert.equal(r.steps[0].result, "not_refreshed");
    assert.equal(r.steps[0].settle.changed, false);
    assert.equal(r.steps[0].settle.requests, 0);
    assert.equal(r.page, undefined);
  }
  const b = fakeBrowser({ acts: { "“今天”": { settle: { busy: false, quietMs: 5000, requests: ["/api/v0/usage/by_api_key/cost"] } } } });
  assert.equal((await runResidentInspect(args([SELECT_TODAY, READ]), b)).status, "ok");
});

test("a site without registered data paths only counts a visible change", async () => {
  const cc = "https://platform.claude.com";
  const b = fakeBrowser({ url: `${cc}/spending/cost`, text: "费用\nUS$1.44", acts: { "“最近 30 天”": { settle: { busy: false, quietMs: 5000, requests: ["/api/organizations/x/usage"] } } } });
  const r = await runResidentInspect({ origin: cc, start_path: "/spending/cost", actions: [{ op: "select", target: { text: "最近 30 天" } }] }, b);
  assert.equal(r.status, "not_refreshed");
});

test("figures are read only after loading indicators clear and the DOM is quiet", async () => {
  const b = fakeBrowser({
    acts: { "“今天”": { text: DS_TODAY, settle: { busy: true, quietMs: 0, requests: [] }, later: [{ after: 3000, patch: { settle: QUIET } }] } },
  });
  const r = await runResidentInspect(args([SELECT_TODAY, READ]), b);
  assert.equal(r.status, "ok", r.note);
  assert.ok(r.steps[0].settle.ms >= 3000);
  const stuck = fakeBrowser({ acts: { "“今天”": { text: DS_TODAY, settle: { busy: true, quietMs: 0, requests: [] } } } });
  assert.equal((await runResidentInspect(args([SELECT_TODAY, READ]), stuck)).status, "not_refreshed");
});

test("wait times out: not_refreshed with wait_timeout", async () => {
  const b = fakeBrowser();
  const r = await runResidentInspect(args([{ op: "wait", for: { text: "永远不会出现" }, max_ms: 3000 }, READ]), b);
  assert.equal(r.status, "not_refreshed");
  assert.equal(r.steps[0].reason, "wait_timeout");
  assert.equal(r.steps[1].result, "skipped");
});

test("navigate stays inside readable paths; a link click that changes pages counts toward 3 pages", async () => {
  const b = fakeBrowser({
    acts: {
      "link“下一页”": { url: `${DS}/usage/2`, text: "第二页", kind: "navigate" },
      "link“再下一页”": { url: `${DS}/usage/3`, text: "第三页", kind: "navigate" },
    },
  });
  const r = await runResidentInspect(
    args([{ op: "navigate", path: "/transactions" }, { op: "click", target: { role: "link", name: "下一页" } }, { op: "click", target: { role: "link", name: "再下一页" } }, READ]),
    b,
  );
  assert.deepEqual(b.log.navigations, [`${DS}/transactions`]);
  assert.equal(r.status, "refused");
  assert.equal(r.steps[2].reason, "page_limit");
});

test("read: region not found is page_changed; long text is cut to 4000 and flagged", async () => {
  const b = fakeBrowser({ regions: { 不存在: { result: "not_found", reason: "heading_not_found" } } });
  const r = await runResidentInspect(args([{ op: "read", region: { heading: "不存在" } }]), b);
  assert.equal(r.status, "page_changed");
  assert.equal(r.steps[0].result, "not_found");
  const long = "数".repeat(5000);
  const b2 = fakeBrowser({ regions: { 用量信息: { result: "ok", title: "t", headings: [], text: long, truncated: false, hidden: 1 } } });
  const r2 = await runResidentInspect(args([{ op: "read", region: { heading: "用量信息" } }]), b2);
  assert.equal(r2.status, "ok");
  assert.equal([...r2.page.text].length, INSPECT_MAX_TEXT);
  assert.equal(r2.page.truncated, true);
  assert.equal(r2.page.redactions, 1);
});

test("the tab is always closed: page script failure, timeout", async () => {
  const b = fakeBrowser({ acts: { "“今天”": { throws: true } } });
  const r = await runResidentInspect(args([SELECT_TODAY]), b);
  assert.equal(r.status, "error");
  assert.deepEqual(b.log.removed, [9]);
  const slow = fakeBrowser({ loadingMs: 120_000 });
  const r2 = await runResidentInspect(args([READ]), slow);
  assert.equal(r2.status, "timeout");
  assert.deepEqual(slow.log.removed, [9]);
});

test("results: targets redacted and at most 60 chars, unknown statuses become error, page only on ok", () => {
  const r = buildInspectResult({
    status: "weird",
    origin: DS,
    steps: [{ op: "click", target: `复制 sk-${"a".repeat(30)} ${"很长".repeat(40)}`, result: "boom", reason: "Bad Reason" }],
    page: { text: "secret" },
    note: "联系 13812345678",
  });
  assert.equal(r.status, "error");
  assert.equal(r.page, undefined);
  assert.equal(r.steps[0].result, "refused");
  assert.equal(r.steps[0].reason, undefined);
  assert.ok([...r.steps[0].target].length <= 60);
  assert.doesNotMatch(r.steps[0].target, /aaaaaaaaaaaa/);
  assert.match(r.note, /138\*\*\*\*5678/);
});

// --- In-page guard (fake DOM) ---

class El {
  constructor(tag, attrs = {}, kids = []) {
    this.tagName = tag.toUpperCase();
    this.attrs = {};
    this.hidden = false;
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "hidden") this.hidden = !!v;
      else this.attrs[k] = String(v);
    }
    this.children = [];
    this.ownText = "";
    this.parentElement = null;
    this.events = [];
    this.value = "";
    for (const k of kids) {
      if (typeof k === "string") this.ownText = this.ownText ? `${this.ownText} ${k}` : k;
      else {
        k.parentElement = this;
        this.children.push(k);
      }
    }
  }
  getAttribute(k) {
    return k in this.attrs ? this.attrs[k] : null;
  }
  getClientRects() {
    for (let e = this; e; e = e.parentElement) if (e.hidden) return [];
    return [1];
  }
  get innerText() {
    return [this.ownText, ...this.children.map((c) => c.innerText)].filter(Boolean).join("\n");
  }
  dispatchEvent(e) {
    this.events.push(e.type);
  }
  querySelectorAll(sel) {
    const all = [];
    const walk = (e) => e.children.forEach((c) => (all.push(c), walk(c)));
    walk(this);
    if (sel.startsWith(".")) return all.filter((e) => (e.attrs.class || "").split(" ").includes(sel.slice(1)));
    return all.filter((e) => e.tagName === sel.toUpperCase());
  }
}
const h = (tag, attrs, ...kids) => new El(tag, attrs, kids);

// Shapes from the DeepSeek usage page (2026-12-18): role=button divs with aria-expanded for the
// filters, ds-button divs for actions, menu links, and a floating container for the date options.
function deepseekDom() {
  const dim = h("div", { role: "button", class: "_10475e1", tabindex: 0, "aria-expanded": "false" }, h("span", {}, "时间维度"), h("span", {}, "近 30 天"));
  const apiKey = h("div", { role: "button", class: "_10475e1", tabindex: 0, "aria-expanded": "false" }, h("span", {}, "API Key"), h("span", {}, "全部"));
  const clear = h("button", { type: "button", class: "_25d7d2c" }, h("span", {}, "清除筛选条件"));
  const exp = h("div", { role: "button", class: "ds-button ds-button--primary", "aria-label": "导出", tabindex: 0 }, h("span", { class: "ds-button__content" }, "导出"));
  const topup = h("div", { role: "button", class: "ds-button ds-button--primary", tabindex: 0 }, h("span", {}, "去充值"));
  const usageLink = h("a", { role: "menuitem", class: "ds-menu-option", href: "/usage", tabindex: 0 }, h("div", { role: "none" }, "用量信息"));
  const keysLink = h("a", { role: "menuitem", class: "ds-menu-option", href: "/api_keys", tabindex: 0 }, h("div", { role: "none" }, "API keys"));
  const today = h("button", { type: "button", class: "_4132ca4", "aria-pressed": "false" }, h("span", {}, "今天"));
  const yesterday = h("button", { type: "button", class: "_4132ca4", "aria-pressed": "false" }, h("span", {}, "昨天"));
  const floating = h("div", { class: "ds-floating-container" }, h("div", { class: "ds-scroll-area" }, h("div", { class: "ce8c8aa4" }, today, yesterday)));
  const plain = h("div", { role: "button", class: "x1", tabindex: 0 }, "详情");
  const main = h("div", { class: "b7e4e307" }, h("h2", {}, "用量信息"), h("div", { class: "_93420d0" }, dim, apiKey, h("div", {}, clear, exp)), topup, plain);
  const body = h("body", {}, h("div", { role: "menu", class: "ds-menu" }, usageLink, keysLink), main, floating);
  return { body, dim, apiKey, clear, exp, topup, usageLink, keysLink, today, yesterday, plain };
}

function withDom(body, fn, { href = `${DS}/usage` } = {}) {
  const g = globalThis;
  const saved = { document: g.document, location: g.location, MouseEvent: g.MouseEvent, PointerEvent: g.PointerEvent, window: g.window, settle: g.__cairnResidentSettle };
  const byId = {};
  const index = (e) => {
    if (e.attrs.id) byId[e.attrs.id] = e;
    e.children.forEach(index);
  };
  index(body);
  g.document = { body, title: "DeepSeek 开放平台", getElementById: (id) => byId[id] || null, querySelectorAll: (s) => body.querySelectorAll(s) };
  g.location = { href, origin: new URL(href).origin };
  g.MouseEvent = class {
    constructor(type) {
      this.type = type;
    }
  };
  g.PointerEvent = g.MouseEvent;
  g.window = {};
  try {
    return fn();
  } finally {
    Object.assign(g, saved);
    g.__cairnResidentSettle = saved.settle;
  }
}

const judgeOf = (el, op = "click") => PAGE.judge(el, op, CFG);

test("guard on the DeepSeek page: filters, date options and readable menu links pass; actions are refused", () => {
  const d = deepseekDom();
  withDom(d.body, () => {
    assert.deepEqual(judgeOf(d.dim), { ok: true, kind: "expand" });
    assert.deepEqual(judgeOf(d.apiKey), { ok: true, kind: "expand" }, "the API Key filter is a view control");
    assert.deepEqual(judgeOf(d.clear), { ok: true, kind: "filter" });
    assert.deepEqual(judgeOf(d.today, "select"), { ok: true, kind: "option" });
    assert.deepEqual(judgeOf(d.usageLink), { ok: true, kind: "navigate" });
    assert.deepEqual(judgeOf(d.exp), { ok: false, reason: "danger_text" });
    assert.deepEqual(judgeOf(d.topup), { ok: false, reason: "danger_text" });
    assert.deepEqual(judgeOf(d.keysLink), { ok: false, reason: "write_href" });
    assert.deepEqual(judgeOf(d.plain), { ok: false, reason: "not_view_control" }, "default deny");
    assert.deepEqual(judgeOf(d.dim, "select"), { ok: false, reason: "not_option" });
  });
});

test("guard: attributes and semantics refuse before text", () => {
  const cases = [
    [h("form", {}, h("button", {}, "查看")), "submit"],
    [h("form", {}, h("button", { type: "button" }, "查看")), "in_form"],
    [h("div", {}, h("button", { type: "submit", class: "date-filter" }, "今天")), "submit"],
    [h("div", {}, h("input", { type: "text", class: "range" })), "editable"],
    [h("div", {}, h("textarea", {})), "editable"],
    [h("div", {}, h("div", { contenteditable: "true", role: "button" }, "x")), "editable"],
    [h("div", {}, h("input", { type: "checkbox" })), "switch"],
    [h("div", {}, h("button", { role: "switch", "aria-checked": "false" }, "自动续费")), "switch"],
    [h("div", {}, h("button", { "aria-disabled": "true", role: "tab" }, "费用")), "disabled"],
    [h("div", {}, h("a", { href: "/usage/export.csv", download: "" }, "账单")), "download"],
    [h("div", {}, h("a", { href: "/usage/x", target: "_blank" }, "明细")), "new_window"],
    [h("div", {}, h("a", { href: "https://evil.example/usage" }, "明细")), "cross_origin"],
    [h("div", {}, h("a", { href: "javascript:void(0)" }, "明细")), "write_href"],
    [h("div", {}, h("a", { href: "/usage/delete/3" }, "明细")), "write_href"],
    [h("div", {}, h("a", { href: "/chat" }, "对话")), "forbidden_path"],
    [h("div", {}, h("a", { href: "/settings" }, "偏好")), "forbidden_path"],
    [h("div", {}, h("button", { type: "button", "aria-label": "Delete row", "aria-expanded": "false" }, "⋯")), "danger_text"],
    [h("div", {}, h("button", { type: "button", title: "Create new key", role: "tab" }, "+")), "danger_text"],
    [h("div", {}, h("button", { type: "button", "data-testid": "revoke-key", role: "tab" }, "x")), "danger_text"],
    [h("div", {}, h("div", { role: "tab" }, "用量限额")), "danger_text"],
    [h("div", { role: "menu" }, h("div", { role: "menuitem" }, "停用")), "danger_text"],
    [h("div", { role: "menu" }, h("div", { role: "menuitem" }, "Disable key")), "danger_text"],
    [h("div", { class: "dropdown-menu" }, h("button", { type: "button" }, "重新生成")), "danger_text"],
    [h("div", { role: "menu" }, h("div", { role: "menuitem" }, "Transfer credits")), "danger_text"],
    [h("div", {}, h("div", { role: "radio" }, "按天")), "not_view_control"],
  ];
  withDom(h("body", {}), () => {
    for (const [wrap, reason] of cases) {
      const el = wrap.children[0];
      const v = judgeOf(el);
      assert.deepEqual(v, { ok: false, reason }, `${el.tagName} ${JSON.stringify(el.attrs)} ${el.innerText}`);
    }
  });
});

test("guard: tabs, options, radios in a group, expanders, summaries, pagination and date pickers pass", () => {
  const cases = [
    [h("div", { role: "tablist" }, h("div", { role: "tab" }, "费用")), "option"],
    [h("div", { role: "listbox" }, h("div", { role: "option" }, "最近 30 天")), "option"],
    [h("div", { role: "radiogroup" }, h("div", { role: "radio" }, "按天")), "option"],
    [h("div", {}, h("button", { type: "button", "aria-expanded": "false" }, "展开明细")), "expand"],
    [h("div", {}, h("button", { type: "button", "aria-haspopup": "listbox" }, "模型")), "expand"],
    [h("details", {}, h("summary", {}, "更多")), "expand"],
    [h("nav", { "aria-label": "分页" }, h("button", { type: "button" }, "2")), "page"],
    [h("div", { class: "ant-pagination" }, h("button", { type: "button" }, "下一页")), "page"],
    [h("div", { class: "date-range-picker" }, h("button", { type: "button" }, "12 月")), "filter"],
    [h("div", {}, h("button", { type: "button", "aria-haspopup": "dialog", class: "calendar-trigger" }, "选择日期")), "date"],
  ];
  withDom(h("body", {}), () => {
    for (const [wrap, kind] of cases) {
      const el = wrap.children[0];
      assert.deepEqual(judgeOf(el), { ok: true, kind }, `${el.tagName} ${el.innerText}`);
    }
  });
});

test("locate: exactly one visible match, innermost of nested hits, scoped by heading", () => {
  const d = deepseekDom();
  withDom(d.body, () => {
    assert.equal(PAGE.locate({ role: "button", name: "时间维度", match: "prefix" }).el, d.dim);
    assert.equal(PAGE.locate({ text: "今天" }).el, d.today);
    assert.deepEqual(PAGE.locate({ text: "不存在" }), { error: "not_found", reason: "no_match" });
    assert.deepEqual(PAGE.locate({ role: "button", name: "时间" }), { error: "not_found", reason: "no_match" }, "exact unless prefix");
    assert.deepEqual(PAGE.locate({ text: "x", near_heading: "没有这个标题" }), { error: "not_found", reason: "heading_not_found" });
  });
  const twice = h("body", {}, h("button", { type: "button" }, "今天"), h("button", { type: "button" }, "今天"));
  withDom(twice, () => assert.deepEqual(PAGE.locate({ text: "今天" }), { error: "ambiguous", reason: "many_matches" }));
  const nested = h("body", {}, h("div", { tabindex: 0 }, h("button", { type: "button" }, "今天")));
  withDom(nested, () => assert.equal(PAGE.locate({ text: "今天" }).el.tagName, "BUTTON"));
  const hidden = h("body", {}, h("button", { type: "button", hidden: true }, "今天"), h("button", { type: "button" }, "今天"));
  withDom(hidden, () => assert.equal(PAGE.locate({ text: "今天" }).el.getClientRects().length, 1));
  const scoped = h("body", {}, h("section", {}, h("h3", {}, "按模型"), h("button", { type: "button" }, "展开")), h("section", {}, h("h3", {}, "按 Key"), h("button", { type: "button" }, "展开")));
  withDom(scoped, () => {
    assert.deepEqual(PAGE.locate({ text: "展开" }), { error: "ambiguous", reason: "many_matches" });
    assert.equal(PAGE.locate({ text: "展开", near_heading: "按 Key" }).el.parentElement.children[0].innerText, "按 Key");
  });
});

test("act: clicks a view control with pointer and mouse events, refuses others without any event", () => {
  const d = deepseekDom();
  withDom(d.body, () => {
    const r = PAGE.act({ op: "click", target: { role: "button", name: "时间维度", match: "prefix" } }, CFG);
    assert.equal(r.result, "ok");
    assert.equal(r.kind, "expand");
    assert.equal(r.label, "button“时间维度 近 30 天”");
    assert.deepEqual(d.dim.events, ["pointerdown", "mousedown", "pointerup", "mouseup", "click"]);
    assert.ok(globalThis.__cairnResidentSettle && typeof globalThis.__cairnResidentSettle.clickAt === "number");
    const refused = PAGE.act({ op: "click", target: { text: "去充值" } }, CFG);
    assert.deepEqual([refused.result, refused.reason], ["refused", "danger_text"]);
    assert.deepEqual(d.topup.events, []);
    const sel = PAGE.act({ op: "select", target: { text: "今天" } }, CFG);
    assert.equal(sel.result, "ok");
    assert.deepEqual(d.today.events, ["pointerdown", "mousedown", "pointerup", "mouseup", "click"]);
    assert.equal(PAGE.act({ op: "click", target: { text: "不存在" } }, CFG).result, "not_found");
  });
});

test("act: a native select outside a form gets its value and a change event; inside a form it is refused", () => {
  const opt = h("option", { value: "today" }, "今天");
  const select = h("select", { class: "range" }, opt, h("option", { value: "7d" }, "近 7 天"));
  withDom(h("body", {}, h("div", {}, select)), () => {
    const r = PAGE.act({ op: "select", target: { text: "今天" } }, CFG);
    assert.equal(r.result, "ok");
    assert.equal(select.value, "today");
    assert.deepEqual(select.events, ["change"]);
  });
  const opt2 = h("option", { value: "today" }, "今天");
  const formSelect = h("select", {}, opt2);
  withDom(h("body", {}, h("form", {}, formSelect)), () => {
    const r = PAGE.act({ op: "select", target: { text: "今天" } }, CFG);
    assert.deepEqual([r.result, r.reason], ["refused", "in_form"]);
    assert.equal(formSelect.value, "");
    assert.deepEqual(formSelect.events, []);
  });
});

test("readRegion: section under a heading, sensitive blocks blanked, headings listed, length capped", () => {
  const body = h(
    "body",
    {},
    h("section", {}, h("h2", {}, "用量信息"), h("div", {}, "消费金额 ¥5.60"), h("div", { "data-sensitive": "" }, "卡号 4111 1111 1111 1111")),
    h("section", {}, h("h2", {}, "其他"), h("div", {}, "不应读到")),
  );
  withDom(body, () => {
    const r = PAGE.readRegion({ heading: "用量信息" }, 4000);
    assert.equal(r.result, "ok");
    assert.match(r.text, /¥5\.60/);
    assert.match(r.text, /\[已隐藏\]/);
    assert.doesNotMatch(r.text, /4111|不应读到/);
    assert.equal(r.hidden, 1);
    assert.deepEqual(r.headings, ["用量信息"]);
    const short = PAGE.readRegion(null, 5);
    assert.equal(short.text.length, 5);
    assert.equal(short.truncated, true);
    assert.equal(PAGE.readRegion({ heading: "没有" }, 100).result, "not_found");
    assert.equal(PAGE.readRegion({ selector: "section" }, 100).result, "ambiguous");
  });
});

test("page script never touches cookies, storage, passwords, keyboard input or form submit", () => {
  // Code only: comments may name what the script avoids.
  const src = readFileSync(new URL("../src/lib/resident-page.js", import.meta.url), "utf8").replace(/^\s*\/\/.*$/gm, "");
  for (const banned of [/cookie/i, /localStorage/, /sessionStorage/, /\.submit\(/, /password/i, /fetch\(/, /XMLHttpRequest/, /\.focus\(/, /KeyboardEvent|InputEvent/, /\beval\(|new Function/, /innerHTML|outerHTML/]) {
    assert.doesNotMatch(src, banned);
  }
  // The only value write is picking an option of a native select.
  assert.deepEqual(src.match(/\.value\s*=/g), [".value ="]);
  assert.match(src, /sel\.value = /);
  // Classic script: no import / export, so executeScript({files}) can load it.
  assert.doesNotMatch(src, /^\s*(import|export)\s/m);
});

// --- Background wiring ---

test("background registers inspect_site only with allowed sites and runs it in the keep-alive", () => {
  const bg = readFileSync(new URL("../src/background.js", import.meta.url), "utf8");
  assert.match(bg, /if \(settings\.inspect_sites\.length\) tools\.push\(inspectToolDef\(settings\.inspect_sites\)\)/);
  assert.match(bg, /withKeepAlive\(\(\) => runResidentInspect\(args, inspectDeps\), \{ beat: residentBeat \}\)/);
  assert.match(bg, /if \(toolName === RESIDENT_INSPECT_TOOL_NAME\) return executeInspectTool\(args\);/);
  assert.match(bg, /const RESIDENT_PAGE_FILE = "src\/lib\/resident-page\.js";/);
  assert.match(bg, /chrome\.tabs\.create\(\{ url, active: false \}\)/);
  // The executor checks the site switch, the per-site allow and the host permission.
  assert.match(bg, /!settings\.enabled \|\| !settings\.inspect_sites\.includes\(site\.origin\)/);
});

test("status line shows inspection sites and the last inspection run", () => {
  const line = describeResidentStatus({ enabled: true, authorized: ["deepseek_usage_today"], inspect_sites: [DS] }, { origin: DS, status: "refused", at: "2026-12-18T08:00:00Z" });
  assert.match(line.text, /^常驻模式已开 · 已授权 1 项 · 交互查看 1 个站点 · 最近一次任务：交互查看 · DeepSeek 开放平台 · 已拒绝/);
  assert.equal(describeResidentStatus({ enabled: false, inspect_sites: [DS] }, null), null);
});
