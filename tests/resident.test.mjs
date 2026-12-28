// Resident-node read-only templates (Issue #403 PR-R2).
// Run: node --test clients/browser-assistant/tests/resident.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { RESIDENT_KEEPALIVE_MS, startKeepAlive, withKeepAlive } from "../src/lib/resident-keepalive.js";
import { clickResidentControl, dataRequestsSeen, readVisibleText, figuresKey, QUIET_MS, runResidentTemplate, STEP_WAIT_MS } from "../src/lib/resident-runner.js";
import {
  closeLeftoverResidentTabs,
  describeResidentStatus,
  normalizeResidentSettings,
  RESIDENT_TABS_KEY,
} from "../src/lib/resident-state.js";
import {
  buildResidentResult,
  classifyResidentUrl,
  clickTextDenied,
  describeResidentTarget,
  evaluateResidentPage,
  getResidentTemplate,
  originsToRelease,
  parseResidentFields,
  redactResidentText,
  RESIDENT_CLICK_DENY,
  RESIDENT_MAX_RUN_MS,
  RESIDENT_STATUSES,
  RESIDENT_TEMPLATES,
  RESIDENT_TEXT_LIMIT,
  RESIDENT_TOOL_NAME,
  residentToolDef,
} from "../src/lib/resident-templates.js";

const DS = getResidentTemplate("deepseek_usage_today");

// Page text shapes as read on 2026-12-18 (figures changed, names removed).
const DS_HEAD = "用量信息\nAPI keys\n项目\n充值\n账单\n测试用户\n用量信息\n所有日期均按 MDT / CST 时间显示。\n充值余额\n余额预警已开启 \n去设置\n¥14.18\nCNY\n去充值\n累计消费金额\n¥260.58\nCNY\n";
const DS_FILTERED = `${DS_HEAD}时间维度\n11/11 - 11/11\n项目\n全部\nAPI Key\n全部\n清除筛选条件\n导出\n消费金额\n¥4.10\nCNY\nAPI 请求次数\n113\n次\nTokens\n602,968\n消费金额（CNY）\n¥4.10`;
const DS_DEFAULT = `${DS_HEAD}时间维度\n近 30 天\n项目\n全部\nAPI Key\n全部\n导出\n消费金额\n¥10.00\nCNY\nAPI 请求次数\n500\n次\nTokens\n3.5M`;
const DS_DROPDOWN = `${DS_DEFAULT}\n今天\n昨天\n近 7 天\n近 30 天\n本月\n上月\n自定义`;
const DS_TODAY = `${DS_HEAD}时间维度\n今天\n项目\n全部\nAPI Key\n全部\n清除筛选条件\n导出\n消费金额\n¥5.60\nCNY\nAPI 请求次数\n66\n次\nTokens\n590,429\n消费金额（CNY）\n¥5.60\n调用类型\ndeepseek-flash\nAPI 请求次数\n44`;
const DS_CLICKS = {
  清除筛选条件: { text: DS_DEFAULT },
  时间维度: { text: DS_DROPDOWN },
  今天: { text: DS_TODAY },
};

// A scripted browser tab. `timeline` patches the tab after N ms; `clicks` maps a control's text
// to the change clicking it makes (missing key = control not on the page).
function fakeBrowser({ url, text = "", title = "", loadingMs = 0, timeline = [], clicks = {}, authorized = true, readThrows = false, readHref, settle } = {}) {
  let clock = 1_000_000;
  const start = clock;
  const state = { url, text, title, settle };
  const log = { created: [], removed: [], reads: 0, clicks: [], untracked: [] };
  let open = false;
  const applyTimeline = () => {
    for (const t of timeline) {
      if (!t.done && clock - start >= t.at) {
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
    },
    isAuthorized: async () => authorized,
    createTab: async (u) => {
      log.created.push(u);
      open = true;
      return { id: 7 };
    },
    getTab: async (id) => {
      if (!open || id !== 7) return null;
      applyTimeline();
      const loading = clock - start < loadingMs;
      return { url: state.url, status: loading ? "loading" : "complete", title: state.title };
    },
    readPage: async () => {
      log.reads += 1;
      if (readThrows) throw new Error("boom");
      const page = { href: readHref || state.url, title: state.title, text: state.text };
      if (state.settle) page.settle = { ...state.settle };
      return page;
    },
    clickControl: async (id, step, deny) => {
      assert.equal(deny, RESIDENT_CLICK_DENY);
      log.clicks.push(step.text);
      const c = clicks[step.text];
      if (c === undefined) return { found: false, clicked: false, refused: false, href: state.url };
      if (c.refused) return { found: true, clicked: false, refused: true, href: state.url };
      if (c.url) state.url = c.url;
      if (c.text !== undefined) state.text = c.text;
      if (c.settle) state.settle = { ...c.settle };
      for (const l of c.later || []) timeline.push({ at: clock - start + l.after, patch: l.patch });
      return { found: true, clicked: true, refused: false, href: state.url };
    },
    removeTab: async (id) => {
      log.removed.push(id);
      open = false;
    },
    trackTab: async () => {},
    untrackTab: async (id) => log.untracked.push(id),
  };
}

const byKey = (r) => Object.fromEntries(r.values.map((v) => [v.key, v.value]));

test("whitelist: pure-white domestic baseline keeps only DeepSeek template on one https origin, with safe view-only steps", () => {
  assert.deepEqual(
    RESIDENT_TEMPLATES.map((t) => t.id),
    ["deepseek_usage_today"],
  );
  for (const t of RESIDENT_TEMPLATES) {
    assert.match(t.origin, /^https:\/\/[a-z0-9.-]+$/);
    assert.deepEqual([...t.permissionOrigins], [`${t.origin}/*`]);
    assert.equal(classifyResidentUrl(t, t.url), "allowed", `${t.id} url must be inside its own whitelist`);
    assert.ok(t.fields.length > 0 && t.readyTexts.length > 0 && t.loginTexts.length > 0 && t.humanTexts.length > 0);
    assert.ok(Object.isFrozen(t) && Object.isFrozen(t.steps));
    for (const s of t.steps) {
      assert.ok(!clickTextDenied(s.text), `${t.id} step ${s.text} hits the deny list`);
      assert.doesNotThrow(() => new RegExp(s.expect));
    }
    for (const re of t.requiredTexts) assert.doesNotThrow(() => new RegExp(re));
    for (const o of t.loginOrigins) assert.match(o, /^https:\/\/[a-z0-9.-]+$/);
  }
});

test("deny list blocks controls that change the console", () => {
  for (const s of ["去充值", "购买额度", "删除", "创建 API 密钥", "编辑", "导出", "去设置", "退出登录", "撤销", "确定", "Top up", "Delete key", "Export", "Sign out", "Add payment method", "Save"]) {
    assert.ok(clickTextDenied(s), s);
  }
  for (const s of ["今天", "时间维度 近 30 天", "清除筛选条件", "本月至今"]) assert.ok(!clickTextDenied(s), s);
});

test("unknown template is refused without opening a tab", async () => {
  const b = fakeBrowser();
  const r = await runResidentTemplate({ template_id: "https://203.0.113.9/steal", run_id: "r1" }, b);
  assert.equal(r.status, "not_authorized");
  assert.equal(b.log.created.length, 0);
});

test("template not allowed on this computer is refused without opening a tab", async () => {
  const b = fakeBrowser({ authorized: false });
  const r = await runResidentTemplate({ template_id: DS.id, run_id: "r2" }, b);
  assert.equal(r.status, "not_authorized");
  assert.equal(r.template_id, DS.id);
  assert.equal(r.run_id, "r2");
  assert.deepEqual(r.values, []);
  assert.equal(b.log.created.length, 0);
});

test("extra args cannot change what is opened or clicked", async () => {
  const b = fakeBrowser({ url: DS.url, text: DS_TODAY, clicks: DS_CLICKS });
  await runResidentTemplate({ template_id: DS.id, url: "https://203.0.113.5/", steps: [{ text: "去充值" }], script: "x" }, b);
  assert.deepEqual(b.log.created, [DS.url]);
  assert.ok(!b.log.clicks.includes("去充值"));
});

test("DeepSeek: clears the remembered filter, picks 今天 and reads today's figures", async () => {
  const b = fakeBrowser({ url: DS.url, text: DS_FILTERED, title: "DeepSeek 开放平台", clicks: DS_CLICKS });
  const r = await runResidentTemplate({ template_id: DS.id, run_id: "r3" }, b);
  assert.equal(r.status, "ok", r.note);
  assert.deepEqual(b.log.clicks, ["清除筛选条件", "时间维度", "今天"]);
  assert.deepEqual(byKey(r), { cost_today: 5.6, requests_today: 66, tokens_today: 590429, cost_total: 260.58 });
  // The recharge balance has an official API and is not read.
  assert.ok(!r.values.some((v) => v.value === 14.18));
  assert.equal(r.note, "");
  assert.ok(!Number.isNaN(Date.parse(r.read_at)));
  assert.deepEqual(b.log.removed, [7]);
  assert.deepEqual(b.log.untracked, [7]);
});

test("DeepSeek: without a filter to clear, the optional step is skipped", async () => {
  const { 清除筛选条件: _skip, ...clicks } = DS_CLICKS;
  const b = fakeBrowser({ url: DS.url, text: DS_DEFAULT, clicks });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "ok", r.note);
  assert.equal(byKey(r).cost_today, 5.6);
});

test("a click that does not change the page ends with page_changed", async () => {
  const b = fakeBrowser({ url: DS.url, text: DS_DEFAULT, clicks: { 时间维度: { text: DS_DEFAULT } } });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "page_changed");
  assert.match(r.note, /时间维度/);
  assert.deepEqual(r.values, []);
  assert.deepEqual(b.log.removed, [7]);
});

test("a required control missing from the page ends with page_changed", async () => {
  const b = fakeBrowser({ url: DS.url, text: DS_DEFAULT, clicks: {} });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "page_changed");
  assert.deepEqual(b.log.removed, [7]);
});

test("the page-side deny check is honoured", async () => {
  const b = fakeBrowser({ url: DS.url, text: DS_DEFAULT, clicks: { 时间维度: { refused: true } } });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "page_changed");
  assert.match(r.note, /拒绝/);
});

test("a click that leads off the whitelist is reported and not read further", async () => {
  const b = fakeBrowser({ url: DS.url, text: DS_DEFAULT, clicks: { 时间维度: { url: "https://platform.deepseek.com/top_up", text: "充值" } } });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "page_changed");
  assert.equal(b.log.reads, 1);
  assert.deepEqual(b.log.removed, [7]);
});

test("a view with the wrong range or filters is not read", async () => {
  const wrong = DS_TODAY.replace("项目\n全部", "项目\n某项目");
  const b = fakeBrowser({ url: DS.url, text: DS_DEFAULT, clicks: { ...DS_CLICKS, 今天: { text: wrong } } });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "page_changed");
  assert.deepEqual(r.values, []);
});

test("waits for the page to render before acting", async () => {
  const b = fakeBrowser({
    url: DS.url,
    text: "DeepSeek 开放平台\n加载中",
    loadingMs: 2500,
    timeline: [{ at: 5000, patch: { text: DS_DEFAULT } }],
    clicks: DS_CLICKS,
  });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "ok", r.note);
  assert.deepEqual(b.log.removed, [7]);
});

test("redirect to a sign-in path reports need_login without reading", async () => {
  const b = fakeBrowser({ url: "https://platform.deepseek.com/sign_in?redirect=%2Fusage" });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "need_login");
  assert.equal(b.log.reads, 0);
  assert.ok(!r.note.includes("?"), "note keeps no query string");
  assert.deepEqual(b.log.removed, [7]);
});

test("sign-in page rendered in place reports need_login and clicks nothing", async () => {
  const b = fakeBrowser({ url: DS.url, text: "验证码登录\n密码登录", clicks: DS_CLICKS });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "need_login");
  assert.deepEqual(b.log.clicks, []);
});

test("captcha / risk-control page reports need_human, no retry, no click", async () => {
  const b = fakeBrowser({ url: DS.url, text: "请完成安全验证\n拖动滑块完成拼图", clicks: DS_CLICKS });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "need_human");
  assert.equal(b.log.reads, 1);
  assert.deepEqual(b.log.clicks, []);
  assert.deepEqual(b.log.removed, [7]);
});

test("URL outside the whitelist is not read and reports page_changed", async () => {
  for (const url of [
    "https://203.0.113.7/usage",
    "https://platform.deepseek.com/api_keys",
    "http://platform.deepseek.com/usage",
    "https://platform.deepseek.com.203.0.113.7.example/usage",
    "https://user:pw@platform.deepseek.com/usage",
  ]) {
    const b = fakeBrowser({ url });
    const r = await runResidentTemplate({ template_id: DS.id }, b);
    assert.equal(r.status, "page_changed", url);
    assert.equal(b.log.reads, 0, url);
    assert.deepEqual(b.log.removed, [7], url);
  }
});

test("navigation between the URL check and the read is caught", async () => {
  const b = fakeBrowser({ url: DS.url, readHref: "https://platform.deepseek.com/api_keys", text: "sk-proj-xxxx" });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "page_changed");
  assert.ok(!JSON.stringify(r).includes("sk-proj"));
});

test("rendered page without the figures reports page_changed, never ok", async () => {
  const b = fakeBrowser({ url: DS.url, text: "累计消费金额\n新版页面", clicks: {} });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "page_changed");
  assert.deepEqual(r.values, []);
  assert.deepEqual(b.log.removed, [7]);
});

test("a page that never loads times out within the 60 s cap and the tab is closed", async () => {
  const b = fakeBrowser({ url: DS.url, loadingMs: 10 * RESIDENT_MAX_RUN_MS });
  const start = b.now();
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "timeout");
  assert.ok(b.now() - start <= RESIDENT_MAX_RUN_MS + 1000);
  assert.deepEqual(b.log.removed, [7]);
});

test("the tab is closed even when reading keeps failing", async () => {
  const b = fakeBrowser({ url: DS.url, readThrows: true });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "timeout");
  assert.deepEqual(b.log.removed, [7]);
});

test("the tab is closed when the tabs API throws", async () => {
  const b = fakeBrowser({ url: DS.url, text: DS_TODAY });
  b.getTab = async () => {
    throw new Error("tabs api failed");
  };
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "error");
  assert.deepEqual(b.log.removed, [7]);
});

test("in-page click helper: exact text, visible only, refuses links, submits and denied text", () => {
  const events = [];
  const mk = (text, { tag = "BUTTON", type = "", visible = true, link = false } = {}) => ({
    tagName: tag,
    innerText: text,
    getAttribute: (k) => (k === "type" ? type : null),
    getClientRects: () => (visible ? [1] : []),
    closest: (sel) => (sel === "a[href]" && link ? {} : null),
    dispatchEvent: (e) => events.push(`${text}:${e.type}`),
  });
  const els = [
    mk("今天", { visible: false }),
    mk("今天"),
    mk("时间维度 近 30 天"),
    mk("去充值"),
    mk("账单", { link: true }),
    mk("提交", { type: "submit" }),
  ];
  const g = globalThis;
  const saved = { document: g.document, location: g.location, window: g.window, MouseEvent: g.MouseEvent, PointerEvent: g.PointerEvent };
  g.document = { querySelectorAll: () => els };
  g.location = { href: "https://platform.deepseek.com/usage" };
  g.window = {};
  g.MouseEvent = class {
    constructor(type) {
      this.type = type;
    }
  };
  g.PointerEvent = g.MouseEvent;
  try {
    assert.deepEqual(clickResidentControl({ text: "今天" }, RESIDENT_CLICK_DENY), { found: true, clicked: true, refused: false, href: "https://platform.deepseek.com/usage" });
    assert.deepEqual(events, ["今天:pointerdown", "今天:mousedown", "今天:pointerup", "今天:mouseup", "今天:click"]);
    assert.equal(clickResidentControl({ text: "时间维度", prefix: true }, RESIDENT_CLICK_DENY).clicked, true);
    assert.equal(clickResidentControl({ text: "时间" }, RESIDENT_CLICK_DENY).found, false, "exact match unless prefix");
    for (const t of ["去充值", "账单", "提交"]) {
      const r = clickResidentControl({ text: t }, RESIDENT_CLICK_DENY);
      assert.equal(r.refused, true, t);
      assert.equal(r.clicked, false, t);
    }
    assert.ok(!events.some((e) => /充值|账单|提交/.test(e)));
  } finally {
    Object.assign(g, saved);
  }
});

test("result text fields are capped", () => {
  const long = "数".repeat(500);
  const r = buildResidentResult({
    status: "ok",
    templateId: DS.id,
    runId: "x".repeat(300),
    readAt: "2026-12-18T00:00:00Z",
    values: [{ key: "k", label: "l", value: 1, unit: "CNY", raw: long }],
    pageTitle: long,
    note: long,
  });
  assert.equal([...r.note].length, RESIDENT_TEXT_LIMIT);
  assert.equal([...r.values[0].raw].length, RESIDENT_TEXT_LIMIT);
  assert.ok([...r.page_title].length <= RESIDENT_TEXT_LIMIT);
  assert.ok(r.run_id.length <= 64);
  assert.equal(buildResidentResult({ status: "weird", templateId: DS.id }).status, "error");
  assert.deepEqual(buildResidentResult({ status: "need_login", templateId: DS.id, values: [{ key: "k" }] }).values, []);
});

test("parse rules: line-anchored labels, separators and unit suffixes", () => {
  const { values } = parseResidentFields(DS, "累计消费金额\n¥9.00\n消费金额\n¥1,000.5\nAPI 请求次数\n2.5万\n次\nTokens\n12K");
  assert.deepEqual(Object.fromEntries(values.map((v) => [v.key, v.value])), { cost_today: 1000.5, requests_today: 25000, tokens_today: 12000, cost_total: 9 });
});

test("tool definition carries only authorized, known template ids", () => {
  const def = residentToolDef(["unknown_tpl", "nope", "deepseek_usage_today", "deepseek_usage_today"]);
  assert.equal(def.name, RESIDENT_TOOL_NAME);
  assert.deepEqual(def.authorized_templates, ["deepseek_usage_today"]);
  assert.deepEqual(def.input_schema.properties.template_id.enum, def.authorized_templates);
  assert.deepEqual(residentToolDef([]).authorized_templates, []);
});

test("revoking DeepSeek template releases its host permission when unused by inspect_sites", () => {
  assert.deepEqual(originsToRelease("deepseek_usage_today", ["deepseek_usage_today"], ["https://platform.deepseek.com"]), []);
  assert.deepEqual(originsToRelease("deepseek_usage_today", ["deepseek_usage_today"], []), ["https://platform.deepseek.com/*"]);
});

test("settings default to off and drop unknown ids", () => {
  assert.deepEqual(normalizeResidentSettings(undefined), { enabled: false, authorized: [], inspect_sites: [] });
  assert.deepEqual(
    normalizeResidentSettings({
      enabled: "yes",
      authorized: ["x", "deepseek_usage_today"],
      inspect_sites: ["https://evil.example", "https://platform.deepseek.com/", "https://unknown.example"],
    }),
    {
      enabled: false,
      authorized: ["deepseek_usage_today"],
      inspect_sites: ["https://platform.deepseek.com"],
    },
  );
});

test("status line shows only when resident mode is on", () => {
  assert.equal(describeResidentStatus({ enabled: false }, null), null);
  assert.match(describeResidentStatus({ enabled: true, authorized: [] }, null).text, /^常驻模式已开 · 已授权 0 项 · 最近一次任务：暂无$/);
  const line = describeResidentStatus(
    { enabled: true, authorized: ["deepseek_usage_today"] },
    { template_id: "deepseek_usage_today", status: "need_login", at: "2026-12-18T08:00:00Z" },
  );
  assert.match(line.text, /常驻模式已开 · 已授权 1 项 · 最近一次任务：DeepSeek 今日用量 · 需要人工登录 · \d\d-\d\d \d\d:\d\d/);
  assert.equal(line.status, "need_login");
});

test("tabs left by a stopped service worker are closed on startup", async () => {
  const store = { [RESIDENT_TABS_KEY]: [11, 12] };
  const area = {
    get: async (k) => ({ [k]: store[k] }),
    set: async (o) => Object.assign(store, o),
  };
  const removed = [];
  const n = await closeLeftoverResidentTabs(area, async (id) => {
    removed.push(id);
    if (id === 11) throw new Error("already gone");
  });
  assert.equal(n, 2);
  assert.deepEqual(removed, [11, 12]);
  assert.deepEqual(store[RESIDENT_TABS_KEY], []);
});

test("manifest: no cookies permission, options page declared, sites only via optional permissions", () => {
  const m = JSON.parse(readFileSync(new URL("../manifest.json", import.meta.url), "utf8"));
  assert.ok(!m.permissions.includes("cookies"));
  assert.equal(m.host_permissions, undefined);
  assert.equal(m.options_ui.page, "src/options/options.html");
});

test("injected helpers never touch cookies, storage, passwords or form values", () => {
  const src = readFileSync(new URL("../src/lib/resident-runner.js", import.meta.url), "utf8");
  const injected = src.slice(src.indexOf("export function readVisibleText"), src.indexOf("export async function runResidentTemplate"));
  assert.match(injected, /innerText/);
  for (const banned of [/cookie/i, /localStorage/, /sessionStorage/, /\.value\s*=/, /\.submit\(/, /password/i, /fetch\(/, /\.focus\(/, /KeyboardEvent|InputEvent/]) {
    assert.doesNotMatch(injected, banned);
  }
  const all = src + readFileSync(new URL("../src/lib/resident-templates.js", import.meta.url), "utf8");
  assert.doesNotMatch(all, /chrome\.cookies|document\.cookie|localStorage/);
});

// --- Keep-alive during a run (#405 review) ---

// Fake interval timers driven by the same fake clock as fakeBrowser.sleep.
function fakeTimers(browser) {
  const timers = new Map();
  let nextId = 1;
  const log = { started: [], cleared: [] };
  const fire = () => {
    for (const t of timers.values()) {
      while (browser.now() >= t.due) {
        t.due += t.ms;
        t.cb();
      }
    }
  };
  const sleep = browser.sleep;
  browser.sleep = async (ms) => {
    await sleep(ms);
    fire();
  };
  return {
    log,
    active: () => timers.size,
    setIntervalFn: (cb, ms) => {
      const id = nextId++;
      timers.set(id, { cb, ms, due: browser.now() + ms });
      log.started.push(ms);
      return id;
    },
    clearIntervalFn: (id) => {
      log.cleared.push(id);
      timers.delete(id);
    },
  };
}

test("keep-alive beats every 20 s during a run and is cleared when it succeeds", async () => {
  const b = fakeBrowser({ url: DS.url, text: DS_FILTERED, clicks: DS_CLICKS, loadingMs: 45_000 });
  const t = fakeTimers(b);
  let beats = 0;
  const r = await withKeepAlive(() => runResidentTemplate({ template_id: DS.id }, b), {
    beat: async () => {
      beats += 1;
    },
    setIntervalFn: t.setIntervalFn,
    clearIntervalFn: t.clearIntervalFn,
  });
  assert.equal(r.status, "ok", r.note);
  assert.deepEqual(t.log.started, [RESIDENT_KEEPALIVE_MS]);
  assert.equal(RESIDENT_KEEPALIVE_MS, 20_000);
  assert.ok(beats >= 2, `expected beats during a ~50 s run, got ${beats}`);
  assert.equal(t.active(), 0);
  assert.deepEqual(t.log.cleared, [1]);
});

test("keep-alive is cleared when the run times out", async () => {
  const b = fakeBrowser({ url: DS.url, loadingMs: 10 * RESIDENT_MAX_RUN_MS });
  const t = fakeTimers(b);
  let beats = 0;
  const r = await withKeepAlive(() => runResidentTemplate({ template_id: DS.id }, b), {
    beat: () => {
      beats += 1;
    },
    setIntervalFn: t.setIntervalFn,
    clearIntervalFn: t.clearIntervalFn,
  });
  assert.equal(r.status, "timeout");
  assert.equal(beats, RESIDENT_MAX_RUN_MS / RESIDENT_KEEPALIVE_MS);
  assert.equal(t.active(), 0);
  const after = beats;
  await b.sleep(100_000);
  assert.equal(beats, after, "no beats after the run");
});

test("keep-alive is cleared when the task throws", async () => {
  const b = fakeBrowser();
  const t = fakeTimers(b);
  await assert.rejects(
    withKeepAlive(
      async () => {
        await b.sleep(25_000);
        throw new Error("boom");
      },
      { beat: () => {}, setIntervalFn: t.setIntervalFn, clearIntervalFn: t.clearIntervalFn },
    ),
    /boom/,
  );
  assert.equal(t.active(), 0);
  assert.deepEqual(t.log.cleared, [1]);
});

test("keep-alive ignores beat errors and never overlaps beats", async () => {
  let cb = null;
  let cleared = 0;
  let calls = 0;
  let release;
  const stop = startKeepAlive({
    beat: () => {
      calls += 1;
      return new Promise((_, reject) => {
        release = () => reject(new Error("offline"));
      });
    },
    setIntervalFn: (fn) => {
      cb = fn;
      return 1;
    },
    clearIntervalFn: () => {
      cleared += 1;
    },
  });
  cb();
  await Promise.resolve();
  cb();
  await Promise.resolve();
  assert.equal(calls, 1, "a beat still running is not started again");
  release();
  await new Promise((r) => setImmediate(r));
  cb();
  await Promise.resolve();
  assert.equal(calls, 2, "a failed beat does not stop the next one");
  stop();
  stop();
  assert.equal(cleared, 1);
  cb();
  assert.equal(calls, 2, "no beat after stop");
});

test("background wraps resident runs in the keep-alive and beats via the ext token routes only", () => {
  const bg = readFileSync(new URL("../src/background.js", import.meta.url), "utf8");
  assert.match(bg, /withKeepAlive\(\(\) => runResidentTemplate\(args, residentDeps\), \{ beat: residentBeat \}\)/);
  const api = readFileSync(new URL("../src/lib/router-api.js", import.meta.url), "utf8");
  assert.match(api, /"\/api\/ext\/bus\/heartbeat"/);
});

// --- Data refresh after a click (#405 race, #415 PR-a) ---

// The label already says 今天 but the figures are still the previous view's (¥10.00 / 500 / 3.5M).
const DS_TODAY_STALE = DS_TODAY.replace("¥5.60\nCNY\nAPI 请求次数\n66\n次\nTokens\n590,429", "¥10.00\nCNY\nAPI 请求次数\n500\n次\nTokens\n3.5M");
const QUIET = { busy: false, quietMs: 5000, requests: [] };
const dsClicks = (today) => ({ 清除筛选条件: { text: DS_DEFAULT, settle: QUIET }, 时间维度: { text: DS_DROPDOWN, settle: QUIET }, 今天: today });

test("data step waits for the figures to refresh instead of reading the previous view", async () => {
  assert.notEqual(figuresKey(DS, DS_TODAY_STALE), figuresKey(DS, DS_TODAY));
  assert.equal(figuresKey(DS, DS_TODAY_STALE), figuresKey(DS, DS_DROPDOWN));
  const b = fakeBrowser({
    url: DS.url,
    text: DS_FILTERED,
    settle: QUIET,
    clicks: dsClicks({ text: DS_TODAY_STALE, settle: QUIET, later: [{ after: 3000, patch: { text: DS_TODAY } }] }),
  });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "ok", r.note);
  assert.deepEqual(byKey(r), { cost_today: 5.6, requests_today: 66, tokens_today: 590429, cost_total: 260.58 });
  assert.equal(r.steps.length, 3);
  assert.deepEqual(r.steps.map((s) => s.result), ["ok", "ok", "ok"]);
  assert.equal(r.steps[2].target, "“今天”");
  assert.equal(r.steps[2].settle.changed, true);
  assert.ok(r.steps[2].settle.ms >= 3000);
});

test("label switched but figures never change and no data request: not_refreshed, no figures", async () => {
  const b = fakeBrowser({ url: DS.url, text: DS_FILTERED, settle: QUIET, clicks: dsClicks({ text: DS_TODAY_STALE, settle: QUIET }) });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "not_refreshed");
  assert.deepEqual(r.values, []);
  assert.match(r.note, /数据可能未刷新/);
  assert.equal(r.steps[2].result, "not_refreshed");
  assert.equal(r.steps[2].settle.changed, false);
  assert.deepEqual(b.log.removed, [7]);
});

test("only an unrelated request finished after the click and figures unchanged: not_refreshed", async () => {
  const unrelated = { busy: false, quietMs: 5000, requests: ["/api/v0/users/get_api_keys", "/api/v0/users/get_user_summary"] };
  const b = fakeBrowser({ url: DS.url, text: DS_FILTERED, settle: QUIET, clicks: dsClicks({ text: DS_TODAY_STALE, settle: unrelated }) });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "not_refreshed");
  assert.deepEqual(r.values, []);
  assert.equal(r.steps[2].settle.requests, 0);
});

test("a finished request on a registered data path lets unchanged figures count as refreshed", async () => {
  const fetched = { busy: false, quietMs: 5000, requests: ["/api/v0/usage/by_api_key/amount", "/api/v0/usage/by_api_key/cost"] };
  const b = fakeBrowser({ url: DS.url, text: DS_FILTERED, settle: QUIET, clicks: dsClicks({ text: DS_TODAY_STALE, settle: fetched }) });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "ok", r.note);
  assert.equal(byKey(r).cost_today, 10);
  assert.equal(r.steps[2].settle.requests, 2);
});

test("data requests count only on the template's registered paths", () => {
  assert.equal(dataRequestsSeen(DS, ["/api/v0/usage/by_api_key/amount", "/api/v0/users/current", "/gator/list"]), 1);
  assert.equal(dataRequestsSeen(DS, ["/api/v0/usage"]), 0);
  assert.equal(dataRequestsSeen(DS, null), 0);
  for (const t of RESIDENT_TEMPLATES) for (const d of t.dataPaths) assert.match(d, /^\/[a-z0-9_/-]+\/$/);
});

test("figures are not read while a loading indicator shows or the DOM keeps changing", async () => {
  for (const settle of [
    { busy: true, quietMs: 5000, requests: ["/api/v0/usage/by_api_key/amount"] },
    { busy: false, quietMs: QUIET_MS - 100, requests: ["/api/v0/usage/by_api_key/amount"] },
  ]) {
    const b = fakeBrowser({ url: DS.url, text: DS_FILTERED, settle: QUIET, clicks: dsClicks({ text: DS_TODAY, settle }) });
    const r = await runResidentTemplate({ template_id: DS.id }, b);
    assert.equal(r.status, "not_refreshed", JSON.stringify(settle));
    assert.deepEqual(r.values, []);
    assert.ok(r.steps[2].settle.ms >= STEP_WAIT_MS);
  }
});

test("loading indicator that clears in time: figures read once it is gone", async () => {
  const b = fakeBrowser({
    url: DS.url,
    text: DS_FILTERED,
    settle: QUIET,
    clicks: dsClicks({ text: DS_TODAY_STALE, settle: { busy: true, quietMs: 0, requests: [] }, later: [{ after: 2500, patch: { text: DS_TODAY, settle: QUIET } }] }),
  });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "ok", r.note);
  assert.equal(byKey(r).cost_today, 5.6);
});

test("page already on 今天 at load: re-selecting it needs no refresh", async () => {
  const b = fakeBrowser({
    url: DS.url,
    text: DS_TODAY,
    settle: QUIET,
    clicks: { 清除筛选条件: { text: DS_TODAY, settle: QUIET }, 时间维度: { text: `${DS_TODAY}\n今天\n昨天\n近 7 天`, settle: QUIET }, 今天: { text: DS_TODAY, settle: QUIET } },
  });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "ok", r.note);
  assert.equal(byKey(r).cost_today, 5.6);
  assert.equal(r.steps[2].settle.changed, false);
});

test("figures still moving after the steps: the read waits until two reads agree", async () => {
  const later = DS_TODAY.replace("¥5.60\nCNY\nAPI 请求次数\n66", "¥5.70\nCNY\nAPI 请求次数\n67");
  const b = fakeBrowser({
    url: DS.url,
    text: DS_FILTERED,
    settle: QUIET,
    clicks: dsClicks({ text: DS_TODAY, settle: QUIET, later: [{ after: 500, patch: { text: later } }] }),
  });
  const r = await runResidentTemplate({ template_id: DS.id }, b);
  assert.equal(r.status, "ok", r.note);
  assert.equal(byKey(r).cost_today, 5.7);
  assert.equal(byKey(r).requests_today, 67);
});

test("not_refreshed is a known status that never carries figures", () => {
  assert.ok(RESIDENT_STATUSES.includes("not_refreshed"));
  const r = buildResidentResult({ status: "not_refreshed", templateId: DS.id, values: [{ key: "x", value: 1, raw: "1" }] });
  assert.equal(r.status, "not_refreshed");
  assert.deepEqual(r.values, []);
});

test("step targets in results are redacted and at most 60 characters", () => {
  const r = buildResidentResult({
    status: "ok",
    templateId: DS.id,
    steps: [
      { text: "复制 sk-abcdefghijklmnopqrstuvwxyz123456", result: "refused" },
      { text: "很长的按钮文字".repeat(20), result: "weird" },
    ],
  });
  assert.equal(r.steps.length, 2);
  assert.doesNotMatch(r.steps[0].target, /abcdefghijklmnop/);
  assert.match(r.steps[0].target, /sk-a…3456/);
  assert.ok([...r.steps[1].target].length <= 60);
  assert.equal(r.steps[1].result, "page_changed");
  assert.equal(describeResidentTarget("今天"), "“今天”");
  assert.equal(buildResidentResult({ status: "ok", templateId: DS.id }).steps, undefined);
});

test("redaction masks keys, card numbers, phones and e-mail names", () => {
  const { text, count } = redactResidentText(
    "key sk-ant-api03-ABCDEFGHIJKLMNOP gem AIzaSyA1234567890abcdefg tok Bearer abc.def.ghi1234 card 4111 1111 1111 1111 not 1234 5678 9012 3456 tel 13812345678 mail alice.w@example.com sum ¥5.60 66 590,429",
  );
  assert.doesNotMatch(text, /ABCDEFGHIJKLMNOP|1234567890abcdefg|abc\.def|4111 1111 1111 1111|13812345678|alice\.w@/);
  assert.match(text, /\*\*\*\* 1111/);
  assert.match(text, /138\*\*\*\*5678/);
  assert.match(text, /a\*\*\*@example\.com/);
  assert.match(text, /1234 5678 9012 3456/, "non-Luhn digit groups stay");
  assert.match(text, /¥5\.60 66 590,429/, "figures stay");
  assert.ok(count >= 6);
});

test("in-page read reports loading indicators, DOM quiet time and only same-origin requests finished after the click", () => {
  const g = globalThis;
  const perfDesc = Object.getOwnPropertyDescriptor(g, "performance");
  const saved = { document: g.document, location: g.location, MutationObserver: g.MutationObserver, getComputedStyle: g.getComputedStyle, settle: g.__cairnResidentSettle };
  let now = 1000;
  let observerCb = null;
  let busyEls = [];
  const entries = [
    { initiatorType: "fetch", name: "https://platform.deepseek.com/api/v0/usage/by_api_key/amount?month=12&key=sk-secret", startTime: 900, responseEnd: 950 },
    { initiatorType: "fetch", name: "https://platform.deepseek.com/api/v0/usage/by_api_key/cost?x=1", startTime: 1500, responseEnd: 1600 },
    { initiatorType: "xmlhttprequest", name: "https://gator.example.net/list", startTime: 1500, responseEnd: 1600 },
    { initiatorType: "img", name: "https://platform.deepseek.com/api/v0/usage/pixel.gif", startTime: 1500, responseEnd: 1600 },
    { initiatorType: "fetch", name: "https://platform.deepseek.com/api/v0/usage/pending", startTime: 1500, responseEnd: 0 },
  ];
  Object.defineProperty(g, "performance", {
    configurable: true,
    value: { now: () => now, setResourceTimingBufferSize: () => {}, getEntriesByType: () => entries },
  });
  g.__cairnResidentSettle = undefined;
  g.location = { href: "https://platform.deepseek.com/usage", origin: "https://platform.deepseek.com" };
  g.document = { title: "DeepSeek", body: { innerText: "用量信息" }, querySelectorAll: (sel) => (sel.includes("aria-busy") ? busyEls : []) };
  g.getComputedStyle = () => ({ visibility: "visible" });
  g.MutationObserver = class {
    constructor(cb) {
      observerCb = cb;
    }
    observe() {}
  };
  const el = (cls, attrs = {}) => ({ getClientRects: () => [1], getAttribute: (k) => (k === "class" ? cls : attrs[k] || null) });
  try {
    let r = readVisibleText(100);
    assert.equal(r.settle.busy, false);
    // A click marks the start: only requests after it count.
    g.__cairnResidentSettle.clickAt = 1200;
    now = 2000;
    r = readVisibleText(100);
    assert.deepEqual(r.settle.requests, ["/api/v0/usage/by_api_key/cost"], "same origin, fetch/xhr, finished, after the click, no query");
    assert.equal(r.settle.quietMs, 1000);
    observerCb();
    now = 2300;
    assert.equal(readVisibleText(100).settle.quietMs, 300);
    busyEls = [el("ant-spin-nested-loading ant-spin-container")];
    assert.equal(readVisibleText(100).settle.busy, false, "always-present wrappers are not loading");
    busyEls = [el("usage-card skeleton-row")];
    assert.equal(readVisibleText(100).settle.busy, true);
    busyEls = [el("", { "aria-busy": "true" })];
    assert.equal(readVisibleText(100).settle.busy, true);
  } finally {
    if (perfDesc) Object.defineProperty(g, "performance", perfDesc);
    Object.assign(g, saved);
    g.__cairnResidentSettle = saved.settle;
  }
});
