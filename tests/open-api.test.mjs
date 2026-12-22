// Browser open API v1 (Issue #202): extension-side executor, allow-list and access log.
// Run: node --test clients/browser-assistant/tests/open-api.test.mjs
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import {
  appendAccessLog,
  clipBytes,
  closeOrphanTabs,
  closeOwnedTabs,
  describeAccessEntry,
  idleOwnedTabs,
  loadAccessLog,
  loadOwnedTabs,
  normalizeOpenApiSettings,
  normalizeSite,
  OPEN_API_ACTIONS,
  OPEN_API_ALIVE_KEY,
  OPEN_API_ERROR_CODES,
  OPEN_API_FIND_MAX,
  OPEN_API_FORBIDDEN_HOST_PREFIXES,
  OPEN_API_FORBIDDEN_PATH_SEGMENTS,
  OPEN_API_LOG_MAX,
  OPEN_API_MAX_SHOT_BYTES,
  OPEN_API_MAX_TEXT_BYTES,
  OPEN_API_PUBLIC_SUFFIXES,
  OPEN_API_SITE_RE,
  OPEN_API_SITES_MAX,
  OPEN_API_TAB_IDLE_MIN,
  OPEN_API_TABS_KEY,
  OPEN_API_TABS_PER_CALLER,
  OPEN_API_TIMEOUT_MAX_MS,
  OPEN_API_TOOL_NAME,
  OPEN_API_TREE_NODES_MAX,
  OPEN_API_VERSION,
  openApiToolDef,
  originsToReleaseForSite,
  pageForbidden,
  runOpenApiTask,
  safeUrl,
  siteMatches,
} from "../src/lib/open-api.js";

function memArea(init = {}) {
  const data = structuredClone(init);
  return {
    data,
    async get(key) {
      await Promise.resolve();
      return key in data ? { [key]: structuredClone(data[key]) } : {};
    },
    async set(obj) {
      await Promise.resolve();
      Object.assign(data, structuredClone(obj));
    },
  };
}

const ROUTER = "http://192.168.101.1";
const SITES = { sites: [{ site: "docs.example.com", user_tabs: false }, { site: "*.example.org", user_tabs: true }] };

// fakeBrowser: a small tab table plus the deps runOpenApiTask needs.
function fakeBrowser({ enabled = true, settings = SITES, tabs = [], granted = true, injectResult = null, capture = null } = {}) {
  let t = 1000;
  let nextId = 50;
  const table = new Map(tabs.map((x) => [x.id, { status: "complete", active: false, windowId: 1, ...x }]));
  const marks = [];
  const created = [];
  const deps = {
    enabled: async () => enabled,
    settings: async () => settings,
    routerOrigin: ROUTER,
    getTab: async (id) => (table.has(id) ? { ...table.get(id) } : null),
    queryTabs: async () => [...table.values()].map((x) => ({ ...x })),
    createTab: async ({ url, active }) => {
      await new Promise((resolve) => setTimeout(resolve, 1));
      const tab = { id: nextId++, url, title: "新页面", status: "complete", active, windowId: 1 };
      table.set(tab.id, tab);
      created.push({ url, active });
      return { ...tab };
    },
    removeTab: async (id) => {
      table.delete(id);
    },
    hasPermission: async () => granted,
    inject: async (tabId, func, args) => {
      const href = table.has(tabId) ? table.get(tabId).url : "";
      const res = typeof injectResult === "function" ? injectResult(func.name, args, tabId) : injectResult;
      return res && typeof res === "object" && !Array.isArray(res) && !("href" in res) ? { ...res, href } : res;
    },
    capture: async (windowId, quality) => (typeof capture === "function" ? capture(quality) : capture),
    ownedArea: memArea(),
    now: () => t,
    sleep: async (ms) => {
      t += ms;
    },
    mark: async (tabId, on) => {
      marks.push([tabId, on]);
    },
  };
  return { deps, table, marks, created };
}

test("normalizeSite accepts hosts, wildcards and pasted URLs, rejects the rest", () => {
  assert.equal(normalizeSite("Docs.Example.com"), "docs.example.com");
  assert.equal(normalizeSite("*.example.org"), "*.example.org");
  assert.equal(normalizeSite("https://docs.example.com/a?b=1"), "docs.example.com");
  for (const bad of ["", "localhost", "*.com.", "a..b", "exa mple.com", "*.*.example.com", "-a.example.com", "javascript:alert(1)", "*.co.uk", "*.com.cn", "*.github.io"]) {
    assert.equal(normalizeSite(bad), "", bad);
  }
  assert.equal(normalizeSite("shop.co.uk"), "shop.co.uk", "a single host under a shared suffix is fine");
  assert.equal(normalizeSite("*.shop.co.uk"), "*.shop.co.uk");
});

test("settings are normalized, de-duplicated, sorted and capped; no switch of their own", () => {
  const many = Array.from({ length: OPEN_API_SITES_MAX + 10 }, (_, i) => ({ site: `s${i}.example.com` }));
  const s = normalizeOpenApiSettings({ enabled: true, sites: [{ site: "b.example.com", user_tabs: 1 }, { site: "a.example.com", user_tabs: true }, { site: "A.example.com" }, ...many] });
  assert.equal("enabled" in s, false);
  assert.equal(s.sites.length, OPEN_API_SITES_MAX);
  assert.deepEqual(s.sites.slice(0, 2), [{ site: "a.example.com", user_tabs: true }, { site: "b.example.com", user_tabs: false }]);
});

test("siteMatches: wildcard covers apex and subdomains only", () => {
  assert.ok(siteMatches("*.example.org", "example.org"));
  assert.ok(siteMatches("*.example.org", "a.b.example.org"));
  assert.ok(!siteMatches("*.example.org", "badexample.org"));
  assert.ok(siteMatches("docs.example.com", "docs.example.com"));
  assert.ok(!siteMatches("docs.example.com", "x.docs.example.com"));
});

test("pageForbidden refuses browser, extension, router, password, payment and account-action pages", () => {
  for (const u of [
    "chrome://settings",
    "chrome-extension://abc/page.html",
    "edge://passwords",
    "file:///C:/x.txt",
    "about:blank",
    `${ROUTER}/#mcp`,
    "https://passwords.example.com/",
    "https://pay.example.com/x",
    "https://shop.example.com/checkout/step1",
    "https://example.com/account/Payment",
    "https://example.com/wallet",
    "https://example.com/logout",
    "https://example.com/account/sign-out",
    "https://example.com/data/export",
    "https://example.com/files/download/1",
    "https://example.com/item/3/delete",
    "https://example.com/settings/api-keys",
    "https://example.com/settings/tokens",
    "https://example.com/news/unsubscribe",
    "not a url",
  ]) {
    assert.ok(pageForbidden(u, ROUTER), u);
  }
  for (const u of ["https://docs.example.com/guide", "https://example.com/paypal-history", "https://example.com/payday", "https://example.com/keyboard"]) {
    assert.ok(!pageForbidden(u, ROUTER), u);
  }
});

test("safeUrl drops query and fragment and redacts", () => {
  assert.equal(safeUrl("https://docs.example.com/a/b?token=x#y"), "https://docs.example.com/a/b");
  assert.equal(safeUrl("chrome://settings"), "");
});

test("openApiToolDef declares every action and the allow-list", () => {
  const def = openApiToolDef(SITES);
  assert.equal(def.name, OPEN_API_TOOL_NAME);
  assert.deepEqual(def.capabilities, [...OPEN_API_ACTIONS]);
  assert.deepEqual(def.allowed_sites, ["*.example.org", "docs.example.com"]);
  assert.deepEqual(def.user_read_sites, ["*.example.org"]);
});

test("removing a site keeps permissions other entries still need", () => {
  const settings = { sites: [{ site: "docs.example.com" }, { site: "x.example.com" }] };
  assert.deepEqual(originsToReleaseForSite("docs.example.com", settings, ["https://docs.example.com/*"]), ["http://docs.example.com/*"]);
  assert.deepEqual(originsToReleaseForSite("x.example.com", settings), ["https://x.example.com/*", "http://x.example.com/*"]);
});

test("refuses bad requests, and everything while resident mode is off", async () => {
  const on = fakeBrowser();
  assert.equal((await runOpenApiTask({ action: "click", caller: "a@1" }, on.deps)).status, "bad_request");
  assert.equal((await runOpenApiTask({ action: "tabs" }, on.deps)).status, "bad_request");
  assert.equal((await runOpenApiTask({ action: "tabs", caller: "a@1", timeout_ms: OPEN_API_TIMEOUT_MAX_MS + 1 }, on.deps)).status, "bad_request");
  const off = fakeBrowser({ enabled: false });
  for (const action of OPEN_API_ACTIONS) {
    const r = await runOpenApiTask({ action, caller: "a@1", tab_id: 1, url: "https://docs.example.com/" }, off.deps);
    assert.equal(r.status, "site_not_allowed", action);
  }
  assert.deepEqual(off.created, []);
});

test("tab_open: background only, query dropped, allow-list, forbidden pages, permission, limit", async () => {
  const b = fakeBrowser();
  const open = (url, caller = "a@1", extra = {}) => runOpenApiTask({ action: "tab_open", caller, url, ...extra }, b.deps);
  assert.equal((await open("https://other.example.net/")).status, "site_not_allowed");
  assert.equal((await open("https://docs.example.com/checkout")).status, "page_forbidden");
  assert.equal((await open("https://docs.example.com/logout")).status, "page_forbidden");
  assert.equal((await open("chrome://settings")).status, "page_forbidden");
  assert.equal((await open("not a url")).status, "bad_request");
  const first = await open("https://docs.example.com/p?session=abc#frag", "a@1", { background: false, active: true });
  assert.equal(first.status, "ok");
  assert.deepEqual(b.created[0], { url: "https://docs.example.com/p", active: false }, "never in front, no query or fragment");
  for (let i = 1; i < OPEN_API_TABS_PER_CALLER; i++) assert.equal((await open(`https://docs.example.com/p${i}`)).status, "ok");
  assert.equal((await open("https://docs.example.com/p9")).status, "tab_limit");
  assert.equal((await open("https://docs.example.com/p9", "b@2")).status, "ok", "the limit is per caller");
  const owned = await loadOwnedTabs(b.deps.ownedArea);
  assert.equal(Object.values(owned).filter((v) => v.caller === "a@1").length, OPEN_API_TABS_PER_CALLER);
  assert.equal(owned[String(first.data.tab_id)].host, "docs.example.com");

  const revoked = fakeBrowser({ granted: false });
  assert.equal((await runOpenApiTask({ action: "tab_open", caller: "a@1", url: "https://docs.example.com/" }, revoked.deps)).status, "site_not_allowed");
});

test("concurrent tab_open calls never lose an ownership record or pass the limit", async () => {
  const b = fakeBrowser();
  const two = await Promise.all([1, 2].map((i) => runOpenApiTask({ action: "tab_open", caller: "a@1", url: `https://docs.example.com/c${i}` }, b.deps)));
  assert.ok(two.every((r) => r.status === "ok"));
  const owned = await loadOwnedTabs(b.deps.ownedArea);
  assert.deepEqual(Object.keys(owned).sort(), two.map((r) => String(r.data.tab_id)).sort());

  const many = fakeBrowser();
  const res = await Promise.all(Array.from({ length: 8 }, (_, i) => runOpenApiTask({ action: "tab_open", caller: "a@1", url: `https://docs.example.com/m${i}` }, many.deps)));
  assert.equal(res.filter((r) => r.status === "ok").length, OPEN_API_TABS_PER_CALLER);
  assert.equal(res.filter((r) => r.status === "tab_limit").length, 8 - OPEN_API_TABS_PER_CALLER);
  assert.equal(Object.keys(await loadOwnedTabs(many.deps.ownedArea)).length, OPEN_API_TABS_PER_CALLER);
});

test("tab_open closes a tab that redirected off the allow-list, also while still loading", async () => {
  const b = fakeBrowser();
  b.deps.createTab = async ({ url, active }) => {
    const tab = { id: 77, url: "https://login.example.net/sso", title: "", status: "complete", active, windowId: 1 };
    b.table.set(77, tab);
    return { ...tab, url };
  };
  const r = await runOpenApiTask({ action: "tab_open", caller: "a@1", url: "https://docs.example.com/" }, b.deps);
  assert.equal(r.status, "site_not_allowed");
  assert.ok(!b.table.has(77));
  assert.deepEqual(await loadOwnedTabs(b.deps.ownedArea), {});

  const slow = fakeBrowser();
  slow.deps.createTab = async ({ url, active }) => {
    const tab = { id: 78, url, pendingUrl: "https://docs.example.com/account/delete", title: "", status: "loading", active, windowId: 1 };
    slow.table.set(78, tab);
    return { ...tab };
  };
  const r2 = await runOpenApiTask({ action: "tab_open", caller: "a@1", url: "https://docs.example.com/", timeout_ms: 1000 }, slow.deps);
  assert.equal(r2.status, "page_forbidden");
  assert.ok(!slow.table.has(78));

  const ok = fakeBrowser();
  ok.deps.createTab = async ({ url, active }) => {
    const tab = { id: 79, url, title: "", status: "loading", active, windowId: 1 };
    ok.table.set(79, tab);
    return { ...tab };
  };
  const r3 = await runOpenApiTask({ action: "tab_open", caller: "a@1", url: "https://docs.example.com/", timeout_ms: 1000 }, ok.deps);
  assert.equal(r3.status, "ok");
  assert.equal(r3.data.loading, true);
});

test("tabs hides title and url of tabs the caller may not read", async () => {
  const b = fakeBrowser({
    tabs: [
      { id: 1, url: "https://mail.example.net/inbox?x=1", title: "收件箱" },
      { id: 2, url: "https://wiki.example.org/page?q=1", title: "维基" },
      { id: 3, url: "https://docs.example.com/a", title: "文档" },
    ],
  });
  const mine = await runOpenApiTask({ action: "tabs", caller: "a@1" }, b.deps);
  assert.deepEqual(mine.data.tabs, []);
  const all = await runOpenApiTask({ action: "tabs", caller: "a@1", only_mine: false }, b.deps);
  const byId = Object.fromEntries(all.data.tabs.map((t) => [t.tab_id, t]));
  assert.deepEqual(byId[1], { tab_id: 1, mine: false, readable: false, title: "", url: "" });
  assert.deepEqual(byId[2], { tab_id: 2, mine: false, readable: true, title: "维基", url: "https://wiki.example.org/page" });
  assert.equal(byId[3].readable, false, "user tabs on docs.example.com are not opted in");
  assert.equal(byId[3].title, "");
});

test("read access: own tabs, opted-in user tabs, other callers' tabs", async () => {
  const b = fakeBrowser({
    tabs: [
      { id: 2, url: "https://wiki.example.org/page", title: "维基" },
      { id: 3, url: "https://docs.example.com/a", title: "文档" },
    ],
    injectResult: () => ({ text: "正文 sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAA 结束", truncated: false, title: "维基" }),
  });
  const read = (tab_id, caller = "a@1") => runOpenApiTask({ action: "read_text", caller, tab_id }, b.deps);
  assert.equal((await read(3)).status, "site_not_allowed");
  const ok = await read(2);
  assert.equal(ok.status, "ok");
  assert.ok(!ok.data.text.includes("sk-ant-api03"), "page text is redacted");
  assert.ok(ok.data.redactions >= 1);
  assert.deepEqual(b.marks, [[2, true], [2, false]], "the badge is set and cleared");

  const opened = await runOpenApiTask({ action: "tab_open", caller: "a@1", url: "https://docs.example.com/b" }, b.deps);
  assert.equal((await read(opened.data.tab_id)).status, "ok");
  assert.equal((await read(opened.data.tab_id, "b@2")).status, "tab_not_owned");
  assert.equal((await runOpenApiTask({ action: "tab_close", caller: "b@2", tab_id: opened.data.tab_id }, b.deps)).status, "tab_not_owned");
  assert.equal((await runOpenApiTask({ action: "tab_close", caller: "a@1", tab_id: 2 }, b.deps)).status, "tab_not_owned", "never closes a user tab");
  assert.equal((await runOpenApiTask({ action: "tab_close", caller: "a@1", tab_id: opened.data.tab_id }, b.deps)).status, "ok");
  assert.equal((await read(opened.data.tab_id)).status, "tab_not_found");
  assert.equal((await read(999)).status, "tab_not_found");
});

test("a page that navigated away between the check and the read is dropped", async () => {
  for (const action of ["read_text", "read_tree", "find", "route_hosts"]) {
    const b = fakeBrowser({
      tabs: [{ id: 2, url: "https://wiki.example.org/" }],
      injectResult: (name) =>
        name === "pageResourceHosts"
          ? { hosts: ["wiki.example.org"], href: "https://platform.example.net/usage" }
          : { text: "别的网站的内容", nodes: [{ ref: "n0", role: "link", name: "x" }], href: "https://platform.example.net/usage" },
    });
    const r = await runOpenApiTask({ action, caller: "a@1", tab_id: 2, query: "x" }, b.deps);
    assert.equal(r.status, "site_not_allowed", action);
    assert.equal(r.data, undefined, action);
  }
});

test("a tab that navigated to a forbidden page is refused", async () => {
  const b = fakeBrowser({ tabs: [{ id: 2, url: "https://wiki.example.org/account/payment", title: "" }] });
  assert.equal((await runOpenApiTask({ action: "read_text", caller: "a@1", tab_id: 2 }, b.deps)).status, "page_forbidden");
});

test("read_text caps text at 200KB on a character boundary", async () => {
  const big = "汉".repeat(OPEN_API_MAX_TEXT_BYTES);
  const b = fakeBrowser({ tabs: [{ id: 2, url: "https://wiki.example.org/" }], injectResult: () => ({ text: big, truncated: true, title: "" }) });
  const r = await runOpenApiTask({ action: "read_text", caller: "a@1", tab_id: 2 }, b.deps);
  assert.equal(r.status, "ok");
  assert.ok(Buffer.byteLength(r.data.text, "utf8") <= OPEN_API_MAX_TEXT_BYTES);
  assert.equal(r.data.truncated, true);
  assert.deepEqual(clipBytes("ab汉", 4), { text: "ab", truncated: true });
});

test("read_tree and find clean nodes and respect limits", async () => {
  const nodes = Array.from({ length: 50 }, (_, i) => ({ ref: `n${i}`, role: "link", name: `链接 ${i} 13800138000`, depth: 1 }));
  const b = fakeBrowser({ tabs: [{ id: 2, url: "https://wiki.example.org/" }], injectResult: () => ({ nodes, truncated: false }) });
  const tree = await runOpenApiTask({ action: "read_tree", caller: "a@1", tab_id: 2, max_nodes: 10 }, b.deps);
  assert.equal(tree.data.nodes.length, 10);
  assert.ok(!tree.data.nodes[0].name.includes("13800138000"), "names are redacted");
  const find = await runOpenApiTask({ action: "find", caller: "a@1", tab_id: 2, query: "链接" }, b.deps);
  assert.equal(find.data.matches.length, OPEN_API_FIND_MAX);
  assert.equal((await runOpenApiTask({ action: "find", caller: "a@1", tab_id: 2 }, b.deps)).status, "bad_request");
  assert.equal((await runOpenApiTask({ action: "read_tree", caller: "a@1", tab_id: 2, max_nodes: OPEN_API_TREE_NODES_MAX + 1 }, b.deps)).status, "bad_request");
});

const SMALL_JPEG = "data:image/jpeg;base64," + Buffer.from([0xff, 0xd8, 0xff, 0xd9]).toString("base64");
const HUGE_JPEG = "data:image/jpeg;base64," + "A".repeat(Math.ceil((OPEN_API_MAX_SHOT_BYTES * 4) / 3) + 8);

test("screenshot needs the tab in front and steps quality down to fit 1MB", async () => {
  const qualities = [];
  const b = fakeBrowser({
    tabs: [
      { id: 2, url: "https://wiki.example.org/", active: true },
      { id: 3, url: "https://wiki.example.org/x", active: false },
    ],
    capture: (q) => {
      qualities.push(q);
      return q > 40 ? HUGE_JPEG : SMALL_JPEG;
    },
  });
  assert.equal((await runOpenApiTask({ action: "screenshot", caller: "a@1", tab_id: 3 }, b.deps)).status, "tab_not_visible");
  const r = await runOpenApiTask({ action: "screenshot", caller: "a@1", tab_id: 2 }, b.deps);
  assert.equal(r.status, "ok");
  assert.deepEqual(qualities, [80, 60, 40]);
  assert.equal(r.data.quality, 40);
  const always = fakeBrowser({ tabs: [{ id: 2, url: "https://wiki.example.org/", active: true }], capture: () => HUGE_JPEG });
  assert.equal((await runOpenApiTask({ action: "screenshot", caller: "a@1", tab_id: 2 }, always.deps)).status, "too_large");
});

test("a screenshot is dropped when the tab leaves the front or the address changes during capture", async () => {
  const away = fakeBrowser({ tabs: [{ id: 2, url: "https://wiki.example.org/", active: true }] });
  away.deps.capture = async () => {
    away.table.get(2).active = false;
    return SMALL_JPEG;
  };
  assert.equal((await runOpenApiTask({ action: "screenshot", caller: "a@1", tab_id: 2 }, away.deps)).status, "tab_not_visible");

  const moved = fakeBrowser({ tabs: [{ id: 2, url: "https://wiki.example.org/", active: true }] });
  moved.deps.capture = async () => {
    moved.table.get(2).url = "https://platform.example.net/";
    return SMALL_JPEG;
  };
  const r = await runOpenApiTask({ action: "screenshot", caller: "a@1", tab_id: 2 }, moved.deps);
  assert.equal(r.status, "site_not_allowed");
  assert.equal(r.data, undefined);
});

test("a page reader that hangs ends in timeout", async () => {
  const b = fakeBrowser({ tabs: [{ id: 2, url: "https://wiki.example.org/" }] });
  b.deps.inject = () => new Promise(() => {});
  b.deps.now = () => 0;
  const r = await runOpenApiTask({ action: "route_hosts", caller: "a@1", tab_id: 2, timeout_ms: 1000 }, b.deps);
  assert.equal(r.status, "timeout");
});

test("idle tabs are swept after 30 minutes; all of them once resident mode is off", async () => {
  const now = 10 * 60 * 60 * 1000;
  const owned = { 1: { caller: "a", last: now - OPEN_API_TAB_IDLE_MIN * 60 * 1000 - 1 }, 2: { caller: "a", last: now - 1000 } };
  assert.deepEqual(idleOwnedTabs(owned, now), [1]);
  const area = memArea({ [OPEN_API_TABS_KEY]: owned });
  const removed = [];
  assert.deepEqual(await closeOwnedTabs(area, (id) => removed.push(id), now), [1]);
  assert.deepEqual(Object.keys(await loadOwnedTabs(area)), ["2"]);
  assert.deepEqual(await closeOwnedTabs(area, (id) => removed.push(id), now, "all"), [2]);
  assert.deepEqual(removed, [1, 2]);
  assert.deepEqual(await loadOwnedTabs(area), {});
});

test("orphans from a previous run are closed once, only where the tab still shows the recorded host", async () => {
  const local = memArea({ [OPEN_API_TABS_KEY]: { 5: { caller: "a", last: 1, host: "docs.example.com" }, 6: { caller: "a", last: 1, host: "docs.example.com" }, 7: { caller: "a", last: 1, host: "wiki.example.org" } } });
  const session = memArea();
  const tabs = { 5: { id: 5, url: "https://docs.example.com/x" }, 6: { id: 6, url: "https://mail.example.net/" } };
  const removed = [];
  const closed = await closeOrphanTabs(local, session, async (id) => tabs[id] || null, (id) => removed.push(id));
  assert.deepEqual(closed, [5]);
  assert.deepEqual(removed, [5], "tab 6 was reused by the user for another site and stays open");
  assert.deepEqual(await loadOwnedTabs(local), {});
  assert.equal(session.data[OPEN_API_ALIVE_KEY], true);
  // A service-worker restart in the same browser session leaves live tabs alone.
  await local.set({ [OPEN_API_TABS_KEY]: { 8: { caller: "a", last: 1, host: "docs.example.com" } } });
  assert.deepEqual(await closeOrphanTabs(local, session, async () => ({ id: 8, url: "https://docs.example.com/" }), (id) => removed.push(id)), []);
  assert.deepEqual(Object.keys(await loadOwnedTabs(local)), ["8"]);
});

test("access log keeps 200 entries, newest first, and never page content", async () => {
  const area = memArea();
  for (let i = 0; i < OPEN_API_LOG_MAX + 5; i++) {
    await appendAccessLog(area, { at: `2026-12-18T10:00:${String(i % 60).padStart(2, "0")}Z`, caller: `c${i}@203.0.113.5`, action: "read_text", site: "wiki.example.org", status: "ok", bytes: 10, text: "页面内容" });
  }
  const log = await loadAccessLog(area);
  assert.equal(log.length, OPEN_API_LOG_MAX);
  assert.equal(log[0].caller, `c${OPEN_API_LOG_MAX + 4}@203.0.113.5`);
  assert.deepEqual(Object.keys(log[0]).sort(), ["action", "at", "bytes", "caller", "site", "status"]);
  assert.match(describeAccessEntry(log[0]), /读页面文字 · wiki\.example\.org · 成功$/);
});

test("injected page readers are self-contained, report their address and never read field values", () => {
  const src = readFileSync(new URL("../src/lib/open-api.js", import.meta.url), "utf8");
  const start = src.indexOf("// ---------- page readers");
  assert.ok(start > 0);
  const readers = src.slice(start);
  for (const bad of [".value", "cookie", "localStorage", "sessionStorage", "indexedDB", ".click(", "dispatchEvent", "submit(", "eval(", "Function(", "fetch(", "XMLHttpRequest"]) {
    assert.ok(!readers.includes(bad), `page readers must not use ${bad}`);
  }
  assert.ok(readers.includes('"password"'), "password inputs are skipped");
  assert.equal(readers.match(/href: location\.href/g).length, 3, "every reader returns the address it read");
});

test("background ties the open API to resident mode and runs it without blocking the bus", () => {
  const bg = readFileSync(new URL("../src/background.js", import.meta.url), "utf8");
  const tools = bg.slice(bg.indexOf("async function currentExtBusTools"), bg.indexOf("// ---------- browser open API"));
  assert.ok(/if \(settings\.enabled\) \{[^}]*tools\.push\(openApiToolDef\(openApi\)\);\r?\n  \}/.test(tools), "registered only inside the resident switch");
  assert.ok(bg.includes("enabled: async () => (await loadResidentSettings(chrome.storage.local)).enabled"));
  assert.ok(bg.includes("if (toolName === OPEN_API_TOOL_NAME) return executeOpenApiTool(args);"));
  assert.ok(bg.includes("inv.tool === OPEN_API_TOOL_NAME"));
  assert.ok(bg.includes("appendAccessLog("));
  assert.ok(bg.includes("closeOrphanTabs(") && bg.includes('"all"'));
  const popup = readFileSync(new URL("../src/popup/popup.html", import.meta.url), "utf8");
  assert.ok(!popup.includes('id="openApiLog"'), "openApiLog moved out of slim popup into options");
  const options = readFileSync(new URL("../src/options/options.html", import.meta.url), "utf8");
  assert.ok(options.includes('id="openApiLog"'), "openApiLog lives in options.html");
  assert.ok(options.includes("options-open-api.js"));
  assert.ok(!options.includes("openApiToggle"), "no switch of its own");
  assert.ok(options.includes("不做脱敏"));
});

// Both ends must agree on the protocol (#432 pattern): read the router's Go source and compare.
// On a checkout without the router side yet the comparison is skipped; CAIRN_BROWSER_API_GO points
// the test at another copy.
const GO_FILE = process.env.CAIRN_BROWSER_API_GO || fileURLToPath(new URL("../../../internal/webui/browser_open_api.go", import.meta.url));

test("protocol constants match the router (internal/webui/browser_open_api.go)", { skip: !existsSync(GO_FILE) && "router side not in this checkout" }, () => {
  const go = readFileSync(GO_FILE, "utf8");
  const goList = (name) => {
    const m = go.match(new RegExp(`var ${name} = \\[\\]string\\{([^}]*)\\}`));
    assert.ok(m, `${name} not found`);
    return [...m[1].matchAll(/"([^"]*)"/g)].map((x) => x[1]);
  };
  const goConst = (name) => {
    const m = go.match(new RegExp(`\\b${name}\\s+=\\s+([^\\n/]+)`));
    assert.ok(m, `${name} not found`);
    const expr = m[1].trim();
    if (expr.startsWith('"')) return JSON.parse(expr);
    return expr.split("*").reduce((acc, part) => acc * Number(part.replace(/time\.\w+/, "1").trim()), 1);
  };
  assert.deepEqual([...OPEN_API_FORBIDDEN_HOST_PREFIXES], goList("browserForbiddenHostPrefixes"));
  assert.deepEqual([...OPEN_API_FORBIDDEN_PATH_SEGMENTS], goList("browserForbiddenPathSegments"));
  assert.deepEqual([...OPEN_API_PUBLIC_SUFFIXES], goList("browserPublicSuffixes"));
  assert.equal(OPEN_API_TOOL_NAME, goConst("browserOpenBusTool"));
  assert.equal(OPEN_API_VERSION, goConst("browserAPIVersion"));
  assert.equal(OPEN_API_MAX_TEXT_BYTES, goConst("browserMaxTextBytes"));
  assert.equal(OPEN_API_MAX_SHOT_BYTES, goConst("browserMaxShotBytes"));
  assert.equal(OPEN_API_TABS_PER_CALLER, goConst("browserTabsPerCall"));
  assert.equal(OPEN_API_TAB_IDLE_MIN, goConst("browserTabIdleMin"));
  assert.equal(OPEN_API_FIND_MAX, goConst("browserFindMax"));
  assert.equal(OPEN_API_TREE_NODES_MAX, goConst("browserTreeNodesMax"));
  assert.equal(OPEN_API_SITES_MAX, goConst("browserSitesMax"));
  assert.equal(OPEN_API_TIMEOUT_MAX_MS, goConst("browserTimeoutMax") * 1000);

  const actions = Object.fromEntries([...go.matchAll(/\b(browserAct\w+)\s+=\s+"([^"]+)"/g)].map((m) => [m[1], m[2]]));
  assert.deepEqual([...OPEN_API_ACTIONS].sort(), Object.values(actions).sort());

  const goCodes = goList("browserErrorCodes");
  for (const c of OPEN_API_ERROR_CODES) assert.ok(goCodes.includes(c), `router does not know ${c}`);

  const re = go.match(/browserSiteRe\s+=\s+regexp\.MustCompile\(`([^`]+)`\)/);
  assert.ok(re);
  assert.equal(OPEN_API_SITE_RE.source, re[1]);
  assert.ok(!go.includes('"background"'), "the router no longer passes a foreground switch");
  // The toolDef keys the router reads at registration.
  const bus = readFileSync(GO_FILE.replace("browser_open_api.go", "ai_butler_tool_bus.go"), "utf8");
  for (const key of ["capabilities", "allowed_sites", "user_read_sites"]) assert.ok(bus.includes(`json:"${key}`), key);
});
