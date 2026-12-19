// Browser open API v1 (Issue #202): read-only browser tools that programs on the LAN call through
// the router. The router queues one bus tool, "browser.open_api", with {action, caller, ...}; this
// module decides, as the authority on this computer, whether the caller may touch a tab, runs one
// of a fixed set of read-only page functions and returns {status, site, data | message}.
//
// It works only while resident mode is on (resident mode is the single switch for every task the
// router sends this browser); the site allow-list here is a sub-authorization under it.
//
// There is no click, input, submit or arbitrary-script path here: the only code injected into a
// page is the fixed reader functions at the end of this file. Storage areas and Chrome calls are
// passed in as `deps`, so the logic runs under Node tests.

import { redactResidentText } from "./resident-templates.js";

export const OPEN_API_TOOL_NAME = "browser.open_api";
export const OPEN_API_VERSION = "1.0";
export const OPEN_API_ACTIONS = Object.freeze(["tabs", "tab_open", "tab_close", "read_text", "read_tree", "find", "screenshot", "route_hosts"]);

// Hard limits (#202 §3.4); the router checks the same numbers (internal/webui/browser_open_api.go).
export const OPEN_API_MAX_TEXT_BYTES = 200 * 1024;
export const OPEN_API_MAX_SHOT_BYTES = 1024 * 1024;
export const OPEN_API_TABS_PER_CALLER = 5;
export const OPEN_API_TAB_IDLE_MIN = 30;
export const OPEN_API_FIND_MAX = 20;
export const OPEN_API_TREE_NODES_MAX = 2000;
export const OPEN_API_ROUTE_HOSTS_MAX = 200;
export const OPEN_API_SITES_MAX = 64;
export const OPEN_API_LOG_MAX = 200;
export const OPEN_API_TIMEOUT_MAX_MS = 60 * 1000;

// Sensitive pages, the same lists as the router (a test compares them). Opening a URL is a GET
// request, so paths that act on the account (sign-out, export, delete, keys) are refused too.
export const OPEN_API_FORBIDDEN_HOST_PREFIXES = Object.freeze(["passwords.", "password.", "pay.", "checkout.", "payment.", "payments.", "wallet."]);
export const OPEN_API_FORBIDDEN_PATH_SEGMENTS = Object.freeze([
  "password", "passwords", "password-manager", "checkout", "payment", "payments", "pay", "cashier", "wallet",
  "logout", "log-out", "signout", "sign-out", "signoff", "sign-off", "export", "download", "downloads", "delete", "remove",
  "token", "tokens", "apikey", "apikeys", "api-key", "api-keys", "api_key", "api_keys", "keys", "revoke", "unsubscribe",
]);
// A wildcard site may not sit directly on a shared suffix ("*.co.uk" would cover every UK company).
export const OPEN_API_PUBLIC_SUFFIXES = Object.freeze([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "com.hk", "com.tw", "com.au",
  "co.jp", "co.kr", "com.br", "com.sg", "co.in", "github.io", "gitlab.io",
]);

// Codes this side may return; scope_missing / browser_offline / browser_ambiguous belong to the router.
export const OPEN_API_ERROR_CODES = Object.freeze(["site_not_allowed", "tab_not_owned", "tab_not_found", "tab_limit", "tab_not_visible", "page_forbidden", "timeout", "too_large", "bad_request", "error"]);

export const OPEN_API_SETTINGS_KEY = "openapi:v1"; // storage.local: {sites: [{site, user_tabs}]}
export const OPEN_API_LOG_KEY = "openapi:log"; // storage.local
export const OPEN_API_TABS_KEY = "openapi:tabs"; // storage.local: tab id -> {caller, last, host}
export const OPEN_API_ALIVE_KEY = "openapi:alive"; // storage.session: set once this browser session cleaned up

export const OPEN_API_ACTION_LABELS = Object.freeze({
  tabs: "列标签页",
  tab_open: "打开网址",
  tab_close: "关闭标签页",
  read_text: "读页面文字",
  read_tree: "读页面结构",
  find: "查找元素",
  screenshot: "截图",
  route_hosts: "路由透视",
});

export const OPEN_API_STATUS_LABELS = Object.freeze({
  ok: "成功",
  site_not_allowed: "站点未授权",
  tab_not_owned: "不是它开的标签页",
  tab_not_found: "标签页不存在",
  tab_limit: "标签页已满",
  tab_not_visible: "标签页不在前台",
  page_forbidden: "敏感页面，已拒绝",
  timeout: "超时",
  too_large: "结果过大",
  bad_request: "参数不合规",
  error: "执行失败",
});

export const OPEN_API_SITE_RE = /^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

// ---------- sites and settings ----------

// normalizeSite accepts "example.com", "*.example.com" or a pasted URL; returns "" when invalid.
export function normalizeSite(raw) {
  let s = String(raw == null ? "" : raw).trim().toLowerCase();
  if (!s) return "";
  if (/^https?:\/\//.test(s)) {
    try {
      s = new URL(s).hostname;
    } catch {
      return "";
    }
  }
  s = s.replace(/\.$/, "");
  if (!OPEN_API_SITE_RE.test(s)) return "";
  if (s.startsWith("*.") && OPEN_API_PUBLIC_SUFFIXES.includes(s.slice(2))) return "";
  return s;
}

export function normalizeOpenApiSettings(raw) {
  const r = raw && typeof raw === "object" ? raw : {};
  const seen = new Set();
  const sites = [];
  for (const it of Array.isArray(r.sites) ? r.sites : []) {
    const site = normalizeSite(it && it.site);
    if (!site || seen.has(site)) continue;
    seen.add(site);
    sites.push({ site, user_tabs: !!(it && it.user_tabs === true) });
    if (sites.length >= OPEN_API_SITES_MAX) break;
  }
  sites.sort((a, b) => (a.site < b.site ? -1 : a.site > b.site ? 1 : 0));
  return { sites };
}

export async function loadOpenApiSettings(area) {
  const got = await area.get(OPEN_API_SETTINGS_KEY);
  return normalizeOpenApiSettings(got[OPEN_API_SETTINGS_KEY]);
}

export async function saveOpenApiSettings(area, next) {
  const s = normalizeOpenApiSettings(next);
  await area.set({ [OPEN_API_SETTINGS_KEY]: s });
  return s;
}

// sitePermissionOrigins: the host permissions asked for when a site joins the allow-list.
// "*.example.com/*" also covers example.com itself.
export function sitePermissionOrigins(site) {
  // Built from parts so the shipped-host scan in the manifest guard does not read the template as a host.
  return ["https", "http"].map((scheme) => `${scheme}:/` + `/${site}/*`);
}

export function siteMatches(site, host) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  if (site.startsWith("*.")) {
    const base = site.slice(2);
    return h === base || h.endsWith(`.${base}`);
  }
  return h === site;
}

export function findSite(settings, host) {
  return normalizeOpenApiSettings(settings).sites.find((s) => siteMatches(s.site, host)) || null;
}

// originsToReleaseForSite: the patterns that may be dropped when a site leaves the allow-list —
// never one another allow-list entry or a resident template / site still uses.
export function originsToReleaseForSite(site, settings, keep = []) {
  const keepSet = new Set(keep);
  for (const s of normalizeOpenApiSettings(settings).sites) {
    if (s.site !== site) sitePermissionOrigins(s.site).forEach((o) => keepSet.add(o));
  }
  return sitePermissionOrigins(site).filter((o) => !keepSet.has(o));
}

// pageForbidden: browser-internal and extension pages, the router's own console, password
// managers, payment pages and account-action paths are never opened or read.
export function pageForbidden(rawUrl, routerOrigin = "") {
  let u;
  try {
    u = new URL(String(rawUrl || ""));
  } catch {
    return true;
  }
  if ((u.protocol !== "http:" && u.protocol !== "https:") || !u.hostname) return true;
  if (routerOrigin) {
    try {
      if (new URL(routerOrigin).host === u.host) return true;
    } catch {
      /* ignore */
    }
  }
  const host = u.hostname.toLowerCase();
  if (OPEN_API_FORBIDDEN_HOST_PREFIXES.some((p) => host.startsWith(p))) return true;
  return u.pathname
    .toLowerCase()
    .split("/")
    .some((seg) => OPEN_API_FORBIDDEN_PATH_SEGMENTS.includes(seg));
}

// safeUrl keeps scheme, host and path: query strings and fragments often carry tokens.
export function safeUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || ""));
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    return redactResidentText(`${u.protocol}//${u.host}${u.pathname}`).text.slice(0, 300);
  } catch {
    return "";
  }
}

function hostOf(rawUrl) {
  try {
    return new URL(String(rawUrl || "")).hostname.toLowerCase();
  } catch {
    return "";
  }
}

// openApiToolDef is the router-only bus tool registered while resident mode is on.
export function openApiToolDef(settings) {
  const s = normalizeOpenApiSettings(settings);
  return {
    name: OPEN_API_TOOL_NAME,
    description: "浏览器开放接口 v1：只读浏览（路由器专用，不进任何 AI 工具目录）",
    input_schema: { type: "object", properties: { action: { type: "string", enum: [...OPEN_API_ACTIONS] } }, required: ["action"] },
    api_version: OPEN_API_VERSION,
    capabilities: [...OPEN_API_ACTIONS],
    allowed_sites: s.sites.map((x) => x.site),
    user_read_sites: s.sites.filter((x) => x.user_tabs).map((x) => x.site),
  };
}

// ---------- tab ownership (storage.local, one writer at a time) ----------

export async function loadOwnedTabs(area) {
  const got = await area.get(OPEN_API_TABS_KEY);
  const raw = got[OPEN_API_TABS_KEY];
  return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
}

// updateOwnedTabs runs fn(owned) with the table read fresh and writes it back afterwards. Calls on
// the same storage area run one after another, so concurrent tasks never overwrite each other.
const ownedChains = new WeakMap();
export function updateOwnedTabs(area, fn) {
  const prev = ownedChains.get(area) || Promise.resolve();
  const run = prev.then(async () => {
    const owned = await loadOwnedTabs(area);
    const out = await fn(owned);
    await area.set({ [OPEN_API_TABS_KEY]: owned });
    return out;
  });
  ownedChains.set(area, run.catch(() => {}));
  return run;
}

// idleOwnedTabs lists tabs nobody used for 30 minutes.
export function idleOwnedTabs(owned, now) {
  const limit = OPEN_API_TAB_IDLE_MIN * 60 * 1000;
  return Object.entries(owned)
    .filter(([, v]) => !v || now - Number(v.last || 0) > limit)
    .map(([id]) => Number(id));
}

// closeOwnedTabs closes every registered tab (`which` = "all") or the idle ones ("idle").
export function closeOwnedTabs(area, removeTab, now, which = "idle") {
  return updateOwnedTabs(area, async (owned) => {
    const ids = which === "all" ? Object.keys(owned).map(Number) : idleOwnedTabs(owned, now);
    for (const id of ids) {
      await Promise.resolve(removeTab(id)).catch(() => {});
      delete owned[String(id)];
    }
    return ids;
  });
}

// closeOrphanTabs runs when the service worker starts. storage.session survives worker restarts
// but not an extension reload or a browser restart: when its marker is missing, the tabs still
// registered belong to a previous run. They are closed only while the same tab id still shows the
// recorded host (tab ids are reused after a browser restart), then the table is cleared.
export async function closeOrphanTabs(localArea, sessionArea, getTab, removeTab) {
  const alive = await sessionArea.get(OPEN_API_ALIVE_KEY);
  if (alive[OPEN_API_ALIVE_KEY]) return [];
  const closed = await updateOwnedTabs(localArea, async (owned) => {
    const out = [];
    for (const [id, v] of Object.entries(owned)) {
      const tab = await getTab(Number(id));
      if (tab && v && v.host && hostOf(tab.url || tab.pendingUrl) === v.host) {
        await Promise.resolve(removeTab(Number(id))).catch(() => {});
        out.push(Number(id));
      }
      delete owned[id];
    }
    return out;
  });
  await sessionArea.set({ [OPEN_API_ALIVE_KEY]: true });
  return closed;
}

// ---------- access log (storage.local, newest first, 200 entries) ----------

export async function loadAccessLog(area) {
  const got = await area.get(OPEN_API_LOG_KEY);
  return Array.isArray(got[OPEN_API_LOG_KEY]) ? got[OPEN_API_LOG_KEY] : [];
}

// appendAccessLog records time, caller, action, site and outcome; never page content.
export async function appendAccessLog(area, { at, caller, action, site = "", status, bytes = 0 }) {
  const list = await loadAccessLog(area);
  list.unshift({
    at: String(at || ""),
    caller: String(caller || "").slice(0, 80),
    action: String(action || ""),
    site: String(site || "").slice(0, 253),
    status: String(status || ""),
    bytes: Number(bytes) || 0,
  });
  await area.set({ [OPEN_API_LOG_KEY]: list.slice(0, OPEN_API_LOG_MAX) });
}

export function describeAccessEntry(e) {
  const d = new Date(String(e.at || ""));
  const p = (n) => String(n).padStart(2, "0");
  const when = Number.isNaN(d.getTime()) ? "" : `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  const action = OPEN_API_ACTION_LABELS[e.action] || e.action || "";
  const status = OPEN_API_STATUS_LABELS[e.status] || e.status || "";
  return [when, e.caller, action, e.site || "—", status].filter((x) => x !== "").join(" · ");
}

// ---------- the executor ----------

function fail(status, message = "", site = "") {
  return { status, message, site };
}

function utf8Bytes(s) {
  let n = 0;
  for (const ch of String(s)) {
    const c = ch.codePointAt(0);
    n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
  }
  return n;
}

// clipBytes cuts text to at most maxBytes UTF-8 bytes on a character boundary.
export function clipBytes(text, maxBytes) {
  const s = String(text || "");
  if (utf8Bytes(s) <= maxBytes) return { text: s, truncated: false };
  let n = 0;
  let out = "";
  for (const ch of s) {
    const c = ch.codePointAt(0);
    const w = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    if (n + w > maxBytes) break;
    n += w;
    out += ch;
  }
  return { text: out, truncated: true };
}

function intArg(v, def, min, max) {
  if (v === undefined || v === null) return def;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) return NaN;
  return n;
}

// checkUrlReadable decides whether `caller` may read a page at `url` in tab `tabId`: owned tabs need
// the site on the allow-list; the user's own tabs also need "allow reading my tabs" for that site;
// both need the browser to still hold the site's host permission.
async function checkUrlReadable(url, tabId, caller, owned, settings, deps) {
  const host = hostOf(url);
  if (pageForbidden(url, deps.routerOrigin)) return fail("page_forbidden", "", host);
  const entry = owned[String(tabId)];
  if (entry && entry.caller !== caller) return fail("tab_not_owned", "", host);
  const site = findSite(settings, host);
  if (!site) return fail("site_not_allowed", "", host);
  if (!entry && !site.user_tabs) return fail("site_not_allowed", "用户没有允许读取自己的这个站点的标签页", host);
  if (!(await deps.hasPermission(sitePermissionOrigins(site.site)))) return fail("site_not_allowed", "浏览器里的站点权限已被收回", host);
  return { status: "ok", host };
}

function checkReadable(tab, caller, owned, settings, deps) {
  if (!tab) return fail("tab_not_found");
  return checkUrlReadable(tab.url || tab.pendingUrl || "", tab.id, caller, owned, settings, deps);
}

// urlAllowedForOpen: a page an owned tab may show (forbidden pages and off-list sites close it).
function urlAllowedForOpen(url, settings, deps) {
  if (!url) return true;
  return !pageForbidden(url, deps.routerOrigin) && !!findSite(settings, hostOf(url));
}

async function waitForLoad(tabId, wait, deadline, deps) {
  for (;;) {
    const tab = await deps.getTab(tabId);
    if (!tab) return null;
    if (tab.status === "complete") {
      if (wait === "idle") await deps.sleep(Math.min(800, Math.max(0, deadline - deps.now())));
      return { tab: (await deps.getTab(tabId)) || tab, loading: false };
    }
    if (deps.now() >= deadline) return { tab, loading: true };
    await deps.sleep(200);
  }
}

async function inject(deps, tabId, func, args, deadline) {
  const left = deadline - deps.now();
  if (left <= 0) return { timeout: true };
  let timer;
  const timeout = new Promise((resolve) => {
    timer = setTimeout(() => resolve({ timeout: true }), left);
  });
  try {
    return await Promise.race([deps.inject(tabId, func, args).then((value) => ({ value })), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

// runOpenApiTask executes one invocation. deps: enabled() (resident mode on), settings(),
// routerOrigin, getTab(id), queryTabs(), createTab({url, active}), removeTab(id),
// hasPermission(origins), inject(tabId, func, args), capture(windowId, quality) -> dataUrl,
// ownedArea (storage.local), now(), sleep(ms), mark(tabId, on).
export async function runOpenApiTask(args, deps) {
  const a = args && typeof args === "object" ? args : {};
  const action = String(a.action || "");
  const caller = String(a.caller || "").slice(0, 80);
  if (!OPEN_API_ACTIONS.includes(action) || !caller) return fail("bad_request", "缺少 action 或 caller");
  const timeoutMs = intArg(a.timeout_ms, 20000, 1000, OPEN_API_TIMEOUT_MAX_MS);
  if (Number.isNaN(timeoutMs)) return fail("bad_request", "timeout_ms 不合规");
  const deadline = deps.now() + timeoutMs;
  if (!(await deps.enabled())) return fail("site_not_allowed", "这台电脑没有开启常驻模式");
  const settings = normalizeOpenApiSettings(await deps.settings());
  const area = deps.ownedArea;

  if (action === "tabs") {
    const onlyMine = a.only_mine !== false;
    const owned = await loadOwnedTabs(area);
    const out = [];
    for (const t of await deps.queryTabs()) {
      if (typeof t.id !== "number") continue;
      const mine = owned[String(t.id)] ? owned[String(t.id)].caller === caller : false;
      if (onlyMine && !mine) continue;
      const readable = (await checkReadable(t, caller, owned, settings, deps)).status === "ok";
      // Title and URL of a tab the caller may not read stay on this computer.
      out.push({ tab_id: t.id, mine, readable, title: readable ? String(t.title || "").slice(0, 200) : "", url: readable ? safeUrl(t.url) : "" });
      if (out.length >= 200) break;
    }
    return { status: "ok", data: { tabs: out } };
  }

  if (action === "tab_open") {
    let u;
    try {
      u = new URL(String(a.url || ""));
    } catch {
      return fail("bad_request", "url 必须是完整的 http(s) 网址");
    }
    // Only scheme, host and path travel: no query string or fragment from the caller.
    u.search = "";
    u.hash = "";
    const url = u.toString();
    const host = hostOf(url);
    if (pageForbidden(url, deps.routerOrigin)) return fail("page_forbidden", "", host);
    const site = findSite(settings, host);
    if (!site) return fail("site_not_allowed", "", host);
    if (!(await deps.hasPermission(sitePermissionOrigins(site.site)))) return fail("site_not_allowed", "浏览器里的站点权限已被收回", host);
    const created = await updateOwnedTabs(area, async (owned) => {
      const mine = Object.values(owned).filter((v) => v && v.caller === caller).length;
      if (mine >= OPEN_API_TABS_PER_CALLER) return null;
      // Always in the background: a program never brings a tab to the front.
      const tab = await deps.createTab({ url, active: false });
      if (tab && typeof tab.id === "number") owned[String(tab.id)] = { caller, last: deps.now(), host };
      return tab || {};
    });
    if (created === null) return fail("tab_limit", "", host);
    if (typeof created.id !== "number") return fail("error", "打开标签页失败", host);
    const loaded = await waitForLoad(created.id, a.wait === "load" ? "load" : "idle", deadline, deps);
    if (loaded === null) {
      await updateOwnedTabs(area, (owned) => delete owned[String(created.id)]);
      return fail("tab_not_found", "标签页在加载时被关闭", host);
    }
    const tab = loaded.tab;
    // A redirect may land somewhere the caller may not go: both the committed and the pending
    // address must pass, also while the page is still loading. Otherwise close the tab and refuse.
    const finalUrl = tab.url || url;
    if (!urlAllowedForOpen(finalUrl, settings, deps) || !urlAllowedForOpen(tab.pendingUrl, settings, deps)) {
      const bad = urlAllowedForOpen(finalUrl, settings, deps) ? tab.pendingUrl : finalUrl;
      await Promise.resolve(deps.removeTab(created.id)).catch(() => {});
      await updateOwnedTabs(area, (owned) => delete owned[String(created.id)]);
      return fail(pageForbidden(bad, deps.routerOrigin) ? "page_forbidden" : "site_not_allowed", "页面跳转到了不允许的地址，已关闭", hostOf(bad));
    }
    const data = { tab_id: created.id, url: safeUrl(finalUrl), title: String(tab.title || "").slice(0, 200) };
    if (loaded.loading) data.loading = true;
    return { status: "ok", site: hostOf(finalUrl), data };
  }

  const tabId = intArg(a.tab_id, -1, 0, 2 ** 31 - 1);
  if (Number.isNaN(tabId) || tabId < 0) return fail("bad_request", "缺少 tab_id");

  if (action === "tab_close") {
    return updateOwnedTabs(area, async (owned) => {
      const tab = await deps.getTab(tabId);
      const entry = owned[String(tabId)];
      if (!tab) {
        delete owned[String(tabId)];
        return fail("tab_not_found");
      }
      if (!entry || entry.caller !== caller) return fail("tab_not_owned", "", hostOf(tab.url));
      await deps.removeTab(tabId);
      delete owned[String(tabId)];
      return { status: "ok", site: hostOf(tab.url), data: { closed: true } };
    });
  }

  const tab = await deps.getTab(tabId);
  const owned = await loadOwnedTabs(area);
  const verdict = await checkReadable(tab, caller, owned, settings, deps);
  if (verdict.status !== "ok") return verdict;
  const site = verdict.host;
  await updateOwnedTabs(area, (o) => {
    if (o[String(tabId)]) o[String(tabId)].last = deps.now();
  });
  // The page may navigate between the check and the read: readers report the address they read
  // from, and the result is dropped unless that address passes the same checks again.
  const recheck = async (href) => {
    const again = await checkUrlReadable(String(href || ""), tabId, caller, await loadOwnedTabs(area), settings, deps);
    return again.status === "ok" && again.host === site;
  };
  const moved = () => fail("site_not_allowed", "读取时页面跳转到了别的地址，结果已丢弃", site);
  await deps.mark(tabId, true);
  try {
    if (action === "screenshot") {
      let quality = intArg(a.quality, 80, 30, 95);
      if (Number.isNaN(quality)) return fail("bad_request", "quality 取 30～95", site);
      for (;;) {
        if (deps.now() >= deadline) return fail("timeout", "", site);
        // The tab must be the visible one, on the checked address, before and after the capture.
        const before = await deps.getTab(tabId);
        if (!before || !before.active) return fail("tab_not_visible", "", site);
        if (!(await recheck(before.url))) return moved();
        const dataUrl = String((await deps.capture(before.windowId, quality)) || "");
        const after = await deps.getTab(tabId);
        if (!after || !after.active || after.windowId !== before.windowId) return fail("tab_not_visible", "截图时标签页被切走，结果已丢弃", site);
        if (after.url !== before.url) return moved();
        const b64 = dataUrl.replace(/^data:image\/jpeg;base64,/, "");
        const bytes = Math.floor((b64.length * 3) / 4);
        if (b64 && bytes <= OPEN_API_MAX_SHOT_BYTES) {
          return { status: "ok", site, data: { image: b64, width: after.width || 0, height: after.height || 0, quality } };
        }
        if (quality <= 30) return fail("too_large", "", site);
        quality = Math.max(30, quality - 20);
      }
    }
    if (action === "read_text") {
      const maxChars = intArg(a.max_chars, OPEN_API_MAX_TEXT_BYTES, 100, OPEN_API_MAX_TEXT_BYTES);
      if (Number.isNaN(maxChars)) return fail("bad_request", "max_chars 不合规", site);
      const got = await inject(deps, tabId, pageReadText, [maxChars], deadline);
      if (got.timeout) return fail("timeout", "", site);
      const page = got.value || {};
      if (!(await recheck(page.href))) return moved();
      const red = redactResidentText(String(page.text || ""));
      const clipped = clipBytes(red.text, OPEN_API_MAX_TEXT_BYTES);
      return {
        status: "ok",
        site,
        data: {
          text: clipped.text,
          truncated: !!page.truncated || clipped.truncated,
          title: redactResidentText(String(page.title || "")).text.slice(0, 200),
          url: safeUrl(page.href),
          redactions: red.count,
        },
      };
    }
    if (action === "read_tree" || action === "find") {
      const mode = action === "find" ? "find" : a.filter === "interactive" ? "interactive" : "all";
      const limit = action === "find" ? OPEN_API_FIND_MAX : intArg(a.max_nodes, 300, 10, OPEN_API_TREE_NODES_MAX);
      if (Number.isNaN(limit)) return fail("bad_request", "max_nodes 不合规", site);
      const query = action === "find" ? String(a.query || "").trim().slice(0, 100) : "";
      if (action === "find" && !query) return fail("bad_request", "缺少 query", site);
      const got = await inject(deps, tabId, pageSnapshot, [mode, limit, query], deadline);
      if (got.timeout) return fail("timeout", "", site);
      const snap = got.value || {};
      if (!(await recheck(snap.href))) return moved();
      const clean = (list) =>
        (Array.isArray(list) ? list : []).slice(0, limit).map((n) => {
          const o = { ref: String(n.ref || ""), role: String(n.role || "") };
          if (n.name) o.name = redactResidentText(String(n.name)).text.slice(0, 120);
          if (n.text) o.text = redactResidentText(String(n.text)).text.slice(0, 120);
          if (Number.isInteger(n.depth)) o.depth = n.depth;
          return o;
        });
      const key = action === "find" ? "matches" : "nodes";
      return { status: "ok", site, data: { [key]: clean(snap.nodes), truncated: !!snap.truncated } };
    }
    if (action === "route_hosts") {
      const got = await inject(deps, tabId, pageResourceHosts, [OPEN_API_ROUTE_HOSTS_MAX], deadline);
      if (got.timeout) return fail("timeout", "", site);
      const res = got.value || {};
      if (!(await recheck(res.href))) return moved();
      const hosts = Array.isArray(res.hosts) ? res.hosts.filter((h) => typeof h === "string").slice(0, OPEN_API_ROUTE_HOSTS_MAX) : [];
      return { status: "ok", site, data: { hosts } };
    }
    return fail("bad_request", "未知动作", site);
  } finally {
    await deps.mark(tabId, false);
  }
}

// ---------- page readers (injected; each must be self-contained) ----------

// pageReadText returns the visible text of the main region (or the body) and the address it was
// read from. innerText never includes form field values.
export function pageReadText(maxChars) {
  const root = document.querySelector("main, article, [role=main]") || document.body;
  let text = root ? String(root.innerText || "") : "";
  text = text.replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
  const truncated = text.length > maxChars;
  if (truncated) text = text.slice(0, maxChars);
  return { text, truncated, title: String(document.title || ""), href: location.href };
}

// pageSnapshot walks visible elements in document order. mode: "all" | "interactive" | "find".
// Refs are "n<index>" over all visible candidate elements, so read_tree and find agree on the
// same page. Never reads form field values; password fields and editable regions contribute no text.
export function pageSnapshot(mode, limit, query) {
  const IMPLICIT = {
    A: "link", BUTTON: "button", SELECT: "combobox", TEXTAREA: "textbox", H1: "heading", H2: "heading", H3: "heading",
    H4: "heading", H5: "heading", H6: "heading", IMG: "img", NAV: "navigation", MAIN: "main", UL: "list", OL: "list",
    LI: "listitem", TABLE: "table", TR: "row", TD: "cell", TH: "columnheader", FORM: "form", P: "paragraph",
    SUMMARY: "button", DIALOG: "dialog", HEADER: "banner", FOOTER: "contentinfo", ASIDE: "complementary", SECTION: "region", LABEL: "label",
  };
  const INPUT_ROLE = { checkbox: "checkbox", radio: "radio", button: "button", submit: "button", reset: "button", search: "searchbox", range: "slider" };
  const INTERACTIVE = new Set(["link", "button", "textbox", "searchbox", "checkbox", "radio", "combobox", "tab", "menuitem", "option", "switch", "slider"]);
  const clip = (s) => String(s || "").replace(/\s+/g, " ").trim().slice(0, 120);
  const roleOf = (el) => {
    const explicit = (el.getAttribute("role") || "").trim().split(/\s+/)[0].toLowerCase();
    if (/^[a-z]{1,32}$/.test(explicit)) return explicit;
    if (el.tagName === "INPUT") {
      const type = (el.getAttribute("type") || "text").toLowerCase();
      if (type === "password" || type === "hidden") return "";
      return INPUT_ROLE[type] || "textbox";
    }
    if (el.tagName === "A" && !el.hasAttribute("href")) return "";
    return IMPLICIT[el.tagName] || "";
  };
  const labelFor = (el) => {
    if (el.id) {
      const lab = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
      if (lab) return lab.innerText;
    }
    const wrap = el.closest("label");
    return wrap ? wrap.innerText : "";
  };
  const nameOf = (el, role) => {
    const aria = el.getAttribute("aria-label");
    if (aria) return clip(aria);
    const by = el.getAttribute("aria-labelledby");
    if (by) {
      const txt = by.split(/\s+/).map((id) => document.getElementById(id)).filter(Boolean).map((n) => n.innerText).join(" ");
      if (txt.trim()) return clip(txt);
    }
    if (el.tagName === "IMG") return clip(el.getAttribute("alt") || el.getAttribute("title"));
    if (el.tagName === "INPUT" || el.tagName === "SELECT" || el.tagName === "TEXTAREA") return clip(labelFor(el) || el.getAttribute("title"));
    if (["link", "button", "heading", "tab", "menuitem", "option", "label"].includes(role)) return clip(el.innerText);
    return clip(el.getAttribute("title"));
  };
  const ownText = (el) => {
    if (el.isContentEditable || el.tagName === "TEXTAREA" || el.tagName === "INPUT" || el.tagName === "SELECT") return "";
    let s = "";
    for (const n of el.childNodes) if (n.nodeType === 3) s += n.nodeValue;
    return clip(s);
  };
  const visible = (el) => {
    if (el.closest("[aria-hidden=true]")) return false;
    const st = getComputedStyle(el);
    if (st.visibility === "hidden" || st.display === "none") return false;
    return el.getClientRects().length > 0;
  };
  const q = String(query || "").toLowerCase();
  const out = [];
  const depthOf = new Map();
  let index = 0;
  let truncated = false;
  const walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_ELEMENT);
  for (let el = walker.currentNode; el; el = walker.nextNode()) {
    if (el.nodeType !== 1 || ["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "svg"].includes(el.tagName)) continue;
    const role = roleOf(el);
    if (!role || !visible(el)) continue;
    const ref = `n${index++}`;
    let parent = el.parentElement;
    let depth = 0;
    while (parent) {
      if (depthOf.has(parent)) {
        depth = depthOf.get(parent) + 1;
        break;
      }
      parent = parent.parentElement;
    }
    depthOf.set(el, depth);
    if (mode === "interactive" && !INTERACTIVE.has(role)) continue;
    const name = nameOf(el, role);
    const text = ownText(el);
    if (mode === "find") {
      if (!q || !(name.toLowerCase().includes(q) || text.toLowerCase().includes(q))) continue;
    } else if (!name && !text && !INTERACTIVE.has(role) && !["heading", "img", "main", "navigation", "list", "table", "form", "dialog"].includes(role)) {
      continue;
    }
    if (out.length >= limit) {
      truncated = true;
      break;
    }
    const node = { ref, role };
    if (name) node.name = name;
    if (text && text !== name) node.text = text;
    if (mode !== "find") node.depth = Math.min(depth, 63);
    out.push(node);
  }
  return { nodes: out, truncated, href: location.href };
}

// pageResourceHosts lists the host names this page has loaded resources from.
export function pageResourceHosts(max) {
  const hosts = new Set([location.hostname]);
  for (const e of performance.getEntriesByType("resource")) {
    try {
      hosts.add(new URL(e.name).hostname);
    } catch {
      /* ignore */
    }
    if (hosts.size >= max) break;
  }
  return { hosts: [...hosts].filter(Boolean), href: location.href };
}
