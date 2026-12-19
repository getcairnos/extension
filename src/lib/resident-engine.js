// Shared engine of the resident runners (#403 read_template, #415 inspect_site).
//
// One session owns one inactive background tab: it opens it, polls it until the caller accepts
// what it reads, stops at sign-in pages, captchas and URLs outside the caller's whitelist, and
// always closes the tab. The callers decide what to click and what to read; the engine never
// types, submits or retries.
//
// deps (browser calls, injected so the flow can be tested in Node):
//   createTab(url) -> {id}     getTab(id) -> {url, pendingUrl, status, title} | null
//   removeTab(id)              readPage(id) -> {href, title, text, settle}
//   trackTab(id)               untrackTab(id)
//   now() -> ms                sleep(ms)

import { shortUrl } from "./resident-templates.js";

export const POLL_MS = 1000;

// createResidentSession: classify(url) -> "allowed" | "pending" | "login" | "off" | "forbidden";
// gate(text) -> "ready" | "loading" | "need_login" | "need_human". Terminal outcomes come back
// as {terminal: {status, note, pageTitle, reason}}; reason is left_origin, forbidden_path,
// login_page, captcha or tab_closed.
export function createResidentSession(deps, { classify, gate, deadline }) {
  const s = {
    tabId: null,
    lastTitle: "",
    lastPage: null,
    loaded: false,
  };

  const leave = (where, url, title) => {
    if (where === "login") {
      return { terminal: { status: "need_login", reason: "login_page", pageTitle: title || "", note: `跳到了登录页 ${shortUrl(url)}，请在这台电脑上登录` } };
    }
    if (where === "forbidden") {
      return { terminal: { status: "page_changed", reason: "forbidden_path", pageTitle: title || "", note: `跳到了不允许查看的页面 ${shortUrl(url)}，未读取` } };
    }
    return { terminal: { status: "page_changed", reason: "left_origin", pageTitle: title || "", note: `跳到了白名单外的网址 ${shortUrl(url)}，未读取` } };
  };

  // check classifies a URL the page reported (after a click or a read).
  s.check = (url, title) => {
    const where = classify(url);
    if (where === "allowed" || where === "pending") return null;
    return leave(where, url, title);
  };

  s.open = async (url) => {
    const tab = await deps.createTab(url);
    s.tabId = tab && typeof tab.id === "number" ? tab.id : null;
    if (s.tabId === null) return { terminal: { status: "error", reason: "tab_closed", pageTitle: "", note: "没能打开后台标签页" } };
    await deps.trackTab(s.tabId);
    return null;
  };

  // readWhen polls the tab until accept(text, settle, page) says yes (returns {page}) or a
  // terminal state is reached. Returns {expired: true} at `until` (or the run deadline).
  s.readWhen = async (until, accept) => {
    while (deps.now() < Math.min(until, deadline)) {
      const cur = await deps.getTab(s.tabId);
      if (!cur) return { terminal: { status: "error", reason: "tab_closed", pageTitle: s.lastTitle, note: "后台标签页被关闭" } };
      const url = cur.url || cur.pendingUrl || "";
      const where = classify(url);
      if (where === "login" || where === "off" || where === "forbidden") return leave(where, url, cur.title);
      if (where === "pending" || cur.status !== "complete") {
        await deps.sleep(POLL_MS);
        continue;
      }
      s.loaded = true;
      let page = null;
      try {
        page = await deps.readPage(s.tabId);
      } catch {
        page = null;
      }
      if (page) {
        // The page may have navigated between getTab and the read: check the URL it reported.
        const whereRead = classify(page.href);
        if (whereRead !== "allowed") return leave(whereRead === "pending" ? "off" : whereRead, page.href, page.title);
        s.lastTitle = page.title || "";
        const g = gate(page.text);
        if (g === "need_human") {
          return { terminal: { status: "need_human", reason: "captcha", pageTitle: s.lastTitle, note: "页面要求人机验证，请在这台电脑上处理，扩展不会尝试绕过" } };
        }
        if (g === "need_login") return { terminal: { status: "need_login", reason: "login_page", pageTitle: s.lastTitle, note: "页面显示登录界面，请在这台电脑上登录" } };
        s.lastPage = page;
        if (g === "ready" && accept(page.text, page.settle || {}, page)) return { page };
      }
      await deps.sleep(POLL_MS);
    }
    return { expired: true };
  };

  s.close = async () => {
    if (s.tabId === null) return;
    const id = s.tabId;
    await Promise.resolve()
      .then(() => deps.removeTab(id))
      .catch(() => {});
    await Promise.resolve()
      .then(() => deps.untrackTab(id))
      .catch(() => {});
  };

  return s;
}

// figuresChanged-style helpers shared by both runners.

// dataRequestsSeenOn counts finished requests on registered data paths. Polling, analytics and
// heartbeat calls on other paths never count; no registered paths means 0.
export function dataRequestsSeenOn(dataPaths, requests) {
  const paths = Array.isArray(dataPaths) ? dataPaths : [];
  if (!paths.length) return 0;
  return (Array.isArray(requests) ? requests : []).filter((p) => typeof p === "string" && paths.some((d) => p.startsWith(d))).length;
}
