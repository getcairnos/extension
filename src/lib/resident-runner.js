// Runs one resident read-only template (Issue #403 PR-R2).
//
// Opens the template URL in an inactive background tab, waits for it to load, performs the
// template's view-only clicks (if any), reads only document.body.innerText, parses the figures
// and always closes the tab. It never types, submits or retries: a sign-in page, captcha or a URL
// outside the template whitelist ends the run with need_login / need_human / page_changed. One
// run is capped at RESIDENT_MAX_RUN_MS.
//
// A click on a step marked `data` is confirmed before the figures are read (#405 / #415): the
// expected label must show, no loading indicator may be visible, the DOM must have been quiet for
// QUIET_MS, and either a figure changed or a request on one of the template's data paths was sent
// and finished after the click. Otherwise the run ends with not_refreshed and no figures.
//
// Browser calls come in through `deps` so the flow can be tested in Node:
//   createTab(url) -> {id}             getTab(id) -> {url, pendingUrl, status, title} | null
//   removeTab(id)                      readPage(id) -> {href, title, text, settle:{busy, quietMs, requests}}
//   clickControl(id, step) -> {found, clicked, refused, href}
//   isAuthorized(template) -> bool     trackTab(id) / untrackTab(id)
//   now() -> ms                        sleep(ms)

import {
  buildResidentResult,
  classifyResidentUrl,
  clickTextDenied,
  evaluateResidentPage,
  parseResidentFields,
  gateResidentPage,
  getResidentTemplate,
  RESIDENT_CLICK_DENY,
  RESIDENT_MAX_RUN_MS,
} from "./resident-templates.js";
import { createResidentSession, dataRequestsSeenOn } from "./resident-engine.js";

// How long one click may take to change the page and, for data steps, refresh the figures.
export const STEP_WAIT_MS = 8 * 1000;
// The DOM must have been quiet this long before a data step counts as settled.
export const QUIET_MS = 600;
// After the page shows its labels, give late-loading figures this long before page_changed.
const SETTLE_MS = 15 * 1000;

// Injected into the tab: visible text, URL and title, plus settle state: whether a loading
// indicator is visible, how long the DOM has been quiet, and the same-origin paths (no query) of
// fetch/XHR requests that started after the last resident click and have finished.
// Self-contained, since it is serialized into the page.
export function readVisibleText(maxChars) {
  const body = document.body;
  const st = globalThis.__cairnResidentSettle || (globalThis.__cairnResidentSettle = { clickAt: performance.now(), lastMutation: performance.now(), mo: null });
  if (!st.mo && body) {
    try {
      performance.setResourceTimingBufferSize(1000);
    } catch {}
    st.mo = new MutationObserver(() => {
      st.lastMutation = performance.now();
    });
    st.mo.observe(body, { childList: true, characterData: true, subtree: true });
  }
  const visible = (el) => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== "hidden";
  const busyClass = /skeleton|loading|spinner|spinning|-spin$/i;
  const notBusyClass = /container|nested|wrapper|loaded|done/i;
  let busy = false;
  for (const el of document.querySelectorAll('[aria-busy="true"],[role="progressbar"],[class*="skeleton" i],[class*="loading" i],[class*="spin" i]')) {
    if (!visible(el)) continue;
    const marked = el.getAttribute("aria-busy") === "true" || el.getAttribute("role") === "progressbar";
    const tokens = String(el.getAttribute("class") || "").split(/\s+/);
    if (marked || tokens.some((t) => busyClass.test(t) && !notBusyClass.test(t))) {
      busy = true;
      break;
    }
  }
  const requests = [];
  for (const e of performance.getEntriesByType("resource")) {
    if (e.initiatorType !== "fetch" && e.initiatorType !== "xmlhttprequest") continue;
    if (e.startTime < st.clickAt || !(e.responseEnd > 0)) continue;
    let u = null;
    try {
      u = new URL(e.name);
    } catch {
      continue;
    }
    if (u.origin !== location.origin) continue;
    requests.push(u.pathname.slice(0, 200));
    if (requests.length >= 30) break;
  }
  return {
    href: location.href,
    title: document.title,
    text: body ? String(body.innerText || "").slice(0, maxChars) : "",
    settle: { busy, quietMs: Math.round(performance.now() - st.lastMutation), requests },
  };
}

// Injected into the tab: clicks one visible view-only control named by its exact visible text
// (or text prefix). Self-contained, since it is serialized into the page. Refuses links, form
// submits, inputs and any control whose text matches the deny list.
export function clickResidentControl(step, denySource) {
  const norm = (el) => String(el.innerText || el.textContent || "").replace(/\s+/g, " ").trim();
  const selector = "button,[role=button],[role=option],[role=tab],[role=menuitemradio],[role=radio]";
  const visible = [...document.querySelectorAll(selector)].filter((el) => el.getClientRects().length > 0);
  const matches = visible.filter((el) => (step.prefix ? norm(el).startsWith(step.text) : norm(el) === step.text));
  if (!matches.length) return { found: false, clicked: false, refused: false, href: location.href };
  const el = matches[0];
  const text = norm(el);
  const deny = new RegExp(denySource, "i");
  const isLink = !!el.closest("a[href]");
  const isSubmit = (el.tagName === "BUTTON" && String(el.getAttribute("type") || "").toLowerCase() === "submit") || el.tagName === "INPUT";
  if (deny.test(text) || isLink || isSubmit) return { found: true, clicked: false, refused: true, href: location.href };
  // Requests that settle this click are only those started after it.
  const st = globalThis.__cairnResidentSettle || (globalThis.__cairnResidentSettle = { clickAt: 0, lastMutation: 0, mo: null });
  st.clickAt = performance.now();
  st.lastMutation = st.clickAt;
  for (const type of ["pointerdown", "mousedown", "pointerup", "mouseup", "click"]) {
    const Ev = type.startsWith("pointer") && typeof PointerEvent === "function" ? PointerEvent : MouseEvent;
    el.dispatchEvent(new Ev(type, { bubbles: true, cancelable: true, view: window, button: 0 }));
  }
  return { found: true, clicked: true, refused: false, href: location.href };
}

// dataRequestsSeen counts finished requests on the template's registered data paths. Polling,
// analytics and heartbeat calls on other paths never count; a template with no data paths gets 0.
export function dataRequestsSeen(template, requests) {
  return dataRequestsSeenOn(template && template.dataPaths, requests);
}

// figuresKey is a comparable snapshot of the template's figures on a page ("" when none parse).
export function figuresKey(template, text) {
  const { values } = parseResidentFields(template, text);
  return values.map((v) => `${v.key}=${v.value}`).join(";");
}

export async function runResidentTemplate(args, deps) {
  const a = args && typeof args === "object" ? args : {};
  const templateId = String(a.template_id || "");
  const runId = String(a.run_id || "");
  const startedAt = deps.now();
  const steps = [];
  const result = (status, extra = {}) => ({
    done: buildResidentResult({
      status,
      templateId,
      runId,
      readAt: new Date(deps.now()).toISOString(),
      steps,
      ...extra,
    }),
  });

  const template = getResidentTemplate(templateId);
  if (!template) return result("not_authorized", { note: "不在扩展内置白名单里的模板，拒绝执行" }).done;
  let authorized = false;
  try {
    authorized = !!(await deps.isAuthorized(template));
  } catch {
    authorized = false;
  }
  if (!authorized) return result("not_authorized", { note: `本机未允许“${template.name}”，请在扩展设置页点“允许”` }).done;

  const deadline = startedAt + RESIDENT_MAX_RUN_MS;
  const session = createResidentSession(deps, {
    classify: (url) => classifyResidentUrl(template, url),
    gate: (text) => gateResidentPage(template, text),
    deadline,
  });
  const fromTerminal = (t) => result(t.status, { pageTitle: t.pageTitle, note: t.note });
  const readWhen = async (until, accept) => {
    const r = await session.readWhen(until, accept);
    return r.terminal ? fromTerminal(r.terminal) : r;
  };

  try {
    const opened = await session.open(template.url);
    if (opened) return fromTerminal(opened.terminal).done;

    // 1. Wait until the page has rendered.
    const first = await readWhen(deadline, () => true);
    if (first.done) return first.done;
    if (first.expired) {
      return result("timeout", { pageTitle: session.lastTitle, note: `${Math.round(RESIDENT_MAX_RUN_MS / 1000)} 秒内页面没有加载出来` }).done;
    }

    // A data step whose view already shows on the freshly loaded page cannot change the figures
    // (the site does not refetch on re-selecting the current option), so settling is enough.
    const loadedText = first.page.text;

    // 2. View-only clicks, each followed by a check that the page changed as expected.
    for (const step of template.steps) {
      const record = { text: step.text, result: "ok" };
      steps.push(record);
      const before = session.lastPage ? figuresKey(template, session.lastPage.text) : "";
      const inViewAtLoad = !!step.data && new RegExp(step.expect).test(loadedText);
      const clickedAt = deps.now();
      if (clickTextDenied(step.text)) return result("error", { note: `模板步骤“${step.text}”命中禁点词，已拒绝` }).done;
      let click = null;
      try {
        click = await deps.clickControl(session.tabId, { text: step.text, prefix: !!step.prefix }, RESIDENT_CLICK_DENY);
      } catch {
        click = null;
      }
      if (click && click.href) {
        const left = session.check(click.href, session.lastTitle);
        if (left) return fromTerminal(left.terminal).done;
      }
      if (click && click.refused) {
        record.result = "refused";
        return result("page_changed", { pageTitle: session.lastTitle, note: `“${step.text}”不是可点的查看类控件，已拒绝点击` }).done;
      }
      if (!click || !click.found) {
        if (step.optional) {
          record.result = "skipped";
          continue;
        }
        record.result = "not_found";
        return result("page_changed", { pageTitle: session.lastTitle, note: `页面上没找到“${step.text}”，页面可能改版了` }).done;
      }
      const re = new RegExp(step.expect);
      let sawExpect = false;
      let changed = false;
      let requests = 0;
      const after = await readWhen(deps.now() + STEP_WAIT_MS, (text, settle) => {
        if (!re.test(text)) return false;
        sawExpect = true;
        if (!step.data) return true;
        changed = figuresKey(template, text) !== before;
        requests = dataRequestsSeen(template, settle.requests);
        if (settle.busy) return false;
        if (typeof settle.quietMs === "number" && settle.quietMs < QUIET_MS) return false;
        return changed || requests > 0 || inViewAtLoad;
      });
      if (step.data) record.settle = { changed, requests, ms: deps.now() - clickedAt };
      if (after.done) return after.done;
      if (after.expired) {
        if (deps.now() >= deadline) return result("timeout", { pageTitle: session.lastTitle, note: "60 秒内没有完成查看步骤" }).done;
        if (sawExpect && step.data) {
          record.result = "not_refreshed";
          return result("not_refreshed", {
            pageTitle: session.lastTitle,
            note: `点了“${step.text}”后 ${Math.round(STEP_WAIT_MS / 1000)} 秒内没确认数据刷新，数据可能未刷新，未回数字`,
          }).done;
        }
        record.result = "page_changed";
        return result("page_changed", { pageTitle: session.lastTitle, note: `点了“${step.text}”后页面没有按预期变化，页面可能改版了` }).done;
      }
    }

    // 3. Parse. Parts of a page render at different times (a side bar before the main card), so
    // wait for every field; after SETTLE_MS hand back whatever was read.
    // Two reads in a row (POLL_MS apart) must agree, with no loading indicator showing.
    let last = null;
    let prevKey = null;
    const parsed = await readWhen(deps.now() + SETTLE_MS, (text, settle) => {
      last = evaluateResidentPage(template, text);
      const key = last.status === "ok" ? figuresKey(template, text) : null;
      const stable = key !== null && key === prevKey && !settle.busy;
      prevKey = key;
      return last.status === "ok" && last.missing.length === 0 && stable;
    });
    if (parsed.done) return parsed.done;
    if (last && last.status === "ok") {
      const note = last.missing.length ? `未读到：${last.missing.join("、")}` : "";
      return result("ok", { values: last.values, pageTitle: session.lastTitle, note }).done;
    }
    if (last && last.wrongView && last.wrongView.length) {
      return result("page_changed", { pageTitle: session.lastTitle, note: "页面显示的范围或筛选条件不是模板要求的，未读取" }).done;
    }
    if (!session.loaded) return result("timeout", { pageTitle: session.lastTitle, note: "60 秒内页面没有加载出来" }).done;
    return result("page_changed", { pageTitle: session.lastTitle, note: "页面已加载，但按模板规则没找到数字，页面可能改版了" }).done;
  } catch (err) {
    return result("error", { note: (err && err.message) || "执行异常" }).done;
  } finally {
    await session.close();
  }
}
