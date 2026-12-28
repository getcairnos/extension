// Track-B (browser-side) monitor task runner & lightweight auth_expired alert state.
// Reuses the browser's native session without ever reading or transmitting cookies/tokens.

import { runDeclarativeExtract, validateMonitorRecipe } from "./monitor-recipe.js";
import { MONITOR_AUTH_ALERTS_KEY, MONITOR_TABS_KEY } from "./storage-keys.js";

export { MONITOR_AUTH_ALERTS_KEY, MONITOR_TABS_KEY };
export const MONITOR_DEFAULT_TIMEOUT_MS = 10_000;
const POLL_INTERVAL_MS = 250;

const LOGIN_PATH_RE = /\/(?:login|signin|sign_in|sign-in|auth|oauth|sso|servicelogin|session\/new)(?:\/|\?|$)/i;
const LOGIN_HOST_RE = /^(?:accounts|login|auth|sso|signin)\./i;
const LOGIN_TEXT_RE = /(?:<input[^>]+type\s*=\s*["']?password["']?|sign\s*in\s*to\s*continue|log\s*in\s*to\s*your\s*account|请登录|账号登录|验证码登录)/i;

export function looksLikeLoginRedirect(targetUrl, finalUrl, status = 200, bodyText = "") {
  if (status === 401 || status === 403) return true;
  if (finalUrl && targetUrl) {
    try {
      const t = new URL(targetUrl);
      const f = new URL(finalUrl);
      const targetWasLogin = LOGIN_PATH_RE.test(t.pathname) || LOGIN_HOST_RE.test(t.hostname);
      if (!targetWasLogin && (LOGIN_PATH_RE.test(f.pathname) || LOGIN_HOST_RE.test(f.hostname))) {
        return true;
      }
    } catch {
      /* ignore */
    }
  }
  if (bodyText && LOGIN_TEXT_RE.test(String(bodyText).slice(0, 8000))) {
    return true;
  }
  return false;
}

// Self-contained injectable declarative extractor for silent_tab and popup Dry-Run.
// SECURITY INVARIANT: never reads document.cookie, localStorage, sessionStorage, or form values.
export function extractInPageForMonitor(extractRules, waitSelector = "") {
  if (waitSelector) {
    try {
      if (!document.querySelector(waitSelector)) {
        return {
          ready: false,
          href: typeof location !== "undefined" ? location.href : "",
          title: typeof document !== "undefined" ? document.title || "" : "",
          values: {},
          matchedCount: 0,
          hasPasswordInput: Boolean(document.querySelector('input[type="password"]')),
        };
      }
    } catch {
      /* invalid waitSelector -> proceed to extract */
    }
  }

  const values = {};
  let matchedCount = 0;

  for (const rule of Array.isArray(extractRules) ? extractRules : []) {
    if (!rule || !rule.key || !rule.selector) continue;
    let el = null;
    try {
      el = document.querySelector(rule.selector);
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

    if (raw !== null && raw !== undefined && rule.regex) {
      try {
        const m = String(raw).match(new RegExp(rule.regex));
        raw = m ? (m[1] !== undefined ? m[1] : m[0]) : null;
      } catch {
        raw = null;
      }
    }

    let finalVal = null;
    if (raw !== null && raw !== undefined) {
      const vt = rule.value_type || "string";
      if (vt === "number") {
        const cleaned = String(raw).replace(/[,，\s$¥€£]/g, "");
        const numMatch = cleaned.match(/[-+]?\d+(?:\.\d+)?/);
        const n = numMatch ? Number(numMatch[0]) : NaN;
        finalVal = Number.isFinite(n) ? n : null;
      } else if (vt === "boolean") {
        const s = String(raw).trim().toLowerCase();
        if (s) {
          if (["true", "1", "yes", "on", "active", "enabled", "ok", "正常", "已开启"].includes(s)) finalVal = true;
          else if (["false", "0", "no", "off", "inactive", "disabled", "异常", "已关闭"].includes(s)) finalVal = false;
          else finalVal = Boolean(s);
        }
      } else {
        const s = String(raw).replace(/\s+/g, " ").trim();
        finalVal = s ? s.slice(0, 500) : null;
      }
    }

    values[rule.key] = finalVal;
    if (finalVal !== null && finalVal !== undefined && finalVal !== "") matchedCount += 1;
  }

  return {
    ready: true,
    href: typeof location !== "undefined" ? location.href : "",
    title: typeof document !== "undefined" ? document.title || "" : "",
    values,
    matchedCount,
    hasPasswordInput: Boolean(document.querySelector('input[type="password"]')),
  };
}

export async function runBrowserMonitorTask(rawRecipe, deps = {}) {
  const checked = validateMonitorRecipe(rawRecipe);
  const recipeId = (rawRecipe && rawRecipe.meta && rawRecipe.meta.id) || "";
  if (!checked.ok) {
    return {
      recipe_id: recipeId,
      status: "selector_broken",
      values: {},
      error_hint: checked.errors.join("；"),
    };
  }
  const recipe = checked.recipe;
  const strategy = recipe.runner.browser_strategy || "fetch";
  const now = deps.now || (() => Date.now());
  const sleep = deps.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const timeoutMs = Number(deps.timeoutMs) > 0 ? Number(deps.timeoutMs) : MONITOR_DEFAULT_TIMEOUT_MS;

  if (strategy === "fetch") {
    const fetchImpl = deps.fetchImpl || globalThis.fetch;
    if (typeof fetchImpl !== "function") {
      return { recipe_id: recipe.meta.id, status: "network_error", values: {}, error_hint: "fetch 不可用" };
    }
    const ctrl = typeof AbortController === "function" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
    let resp;
    let bodyText = "";
    try {
      const init = {
        method: recipe.source.method || "GET",
        headers: recipe.source.headers ? { ...recipe.source.headers } : undefined,
        credentials: "include",
        redirect: "follow",
        cache: "no-store",
        ...(ctrl ? { signal: ctrl.signal } : {}),
      };
      if (init.method === "POST" && recipe.source.body !== undefined) {
        init.body = recipe.source.body;
      }
      resp = await fetchImpl(recipe.source.url, init);
      const finalUrl = String((resp && resp.url) || recipe.source.url);
      const status = Number((resp && resp.status) || 0);
      if (looksLikeLoginRedirect(recipe.source.url, finalUrl, status)) {
        return {
          recipe_id: recipe.meta.id,
          status: "auth_expired",
          values: {},
          error_hint: status === 401 || status === 403 ? `HTTP ${status} 登录态已过期` : "已跳转至登录页，需要刷新登录态",
        };
      }
      if (!resp.ok) {
        return {
          recipe_id: recipe.meta.id,
          status: "network_error",
          values: {},
          error_hint: `HTTP ${status}`,
        };
      }
      bodyText = await resp.text();
    } catch (err) {
      const isAbort = Boolean((err && err.name === "AbortError") || (ctrl && ctrl.signal && ctrl.signal.aborted));
      return {
        recipe_id: recipe.meta.id,
        status: "network_error",
        values: {},
        error_hint: isAbort ? "请求超时" : String((err && err.message) || "网络请求失败").slice(0, 200),
      };
    } finally {
      if (timer !== null) clearTimeout(timer);
    }

    const finalUrl = String((resp && resp.url) || recipe.source.url);
    const status = Number((resp && resp.status) || 0);

    const extracted = runDeclarativeExtract({
      type: recipe.source.type,
      text: bodyText,
      extract: recipe.extract,
    });
    if (extracted.matchedCount === 0) {
      if (looksLikeLoginRedirect(recipe.source.url, finalUrl, status, bodyText)) {
        return {
          recipe_id: recipe.meta.id,
          status: "auth_expired",
          values: {},
          error_hint: "页面呈现登录界面，登录态已过期",
        };
      }
      return {
        recipe_id: recipe.meta.id,
        status: "selector_broken",
        values: extracted.values,
        error_hint: "所有字段均未提取到有效值",
      };
    }
    return {
      recipe_id: recipe.meta.id,
      status: "ok",
      values: extracted.values,
      error_hint: "",
    };
  }

  // silent_tab strategy
  const { createTab, getTab, removeTab, execInTab, trackTab, untrackTab } = deps;
  if (typeof createTab !== "function" || typeof getTab !== "function" || typeof removeTab !== "function" || typeof execInTab !== "function") {
    return {
      recipe_id: recipe.meta.id,
      status: "network_error",
      values: {},
      error_hint: "silent_tab 执行依赖未就绪",
    };
  }

  let tabId = null;
  try {
    const tab = await createTab(recipe.source.url);
    tabId = tab && typeof tab.id === "number" ? tab.id : null;
    if (tabId === null) {
      return { recipe_id: recipe.meta.id, status: "network_error", values: {}, error_hint: "创建后台标签页失败" };
    }
    if (typeof trackTab === "function") await trackTab(tabId);

    const deadline = now() + timeoutMs;
    // Wait for tab load complete
    let latestTab = null;
    while (now() < deadline) {
      latestTab = await getTab(tabId);
      if (!latestTab) {
        return { recipe_id: recipe.meta.id, status: "network_error", values: {}, error_hint: "后台标签页已意外关闭" };
      }
      if (looksLikeLoginRedirect(recipe.source.url, latestTab.url || "", 200)) {
        return { recipe_id: recipe.meta.id, status: "auth_expired", values: {}, error_hint: "已跳转至登录页，需要刷新登录态" };
      }
      if (latestTab.status === "complete") break;
      await sleep(POLL_INTERVAL_MS);
    }

    // Poll wait_selector and extract declaratively
    let lastExec = null;
    while (true) {
      lastExec = await execInTab(tabId, extractInPageForMonitor, [recipe.extract, recipe.runner.wait_selector || ""]);
      if (lastExec && looksLikeLoginRedirect(recipe.source.url, lastExec.href || "", 200)) {
        return { recipe_id: recipe.meta.id, status: "auth_expired", values: {}, error_hint: "已跳转至登录页，需要刷新登录态" };
      }
      if (lastExec && lastExec.ready) break;
      if (now() >= deadline) break;
      await sleep(POLL_INTERVAL_MS);
    }

    if (!lastExec) {
      return { recipe_id: recipe.meta.id, status: "network_error", values: {}, error_hint: "页面提取脚本未返回结果" };
    }
    if (lastExec.matchedCount === 0) {
      if (lastExec.hasPasswordInput) {
        return { recipe_id: recipe.meta.id, status: "auth_expired", values: {}, error_hint: "页面出现密码输入框，登录态已过期" };
      }
      return {
        recipe_id: recipe.meta.id,
        status: "selector_broken",
        values: lastExec.values || {},
        error_hint: recipe.runner.wait_selector && !lastExec.ready ? "等待目标元素超时" : "所有字段均未提取到有效值",
      };
    }
    return {
      recipe_id: recipe.meta.id,
      status: "ok",
      values: lastExec.values || {},
      error_hint: "",
    };
  } catch (err) {
    return {
      recipe_id: recipe.meta.id,
      status: "network_error",
      values: {},
      error_hint: String((err && err.message) || "后台采集异常").slice(0, 200),
    };
  } finally {
    if (tabId !== null) {
      try {
        if (typeof untrackTab === "function") await untrackTab(tabId);
      } catch {
        /* ignore */
      }
      try {
        await removeTab(tabId);
      } catch {
        /* ignore */
      }
    }
  }
}

// ---------- Lightweight auth_expired alert persistence (no popups) ----------

export async function loadMonitorAuthAlerts(storage = chrome.storage.local) {
  const got = await storage.get(MONITOR_AUTH_ALERTS_KEY);
  const list = got && got[MONITOR_AUTH_ALERTS_KEY];
  return Array.isArray(list) ? list : [];
}

export async function recordMonitorAuthAlert(alert, storage = chrome.storage.local) {
  if (!alert || !alert.recipe_id) return loadMonitorAuthAlerts(storage);
  const current = await loadMonitorAuthAlerts(storage);
  const filtered = current.filter((item) => item && item.recipe_id !== alert.recipe_id);
  const next = [
    {
      recipe_id: String(alert.recipe_id),
      name: String(alert.name || alert.recipe_id).slice(0, 80),
      url: String(alert.url || ""),
      detected_at: alert.detected_at || new Date().toISOString(),
    },
    ...filtered,
  ].slice(0, 20);
  await storage.set({ [MONITOR_AUTH_ALERTS_KEY]: next });
  return next;
}

export async function clearMonitorAuthAlert(recipeId, storage = chrome.storage.local) {
  const current = await loadMonitorAuthAlerts(storage);
  const next = current.filter((item) => item && item.recipe_id !== recipeId);
  await storage.set({ [MONITOR_AUTH_ALERTS_KEY]: next });
  return next;
}

// ---------- Leftover silent tab tracking across SW restarts ----------

export async function trackMonitorTab(sessionArea, tabId) {
  const got = await sessionArea.get(MONITOR_TABS_KEY);
  const list = Array.isArray(got && got[MONITOR_TABS_KEY]) ? got[MONITOR_TABS_KEY] : [];
  if (!list.includes(tabId)) {
    await sessionArea.set({ [MONITOR_TABS_KEY]: [...list, tabId] });
  }
}

export async function untrackMonitorTab(sessionArea, tabId) {
  const got = await sessionArea.get(MONITOR_TABS_KEY);
  const list = Array.isArray(got && got[MONITOR_TABS_KEY]) ? got[MONITOR_TABS_KEY] : [];
  await sessionArea.set({ [MONITOR_TABS_KEY]: list.filter((id) => id !== tabId) });
}

export async function closeLeftoverMonitorTabs(sessionArea, removeTab) {
  const got = await sessionArea.get(MONITOR_TABS_KEY);
  const list = Array.isArray(got && got[MONITOR_TABS_KEY]) ? got[MONITOR_TABS_KEY] : [];
  for (const id of list) {
    try {
      await removeTab(id);
    } catch {
      /* tab already gone */
    }
  }
  if (list.length > 0) {
    await sessionArea.set({ [MONITOR_TABS_KEY]: [] });
  }
  return list.length;
}
