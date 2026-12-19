// Pure-white, user-authored per-domain CSS element cleaner.
// Compliance invariant: ships with ZERO built-in rules or third-party filter lists.
// Every selector is entered and controlled solely by the user and applied on demand via scripting.insertCSS.

export const PAGE_CLEANER_STORAGE_KEY = "pageCleaner:v1";
const MAX_SELECTORS_PER_HOST = 50;
const MAX_SELECTOR_LEN = 200;

export function normalizeHostKey(rawHost) {
  return String(rawHost || "").trim().toLowerCase().replace(/\.$/, "");
}

// normalizeCssSelector validates a single user-entered CSS selector and rejects brace/script injection.
export function normalizeCssSelector(raw) {
  const s = String(raw || "").trim().replace(/\s+/g, " ");
  if (!s || s.length > MAX_SELECTOR_LEN) return "";
  if (/[{}<>@]|\/\*|\*\//.test(s)) return "";
  return s;
}

export function normalizeHostRules(entry) {
  const enabled = !!(entry && entry.enabled);
  const rawList = entry && Array.isArray(entry.selectors) ? entry.selectors : [];
  const out = [];
  const seen = new Set();
  for (const item of rawList) {
    const sel = normalizeCssSelector(item);
    if (!sel || seen.has(sel)) continue;
    seen.add(sel);
    out.push(sel);
    if (out.length >= MAX_SELECTORS_PER_HOST) break;
  }
  return { enabled, selectors: out };
}

export function buildCleanerCss(selectors) {
  const clean = normalizeHostRules({ enabled: true, selectors }).selectors;
  if (clean.length === 0) return "";
  return `${clean.join(",\n")} {\n  display: none !important;\n}\n`;
}

async function readStoreMap() {
  if (typeof chrome === "undefined" || !chrome.storage || !chrome.storage.local) return {};
  const got = await chrome.storage.local.get(PAGE_CLEANER_STORAGE_KEY);
  const raw = got[PAGE_CLEANER_STORAGE_KEY];
  return raw && typeof raw === "object" ? { ...raw } : {};
}

async function writeStoreMap(map) {
  if (typeof chrome === "undefined" || !chrome.storage || !chrome.storage.local) return;
  await chrome.storage.local.set({ [PAGE_CLEANER_STORAGE_KEY]: map });
}

export async function loadCleanerRules(host) {
  const key = normalizeHostKey(host);
  if (!key) return { enabled: false, selectors: [] };
  const map = await readStoreMap();
  return normalizeHostRules(map[key]);
}

export async function saveCleanerRules(host, entry) {
  const key = normalizeHostKey(host);
  if (!key) return { enabled: false, selectors: [] };
  const norm = normalizeHostRules(entry);
  const map = await readStoreMap();
  if (norm.selectors.length === 0 && !norm.enabled) {
    delete map[key];
  } else {
    map[key] = norm;
  }
  await writeStoreMap(map);
  return norm;
}

export async function addCleanerSelector(host, rawSelector) {
  const sel = normalizeCssSelector(rawSelector);
  if (!sel) return { ok: false, error: "请输入合法的 CSS 选择器（不支持大括号或 @ 规则）" };
  const cur = await loadCleanerRules(host);
  if (cur.selectors.includes(sel)) {
    return { ok: true, rules: cur, added: false };
  }
  if (cur.selectors.length >= MAX_SELECTORS_PER_HOST) {
    return { ok: false, error: `单域名最多保存 ${MAX_SELECTORS_PER_HOST} 条自定义选择器` };
  }
  const next = await saveCleanerRules(host, {
    enabled: cur.selectors.length === 0 ? true : cur.enabled,
    selectors: [...cur.selectors, sel],
  });
  return { ok: true, rules: next, added: true };
}

export async function removeCleanerSelector(host, selector) {
  const cur = await loadCleanerRules(host);
  const nextList = cur.selectors.filter((s) => s !== selector);
  const next = await saveCleanerRules(host, {
    enabled: nextList.length > 0 ? cur.enabled : false,
    selectors: nextList,
  });
  return { ok: true, rules: next };
}

export async function setCleanerEnabled(host, enabled) {
  const cur = await loadCleanerRules(host);
  const next = await saveCleanerRules(host, {
    enabled: !!enabled && cur.selectors.length > 0,
    selectors: cur.selectors,
  });
  return { ok: true, rules: next };
}

export async function clearCleanerRules(host) {
  const cur = await loadCleanerRules(host);
  const prevCss = buildCleanerCss(cur.selectors);
  await saveCleanerRules(host, { enabled: false, selectors: [] });
  return { ok: true, prevCss, rules: { enabled: false, selectors: [] } };
}

export async function applyCleanerCssToTab(tabId, css, enable) {
  if (typeof tabId !== "number" || !css) return { ok: true, applied: false };
  if (typeof chrome === "undefined" || !chrome.scripting) {
    return { ok: false, applied: false, error: "浏览器脚本能力不可用" };
  }
  try {
    if (enable) {
      await chrome.scripting.insertCSS({ target: { tabId }, css });
    } else if (chrome.scripting.removeCSS) {
      await chrome.scripting.removeCSS({ target: { tabId }, css });
    }
    return { ok: true, applied: true };
  } catch (err) {
    return {
      ok: false,
      applied: false,
      error: (err && err.message) || "当前页面未授予样式注入权限",
    };
  }
}

export async function syncCleanerForTab(tabId, host, prevCss = "") {
  const rules = await loadCleanerRules(host);
  if (prevCss) {
    await applyCleanerCssToTab(tabId, prevCss, false).catch(() => {});
  }
  const nextCss = buildCleanerCss(rules.selectors);
  if (!nextCss) {
    return { ok: true, host, enabled: false, selectorCount: 0, applied: false };
  }
  const res = await applyCleanerCssToTab(tabId, nextCss, rules.enabled);
  return {
    ok: res.ok,
    host,
    enabled: rules.enabled,
    selectorCount: rules.selectors.length,
    applied: res.applied,
    error: res.error || "",
  };
}

export async function toggleCleanerForTab(tabId, host, forceEnabled) {
  const cur = await loadCleanerRules(host);
  if (cur.selectors.length === 0) {
    return {
      ok: false,
      host,
      enabled: false,
      selectorCount: 0,
      error: "当前域名尚未添加自定义净化选择器，请先在弹窗“网页元素净化”中添加",
    };
  }
  const prevCss = buildCleanerCss(cur.selectors);
  const targetEnabled = typeof forceEnabled === "boolean" ? forceEnabled : !cur.enabled;
  await setCleanerEnabled(host, targetEnabled);
  return syncCleanerForTab(tabId, host, prevCss);
}

export async function applyCleanerIfEnabled(tabId, host) {
  const rules = await loadCleanerRules(host);
  if (!rules.enabled || rules.selectors.length === 0) return false;
  const css = buildCleanerCss(rules.selectors);
  const res = await applyCleanerCssToTab(tabId, css, true);
  return !!res.applied;
}
