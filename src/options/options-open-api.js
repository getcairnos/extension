// Settings page, open API card (Issue #202): the switch, the site allow-list and, per site,
// whether programs may also read the user's own tabs on it.

import {
  loadOpenApiSettings,
  normalizeSite,
  OPEN_API_SETTINGS_KEY,
  OPEN_API_SITES_MAX,
  originsToReleaseForSite,
  saveOpenApiSettings,
  sitePermissionOrigins,
} from "../lib/open-api.js";
import { loadResidentSettings } from "../lib/resident-state.js";
import { neededOrigins } from "../lib/resident-templates.js";

const $ = (id) => document.getElementById(id);

let current = { sites: [] };
let granted = new Set();

function showError(msg) {
  const el = $("openApiError");
  el.textContent = msg || "";
  el.hidden = !msg;
}

async function refreshGranted() {
  const next = new Set();
  for (const s of current.sites) {
    const ok = await chrome.permissions.contains({ origins: sitePermissionOrigins(s.site) }).catch(() => false);
    if (ok) next.add(s.site);
  }
  granted = next;
}

function renderList() {
  const list = $("openApiList");
  list.replaceChildren();
  if (!current.sites.length) {
    const empty = document.createElement("p");
    empty.className = "hint";
    empty.textContent = "还没有允许任何网站，程序派来的任务会被拒绝。";
    list.append(empty);
    return;
  }
  for (const s of current.sites) {
    const row = document.createElement("div");
    row.className = "tpl";
    const main = document.createElement("div");
    main.className = "tpl-main";
    const name = document.createElement("span");
    name.className = "tpl-name";
    name.textContent = s.site;
    const state = document.createElement("span");
    const ok = granted.has(s.site);
    state.className = ok ? "tpl-state on" : "tpl-state";
    state.textContent = ok ? "已允许" : "浏览器里的站点权限被收回了，请移除后重新添加";
    main.append(name, state);

    const actions = document.createElement("div");
    actions.className = "tpl-actions";
    const label = document.createElement("label");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = s.user_tabs;
    box.addEventListener("change", () => setUserTabs(s.site, box.checked));
    label.append(box, document.createTextNode("也可读我自己开的标签页"));
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "移除";
    btn.addEventListener("click", () => removeSite(s.site));
    actions.append(label, btn);
    row.append(main, actions);
    list.append(row);
  }
}

async function renderAll() {
  current = await loadOpenApiSettings(chrome.storage.local);
  await refreshGranted();
  renderList();
}

// The permission request must run before any await, or the click gesture is lost.
$("openApiAdd").addEventListener("submit", (ev) => {
  ev.preventDefault();
  showError("");
  const site = normalizeSite($("openApiSite").value);
  if (!site) {
    showError("网站格式不对：填 example.com 或 *.example.com。");
    return;
  }
  if (current.sites.length >= OPEN_API_SITES_MAX && !current.sites.some((s) => s.site === site)) {
    showError(`最多允许 ${OPEN_API_SITES_MAX} 个网站。`);
    return;
  }
  const ask = chrome.permissions.request({ origins: sitePermissionOrigins(site) });
  (async () => {
    let ok = false;
    try {
      ok = await ask;
    } catch (err) {
      showError(`申请站点权限失败：${(err && err.message) || "未知错误"}`);
      return;
    }
    if (!ok) {
      showError(`没有获得 ${site} 的访问权限，保持未允许。`);
      return;
    }
    const latest = await loadOpenApiSettings(chrome.storage.local);
    if (!latest.sites.some((s) => s.site === site)) {
      await saveOpenApiSettings(chrome.storage.local, { ...latest, sites: [...latest.sites, { site, user_tabs: false }] });
    }
    $("openApiSite").value = "";
    await renderAll();
  })();
});

async function setUserTabs(site, on) {
  const latest = await loadOpenApiSettings(chrome.storage.local);
  await saveOpenApiSettings(chrome.storage.local, {
    ...latest,
    sites: latest.sites.map((s) => (s.site === site ? { ...s, user_tabs: on } : s)),
  });
  await renderAll();
}

async function removeSite(site) {
  showError("");
  const latest = await loadOpenApiSettings(chrome.storage.local);
  const resident = await loadResidentSettings(chrome.storage.local);
  const keep = [...neededOrigins(resident.authorized, resident.inspect_sites)];
  const release = originsToReleaseForSite(site, latest, keep);
  await saveOpenApiSettings(chrome.storage.local, { ...latest, sites: latest.sites.filter((s) => s.site !== site) });
  if (release.length) await chrome.permissions.remove({ origins: release }).catch(() => false);
  await renderAll();
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes[OPEN_API_SETTINGS_KEY]) renderAll();
});
chrome.permissions.onRemoved.addListener(() => renderAll());
chrome.permissions.onAdded.addListener(() => renderAll());

renderAll();
