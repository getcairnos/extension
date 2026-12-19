// Settings page: resident mode switch and per-template allow / revoke (Issue #403 PR-R2).

import { loadAutoCapsulePref, saveAutoCapsulePref } from "../lib/exit-history.js";
import { loadThemePref, normalizeThemePref, saveThemePref, THEME_PREF_KEY } from "../lib/theme-pref.js";
import { loadOpenApiSettings, sitePermissionOrigins } from "../lib/open-api.js";
import { mountOpenApiLog } from "../lib/open-api-log.js";
import {
  describeResidentStatus,
  loadResidentLast,
  loadResidentSettings,
  RESIDENT_LAST_KEY,
  RESIDENT_SETTINGS_KEY,
  saveResidentSettings,
} from "../lib/resident-state.js";
import { originsToRelease, RESIDENT_SITES, RESIDENT_TEMPLATES, siteOriginsToRelease } from "../lib/resident-templates.js";
import {
  fetchExtStatus,
  forgetPairing,
  formatRoleLabel,
  isMemberRole,
  loadPairing,
  normalizePairingRole,
  renameSelfPairing,
  savePairing,
} from "../lib/router-api.js";
import {
  disableWebRTCProtection,
  enableWebRTCProtection,
  readWebRTCProtectionState,
  requestWebRTCPrivacyPermission,
  WEBRTC_GUARD_PREF_KEY,
} from "../lib/webrtc-guard.js";

const $ = (id) => document.getElementById(id);

// openApiKeep drops the patterns the open API allow-list still needs from a release list.
async function openApiKeep(release) {
  const api = await loadOpenApiSettings(chrome.storage.local);
  const keep = new Set(api.sites.flatMap((s) => sitePermissionOrigins(s.site)));
  return release.filter((o) => !keep.has(o));
}

// Last known state, so click handlers can call chrome.permissions.request() synchronously.
let current = { enabled: false, authorized: [], inspect_sites: [] };
let granted = new Set();
let grantedSites = new Set();
let currentPairing = null;

// ---------- Local device pairing info, self-rename & unpair ----------

function setPairingStatus(msg) {
  const el = $("pairingStatus");
  if (!el) return;
  el.textContent = msg || "";
  el.hidden = !msg;
}

function closeRenameSelfBox() {
  const box = $("renameSelfBox");
  if (box) box.hidden = true;
  showError("", "renameSelfError");
}

function renderRoleBadge(pairing) {
  const roleBadge = $("pairedRoleBadge");
  if (!roleBadge) return;
  if (!pairing || !pairing.routerOrigin) {
    roleBadge.hidden = true;
    roleBadge.textContent = "";
    roleBadge.className = "badge";
    return;
  }
  const member = isMemberRole(pairing);
  roleBadge.textContent = formatRoleLabel(pairing.role);
  roleBadge.className = member ? "badge" : "badge ok";
  roleBadge.title = member ? "普通成员（只读查看 + AI 诊断）" : "管理员（完整控制）";
  roleBadge.hidden = false;
}

async function refreshPairingRoleFromRouter() {
  if (!currentPairing || !currentPairing.token) return;
  try {
    const st = await fetchExtStatus();
    if (!st || !st.role) return;
    const nextRole = normalizePairingRole(st.role);
    if (normalizePairingRole(currentPairing.role) !== nextRole || (st.name && st.name !== currentPairing.name)) {
      currentPairing = {
        ...currentPairing,
        role: nextRole,
        name: st.name || currentPairing.name,
      };
      await savePairing(currentPairing);
    }
    renderRoleBadge(currentPairing);
  } catch {
    /* keep cached role when router is temporarily unreachable */
  }
}

async function renderPairingSection() {
  currentPairing = await loadPairing();
  const badge = $("pairingBadge");
  const pairedView = $("pairingPairedView");
  const unpairedHint = $("pairingUnpairedHint");
  if (!currentPairing || !currentPairing.routerOrigin) {
    badge.textContent = "尚未配对";
    badge.className = "badge";
    renderRoleBadge(null);
    pairedView.hidden = true;
    unpairedHint.hidden = false;
    closeRenameSelfBox();
    return;
  }
  const host = currentPairing.routerOrigin.replace(/^https?:\/\//, "");
  badge.textContent = `已连接 ${host}`;
  badge.className = "badge ok";
  renderRoleBadge(currentPairing);
  const devLabel = [currentPairing.name || "本机浏览器", currentPairing.deviceIp || ""].filter(Boolean).join(" · ");
  $("pairedAs").textContent = `本机：${devLabel}`;
  $("pairedRouter").textContent = `路由器：${host}`;
  pairedView.hidden = false;
  unpairedHint.hidden = true;
  refreshPairingRoleFromRouter();
}

async function submitRenameSelf() {
  if (!currentPairing) return;
  const input = $("renameSelfInput");
  const nextName = input.value.trim();
  if (!nextName) {
    showError("浏览器名称不能为空", "renameSelfError");
    input.focus();
    return;
  }
  if (nextName === (currentPairing.name || "").trim()) {
    closeRenameSelfBox();
    return;
  }
  const btn = $("renameSelfSaveBtn");
  btn.disabled = true;
  showError("", "renameSelfError");
  try {
    const res = await renameSelfPairing(nextName);
    const savedName = (res && res.name) || nextName;
    currentPairing = { ...currentPairing, name: savedName };
    await savePairing(currentPairing);
    await renderPairingSection();
    closeRenameSelfBox();
    setPairingStatus("浏览器名称已更新。");
  } catch (err) {
    showError((err && err.message) || "修改名称失败，请重试", "renameSelfError");
  } finally {
    btn.disabled = false;
  }
}

$("renameSelfBtn").addEventListener("click", () => {
  if (!currentPairing) return;
  const box = $("renameSelfBox");
  if (!box.hidden) {
    closeRenameSelfBox();
    return;
  }
  showError("", "renameSelfError");
  $("renameSelfInput").value = currentPairing.name || "";
  box.hidden = false;
  $("renameSelfInput").focus();
  $("renameSelfInput").select();
});

$("renameSelfCancelBtn").addEventListener("click", closeRenameSelfBox);
$("renameSelfSaveBtn").addEventListener("click", submitRenameSelf);
$("renameSelfInput").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") {
    ev.preventDefault();
    submitRenameSelf();
  } else if (ev.key === "Escape") {
    ev.preventDefault();
    closeRenameSelfBox();
  }
});

$("forgetBtn").addEventListener("click", async () => {
  const confirmed = window.confirm("确认解除本机与路由器的配对吗？\n\n解除后需重新授权才能查看出口与使用路由器 AI 助手。");
  if (!confirmed) return;
  await forgetPairing();
  await chrome.runtime.sendMessage({ type: "cancel-code-free-pair" }).catch(() => {});
  await renderPairingSection();
  setPairingStatus("已解除本机配对。若要让路由器上的配对记录也失效，请在管理页“终端配对与授权”中吊销。");
});

// ---------- Theme preference (auto / light / dark) ----------

function renderThemeSegUI(mode) {
  const active = normalizeThemePref(mode);
  const group = $("themeSegGroup");
  if (!group) return;
  for (const btn of group.querySelectorAll("[data-theme-opt]")) {
    const isSelected = btn.getAttribute("data-theme-opt") === active;
    btn.setAttribute("aria-checked", isSelected ? "true" : "false");
  }
}

async function syncThemePrefUI() {
  const mode = await loadThemePref();
  renderThemeSegUI(mode);
}

const themeSegGroup = $("themeSegGroup");
if (themeSegGroup) {
  themeSegGroup.addEventListener("click", async (ev) => {
    const btn = ev.target && ev.target.closest ? ev.target.closest("[data-theme-opt]") : null;
    if (!btn) return;
    const next = await saveThemePref(btn.getAttribute("data-theme-opt"));
    renderThemeSegUI(next);
  });
}

// ---------- Auto-floating exit IP capsule preference ----------

async function syncCapsulePrefUI() {
  const pref = await loadAutoCapsulePref();
  $("autoCapsuleToggle").checked = pref.enabled;
  $("autoCapsuleText").textContent = pref.enabled ? "已开启" : "已暂停";
  let grantedAll = false;
  try {
    if (chrome.permissions && chrome.permissions.contains) {
      grantedAll = await chrome.permissions.contains({ origins: ["http://*/*", "https://*/*"] });
    }
  } catch {
    grantedAll = false;
  }
  $("capsulePermBox").hidden = !pref.enabled || grantedAll;
  const statusEl = $("capsulePermStatus");
  if (pref.enabled && grantedAll) {
    statusEl.textContent = "已授权页面提示：访问登录页、重点风控站或出口 IP 变化时自动浮出胶囊。";
    statusEl.hidden = false;
  } else if (!pref.enabled) {
    statusEl.textContent = "自动浮层提示已暂停（仍可在弹窗查看出口信息）。";
    statusEl.hidden = false;
  } else {
    statusEl.hidden = true;
  }
}

$("autoCapsuleToggle").addEventListener("change", async () => {
  const enabled = $("autoCapsuleToggle").checked;
  await saveAutoCapsulePref(enabled);
  await syncCapsulePrefUI();
});

$("grantSitePermBtn").addEventListener("click", () => {
  const btn = $("grantSitePermBtn");
  btn.disabled = true;
  chrome.permissions
    .request({ origins: ["http://*/*", "https://*/*"] })
    .then(() => syncCapsulePrefUI())
    .catch(() => {})
    .finally(() => {
      btn.disabled = false;
    });
});

// ---------- Browser WebRTC IP leak protection (canonical setting) ----------

async function syncWebRTCGuardUI() {
  const toggle = $("webrtcGuardToggle");
  const textEl = $("webrtcGuardText");
  const statusEl = $("webrtcGuardStatus");
  if (!toggle || !textEl || !statusEl) return;
  const st = await readWebRTCProtectionState();
  toggle.checked = Boolean(st.protected);
  toggle.disabled = st.permissionGranted && !st.controllable;
  textEl.textContent = st.protected ? "已开启" : "未开启";
  if (st.protected) {
    statusEl.textContent = "已生效：当前浏览器 WebRTC 策略为 disable_non_proxied_udp，本地真实 IP 已受保护。";
    statusEl.hidden = false;
  } else if (st.permissionGranted && !st.controllable) {
    statusEl.textContent = "当前 WebRTC 策略正由其他扩展或系统策略控制，无法在此修改。";
    statusEl.hidden = false;
  } else {
    statusEl.textContent = "未开启：部分海外网站可能通过 WebRTC 探测到局域网或真实 IP，建议开启。";
    statusEl.hidden = false;
  }
}

$("webrtcGuardToggle").addEventListener("change", (ev) => {
  const toggle = ev.target;
  const wantEnable = Boolean(toggle.checked);
  showError("", "webrtcGuardError");
  if (wantEnable) {
    // Request optional "privacy" permission synchronously to preserve the click gesture.
    const permissionPromise = requestWebRTCPrivacyPermission();
    toggle.disabled = true;
    enableWebRTCProtection({ permissionPromise })
      .then(async (res) => {
        if (!res || !res.ok) {
          showError((res && res.error) || "开启 WebRTC 防泄露失败，请重试", "webrtcGuardError");
        }
        await syncWebRTCGuardUI();
      })
      .catch(async (err) => {
        showError((err && err.message) || "开启 WebRTC 防泄露失败，请重试", "webrtcGuardError");
        await syncWebRTCGuardUI();
      })
      .finally(() => {
        toggle.disabled = false;
      });
    return;
  }
  toggle.disabled = true;
  disableWebRTCProtection()
    .then(async (res) => {
      if (!res || !res.ok) {
        showError((res && res.error) || "关闭 WebRTC 防泄露失败，请重试", "webrtcGuardError");
      }
      await syncWebRTCGuardUI();
    })
    .catch(async (err) => {
      showError((err && err.message) || "关闭 WebRTC 防泄露失败，请重试", "webrtcGuardError");
      await syncWebRTCGuardUI();
    })
    .finally(() => {
      toggle.disabled = false;
    });
});

function showError(msg, id = "tplError") {
  const el = $(id);
  el.textContent = msg || "";
  el.hidden = !msg;
}

async function refreshGranted() {
  const next = new Set();
  for (const t of RESIDENT_TEMPLATES) {
    const ok = await chrome.permissions.contains({ origins: [...t.permissionOrigins] }).catch(() => false);
    if (ok) next.add(t.id);
  }
  granted = next;
  const sites = new Set();
  for (const s of RESIDENT_SITES) {
    const ok = await chrome.permissions.contains({ origins: [...s.permissionOrigins] }).catch(() => false);
    if (ok) sites.add(s.origin);
  }
  grantedSites = sites;
}

function renderStatus(last) {
  const toggle = $("residentToggle");
  toggle.checked = current.enabled;
  $("residentToggleText").textContent = current.enabled ? "已开启" : "已关闭";
  const line = describeResidentStatus(current, last);
  $("residentStatus").hidden = !line;
  $("residentStatus").textContent = line ? line.text : "";
}

function renderTemplates() {
  const list = $("tplList");
  list.replaceChildren();
  for (const t of RESIDENT_TEMPLATES) {
    const allowed = current.authorized.includes(t.id) && granted.has(t.id);
    const row = document.createElement("div");
    row.className = "tpl";

    const main = document.createElement("div");
    main.className = "tpl-main";
    const name = document.createElement("span");
    name.className = "tpl-name";
    name.textContent = t.name;
    const meta = document.createElement("span");
    meta.className = "tpl-meta";
    meta.textContent = `${t.site} · ${t.url}`;
    const state = document.createElement("span");
    state.className = allowed ? "tpl-state on" : "tpl-state";
    state.textContent = allowed
      ? "已允许"
      : current.authorized.includes(t.id)
        ? "已允许，但浏览器里的站点权限被收回了，请重新点“允许”"
        : "未允许";
    main.append(name, meta, state);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = allowed ? "撤销" : "允许";
    if (!allowed) btn.className = "primary";
    btn.addEventListener("click", () => (allowed ? revoke(t) : allow(t)));
    row.append(main, btn);
    list.append(row);
  }
}

// One row per inspection site (#415): allow / revoke under the same resident switch.
function renderSites() {
  const list = $("siteList");
  list.replaceChildren();
  for (const s of RESIDENT_SITES) {
    const chosen = current.inspect_sites.includes(s.origin);
    const allowed = chosen && grantedSites.has(s.origin);
    const row = document.createElement("div");
    row.className = "tpl";
    const main = document.createElement("div");
    main.className = "tpl-main";
    const name = document.createElement("span");
    name.className = "tpl-name";
    name.textContent = s.name;
    const meta = document.createElement("span");
    meta.className = "tpl-meta";
    meta.textContent = `${s.origin} · 可查看：${s.readPrefixes.join("、")}`;
    const state = document.createElement("span");
    state.className = allowed ? "tpl-state on" : "tpl-state";
    state.textContent = allowed ? "已允许交互查看" : chosen ? "已允许，但浏览器里的站点权限被收回了，请重新点“允许交互查看”" : "未允许";
    main.append(name, meta, state);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = allowed ? "撤销" : "允许交互查看";
    if (!allowed) btn.className = "primary";
    btn.addEventListener("click", () => (allowed ? revokeSite(s) : allowSite(s)));
    row.append(main, btn);
    list.append(row);
  }
}

// allowSite must call chrome.permissions.request() before any await, or the click gesture is lost.
function allowSite(site) {
  showError("", "siteError");
  const ask = chrome.permissions.request({ origins: [...site.permissionOrigins] });
  (async () => {
    let ok = false;
    try {
      ok = await ask;
    } catch (err) {
      showError(`申请站点权限失败：${(err && err.message) || "未知错误"}`, "siteError");
      return;
    }
    if (!ok) {
      showError(`没有获得 ${site.name} 的访问权限，交互查看保持未允许。`, "siteError");
      return;
    }
    const latest = await loadResidentSettings(chrome.storage.local);
    await saveResidentSettings(chrome.storage.local, { ...latest, inspect_sites: [...latest.inspect_sites, site.origin] });
    await renderAll();
  })();
}

async function revokeSite(site) {
  showError("", "siteError");
  const latest = await loadResidentSettings(chrome.storage.local);
  const release = await openApiKeep(siteOriginsToRelease(site.origin, latest.authorized, latest.inspect_sites));
  await saveResidentSettings(chrome.storage.local, { ...latest, inspect_sites: latest.inspect_sites.filter((o) => o !== site.origin) });
  if (release.length) {
    await chrome.permissions.remove({ origins: release }).catch(() => false);
  }
  await renderAll();
}

async function renderAll() {
  current = await loadResidentSettings(chrome.storage.local);
  await refreshGranted();
  const last = await loadResidentLast(chrome.storage.local);
  renderStatus(last);
  renderTemplates();
  renderSites();
}

// allow must call chrome.permissions.request() before any await, or the click gesture is lost.
function allow(template) {
  showError("");
  const ask = chrome.permissions.request({ origins: [...template.permissionOrigins] });
  (async () => {
    let ok = false;
    try {
      ok = await ask;
    } catch (err) {
      showError(`申请站点权限失败：${(err && err.message) || "未知错误"}`);
      return;
    }
    if (!ok) {
      showError(`没有获得 ${template.site} 的访问权限，“${template.name}”保持未允许。`);
      return;
    }
    const latest = await loadResidentSettings(chrome.storage.local);
    await saveResidentSettings(chrome.storage.local, {
      ...latest,
      authorized: [...latest.authorized, template.id],
    });
    await renderAll();
  })();
}

async function revoke(template) {
  showError("");
  const latest = await loadResidentSettings(chrome.storage.local);
  const release = await openApiKeep(originsToRelease(template.id, latest.authorized, latest.inspect_sites));
  await saveResidentSettings(chrome.storage.local, {
    ...latest,
    authorized: latest.authorized.filter((id) => id !== template.id),
  });
  if (release.length) {
    await chrome.permissions.remove({ origins: release }).catch(() => false);
  }
  await renderAll();
}

$("residentToggle").addEventListener("change", async (ev) => {
  const latest = await loadResidentSettings(chrome.storage.local);
  await saveResidentSettings(chrome.storage.local, { ...latest, enabled: !!ev.target.checked });
  await renderAll();
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && (changes[RESIDENT_SETTINGS_KEY] || changes[RESIDENT_LAST_KEY])) renderAll();
  if (area === "local" && changes.pairing) renderPairingSection();
  if (area === "local" && changes[WEBRTC_GUARD_PREF_KEY]) syncWebRTCGuardUI();
  if (area === "local" && changes[THEME_PREF_KEY]) syncThemePrefUI();
});

chrome.permissions.onRemoved.addListener(() => {
  renderAll();
  syncCapsulePrefUI();
  syncWebRTCGuardUI();
});
chrome.permissions.onAdded.addListener(() => {
  renderAll();
  syncCapsulePrefUI();
  syncWebRTCGuardUI();
});

renderAll();
renderPairingSection();
syncThemePrefUI();
syncCapsulePrefUI();
syncWebRTCGuardUI();

// Browser open API (#202): allow-list summary and latest 200 access records (moved from Popup).
mountOpenApiLog({
  summaryEl: $("openApiSummary"),
  listEl: $("openApiLog"),
});
