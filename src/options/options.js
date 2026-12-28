// Settings page: resident mode switch and per-template allow / revoke (Issue #403 PR-R2).

import {
  AI_VAULT_SETTINGS_KEY,
  loadVaultSettings,
  saveVaultSettings,
} from "../lib/ai-vault.js";
import {
  applyBrandingToDocument,
  BRANDING_CACHE_KEY,
  loadCachedBranding,
} from "../lib/branding.js";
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
  AI_MODEL_PREFS_KEY,
  loadAiModelPrefs,
  resetAiModelPrefs,
  saveAiModelPrefs,
} from "../lib/ai-bus.js";
import {
  formatDlpGuardPillState,
  loadLocalDlpPolicy,
  mergeDlpPolicies,
} from "../lib/ai-dlp.js";
import { jumpURL } from "../lib/host.js";
import {
  fetchAiDlpPolicy,
  fetchExtStatus,
  fetchRouterModels,
  forgetPairing,
  formatRoleLabel,
  isMemberRole,
  loadPairing,
  normalizePairingRole,
  renameSelfPairing,
  savePairing,
} from "../lib/router-api.js";
import { DLP_POLICY_KEY, PAIRING_STORAGE_KEY } from "../lib/storage-keys.js";
import { executeInheritPairing, probeLocalDesktopPairing } from "../lib/local-pairing.js";
import { formatReadableError, formatReadableText } from "../lib/readable-text.js";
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
  const text = msg ? formatReadableText(msg, { fallback: "" }) : "";
  el.textContent = text;
  el.hidden = !text;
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
      const roleChanged = normalizePairingRole(currentPairing.role) !== nextRole;
      currentPairing = {
        ...currentPairing,
        role: nextRole,
        name: st.name || currentPairing.name,
      };
      await savePairing(currentPairing);
      if (roleChanged) syncDlpStatusUI();
    }
    renderRoleBadge(currentPairing);
  } catch {
    /* keep cached role when router is temporarily unreachable */
  }
}

let optInheritCandidate = null;

async function probeOptionsInheritPairing() {
  const box = $("optInheritPairBox");
  if (!box) return;
  optInheritCandidate = null;
  box.hidden = true;
  try {
    const res = await probeLocalDesktopPairing();
    if (res && res.available && res.paired && res.routerOrigin && res.supportsInheritPairing !== false) {
      optInheritCandidate = res;
      if ($("optInheritPairDesc")) {
        const hostLabel = res.routerOrigin.replace(/^https?:\/\//, "");
        $("optInheritPairDesc").textContent = `检测到本机电脑助手已连接 ${hostLabel}，点一下即可在托盘确认并免输码继承配对。`;
      }
      box.hidden = false;
    }
  } catch {
    box.hidden = true;
  }
}

if ($("optInheritPairBtn")) {
  $("optInheritPairBtn").addEventListener("click", () => {
    const btn = $("optInheritPairBtn");
    const statusEl = $("pairingStatus");
    const origin = (optInheritCandidate && optInheritCandidate.routerOrigin) || "";
    if (!origin) return;
    btn.disabled = true;
    if (statusEl) {
      statusEl.textContent = "正在请求访问局域网路由器权限…";
      statusEl.hidden = false;
    }
    const permPromise =
      typeof chrome !== "undefined" && chrome.permissions && typeof chrome.permissions.request === "function"
        ? chrome.permissions.request({ origins: [origin + "/*"] })
        : Promise.resolve(true);
    permPromise
      .then(async (granted) => {
        if (!granted) {
          if (statusEl) {
            statusEl.textContent = "需要允许访问该路由器地址才能完成继承配对，请再点一次并选择允许";
            statusEl.hidden = false;
          }
          return;
        }
        if (statusEl) {
          statusEl.textContent = "已向本机电脑助手发起请求，请在电脑托盘点「确认」…";
          statusEl.hidden = false;
        }
        const res = await executeInheritPairing({ routerOrigin: origin });
        if (res && res.ok) {
          if (statusEl) {
            statusEl.textContent = "一键免输码继承配对成功！";
            statusEl.hidden = false;
          }
          await renderPairingSection();
        }
      })
      .catch((err) => {
        if (statusEl) {
          statusEl.textContent = (err && err.message) || "一键继承配对失败，请改用工具栏弹窗配对";
          statusEl.hidden = false;
        }
      })
      .finally(() => {
        btn.disabled = false;
      });
  });
}

async function renderPairingSection() {
  currentPairing = await loadPairing();
  const badge = $("pairingBadge");
  const pairedView = $("pairingPairedView");
  const unpairedHint = $("pairingUnpairedHint");
  const inheritBox = $("optInheritPairBox");
  if (!currentPairing || !currentPairing.routerOrigin) {
    badge.textContent = "尚未配对";
    badge.className = "badge";
    renderRoleBadge(null);
    pairedView.hidden = true;
    unpairedHint.hidden = false;
    closeRenameSelfBox();
    probeOptionsInheritPairing();
    return;
  }
  if (inheritBox) inheritBox.hidden = true;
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
  await syncDlpStatusUI();
  setPairingStatus("已解除本机配对。若要让路由器上的配对记录也失效，请在管理页“终端配对与授权”中吊销。");
});

// ---------- AI model tier & cost-saving preferences (v4.2.3) ----------

const FALLBACK_FAST_MODELS = [
  { id: "cairn-fast", label: "cairn-fast（自动极速档）" },
];

const FALLBACK_STRONG_MODELS = [
  { id: "cairn-strong", label: "cairn-strong（自动强力档）" },
];

let routerModelList = [];

function setAiModelsFetchStatus(msg) {
  const el = $("aiModelsFetchStatus");
  if (!el) return;
  const text = msg ? formatReadableText(msg, { fallback: "" }) : "";
  el.textContent = text;
  el.hidden = !text;
}

function setAiModelPrefsStatus(msg) {
  const el = $("aiModelPrefsStatus");
  if (!el) return;
  const text = msg ? formatReadableText(msg, { fallback: "" }) : "";
  el.textContent = text;
  el.hidden = !text;
}

function populateModelSelect(selectEl, defaultLabel, fallbackList, currentValue) {
  if (!selectEl) return;
  const val = String(currentValue || "").trim();
  const options = [{ value: "", label: defaultLabel }];
  const seen = new Set([""]);

  const sourceList = routerModelList.length > 0 ? routerModelList : fallbackList;
  for (const item of sourceList) {
    const id = String((item && item.id) || "").trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const label = item.label || (item.ownedBy ? `${id} (${item.ownedBy})` : id);
    options.push({ value: id, label });
  }
  options.push({ value: "__custom__", label: "手动填写其他模型 ID…" });

  selectEl.replaceChildren();
  for (const opt of options) {
    const el = document.createElement("option");
    el.value = opt.value;
    el.textContent = opt.label;
    selectEl.appendChild(el);
  }
  if (!val) {
    selectEl.value = "";
  } else if (seen.has(val)) {
    selectEl.value = val;
  } else {
    selectEl.value = "__custom__";
  }
}

function syncModelSelectFromInput(selectEl, inputEl) {
  if (!selectEl || !inputEl) return;
  const val = inputEl.value.trim();
  if (!val) {
    selectEl.value = "";
    return;
  }
  const hasOpt = Array.from(selectEl.options).some((o) => o.value === val);
  selectEl.value = hasOpt ? val : "__custom__";
}

function renderAiModelPrefsControls(prefs) {
  const fastInput = $("fastModelInput");
  const strongInput = $("strongModelInput");
  const fastSelect = $("fastModelSelect");
  const strongSelect = $("strongModelSelect");
  const thinkingToggle = $("fastDisableThinkingToggle");
  if (!fastInput || !strongInput || !fastSelect || !strongSelect || !thinkingToggle) return;

  const fastVal = String((prefs && prefs.fastModel) || "").trim();
  const strongVal = String((prefs && prefs.strongModel) || "").trim();
  fastInput.value = fastVal;
  strongInput.value = strongVal;
  thinkingToggle.checked = prefs ? prefs.fastDisableThinking !== false : true;

  populateModelSelect(fastSelect, "cairn-fast（自动极速档）", FALLBACK_FAST_MODELS, fastVal);
  populateModelSelect(strongSelect, "cairn-strong（自动强力档）", FALLBACK_STRONG_MODELS, strongVal);
}

async function syncAiModelPrefsUI() {
  const prefs = await loadAiModelPrefs();
  renderAiModelPrefsControls(prefs);
}

async function refreshRouterModelsList({ manual = false } = {}) {
  const btn = $("aiModelsRefreshBtn");
  if (btn) btn.disabled = true;
  if (manual) {
    setAiModelsFetchStatus("正在从路由器拉取可用模型列表…");
  }
  try {
    const res = await fetchRouterModels();
    if (res && res.ok && Array.isArray(res.models) && res.models.length > 0) {
      routerModelList = res.models;
      setAiModelsFetchStatus(`已从路由器拉取 ${res.models.length} 个可用模型，可直接下拉选择或手动填写。`);
    } else {
      routerModelList = [];
      if (manual) {
        setAiModelsFetchStatus("未拉取到路由器模型列表，已切换为常用建议项，也可保留默认档位或手动填写模型 ID。");
      } else {
        setAiModelsFetchStatus("");
      }
    }
    const prefs = await loadAiModelPrefs();
    renderAiModelPrefsControls(prefs);
  } catch {
    routerModelList = [];
    if (manual) {
      setAiModelsFetchStatus("拉取路由器模型列表失败，已降级为常用建议项与手动输入。");
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

if ($("fastModelSelect") && $("fastModelInput")) {
  $("fastModelSelect").addEventListener("change", () => {
    const val = $("fastModelSelect").value;
    if (val === "__custom__") {
      $("fastModelInput").focus();
    } else {
      $("fastModelInput").value = val;
    }
  });
  $("fastModelInput").addEventListener("input", () => {
    syncModelSelectFromInput($("fastModelSelect"), $("fastModelInput"));
  });
}

if ($("strongModelSelect") && $("strongModelInput")) {
  $("strongModelSelect").addEventListener("change", () => {
    const val = $("strongModelSelect").value;
    if (val === "__custom__") {
      $("strongModelInput").focus();
    } else {
      $("strongModelInput").value = val;
    }
  });
  $("strongModelInput").addEventListener("input", () => {
    syncModelSelectFromInput($("strongModelSelect"), $("strongModelInput"));
  });
}

if ($("aiModelsRefreshBtn")) {
  $("aiModelsRefreshBtn").addEventListener("click", () => {
    refreshRouterModelsList({ manual: true });
  });
}

if ($("aiModelPrefsSaveBtn")) {
  $("aiModelPrefsSaveBtn").addEventListener("click", async () => {
    showError("", "aiModelPrefsError");
    setAiModelPrefsStatus("");
    const rawFast = ($("fastModelInput") ? $("fastModelInput").value : "").trim();
    const rawStrong = ($("strongModelInput") ? $("strongModelInput").value : "").trim();
    const validRe = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,119}$/;
    if (rawFast && !validRe.test(rawFast)) {
      showError("极速省钱档模型 ID 格式无效，仅支持字母、数字及 . _ : / @ -", "aiModelPrefsError");
      return;
    }
    if (rawStrong && !validRe.test(rawStrong)) {
      showError("强力推理档模型 ID 格式无效，仅支持字母、数字及 . _ : / @ -", "aiModelPrefsError");
      return;
    }
    const btn = $("aiModelPrefsSaveBtn");
    btn.disabled = true;
    try {
      const saved = await saveAiModelPrefs({
        fastModel: rawFast,
        strongModel: rawStrong,
        fastDisableThinking: $("fastDisableThinkingToggle") ? Boolean($("fastDisableThinkingToggle").checked) : true,
      });
      renderAiModelPrefsControls(saved);
      const fastLabel = saved.fastModel || "cairn-fast（自动）";
      const strongLabel = saved.strongModel || "cairn-strong（自动）";
      const thinkLabel = saved.fastDisableThinking ? "免思考已开启" : "允许思考";
      setAiModelPrefsStatus(`已保存：极速档 ${fastLabel} · 强力档 ${strongLabel} · ${thinkLabel}。`);
    } catch (err) {
      showError((err && err.message) || "保存模型偏好失败，请重试", "aiModelPrefsError");
    } finally {
      btn.disabled = false;
    }
  });
}

if ($("aiModelPrefsResetBtn")) {
  $("aiModelPrefsResetBtn").addEventListener("click", async () => {
    showError("", "aiModelPrefsError");
    const saved = await resetAiModelPrefs();
    renderAiModelPrefsControls(saved);
    setAiModelPrefsStatus("已恢复默认配置（cairn-fast / cairn-strong，极速档免思考已开启）。");
  });
}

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
    statusEl.textContent = "已授权页面提示：访问登录页、受保护站点或出口 IP 变化时自动浮出胶囊。";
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
    statusEl.textContent = "未开启：部分网页可能通过 WebRTC 探测到局域网或本地真实 IP，建议开启。";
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
  if (!wantEnable) {
    const confirmed =
      typeof window === "undefined" ||
      typeof window.confirm !== "function" ||
      window.confirm(
        "关闭 WebRTC 防泄露后，网页可能通过 UDP 探测到本机真实局域网/公网 IP，存在出口暴露风险。建议保持开启。\n\n确定仍要关闭吗？",
      );
    if (!confirmed) {
      toggle.checked = true;
      return;
    }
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
  if (!el) return;
  const text = msg ? formatReadableError(msg, "") : "";
  el.textContent = text;
  el.hidden = !text;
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

if ($("optOpenPairBtn")) {
  $("optOpenPairBtn").addEventListener("click", () => {
    if (typeof chrome !== "undefined" && chrome.runtime && typeof chrome.runtime.getURL === "function") {
      const url = chrome.runtime.getURL("src/popup/popup.html");
      if (chrome.tabs && typeof chrome.tabs.create === "function") {
        chrome.tabs.create({ url });
      }
    }
  });
}

async function syncDlpStatusUI() {
  const badge = $("dlpStatusBadge");
  const detail = $("dlpStatusDetail");
  const linkRow = $("dlpRouterLinkRow");
  if (!badge || !detail) return;

  // Always read fresh pairing from storage (never stale currentPairing) to prevent race/ADR-024 leaks.
  const pairing = await loadPairing().catch(() => null);
  if (!pairing || !pairing.routerOrigin) {
    badge.textContent = "未配对";
    badge.className = "badge";
    detail.textContent = "作用范围：AI 侧栏对话隐私防护。完成路由器配对后自动同步路由器 AI 防泄露插件（native-ai-dlp）策略。";
    if (linkRow) linkRow.hidden = true;
    return;
  }

  const localDlp = await loadLocalDlpPolicy().catch(() => null);
  let remoteDlp = null;
  try {
    const fetched = await fetchAiDlpPolicy();
    remoteDlp = fetched === null ? { legacyUnsupported: true } : fetched;
  } catch {
    remoteDlp = { syncError: true };
  }
  const merged = mergeDlpPolicies(remoteDlp, localDlp);
  const view = formatDlpGuardPillState(merged);
  badge.textContent = view.text;
  badge.className = view.tone === "ok" ? "badge ok" : "badge";
  detail.textContent = view.title;
  if (linkRow) {
    linkRow.hidden = isMemberRole(pairing);
  }
}

if ($("openRouterDlpBtn")) {
  $("openRouterDlpBtn").addEventListener("click", async () => {
    const pairing = await loadPairing().catch(() => null);
    if (!pairing || !pairing.routerOrigin || isMemberRole(pairing)) return;
    const url = jumpURL(pairing.routerOrigin, {
      target_tab: "plugins",
      target_sub_tab: "installed",
    });
    if (url && chrome.tabs && typeof chrome.tabs.create === "function") {
      chrome.tabs.create({ url });
    }
  });
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && (changes[RESIDENT_SETTINGS_KEY] || changes[RESIDENT_LAST_KEY])) renderAll();
  if (area === "local" && changes[PAIRING_STORAGE_KEY]) {
    renderPairingSection();
    refreshRouterModelsList({ manual: false });
    syncDlpStatusUI();
    syncBrandingUI();
  }
  if (area === "local" && changes[BRANDING_CACHE_KEY]) syncBrandingUI();
  if (area === "local" && changes[DLP_POLICY_KEY]) syncDlpStatusUI();
  if (area === "local" && changes[WEBRTC_GUARD_PREF_KEY]) syncWebRTCGuardUI();
  if (area === "local" && changes[THEME_PREF_KEY]) syncThemePrefUI();
  if (area === "local" && changes[AI_MODEL_PREFS_KEY]) syncAiModelPrefsUI();
  if (area === "local" && changes[AI_VAULT_SETTINGS_KEY]) syncVaultPrefsUI();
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

async function syncVaultPrefsUI() {
  const toggle = $("vaultReverseGuideToggle");
  const textEl = $("vaultReverseGuideText");
  if (!toggle) return;
  const settings = await loadVaultSettings(chrome.storage.local);
  toggle.checked = Boolean(settings.dailyReverseGuide);
  if (textEl) textEl.textContent = settings.dailyReverseGuide ? "已开启" : "已关闭";
}

if ($("vaultReverseGuideToggle")) {
  $("vaultReverseGuideToggle").addEventListener("change", async (ev) => {
    await saveVaultSettings(
      { dailyReverseGuide: Boolean(ev.target.checked), dailyReverseGuideMuteUntil: 0 },
      chrome.storage.local,
    );
    await syncVaultPrefsUI();
  });
}

async function syncBrandingUI() {
  const pairing = await loadPairing().catch(() => null);
  const origin = (pairing && pairing.routerOrigin) || "";
  const cached = await loadCachedBranding(chrome.storage.local, { expectedOrigin: origin }).catch(() => null);
  if (cached) applyBrandingToDocument(cached);
  if (origin && chrome.runtime && typeof chrome.runtime.sendMessage === "function") {
    const res = await chrome.runtime
      .sendMessage({ type: "branding-sync", routerOrigin: origin })
      .catch(() => null);
    if (res && res.ok && res.branding) applyBrandingToDocument(res.branding);
  }
}

syncBrandingUI();
renderAll();
renderPairingSection();
syncDlpStatusUI();
syncAiModelPrefsUI();
refreshRouterModelsList({ manual: false });
syncThemePrefUI();
syncCapsulePrefUI();
syncWebRTCGuardUI();
syncVaultPrefsUI();

// Browser open API (#202): allow-list summary and latest 200 access records (moved from Popup).
mountOpenApiLog({
  summaryEl: $("openApiSummary"),
  listEl: $("openApiLog"),
});
