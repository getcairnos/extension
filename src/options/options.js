// Settings page for Cairn Browser Assistant (ADR-087 Lightweight Security Sentinel).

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
import { executeInheritPairing, probeLocalDesktopPairing } from "../lib/local-pairing.js";
import { formatReadableError, formatReadableText } from "../lib/readable-text.js";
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
import { PAIRING_STORAGE_KEY } from "../lib/storage-keys.js";
import {
  loadThemePref,
  normalizeThemePref,
  saveThemePref,
  syncThemeFromRouterStatus,
  THEME_PREF_KEY,
} from "../lib/theme-pref.js";
import {
  disableWebRTCProtection,
  enableWebRTCProtection,
  readWebRTCProtectionState,
  requestWebRTCPrivacyPermission,
  WEBRTC_GUARD_PREF_KEY,
} from "../lib/webrtc-guard.js";

const $ = (id) => document.getElementById(id);

let currentPairing = null;
let optInheritCandidate = null;

function showError(msg, id) {
  const el = $(id);
  if (!el) return;
  const text = msg ? formatReadableError(msg, "") : "";
  el.textContent = text;
  el.hidden = !text;
}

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
  roleBadge.title = member ? "普通成员（只读查看）" : "管理员（完整控制）";
  roleBadge.hidden = false;
}

async function refreshPairingRoleFromRouter() {
  if (!currentPairing || !currentPairing.token) return;
  try {
    const st = await fetchExtStatus();
    if (!st) return;
    if (st.ui_theme_explicit === true) {
      const synced = await syncThemeFromRouterStatus(st);
      if (synced && synced.mode) renderThemeSegUI(synced.mode);
    }
    if (!st.role) return;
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
          statusEl.textContent = (err && err.message) || "一键继承配对失败，请改用工具栏面板配对";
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
  const confirmed = window.confirm("确认解除本机与路由器的配对吗？\n\n解除后需重新授权才能查看出口状态与安全哨兵体检。");
  if (!confirmed) return;
  await forgetPairing();
  await chrome.runtime.sendMessage({ type: "cancel-code-free-pair" }).catch(() => {});
  await renderPairingSection();
  setPairingStatus("已解除本机配对。若要让路由器上的配对记录也失效，请在管理页“终端配对与授权”中吊销。");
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
    statusEl.textContent = "自动浮层提示已暂停（仍可在主面板查看出口信息）。";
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

// ---------- Browser WebRTC IP leak protection ----------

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

// ---------- AI Vault Shield reverse guide ----------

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

// ---------- OEM Branding ----------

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

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes[PAIRING_STORAGE_KEY]) {
    renderPairingSection();
    syncBrandingUI();
  }
  if (area === "local" && changes[BRANDING_CACHE_KEY]) syncBrandingUI();
  if (area === "local" && changes[WEBRTC_GUARD_PREF_KEY]) syncWebRTCGuardUI();
  if (area === "local" && changes[THEME_PREF_KEY]) syncThemePrefUI();
  if (area === "local" && changes[AI_VAULT_SETTINGS_KEY]) syncVaultPrefsUI();
});

chrome.permissions.onRemoved.addListener(() => {
  syncCapsulePrefUI();
  syncWebRTCGuardUI();
});
chrome.permissions.onAdded.addListener(() => {
  syncCapsulePrefUI();
  syncWebRTCGuardUI();
});

syncBrandingUI();
renderPairingSection();
syncThemePrefUI();
syncCapsulePrefUI();
syncWebRTCGuardUI();
syncVaultPrefsUI();
