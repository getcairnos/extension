// Security Sentinel Popup Controller (ADR-087 2-Card Slim Architecture).
// Card 1: Unified Current-Site Purity Self-Check (Single Source of Truth for top badge + 6 purity items).
// Card 2: AI Vault Anti-Pitfall Guard (Zero-Injection + Extension Scan + Anti-Incognito/Clear-Data + Reverse Guide).

import {
  AI_VAULT_SETTINGS_KEY,
  buildVaultChecklistItems,
  evaluateVaultHealth,
  loadVaultSettings,
  normalizeExitProfile,
  requestManagementPermission,
  saveVaultSettings,
  scanThirdPartyExtensions,
  shouldAutoEnableVaultShield,
  shouldShowDailyReverseGuide,
} from "../lib/ai-vault.js";
import {
  applyBrandingToDocument,
  BRANDING_CACHE_KEY,
  DEFAULT_BRANDING,
  loadCachedBranding,
} from "../lib/branding.js";
import { buildRouteDetailsCardData, formatSanitizedDiagText } from "../lib/context-menu.js";
import {
  evaluateEnvSelfCheck,
  getLocalBrowserLanguage,
  getLocalBrowserLocale,
  getLocalBrowserTimeZone,
  resolveEffectiveSelfCheckProfile,
} from "../lib/env-selfcheck.js";
import { consistencyBadgeMeta, recordAndEvaluateExit } from "../lib/exit-history.js";
import {
  candidateRouterOrigins,
  inspectableHost,
  jumpURL,
  normalizeRouterOrigin,
} from "../lib/host.js";
import {
  executeInheritPairing,
  LOCAL_DESKTOP_HELPER_ORIGIN,
  probeKernelWebRTCLock,
  probeLocalDesktopPairing,
  tryAutoInheritLocalPairing,
  trySilentReinheritOn401,
} from "../lib/local-pairing.js";
import { effectiveMuteState, loadNotifPrefs, saveNotifPrefs } from "../lib/notif-prefs.js";
import {
  isPendingPairActive,
  loadPendingPair,
  PENDING_PAIR_KEY,
  PENDING_PAIR_NOTICE_KEY,
} from "../lib/pending-pair.js";
import {
  buildLocalPageCardData,
  formatLockBarState,
  resolveHeaderStatusView,
  resolveUnifiedPurityStatus,
  shouldShowManualSwitch,
} from "../lib/popup-view.js";
import { findHighRiskGroup } from "../lib/preflight-guard.js";
import { formatReadableError } from "../lib/readable-text.js";
import {
  buildBatchDomainList,
  evaluateDirectRescueOffer,
  executeDirectRescueAction,
  formatSwitchReceiptMeta,
  isChromeErrorPageUrl,
  isDirectOrUnassignedRoute,
  normalizeSwitchTargets,
  normalizeSwitchWriteOptions,
  parseManualDomainsInput,
} from "../lib/related-domains.js";
import {
  defaultClientName,
  dismissNotification,
  exchangePairCode,
  fetchExitProfile,
  fetchExtStatus,
  fetchNotifications,
  getOrCreateInstanceId,
  guardLock,
  guardPreflight,
  inspectDomain,
  isReinheritableAuthError,
  loadLastRouterOrigin,
  loadPairing,
  normalizePairingRole,
  RouterError,
  savePairing,
  setDomainExit,
  undoChange,
} from "../lib/router-api.js";
import {
  DIRECT_ANOMALY_PREFIX,
  GUARD_PROTECTED_CACHE_KEY,
  NOTIF_STORAGE_KEY,
  PAIRING_STORAGE_KEY,
  SLOW_TAB_PREFIX,
  WEBRTC_GUARD_PREF_KEY,
} from "../lib/storage-keys.js";
import { syncThemeFromRouterStatus } from "../lib/theme-pref.js";
import {
  autoEnableWebRTCProtectionIfPermitted,
  enableWebRTCProtection,
  readWebRTCProtectionState,
  requestWebRTCPrivacyPermission,
  resolveEffectiveWebRTCStatus,
} from "../lib/webrtc-guard.js";
import { runLocalWebRTCProbe } from "../lib/webrtc-probe.js";

const $ = (id) => document.getElementById(id);
const SLOW_PREFIX = SLOW_TAB_PREFIX;

const ui = {
  pairing: null,
  authState: "unpaired",
  tab: null,
  host: "",
  inspect: null,
  preflight: null,
  consistency: null,
  cardData: null,
  webrtcStatus: null,
  receipt: null,
  lastRouterOrigin: "",
  pairPendingOrigin: "",
  notifPayload: null,
  notifDrawerOpen: false,
  routerGroups: [],
  vaultSettings: null,
  vaultExitProfile: null,
  vaultExtScan: null,
  vaultHealth: null,
  extStatus: null,
  lastRawExitProfile: null,
  webrtcPolicyState: null,
  webrtcProbeResult: null,
  webrtcKernelLock: null,
  envSelfCheck: null,
  envSelfCheckSeq: 0,
  branding: { ...DEFAULT_BRANDING },
  relatedOpen: false,
  relatedLoadedHost: "",
  relatedLoading: false,
  relatedData: null,
  selectedRelatedHosts: new Set(),
  switchCurrentTargetId: "",
  tabAnomaly: null,
  directRescueOffer: null,
  directRescueProbeHost: "",
};

let authErrorRecoveryPromise = null;
let localInheritCandidate = null;
let activeTabRefreshTimer = null;

async function loadCachedRouterGroups() {
  try {
    const got = await chrome.storage.session.get(GUARD_PROTECTED_CACHE_KEY);
    const cached = got && got[GUARD_PROTECTED_CACHE_KEY];
    ui.routerGroups = cached && Array.isArray(cached.groups) ? cached.groups : [];
  } catch {
    ui.routerGroups = [];
  }
  return ui.routerGroups;
}

async function syncBranding(routerOrigin = "") {
  const origin = String(routerOrigin || (ui.pairing && ui.pairing.routerOrigin) || "").trim();
  const cached = await loadCachedBranding(chrome.storage.local, { expectedOrigin: origin }).catch(() => null);
  if (cached) {
    ui.branding = applyBrandingToDocument(cached);
  }
  if (origin && chrome.runtime && typeof chrome.runtime.sendMessage === "function") {
    const res = await chrome.runtime
      .sendMessage({ type: "branding-sync", routerOrigin: origin })
      .catch(() => null);
    if (res && res.ok && res.branding) {
      ui.branding = applyBrandingToDocument(res.branding);
    }
  }
}

function show(view) {
  for (const id of ["pairView", "stateView", "routeView"]) $(id).hidden = id !== view;
}

function renderHeaderStatus(pairing, authState = pairing && pairing.routerOrigin ? "connected" : "unpaired") {
  ui.authState = authState;
  const view = resolveHeaderStatusView({ pairing, authState });
  const labelEl = $("routerLabel");
  const textEl = $("routerLabelText");
  if (!labelEl) return;
  labelEl.hidden = !view.visible;
  labelEl.className = `auth-status ${view.tone}`;
  labelEl.title = view.title;
  if (textEl) textEl.textContent = view.text;
}

function showState(text, { retry = false, repair = false } = {}) {
  $("stateText").textContent = text;
  $("retryBtn").hidden = !retry;
  $("repairBtn").hidden = !repair;
  show("stateView");
}

function setError(id, msg) {
  const el = $(id);
  if (!el) return;
  const text = msg ? formatReadableError(msg, "") : "";
  el.textContent = text;
  el.hidden = !text;
}

function busy(btn, on) {
  if (btn) btn.disabled = on;
}

function openRouterPage(loc) {
  const url = jumpURL(ui.pairing && ui.pairing.routerOrigin, loc);
  if (url) chrome.tabs.create({ url });
}

$("openSettingsBtn").addEventListener("click", () => {
  if (chrome.runtime && chrome.runtime.openOptionsPage) {
    chrome.runtime.openOptionsPage();
  }
});

async function reportToBadge(result) {
  if (!ui.tab || !ui.host) return;
  try {
    await chrome.runtime.sendMessage({ type: "inspection", tabId: ui.tab.id, host: ui.host, result });
  } catch {
    /* worker restarts on next tab event */
  }
}

// ---------- Notifications Strip & Message Center ----------

async function dismissNotifItem(notifId, btn) {
  if (!notifId) return;
  busy(btn, true);
  try {
    await dismissNotification(notifId);
    const prev = ui.notifPayload || {};
    const remaining = (prev.notifications || []).filter((n) => n && n.id !== notifId);
    const nextPayload = {
      ...prev,
      activeCount: Math.max(0, (Number(prev.activeCount) || remaining.length + 1) - 1),
      notifications: remaining,
    };
    renderNotifications(nextPayload);
    chrome.runtime.sendMessage({ type: "notifications-updated", payload: nextPayload }).catch(() => {});
  } catch {
    /* ignore */
  } finally {
    busy(btn, false);
  }
}

function renderNotifications(payload) {
  ui.notifPayload = payload;
  const wrap = $("notifWrap");
  const list = Array.isArray(payload && payload.notifications) ? payload.notifications : [];
  const activeCount = Number(payload && payload.activeCount) || list.length;
  if (!ui.pairing || activeCount <= 0 || list.length === 0) {
    wrap.hidden = true;
    ui.notifDrawerOpen = false;
    $("notifDrawer").hidden = true;
    return;
  }
  const top = list[0];
  $("notifCount").textContent = String(Math.min(activeCount, 99));
  $("notifTitle").textContent = top.title || "路由器有新的状态提醒";
  $("notifTitle").title = top.summary || top.title || "";
  $("notifOpenBtn").hidden = !(top.jump && top.jump.tab);
  $("notifToggleBtn").textContent = ui.notifDrawerOpen ? "收起" : `全部(${list.length})`;
  $("notifDrawer").hidden = !ui.notifDrawerOpen;

  const listEl = $("notifList");
  listEl.replaceChildren();
  for (const item of list) {
    const row = document.createElement("div");
    row.className = "notif-item";
    const info = document.createElement("div");
    info.className = "notif-item-text";
    const title = document.createElement("div");
    title.className = "notif-item-title";
    title.textContent = item.title || "告警提醒";
    info.appendChild(title);
    if (item.summary) {
      const sum = document.createElement("div");
      sum.className = "notif-item-summary";
      sum.textContent = item.summary;
      info.appendChild(sum);
    }
    const acts = document.createElement("div");
    acts.className = "notif-item-actions";
    if (item.jump && item.jump.tab) {
      const viewBtn = document.createElement("button");
      viewBtn.type = "button";
      viewBtn.className = "mini";
      viewBtn.textContent = "查看";
      viewBtn.addEventListener("click", () => {
        openRouterPage({
          target_tab: item.jump.tab,
          target_sub_tab: item.jump.sub,
          target_selector: item.jump.selector,
        });
      });
      acts.appendChild(viewBtn);
    }
    const readBtn = document.createElement("button");
    readBtn.type = "button";
    readBtn.className = "mini";
    readBtn.textContent = "已读";
    readBtn.addEventListener("click", () => dismissNotifItem(item.id, readBtn));
    acts.appendChild(readBtn);
    row.append(info, acts);
    listEl.appendChild(row);
  }
  wrap.hidden = false;
}

async function syncMutePrefUI() {
  const pref = await loadNotifPrefs();
  const st = effectiveMuteState(pref);
  $("muteModeSelect").value = st.mode;
}

$("muteModeSelect").addEventListener("change", async () => {
  await saveNotifPrefs($("muteModeSelect").value);
  await syncMutePrefUI();
});

$("notifToggleBtn").addEventListener("click", () => {
  ui.notifDrawerOpen = !ui.notifDrawerOpen;
  renderNotifications(ui.notifPayload);
});

async function syncNotifications() {
  if (!ui.pairing) return;
  try {
    const got = await chrome.storage.session.get(NOTIF_STORAGE_KEY);
    if (got && got[NOTIF_STORAGE_KEY]) renderNotifications(got[NOTIF_STORAGE_KEY]);
  } catch {
    /* ignore */
  }
  try {
    const res = await fetchNotifications();
    const payload = {
      ts: Date.now(),
      notifSeq: Number(res.notif_seq) || 0,
      dispatchHint: res.notify_dispatch_hint || "notify",
      peerDesktopOnline: !!res.peer_desktop_online,
      activeCount: Number(res.active_count) || 0,
      highestSeverity: res.highest_severity || "",
      notifications: Array.isArray(res.notifications) ? res.notifications.slice(0, 10) : [],
    };
    renderNotifications(payload);
    chrome.runtime.sendMessage({ type: "notifications-updated", payload }).catch(() => {});
  } catch {
    /* keep cached notifications */
  }
}

$("notifOpenBtn").addEventListener("click", () => {
  const top = ui.notifPayload && ui.notifPayload.notifications && ui.notifPayload.notifications[0];
  if (!top || !top.jump) return;
  openRouterPage({
    target_tab: top.jump.tab,
    target_sub_tab: top.jump.sub,
    target_selector: top.jump.selector,
  });
});

$("notifDismissBtn").addEventListener("click", async () => {
  const top = ui.notifPayload && ui.notifPayload.notifications && ui.notifPayload.notifications[0];
  if (!top || !top.id) return;
  await dismissNotifItem(top.id, $("notifDismissBtn"));
});

// ---------- Pairing (Local Inherit + Code-Free + 8-Char Code) ----------

function renderPendingPairState(pending) {
  if (!isPendingPairActive(pending)) {
    ui.pairPendingOrigin = "";
    $("quickWaitBox").hidden = true;
    return;
  }
  ui.pairPendingOrigin = pending.routerOrigin;
  const host = pending.routerOrigin.replace(/^https?:\/\//, "");
  $("quickRouterInput").value = pending.routerOrigin;
  $("routerInput").value = pending.routerOrigin;
  $("quickWaitText").textContent = `已向 ${host} 发送授权申请，等待路由器批准…（在管理页“异地组网 → 终端配对与授权”点“批准配对”即可，关闭本面板不会中断）`;
  $("quickWaitBox").hidden = false;
}

async function probeInheritPairingCandidate() {
  const card = $("inheritPairCard");
  if (!card) return;
  localInheritCandidate = null;
  card.hidden = true;
  setError("inheritPairError", "");
  if ($("inheritPairStatus")) $("inheritPairStatus").hidden = true;
  try {
    const res = await probeLocalDesktopPairing();
    if (res && res.available && res.paired && res.routerOrigin && res.supportsInheritPairing !== false) {
      localInheritCandidate = res;
      if ($("inheritPairDesc")) {
        const hostLabel = res.routerOrigin.replace(/^https?:\/\//, "");
        $("inheritPairDesc").textContent = `检测到本机电脑助手已连接 ${hostLabel}，点击即可在电脑托盘一键确认并签发独立分账令牌，免输 8 位配对码。`;
      }
      card.hidden = false;
    }
  } catch {
    card.hidden = true;
  }
}

if ($("inheritPairBtn")) {
  $("inheritPairBtn").addEventListener("click", () => {
    setError("inheritPairError", "");
    const btn = $("inheritPairBtn");
    const statusEl = $("inheritPairStatus");
    const origin = (localInheritCandidate && localInheritCandidate.routerOrigin) || "";
    if (!origin) {
      setError("inheritPairError", "未检测到已配对的本机电脑助手，请使用下方免码申请");
      return;
    }
    const name = ($("quickNameInput") && $("quickNameInput").value.trim()) || "";
    busy(btn, true);
    if (statusEl) {
      statusEl.textContent = "正在申请访问局域网路由器权限…";
      statusEl.hidden = false;
    }
    const permPromise =
      typeof chrome !== "undefined" && chrome.permissions && typeof chrome.permissions.request === "function"
        ? chrome.permissions.request({ origins: [origin + "/*"] })
        : Promise.resolve(true);
    permPromise
      .then(async (granted) => {
        if (!granted) {
          if (statusEl) statusEl.hidden = true;
          setError("inheritPairError", "需要允许访问该路由器地址才能完成配对，请再点一次并选择允许");
          return;
        }
        if (statusEl) {
          statusEl.textContent = "已向本机电脑助手发起请求，请在电脑托盘弹窗点「确认」…";
          statusEl.hidden = false;
        }
        const res = await executeInheritPairing({
          routerOrigin: origin,
          clientName: name,
          explicitName: Boolean(name),
        });
        if (res && res.ok) {
          if (statusEl) {
            statusEl.textContent = "继承配对成功，正在进入主界面…";
            statusEl.hidden = false;
          }
          if (res.pairing) ui.pairing = res.pairing;
          await start();
          if (statusEl) statusEl.hidden = true;
        }
      })
      .catch((err) => {
        if (statusEl) statusEl.hidden = true;
        setError("inheritPairError", (err && err.message) || "一键继承配对失败，可改用下方免码授权");
      })
      .finally(() => {
        busy(btn, false);
      });
  });
}

function renderPairForm(prefill, pending = null) {
  const initial = prefill || (pending && pending.routerOrigin) || ui.lastRouterOrigin || "";
  $("quickRouterInput").value = initial;
  $("routerInput").value = initial;
  setError("quickPairError", "");
  setError("pairError", "");
  renderNotifications(null);
  renderPendingPairState(pending);
  renderHeaderStatus(ui.pairing, ui.authState === "invalid" ? "invalid" : "unpaired");
  show("pairView");
  probeInheritPairingCandidate();
}

$("quickPairBtn").addEventListener("click", () => {
  setError("quickPairError", "");
  const rawInput = $("quickRouterInput").value.trim();
  if (rawInput && !normalizeRouterOrigin(rawInput)) {
    setError("quickPairError", "路由器地址格式不对，请填写管理页地址，例如 router.cairnos.net 或 192.168.123.1");
    $("quickRouterInput").focus();
    return;
  }
  const candidates = rawInput
    ? [normalizeRouterOrigin(rawInput)]
    : candidateRouterOrigins("", ui.lastRouterOrigin, (ui.branding && ui.branding.lan_domain) || "");
  const patterns = candidates.map((o) => o + "/*");
  const name = $("quickNameInput").value.trim();
  const btn = $("quickPairBtn");
  busy(btn, true);

  chrome.permissions
    .request({ origins: patterns })
    .then(async (granted) => {
      if (!granted) {
        setError("quickPairError", "需要允许访问局域网路由器地址才能自动探测与授权，请再点一次并选择允许");
        return;
      }
      const res = await chrome.runtime.sendMessage({
        type: "start-code-free-pair",
        candidates,
        rawName: name,
        explicitName: Boolean(name),
      });
      if (!res || !res.ok || !res.pending) {
        setError("quickPairError", (res && res.error) || "发起授权失败，请重试");
        return;
      }
      ui.lastRouterOrigin = res.pending.routerOrigin;
      renderPendingPairState(res.pending);
    })
    .catch((err) => setError("quickPairError", (err && err.message) || "发起授权失败，请重试"))
    .finally(() => busy(btn, false));
});

$("openApproveBtn").addEventListener("click", () => {
  if (ui.pairPendingOrigin) {
    const url =
      jumpURL(ui.pairPendingOrigin, { target_tab: "remote", target_sub_tab: "pairing" }) ||
      `${ui.pairPendingOrigin}/#remote/pairing`;
    chrome.tabs.create({ url });
  }
});

$("cancelWaitBtn").addEventListener("click", async () => {
  renderPendingPairState(null);
  setError("quickPairError", "");
  await chrome.runtime.sendMessage({ type: "cancel-code-free-pair" }).catch(() => {});
});

$("pairForm").addEventListener("submit", (ev) => {
  ev.preventDefault();
  setError("pairError", "");
  const origin = normalizeRouterOrigin($("routerInput").value);
  const code = $("codeInput").value.trim();
  if (!origin) {
    setError("pairError", "路由器地址格式不对，请填写管理页地址，例如 router.cairnos.net 或 192.168.123.1");
    $("routerInput").focus();
    return;
  }
  if (!$("codeInput").checkValidity()) {
    setError("pairError", "配对码是 8 位字母或数字，例如 ABCD-EFGH");
    $("codeInput").focus();
    return;
  }
  const name = $("nameInput").value.trim();
  const btn = $("pairBtn");
  busy(btn, true);
  chrome.permissions
    .request({ origins: [origin + "/*"] })
    .then(async (granted) => {
      if (!granted) {
        setError("pairError", "需要允许访问该路由器地址才能配对，请再点一次“确认配对”并选择允许");
        return;
      }
      const res = await exchangePairCode(origin, code, name, { explicitName: Boolean(name) });
      const instId = await getOrCreateInstanceId().catch(() => "");
      await savePairing({
        routerOrigin: origin,
        token: res.token,
        pairingId: res.pairing_id,
        deviceIp: res.device_ip,
        name: res.name || name || defaultClientName(instId),
        role: normalizePairingRole(res.role),
      });
      $("codeInput").value = "";
      await start();
    })
    .catch((err) => setError("pairError", (err && err.message) || "配对失败，请重试"))
    .finally(() => busy(btn, false));
});

$("repairBtn").addEventListener("click", () => renderPairForm(ui.pairing ? ui.pairing.routerOrigin : ""));
$("retryBtn").addEventListener("click", () => loadRoute({ fromRetry: true }));

// ---------- Card 1: Unified Current-Site Purity Self-Check (Single Source of Truth) ----------

function renderPurityHeader() {
  const card = $("purityCard");
  const dot = $("purityStatusDot");
  const pill = $("statusPill");
  const pillText = $("statusPillText");
  const unified = resolveUnifiedPurityStatus({
    pairing: ui.pairing,
    cardData: ui.cardData,
    exitProfile: ui.lastRawExitProfile || ui.vaultExitProfile || null,
    envSelfCheck: ui.envSelfCheck,
    inspectResult: ui.inspect,
  });
  if (card) {
    card.classList.remove("state-ok", "state-warn", "state-error");
    if (unified.tone === "ok" || unified.tone === "warn" || unified.tone === "error") {
      card.classList.add(`state-${unified.tone}`);
    }
  }
  if (dot) dot.className = `vault-light-dot ${unified.tone}`;
  if (pill) pill.className = `status-pill ${unified.tone}`;
  if (pillText) pillText.textContent = unified.text;
  if ($("diagActionBtn")) {
    $("diagActionBtn").classList.toggle("warn-cta", unified.tone === "warn" || unified.tone === "error");
  }
}

function renderPurityCard(cardData, inspectRes, consistency) {
  ui.cardData = cardData;
  const viewMode = cardData.viewMode || "overseas";
  const slot = (inspectRes && inspectRes.slot) || null;
  const client = (inspectRes && inspectRes.client) || {};
  const managed = !!client.managed;

  $("domainText").textContent = cardData.domain || "当前页面";
  $("domainText").title = cardData.domain || "";

  const riskEl = $("riskBadge");
  if (cardData.riskBadge) {
    riskEl.textContent = cardData.riskBadge;
    riskEl.className = `risk-tag ${cardData.riskLevel === "high" ? "high" : "normal"}`;
    riskEl.hidden = false;
  } else {
    riskEl.hidden = true;
  }

  const lineText = cardData.lineText || "—";
  $("exitLineText").textContent = lineText;
  $("exitLineText").title = lineText;

  const exitIp = viewMode === "overseas" ? String(cardData.exitIp || "").trim() : "";
  const latencyMs = viewMode === "overseas" ? Number((slot && slot.latency_ms) || 0) : 0;

  $("exitSepDot").hidden = !exitIp;
  $("exitIpText").hidden = !exitIp;
  $("copyExitIpBtn").hidden = !exitIp;
  if (exitIp) {
    $("exitIpText").textContent = exitIp;
    $("copyExitIpBtn").textContent = "复制";
    $("copyExitIpBtn").classList.remove("copied");
    $("copyExitIpBtn").dataset.ip = exitIp;
  }

  const latEl = $("exitLatencyBadge");
  if (latencyMs > 0) {
    latEl.textContent = `${Math.round(latencyMs)}ms`;
    latEl.className = `lat-pill ${latencyMs < 150 ? "good" : latencyMs < 350 ? "mid" : "slow"}`;
    latEl.hidden = false;
  } else {
    latEl.hidden = true;
  }

  const meta = consistencyBadgeMeta(consistency);
  const showChangeWarn = Boolean(viewMode === "overseas" && consistency && consistency.status === "changed");
  $("ipChangeWarn").hidden = !showChangeWarn;
  $("ipChangeWarn").textContent = showChangeWarn ? meta.detailText : "";

  const tripped = slot && slot.pin_tripped;
  $("pinWarn").hidden = !(viewMode === "overseas" && tripped);
  $("pinWarn").textContent = tripped ? `出口防漂移已熔断：${tripped}。请检查该线路状态。` : "";

  $("unmanagedHint").hidden = viewMode === "local" || !inspectRes || managed;

  setError("guardLockError", "");
  const grp = ui.host ? findHighRiskGroup(ui.host, ui.routerGroups) : null;
  const role = normalizePairingRole(ui.pairing && ui.pairing.role);
  const lockState = formatLockBarState({
    viewMode,
    managed,
    host: ui.host,
    isLocked: Boolean(cardData.isLocked),
    highRiskGroup: grp,
    role,
  });
  const lockBar = $("lockBar");
  lockBar.hidden = !lockState.visible;
  lockBar.classList.toggle("locked", lockState.locked);
  if (lockState.visible) {
    $("lockBarText").textContent = lockState.text;
    $("lockBarText").title = lockState.text;
    $("guardLockBtn").hidden = lockState.readOnly || lockState.locked;
    $("guardUnlockBtn").hidden = lockState.readOnly || !lockState.locked;
  }

  const hasExplicitRule = Boolean(
    inspectRes && inspectRes.matched_rule && inspectRes.matched_rule.kind === "domain_slot_rule",
  );
  const allowSwitch = shouldShowManualSwitch({
    managed,
    viewMode,
    isHighRisk: cardData.riskLevel === "high" || Boolean(grp),
    isLocked: Boolean(cardData.isLocked),
    role,
    hasExplicitRule,
  });
  $("switchForm").hidden = !allowSwitch;
  if (allowSwitch && inspectRes) {
    syncSwitchOptionsForRole(role);
    renderTargets(inspectRes);
  }

  renderPurityHeader();
  renderDirectRescueBar();
  show("routeView");
}

function rerenderPurityCardWithExitProfile() {
  if (!ui.inspect || !ui.host) {
    renderPurityHeader();
    return;
  }
  const updated = buildRouteDetailsCardData({
    host: ui.host,
    paired: true,
    preflight: ui.preflight,
    inspectResult: ui.inspect,
    exitProfile: ui.lastRawExitProfile || ui.vaultExitProfile || null,
    routerGroups: ui.routerGroups,
    brandName: (ui.branding && ui.branding.brand_name) || "成蹊",
    browserTimeZone: getLocalBrowserTimeZone(),
    browserLanguage: getLocalBrowserLanguage(),
    webrtcStatus: ui.webrtcStatus,
  });
  renderPurityCard(updated, ui.inspect, ui.consistency);
}

function renderLocalPageView() {
  ui.inspect = null;
  ui.preflight = null;
  ui.consistency = null;
  const localData = buildLocalPageCardData(ui.tab);
  renderPurityCard(localData, null, null);
  recomputePurityUI();
}

$("copyExitIpBtn").addEventListener("click", () => {
  const btn = $("copyExitIpBtn");
  const ip = btn.dataset.ip || "";
  if (!ip || !navigator.clipboard || !navigator.clipboard.writeText) return;
  navigator.clipboard.writeText(ip).then(
    () => {
      btn.textContent = "已复制";
      btn.classList.add("copied");
      setTimeout(() => {
        if (btn.dataset.ip === ip) {
          btn.textContent = "复制";
          btn.classList.remove("copied");
        }
      }, 1200);
    },
    () => {},
  );
});

async function handleGuardLockAction(unlock = false) {
  if (!ui.host) return;
  if (unlock) {
    const confirmed = window.confirm(
      `确认解除 ${ui.host} 的固定业务出口绑定吗？\n\n解除后该站点可能回退至默认分流或直连，出口网络环境可能发生变化。`,
    );
    if (!confirmed) return;
  }
  setError("guardLockError", "");
  const btn = unlock ? $("guardUnlockBtn") : $("guardLockBtn");
  busy(btn, true);
  try {
    if (!Array.isArray(ui.routerGroups) || ui.routerGroups.length === 0) {
      await loadCachedRouterGroups();
    }
    const grp = findHighRiskGroup(ui.host, ui.routerGroups);
    const extraDomains = grp ? grp.domains : [];
    const res = await guardLock({
      domain: ui.host,
      includeRelated: true,
      extraDomains,
      scope: "device",
      unlock,
    });
    renderReceipt(res.whitebox_receipt, res.snapshot_id);
    const titleEl = $("receiptCard") && $("receiptCard").querySelector(".receipt-title");
    if (titleEl) {
      const n = Array.isArray(res.locked_domains) ? res.locked_domains.length : 1;
      titleEl.textContent = unlock
        ? `已解除 ${ui.host} 等 ${n} 个域名的固定出口锁定`
        : `已将 ${ui.host} 等 ${n} 个域名锁定至“${res.target_slot_label || res.target_outbound}”`;
    }
    chrome.runtime.sendMessage({ type: "guard_refresh_protected" }).catch(() => {});
    await loadRoute({ keepReceipt: true });
    runEnvSelfCheck({ forceProfile: true }).catch(() => {});
  } catch (err) {
    handleAuthError(err);
    setError("guardLockError", (err && err.message) || "操作失败，请检查路由器连接");
  } finally {
    busy(btn, false);
  }
}

$("guardLockBtn").addEventListener("click", () => handleGuardLockAction(false));
$("guardUnlockBtn").addEventListener("click", () => handleGuardLockAction(true));

function syncSwitchOptionsForRole(role) {
  const scopeSel = $("scopeSelect");
  if (!scopeSel) return;
  const isMember = String(role || "").trim().toLowerCase() === "member";
  const globalOpt = scopeSel.querySelector('option[value="global"]');
  if (globalOpt) globalOpt.disabled = isMember;
  if (isMember) {
    scopeSel.value = "device";
    scopeSel.disabled = true;
    scopeSel.title = "仅管理员可设置全路由共享";
  } else {
    scopeSel.disabled = false;
    scopeSel.title = "";
  }
}

function renderDirectRescueBar() {
  const bar = $("directRescueBar");
  if (!bar) return;
  setError("directRescueError", "");
  const role = normalizePairingRole(ui.pairing && ui.pairing.role);
  const offer = evaluateDirectRescueOffer({
    host: ui.host,
    inspectResult: ui.inspect,
    tabAnomaly: ui.tabAnomaly,
    failedDomains: (ui.relatedData && ui.relatedData.failedDomains) || [],
    availableTargets: (ui.inspect && ui.inspect.available_targets) || [],
    exitProfile: ui.lastRawExitProfile || ui.vaultExitProfile || null,
    role,
    isLocked: Boolean(ui.cardData && ui.cardData.isLocked),
  });
  ui.directRescueOffer = offer;
  bar.hidden = !offer.show;
  if (!offer.show) return;
  if ($("directRescueText")) {
    $("directRescueText").textContent = offer.message;
    $("directRescueText").title = `${offer.reasonText} · 推荐线路：${offer.targetLabel}`;
  }
  if ($("rescueTempBtn")) $("rescueTempBtn").textContent = offer.tempButtonText;
  if ($("rescuePermBtn")) $("rescuePermBtn").textContent = offer.permButtonText;
}

async function handleDirectRescueClick(ttlHours) {
  const offer = ui.directRescueOffer;
  if (!offer || !offer.show) return;
  const tempBtn = $("rescueTempBtn");
  const permBtn = $("rescuePermBtn");
  setError("directRescueError", "");
  busy(tempBtn, true);
  busy(permBtn, true);
  try {
    const role = normalizePairingRole(ui.pairing && ui.pairing.role);
    const tabId = ui.tab && typeof ui.tab.id === "number" ? ui.tab.id : null;
    const actionRes = await executeDirectRescueAction({
      host: offer.host,
      failedDomains: offer.failedHosts,
      targetId: offer.targetId,
      ttlHours,
      scope: "device",
      role,
      routerOrigin: ui.pairing ? ui.pairing.routerOrigin : "",
      setDomainExit,
      reloadTab: async (id) => {
        if (chrome.tabs && typeof chrome.tabs.reload === "function") {
          await chrome.tabs.reload(id).catch(() => {});
        }
      },
      tabId,
    });
    if (tabId !== null) {
      await chrome.storage.session.remove(DIRECT_ANOMALY_PREFIX + tabId).catch(() => {});
    }
    ui.tabAnomaly = null;
    ui.directRescueOffer = null;
    if ($("directRescueBar")) $("directRescueBar").hidden = true;

    const meta = formatSwitchReceiptMeta({
      domains: actionRes.domains,
      targetLabel: offer.targetLabel,
      scope: actionRes.scope,
      ttlHours: actionRes.ttlHours,
    });
    const res = actionRes.result;
    const receipt = res && res.whitebox_receipt
      ? res.whitebox_receipt
      : {
          summary: meta.fallbackSummary,
          changes: [{ before_value: "本地直连", after_value: offer.targetLabel }],
        };
    renderReceipt(receipt, res && res.snapshot_id, { title: meta.title, metaLine: meta.metaLine });
    await Promise.all([
      loadRoute({ keepReceipt: true, fallbackHost: offer.host }),
      runEnvSelfCheck({ forceProfile: true }),
    ]);
  } catch (err) {
    handleAuthError(err);
    setError("directRescueError", (err && err.message) || "一键切换固定出口失败");
  } finally {
    busy(tempBtn, false);
    busy(permBtn, false);
  }
}

if ($("rescueTempBtn")) {
  $("rescueTempBtn").addEventListener("click", () => handleDirectRescueClick(24));
}
if ($("rescuePermBtn")) {
  $("rescuePermBtn").addEventListener("click", () => handleDirectRescueClick(0));
}

function resetRelatedDomainsUI() {
  ui.relatedOpen = false;
  ui.relatedLoadedHost = "";
  ui.relatedLoading = false;
  ui.relatedData = null;
  ui.selectedRelatedHosts = new Set();
  ui.directRescueOffer = null;
  ui.directRescueProbeHost = "";
  const panel = $("relatedDomainsPanel");
  const toggleBtn = $("relatedToggleBtn");
  const manualInput = $("manualDomainsInput");
  if (panel) panel.hidden = true;
  if (toggleBtn) {
    toggleBtn.classList.remove("active");
    toggleBtn.setAttribute("aria-expanded", "false");
    toggleBtn.textContent = "附带异常关联域";
  }
  if (manualInput) manualInput.value = "";
  if ($("relatedFailedList")) $("relatedFailedList").replaceChildren();
  if ($("relatedOtherList")) $("relatedOtherList").replaceChildren();
  if ($("relatedOtherDetails")) {
    $("relatedOtherDetails").hidden = true;
    $("relatedOtherDetails").open = false;
  }
  if ($("relatedEmptyHint")) $("relatedEmptyHint").hidden = true;
  if ($("relatedSelectedSummary")) $("relatedSelectedSummary").textContent = "";
}

function getBatchDomainsForSwitch() {
  if (!ui.host) return [];
  const manualRaw = $("manualDomainsInput") ? $("manualDomainsInput").value : "";
  const selected = ui.relatedOpen ? Array.from(ui.selectedRelatedHosts) : [];
  return buildBatchDomainList(ui.host, selected, ui.relatedOpen ? manualRaw : "", {
    routerOrigin: ui.pairing ? ui.pairing.routerOrigin : "",
  });
}

function updateRelatedSelectionSummary() {
  const summaryEl = $("relatedSelectedSummary");
  const toggleBtn = $("relatedToggleBtn");
  const batch = getBatchDomainsForSwitch();
  const extraCount = Math.max(0, batch.length - 1);
  if (summaryEl) {
    const manualRaw = $("manualDomainsInput") ? $("manualDomainsInput").value : "";
    const parsedManual = parseManualDomainsInput(manualRaw, {
      pageHost: ui.host,
      routerOrigin: ui.pairing ? ui.pairing.routerOrigin : "",
    });
    const invalidNote =
      parsedManual.invalid.length > 0 ? `（已忽略 ${parsedManual.invalid.length} 项无效地址）` : "";
    summaryEl.textContent =
      extraCount > 0
        ? `将一并写入主域及 ${extraCount} 个关联域${invalidNote}`
        : `仅写入当前主域${invalidNote}`;
  }
  if (toggleBtn && ui.relatedOpen) {
    toggleBtn.textContent = extraCount > 0 ? `已选 ${extraCount} 个关联域` : "收起关联域";
  } else if (toggleBtn) {
    toggleBtn.textContent = "附带异常关联域";
  }
}

function createRelatedDomainRow(item) {
  const wrap = document.createElement("div");
  wrap.className = "related-item";

  const label = document.createElement("label");
  label.className = "related-item-label";
  label.title = [item.host, item.reason, item.decisionDetail].filter(Boolean).join(" · ");

  const cb = document.createElement("input");
  cb.type = "checkbox";
  cb.className = "related-checkbox";
  cb.dataset.host = item.host;
  cb.checked = ui.selectedRelatedHosts.has(item.host);
  cb.addEventListener("change", () => {
    if (cb.checked) ui.selectedRelatedHosts.add(item.host);
    else ui.selectedRelatedHosts.delete(item.host);
    updateRelatedSelectionSummary();
    updateApplyButtonState();
  });

  const dot = document.createElement("span");
  const dotTone = item.failed || item.decisionTone === "error"
    ? "error"
    : item.mismatch || item.split || item.decisionTone === "warn"
      ? "warn"
      : item.decisionTone === "ok"
        ? "ok"
        : "muted";
  dot.className = `related-dot ${dotTone}`;
  dot.setAttribute("aria-hidden", "true");

  const hostSpan = document.createElement("span");
  hostSpan.className = "related-host";
  hostSpan.textContent = item.host;

  const tag = document.createElement("span");
  const tagTone = item.decisionTone || (item.failed ? "error" : item.mismatch ? "warn" : "muted");
  tag.className = `related-tag ${tagTone}`;
  tag.textContent = item.decisionLabel || item.reason || "关联域";
  tag.title = item.decisionDetail || item.reason || "";

  label.append(cb, dot, hostSpan, tag);
  wrap.appendChild(label);
  return wrap;
}

function renderRelatedDomainsPanel(data) {
  ui.relatedData = data;
  const failedList = Array.isArray(data && data.failedDomains) ? data.failedDomains : [];
  const otherList = Array.isArray(data && data.otherDomains) ? data.otherDomains : [];
  const hintEl = $("relatedDomainsHint");
  const failedEl = $("relatedFailedList");
  const otherDetails = $("relatedOtherDetails");
  const otherSummary = $("relatedOtherSummary");
  const otherEl = $("relatedOtherList");
  const emptyEl = $("relatedEmptyHint");

  if (hintEl) {
    if (data && data.mode === "vault_zero_injection") {
      hintEl.textContent =
        failedList.length > 0
          ? `安全舱零注入 · 发现 ${failedList.length} 个异常/分裂关联域`
          : "安全舱零注入 · 来自路由器关联记录";
    } else if (data && data.degraded) {
      hintEl.textContent = "已回退路由器记录（未注入当前页）";
    } else if (failedList.length > 0) {
      hintEl.textContent = `发现 ${failedList.length} 个异常/分裂关联域（已默认勾选）`;
    } else {
      hintEl.textContent = "已扫描当前页，未发现异常/分裂关联域";
    }
  }

  if (failedEl) {
    failedEl.replaceChildren();
    for (const item of failedList) {
      failedEl.appendChild(createRelatedDomainRow(item));
    }
  }

  if (otherDetails && otherSummary && otherEl) {
    otherEl.replaceChildren();
    if (otherList.length > 0) {
      otherSummary.textContent = `其余关联域（${otherList.length}）`;
      for (const item of otherList) {
        otherEl.appendChild(createRelatedDomainRow(item));
      }
      otherDetails.hidden = false;
    } else {
      otherDetails.hidden = true;
      otherDetails.open = false;
    }
  }

  if (emptyEl) {
    emptyEl.hidden = failedList.length > 0 || otherList.length > 0;
  }

  updateRelatedSelectionSummary();
  updateApplyButtonState();
  renderDirectRescueBar();
}

async function collectAndRenderRelatedDomains({ force = false } = {}) {
  if (!ui.host || ui.relatedLoading) return;
  if (!force && ui.relatedLoadedHost === ui.host && ui.relatedData) {
    renderRelatedDomainsPanel(ui.relatedData);
    return;
  }
  ui.relatedLoading = true;
  const refreshBtn = $("relatedRefreshBtn");
  const hintEl = $("relatedDomainsHint");
  busy(refreshBtn, true);
  if (hintEl) hintEl.textContent = "正在采集异常与分裂关联域…";
  try {
    const res = await chrome.runtime.sendMessage({
      type: "collect-related-domains",
      tabId: ui.tab ? ui.tab.id : undefined,
      host: ui.host,
      preflight: ui.preflight,
      inspectResult: ui.inspect,
    });
    if (!res || !res.ok) {
      if (hintEl) hintEl.textContent = (res && res.error) || "采集关联域失败，可手动补充";
      renderRelatedDomainsPanel({ failedDomains: [], otherDomains: [], mode: "error" });
      return;
    }
    ui.relatedLoadedHost = ui.host;
    ui.selectedRelatedHosts = new Set(
      (Array.isArray(res.failedDomains) ? res.failedDomains : [])
        .filter((d) => d && d.defaultChecked !== false)
        .map((d) => d.host),
    );
    renderRelatedDomainsPanel(res);
  } catch (err) {
    if (hintEl) hintEl.textContent = (err && err.message) || "采集关联域失败，可手动补充";
    renderRelatedDomainsPanel({ failedDomains: [], otherDomains: [], mode: "error" });
  } finally {
    ui.relatedLoading = false;
    busy(refreshBtn, false);
  }
}

function currentRuleScopeForInspect(res) {
  const rule = (res && res.matched_rule) || {};
  if (rule.kind === "domain_slot_rule" && String(rule.scope || "").trim().toLowerCase() === "global") {
    return "global";
  }
  return "device";
}

function renderTargets(res) {
  const sel = $("targetSelect");
  sel.replaceChildren();
  const normalized = normalizeSwitchTargets(res && res.available_targets, res);
  ui.switchCurrentTargetId = normalized.currentId;
  for (const t of normalized.targets) {
    const parts = [t.label];
    if (t.kind === "slot") {
      if (t.exit_country) parts.push(t.exit_country);
      if (t.pin_tripped) parts.push("已熔断");
      if (t.expired) parts.push("已到期");
    }
    if (t.current) parts.push("当前");
    sel.add(new Option(parts.join(" · "), t.id));
  }
  if (normalized.defaultValue) sel.value = normalized.defaultValue;
  const scopeSel = $("scopeSelect");
  if (scopeSel) {
    const isMember = normalizePairingRole(ui.pairing && ui.pairing.role) === "member";
    scopeSel.value = isMember ? "device" : currentRuleScopeForInspect(res);
  }
  updateApplyButtonState();
}

function updateApplyButtonState() {
  const sel = $("targetSelect");
  const val = sel ? sel.value : "";
  const extraCount = Math.max(0, getBatchDomainsForSwitch().length - 1);
  const ttlVal = $("ttlSelect") ? Number($("ttlSelect").value) || 0 : 0;
  const scopeVal = $("scopeSelect") ? $("scopeSelect").value : "device";
  const currentRuleScope = currentRuleScopeForInspect(ui.inspect);
  const unchanged = Boolean(val && val === ui.switchCurrentTargetId);
  const optionsChanged =
    extraCount > 0 ||
    ttlVal === 24 ||
    scopeVal !== currentRuleScope;
  $("applyBtn").disabled = !val || (unchanged && !optionsChanged);
}

$("targetSelect").addEventListener("change", updateApplyButtonState);
if ($("ttlSelect")) $("ttlSelect").addEventListener("change", updateApplyButtonState);
if ($("scopeSelect")) $("scopeSelect").addEventListener("change", updateApplyButtonState);

if ($("relatedToggleBtn")) {
  $("relatedToggleBtn").addEventListener("click", () => {
    ui.relatedOpen = !ui.relatedOpen;
    const panel = $("relatedDomainsPanel");
    const btn = $("relatedToggleBtn");
    if (panel) panel.hidden = !ui.relatedOpen;
    if (btn) {
      btn.classList.toggle("active", ui.relatedOpen);
      btn.setAttribute("aria-expanded", ui.relatedOpen ? "true" : "false");
    }
    if (ui.relatedOpen) {
      collectAndRenderRelatedDomains({ force: false });
    }
    updateRelatedSelectionSummary();
    updateApplyButtonState();
  });
}

if ($("relatedRefreshBtn")) {
  $("relatedRefreshBtn").addEventListener("click", () => {
    collectAndRenderRelatedDomains({ force: true });
  });
}

if ($("manualDomainsInput")) {
  $("manualDomainsInput").addEventListener("input", () => {
    updateRelatedSelectionSummary();
    updateApplyButtonState();
  });
}

$("switchForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  setError("switchError", "");
  const sel = $("targetSelect");
  const target = sel ? sel.value : "";
  if (!target || !ui.host) return;
  const targetLabel =
    sel && sel.selectedOptions && sel.selectedOptions[0]
      ? String(sel.selectedOptions[0].textContent || "").replace(/\s*·\s*当前$/, "").trim()
      : target;
  const role = normalizePairingRole(ui.pairing && ui.pairing.role);
  const writeOpts = normalizeSwitchWriteOptions({
    scope: $("scopeSelect") ? $("scopeSelect").value : "device",
    ttlHours: $("ttlSelect") ? Number($("ttlSelect").value) : 0,
    role,
  });
  const domains = getBatchDomainsForSwitch();
  const payloadDomains = domains.length > 1 ? domains : ui.host;

  const btn = $("applyBtn");
  busy(btn, true);
  try {
    const res = await setDomainExit(payloadDomains, target, writeOpts);
    const meta = formatSwitchReceiptMeta({
      domains: domains.length > 0 ? domains : [ui.host],
      targetLabel,
      scope: writeOpts.scope,
      ttlHours: writeOpts.ttlHours,
    });
    const receipt = res && res.whitebox_receipt
      ? res.whitebox_receipt
      : {
          summary: meta.fallbackSummary,
          changes: [{ before_value: "原规则", after_value: targetLabel }],
        };
    renderReceipt(receipt, res && res.snapshot_id, { title: meta.title, metaLine: meta.metaLine });
    await loadRoute({ keepReceipt: true });
    if (ui.relatedOpen) {
      collectAndRenderRelatedDomains({ force: true }).catch(() => {});
    }
    runEnvSelfCheck({ forceProfile: true }).catch(() => {});
  } catch (err) {
    handleAuthError(err);
    setError("switchError", (err && err.message) || "切换出口失败");
  } finally {
    busy(btn, false);
    updateApplyButtonState();
  }
});

// ---------- 6-Item Environment Purity Self-Check inside Card 1 ----------

function renderEnvSelfCheck(result) {
  const listEl = $("envSelfCheckList");
  if (!listEl) return;
  if (!result || !Array.isArray(result.items)) {
    renderPurityHeader();
    return;
  }

  listEl.replaceChildren();
  for (const item of result.items) {
    const wrap = document.createElement("div");
    wrap.className = "selfcheck-item";
    wrap.dataset.checkKey = item.key;

    const row = document.createElement("div");
    row.className = "selfcheck-row";
    row.title = item.detail || item.reason || item.shortValue || "";

    const left = document.createElement("span");
    left.className = "selfcheck-label-col";
    const light = document.createElement("span");
    light.className = `vault-check-dot ${item.status}`;
    light.setAttribute("aria-hidden", "true");
    const labelSpan = document.createElement("span");
    labelSpan.className = "vault-check-name";
    labelSpan.textContent = item.label;
    left.append(light, labelSpan);

    const right = document.createElement("span");
    right.className = "selfcheck-right";

    const val = document.createElement("span");
    val.className = `selfcheck-val ${item.status}`;
    val.textContent = item.shortValue;
    right.appendChild(val);

    if (item.actionable === "fix_webrtc") {
      const fixBtn = document.createElement("button");
      fixBtn.type = "button";
      fixBtn.className = "mini primary selfcheck-fix-btn";
      fixBtn.textContent = "一键修复";
      fixBtn.addEventListener("click", async () => {
        const permPromise = requestWebRTCPrivacyPermission();
        busy(fixBtn, true);
        fixBtn.textContent = "修复中…";
        setError("envSelfCheckError", "");
        try {
          const fixRes = await enableWebRTCProtection({ permissionPromise: permPromise });
          if (!fixRes || !fixRes.ok) {
            setError("envSelfCheckError", (fixRes && fixRes.error) || "开启 WebRTC 防泄露失败");
            return;
          }
          ui.webrtcStatus = resolveEffectiveWebRTCStatus(null, { protected: true });
          await runEnvSelfCheck({ forceProfile: false });
        } catch (err) {
          setError("envSelfCheckError", (err && err.message) || "开启 WebRTC 防泄露失败");
        } finally {
          busy(fixBtn, false);
          fixBtn.textContent = "一键修复";
        }
      });
      right.appendChild(fixBtn);
    }

    row.append(left, right);
    wrap.appendChild(row);

    if (item.status !== "ok" && item.reason) {
      const reasonEl = document.createElement("p");
      reasonEl.className = `selfcheck-reason ${item.status}`;
      reasonEl.textContent = item.reason;
      wrap.appendChild(reasonEl);
    }

    listEl.appendChild(wrap);
  }
  renderPurityHeader();
}

function withSoftTimeout(promise, ms, fallbackValue = null) {
  return new Promise((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        resolve(fallbackValue);
      }
    }, ms);
    Promise.resolve(promise)
      .then((val) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(val);
        }
      })
      .catch(() => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(fallbackValue);
        }
      });
  });
}

function recomputePurityUI() {
  if (!ui.pairing) return null;
  const effectiveRawProfile = ui.lastRawExitProfile || ui.vaultExitProfile || null;
  const result = evaluateEnvSelfCheck({
    pairing: ui.pairing,
    rawProfile: effectiveRawProfile,
    extStatus: ui.extStatus,
    inspectResult: ui.inspect,
    browserTimeZone: getLocalBrowserTimeZone(),
    browserLanguage: getLocalBrowserLanguage(),
    browserLocale: getLocalBrowserLocale(),
    webrtcPolicyState: ui.webrtcPolicyState,
    webrtcProbeResult: ui.webrtcProbeResult,
    webrtcKernelLock: ui.webrtcKernelLock,
    checkedAt: Date.now(),
  });
  ui.envSelfCheck = result;
  renderEnvSelfCheck(result);
  return result;
}

async function runEnvSelfCheck({ forceProfile = false } = {}) {
  const seq = ++ui.envSelfCheckSeq;
  const btn = $("envSelfCheckBtn");
  setError("envSelfCheckError", "");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "体检中…";
  }

  try {
    const fallbackProfile = forceProfile ? null : (ui.lastRawExitProfile || ui.vaultExitProfile || null);
    const profilePromise = ui.pairing
      ? withSoftTimeout(fetchExitProfile(), 1600, null)
      : Promise.resolve(null);
    const webrtcPolicyPromise = withSoftTimeout(readWebRTCProtectionState(), 500, null);

    let [rawProfile, webrtcPolicyState] = await Promise.all([profilePromise, webrtcPolicyPromise]);
    if (seq !== ui.envSelfCheckSeq) return null;

    if (!webrtcPolicyState || !webrtcPolicyState.protected) {
      const autoFix = await withSoftTimeout(autoEnableWebRTCProtectionIfPermitted(), 500, null);
      if (seq !== ui.envSelfCheckSeq) return null;
      if (autoFix && autoFix.state) {
        webrtcPolicyState = autoFix.state;
        if (autoFix.protected) {
          ui.webrtcStatus = resolveEffectiveWebRTCStatus(null, { protected: true });
        }
      }
    }

    let webrtcProbeResult = null;
    let webrtcKernelLock = null;
    if (!webrtcPolicyState || !webrtcPolicyState.protected) {
      const [probeRes, kernelRes] = await Promise.all([
        withSoftTimeout(runLocalWebRTCProbe(), 250, null),
        webrtcPolicyState && webrtcPolicyState.permissionGranted
          ? Promise.resolve(null)
          : withSoftTimeout(probeKernelWebRTCLock({ timeoutMs: 450 }), 500, null),
      ]);
      if (seq !== ui.envSelfCheckSeq) return null;
      webrtcProbeResult = probeRes;
      webrtcKernelLock = kernelRes;
    }

    ui.webrtcPolicyState = webrtcPolicyState;
    ui.webrtcProbeResult = webrtcProbeResult;
    ui.webrtcKernelLock = webrtcKernelLock;
    const effectiveWebRTC = resolveEffectiveWebRTCStatus(webrtcProbeResult, webrtcPolicyState, webrtcKernelLock);
    if (effectiveWebRTC) ui.webrtcStatus = effectiveWebRTC;

    const effectiveRawProfile = resolveEffectiveSelfCheckProfile({
      forceProfile,
      freshProfile: rawProfile,
      cachedProfile: fallbackProfile,
    });
    if (rawProfile) {
      ui.lastRawExitProfile = rawProfile;
    } else if (forceProfile) {
      // Never retain stale cached exit profile on an explicit refresh failure/timeout (prevents false green).
      ui.lastRawExitProfile = null;
      ui.vaultExitProfile = null;
    }

    const result = evaluateEnvSelfCheck({
      pairing: ui.pairing,
      rawProfile: effectiveRawProfile,
      extStatus: ui.extStatus,
      inspectResult: ui.inspect,
      browserTimeZone: getLocalBrowserTimeZone(),
      browserLanguage: getLocalBrowserLanguage(),
      browserLocale: getLocalBrowserLocale(),
      webrtcPolicyState,
      webrtcProbeResult,
      webrtcKernelLock,
      checkedAt: Date.now(),
    });

    if (forceProfile && effectiveRawProfile) {
      ui.vaultExitProfile = normalizeExitProfile(effectiveRawProfile);
    }
    ui.envSelfCheck = result;
    renderEnvSelfCheck(result);
    if (forceProfile || (effectiveRawProfile && ui.inspect && ui.host)) {
      rerenderPurityCardWithExitProfile();
    }
    return result;
  } catch (err) {
    if (seq === ui.envSelfCheckSeq) {
      if (forceProfile) {
        ui.lastRawExitProfile = null;
        ui.vaultExitProfile = null;
        recomputePurityUI();
      }
      setError("envSelfCheckError", (err && err.message) || "环境体检失败，请重试");
    }
    return null;
  } finally {
    if (seq === ui.envSelfCheckSeq && btn) {
      btn.disabled = false;
      btn.textContent = "重新体检";
    }
  }
}

if ($("envSelfCheckBtn")) {
  $("envSelfCheckBtn").addEventListener("click", () => {
    runEnvSelfCheck({ forceProfile: true });
  });
}

// ---------- Card 2: AI Vault Anti-Pitfall Guard ----------

function renderVaultPanel() {
  const card = $("vaultCard");
  if (!card) return;
  const settings = ui.vaultSettings || { enabled: false, dailyReverseGuide: true, dailyReverseGuideMuteUntil: 0 };
  const extScan = ui.vaultExtScan || { granted: false, extensions: [], enabledCount: 0 };
  const health = ui.vaultHealth;
  const isIncognitoWindow = Boolean(ui.tab && ui.tab.incognito);

  const toggle = $("vaultEnableToggle");
  const toggleLabel = $("vaultEnableLabel");
  const dot = $("vaultLightDot");
  const pill = $("vaultStatusPill");
  const activeControls = $("vaultActiveControls");
  const extBox = $("vaultExtAlertBox");
  const extTitle = $("vaultExtAlertTitle");
  const extList = $("vaultExtList");
  const reverseBar = $("vaultReverseGuideBar");
  const reverseText = $("vaultReverseGuideText");

  if (toggle) toggle.checked = Boolean(settings.enabled);
  if (toggleLabel) toggleLabel.textContent = settings.enabled ? "护航中" : "关闭";

  const hasConflictExt = Boolean(extScan && extScan.granted && Number(extScan.enabledCount || 0) > 0);
  const hasPitfallRisk = Boolean(settings.enabled && (hasConflictExt || isIncognitoWindow));

  card.classList.remove("state-green", "state-red");
  if (settings.enabled) {
    const isGreen = !hasPitfallRisk;
    card.classList.add(isGreen ? "state-green" : "state-red");
    if (dot) dot.className = `vault-light-dot ${isGreen ? "ok" : "error"}`;
    if (pill) {
      pill.className = `vault-pill ${isGreen ? "ok" : "error"}`;
      pill.textContent = isIncognitoWindow
        ? "无痕窗口告警"
        : hasConflictExt
          ? `${extScan.enabledCount} 个冲突插件`
          : "零注入护航中";
    }
  } else {
    if (dot) dot.className = "vault-light-dot muted";
    if (pill) {
      pill.className = "vault-pill muted";
      pill.textContent = "未开启";
    }
  }

  if (activeControls) activeControls.hidden = !settings.enabled;
  const grantMgmtBtn = $("vaultGrantMgmtBtn");
  if (grantMgmtBtn) {
    grantMgmtBtn.hidden = !settings.enabled || Boolean(extScan && extScan.granted);
  }

  // Render strictly browser-native anti-pitfall guardrail rows (no duplicate exit/timezone row from Card 1).
  const checklistEl = $("vaultChecklist");
  if (checklistEl) {
    const fullItems = buildVaultChecklistItems({
      settings,
      health,
      extScan,
      isIncognitoWindow,
      notificationsAvailable: Boolean(
        typeof chrome !== "undefined" && chrome.notifications && typeof chrome.notifications.create === "function",
      ),
    });
    const guardrailItems = [
      {
        key: "zero_injection",
        label: "零页面注入护盾",
        tone: settings.enabled ? "ok" : "muted",
        text: settings.enabled ? "已开启 · 严禁注入 DOM" : "未开启",
        title: "开启安全舱后严格阻断一切页面脚本与 DOM 注入，保持工作区纯净",
      },
      ...fullItems.filter((it) => it && it.key !== "exit_env"),
    ];
    checklistEl.replaceChildren();
    for (const item of guardrailItems) {
      const row = document.createElement("div");
      row.className = "vault-check-row";
      row.dataset.checkKey = item.key;
      row.title = item.title || "";

      const left = document.createElement("span");
      left.className = "vault-check-label-col";
      const light = document.createElement("span");
      light.className = `vault-check-dot ${item.tone}`;
      light.setAttribute("aria-hidden", "true");
      const labelSpan = document.createElement("span");
      labelSpan.className = "vault-check-name";
      labelSpan.textContent = item.label;
      left.append(light, labelSpan);

      const val = document.createElement("span");
      val.className = `vault-check-val ${item.tone}`;
      val.textContent = item.text;

      row.append(left, val);
      checklistEl.appendChild(row);
    }
  }

  if (extBox && extList && extTitle) {
    const enabledThirdParty = settings.enabled && extScan.granted
      ? (extScan.extensions || []).filter((e) => e && e.enabled)
      : [];
    if (enabledThirdParty.length > 0) {
      extTitle.textContent = `检测到 ${enabledThirdParty.length} 个第三方插件运行中`;
      extList.replaceChildren();
      for (const ext of enabledThirdParty.slice(0, 6)) {
        const row = document.createElement("div");
        row.className = "vault-ext-item";
        const nameEl = document.createElement("span");
        nameEl.className = "vault-ext-name";
        nameEl.textContent = ext.riskLevel === "high" ? `⚠️ ${ext.name}` : ext.name;
        nameEl.title = `${ext.name}：${ext.riskReason}`;
        row.appendChild(nameEl);

        if (ext.mayDisable) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "mini";
          btn.textContent = "一键禁用";
          btn.addEventListener("click", async () => {
            btn.disabled = true;
            btn.textContent = "禁用中…";
            setError("vaultError", "");
            try {
              const res = await chrome.runtime.sendMessage({
                type: "vault-disable-extension",
                extId: ext.id,
              });
              if (!res || !res.ok) throw new Error((res && res.error) || "禁用失败");
              await loadVaultPanel(false);
            } catch (err) {
              btn.disabled = false;
              btn.textContent = "一键禁用";
              setError("vaultError", (err && err.message) || "禁用第三方插件失败");
            }
          });
          row.appendChild(btn);
        }
        extList.appendChild(row);
      }
      extBox.hidden = false;
    } else {
      extBox.hidden = true;
      extList.replaceChildren();
    }
  }

  if (reverseBar && reverseText) {
    const tabUrl = (ui.tab && ui.tab.url) || ui.host || "";
    const guide = shouldShowDailyReverseGuide({
      settings,
      urlOrHost: tabUrl,
      routerGroups: ui.routerGroups,
    });
    if (guide.show) {
      reverseText.textContent = `当前为日常浏览器，建议切换到专用 AI 安全舱访问 ${guide.host}，以保持工作区环境隔离。`;
      reverseBar.hidden = false;
    } else {
      reverseBar.hidden = true;
    }
  }
}

async function loadVaultPanel(forceProfile = false) {
  const settings = await loadVaultSettings(chrome.storage.local);
  ui.vaultSettings = settings;

  let synced = null;
  if (typeof chrome !== "undefined" && chrome.runtime && typeof chrome.runtime.sendMessage === "function") {
    synced = await chrome.runtime
      .sendMessage({ type: "vault-sync", forceProfile })
      .catch(() => null);
  }

  if (synced && synced.ok) {
    if (synced.settings) ui.vaultSettings = synced.settings;
    ui.vaultExitProfile = synced.exitProfile || null;
    ui.vaultExtScan = synced.extScan || { granted: false, extensions: [], enabledCount: 0 };
    ui.vaultHealth = synced.health || null;
  } else {
    const [rawProfile, extScan] = await Promise.all([
      ui.pairing ? fetchExitProfile().catch(() => null) : Promise.resolve(null),
      scanThirdPartyExtensions(chrome.management, chrome.runtime && chrome.runtime.id, {
        permissionsApi: chrome.permissions,
      }).catch(() => ({
        granted: false,
        extensions: [],
        enabledCount: 0,
      })),
    ]);
    ui.vaultExitProfile = normalizeExitProfile(rawProfile);
    if (ui.pairing && shouldAutoEnableVaultShield({ settings: ui.vaultSettings, exitProfile: ui.vaultExitProfile })) {
      ui.vaultSettings = await saveVaultSettings(
        { enabled: true, userExplicitlyDisabled: false },
        chrome.storage.local,
      ).catch(() => ui.vaultSettings);
    }
    ui.vaultExtScan = extScan;
    ui.vaultHealth = evaluateVaultHealth({
      pairing: ui.pairing,
      exitProfile: ui.vaultExitProfile,
      browserTimeZone: getLocalBrowserTimeZone(),
      riskyExtensions: extScan.granted ? extScan.extensions : [],
    });
  }
  renderVaultPanel();
  if (ui.vaultExitProfile) {
    rerenderPurityCardWithExitProfile();
  }
}

if ($("vaultEnableToggle")) {
  $("vaultEnableToggle").addEventListener("change", async () => {
    const toggle = $("vaultEnableToggle");
    const nextEnabled = Boolean(toggle.checked);
    if (!nextEnabled) {
      const confirmed =
        typeof window === "undefined" ||
        typeof window.confirm !== "function" ||
        window.confirm(
          "关闭 AI 安全舱护航后，将关闭零页面注入保护与防踩坑守护，可能影响工作区环境隔离。建议保持开启。\n\n确定仍要关闭吗？",
        );
      if (!confirmed) {
        toggle.checked = true;
        return;
      }
    }
    setError("vaultError", "");
    await saveVaultSettings(
      { enabled: nextEnabled, userExplicitlyDisabled: !nextEnabled },
      chrome.storage.local,
    );
    await loadVaultPanel(true);
  });
}

if ($("vaultGrantMgmtBtn")) {
  $("vaultGrantMgmtBtn").addEventListener("click", () => {
    const btn = $("vaultGrantMgmtBtn");
    const permPromise = requestManagementPermission();
    busy(btn, true);
    setError("vaultError", "");
    permPromise
      .then(async (granted) => {
        if (!granted) {
          setError("vaultError", "未授予扩展管理权限，第三方插件洁净度检测保持待授权状态。");
          return;
        }
        await loadVaultPanel(false);
      })
      .catch((err) => {
        setError("vaultError", (err && err.message) || "申请插件检测权限失败");
      })
      .finally(() => {
        busy(btn, false);
      });
  });
}

if ($("vaultRefreshBtn")) {
  $("vaultRefreshBtn").addEventListener("click", async () => {
    const btn = $("vaultRefreshBtn");
    busy(btn, true);
    setError("vaultError", "");
    try {
      await Promise.all([loadVaultPanel(true), runEnvSelfCheck({ forceProfile: true })]);
    } finally {
      busy(btn, false);
    }
  });
}

if ($("vaultReverseMuteBtn")) {
  $("vaultReverseMuteBtn").addEventListener("click", async () => {
    const until = Date.now() + 24 * 60 * 60 * 1000;
    await saveVaultSettings({ dailyReverseGuideMuteUntil: until }, chrome.storage.local);
    await loadVaultPanel(false);
  });
}

if ($("vaultReverseSettingsBtn")) {
  $("vaultReverseSettingsBtn").addEventListener("click", () => {
    if (chrome.runtime && chrome.runtime.openOptionsPage) {
      chrome.runtime.openOptionsPage();
    }
  });
}

// ---------- Primary Actions: Open Desktop Assistant Butler + Native Page Diagnose ----------

function setButlerHint(msg) {
  const el = $("butlerHandoffHint");
  if (!el) return;
  const text = String(msg || "").trim();
  el.textContent = text;
  el.hidden = !text;
}

async function copyTextSafe(text) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* ignore */
  }
  return false;
}

if ($("openDesktopButlerBtn")) {
  $("openDesktopButlerBtn").addEventListener("click", async () => {
    const btn = $("openDesktopButlerBtn");
    busy(btn, true);
    setButlerHint("");
    try {
      const diagText = formatSanitizedDiagText({
        host: ui.host || "",
        preflight: ui.preflight,
        inspectResult: ui.inspect,
        exitProfile: ui.lastRawExitProfile || ui.vaultExitProfile || null,
        routerGroups: ui.routerGroups,
        paired: Boolean(ui.pairing),
        browserTimeZone: getLocalBrowserTimeZone(),
        browserLanguage: getLocalBrowserLanguage(),
        webrtcStatus: ui.webrtcStatus,
        timestamp: new Date().toISOString().replace("T", " ").slice(0, 19),
      });
      const copied = await copyTextSafe(diagText);
      const desktop = await probeLocalDesktopPairing({ timeoutMs: 800 }).catch(() => ({ available: false }));
      if (desktop && desktop.available) {
        const butlerUrl = `${LOCAL_DESKTOP_HELPER_ORIGIN}/?open=ai`;
        const existing = await chrome.tabs
          .query({ url: `${LOCAL_DESKTOP_HELPER_ORIGIN}/*` })
          .catch(() => []);
        if (existing && existing[0] && typeof existing[0].id === "number") {
          await chrome.tabs.update(existing[0].id, { url: butlerUrl, active: true }).catch(() => {});
          if (typeof existing[0].windowId === "number") {
            await chrome.windows.update(existing[0].windowId, { focused: true }).catch(() => {});
          }
        } else {
          await chrome.tabs.create({ url: butlerUrl, active: true }).catch(() => {});
        }
        setButlerHint(
          copied
            ? "已复制脱敏诊断上下文，并为您打开电脑助手「管家」（直接粘贴即可排查）。"
            : "已为您打开电脑助手「管家」。",
        );
      } else {
        setButlerHint(
          copied
            ? "已复制脱敏诊断上下文；未检测到本机电脑助手运行，启动电脑助手后在「管家」直接粘贴即可。"
            : "未检测到本机电脑助手运行（127.0.0.1:18618），请先启动电脑助手。",
        );
      }
    } finally {
      busy(btn, false);
    }
  });
}

async function triggerPageDiagnose() {
  if (!ui.tab || typeof ui.tab.id !== "number") return;
  const btn = $("diagActionBtn");
  busy(btn, true);
  try {
    await chrome.runtime.sendMessage({
      type: "run-page-diagnose",
      tabId: ui.tab.id,
      host: ui.host || "",
    });
  } catch {
    /* ignore */
  } finally {
    busy(btn, false);
  }
}

$("diagActionBtn").addEventListener("click", triggerPageDiagnose);
$("slowDiagBtn").addEventListener("click", triggerPageDiagnose);

// ---------- White-Box Receipt ----------

function renderReceipt(receipt, snapshotId, { title = "", metaLine = "" } = {}) {
  ui.receipt = receipt ? { ...receipt, snapshot_id: receipt.snapshot_id || snapshotId || "" } : null;
  const card = $("receiptCard");
  if (!ui.receipt) {
    card.hidden = true;
    return;
  }
  const titleEl = card.querySelector(".receipt-title");
  if (titleEl && title) {
    titleEl.textContent = title;
  }
  const metaEl = $("receiptMeta");
  if (metaEl) {
    metaEl.textContent = metaLine || "";
    metaEl.hidden = !metaLine;
  }
  const change = (ui.receipt.changes || [])[0] || {};
  $("receiptSummary").textContent = ui.receipt.summary || "";
  $("receiptBefore").textContent = change.before_value || "-";
  $("receiptAfter").textContent = change.after_value || "-";
  $("receiptPath").textContent = change.menu_path || "";
  $("receiptJumpBtn").hidden = !change.target_tab;
  $("undoBtn").hidden = !ui.receipt.snapshot_id;
  $("undoBtn").disabled = false;
  setError("undoError", ui.receipt.snapshot_id ? "" : ui.receipt.zero_black_box_note || "");
  card.hidden = false;
}

$("receiptJumpBtn").addEventListener("click", () => {
  const change = ui.receipt && (ui.receipt.changes || [])[0];
  openRouterPage(change);
});

$("undoBtn").addEventListener("click", async () => {
  if (!ui.receipt || !ui.receipt.snapshot_id) return;
  const btn = $("undoBtn");
  busy(btn, true);
  setError("undoError", "");
  try {
    const res = await undoChange(ui.receipt.snapshot_id);
    renderReceipt(res.whitebox_receipt, res.snapshot_id, { title: "已撤回修改", metaLine: "" });
    await loadRoute({ keepReceipt: true });
    if (ui.relatedOpen) {
      collectAndRenderRelatedDomains({ force: true }).catch(() => {});
    }
    runEnvSelfCheck({ forceProfile: true }).catch(() => {});
  } catch (err) {
    handleAuthError(err);
    setError("undoError", (err && err.message) || "撤回失败");
    busy(btn, false);
  }
});

$("reloadBtn").addEventListener("click", async () => {
  const btn = $("reloadBtn");
  busy(btn, true);
  btn.textContent = "刷新验证中…";
  try {
    let targetTabId = ui.tab && typeof ui.tab.id === "number" ? ui.tab.id : null;
    if (targetTabId === null && chrome.tabs && typeof chrome.tabs.query === "function") {
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true }).catch(() => []);
      if (activeTab && typeof activeTab.id === "number") {
        ui.tab = activeTab;
        targetTabId = activeTab.id;
      }
    }
    if (targetTabId !== null && chrome.tabs && typeof chrome.tabs.reload === "function") {
      await chrome.tabs.reload(targetTabId).catch(() => {});
    }
    await Promise.all([
      loadRoute({ keepReceipt: true }),
      runEnvSelfCheck({ forceProfile: true }),
    ]);
  } finally {
    busy(btn, false);
    btn.textContent = "刷新当前页验证";
  }
});

// ---------- Auth Recovery, Route Loading & Lifecycle ----------

async function handleAuthError(err) {
  if (!(err instanceof RouterError && isReinheritableAuthError(err))) return false;
  if (authErrorRecoveryPromise) return authErrorRecoveryPromise;

  const failedToken = ui.pairing ? ui.pairing.token : "";
  const failedOrigin = ui.pairing ? ui.pairing.routerOrigin : "";

  const run = (async () => {
    const healed = await trySilentReinheritOn401({ failedToken, failedOrigin, error: err }).catch(() => ({ ok: false }));
    if (healed && healed.ok && healed.pairing) {
      ui.pairing = healed.pairing;
      ui.authState = "connected";
      await start();
      return true;
    }
    renderHeaderStatus(ui.pairing, "invalid");
    const invalidMsg =
      err.status === 403 && err.message
        ? err.message
        : "配对已失效（可能已在路由器上吊销），请重新配对。";
    showState(invalidMsg, { repair: true });
    return false;
  })().finally(() => {
    if (authErrorRecoveryPromise === run) {
      authErrorRecoveryPromise = null;
    }
  });

  authErrorRecoveryPromise = run;
  return run;
}

async function checkSlowHint() {
  $("slowHint").hidden = true;
  if (!ui.tab || !ui.host) return;
  try {
    const key = SLOW_PREFIX + ui.tab.id;
    const got = await chrome.storage.session.get(key);
    const hit = got[key];
    if (hit && hit.host === ui.host) {
      const sec = Math.max(8, Math.round((hit.elapsedMs || 8000) / 1000));
      $("slowHintText").textContent = `检测到该页加载已超过 ${sec} 秒`;
      $("slowHint").hidden = false;
    }
  } catch {
    /* ignore */
  }
}

async function loadRoute({ keepReceipt = false, fromRetry = false, fallbackHost = "" } = {}) {
  if (!fromRetry && ui.authState === "invalid") return;
  if (!keepReceipt) {
    ui.receipt = null;
    $("receiptCard").hidden = true;
    $("receiptCard").querySelector(".receipt-title").textContent = "已写入按域名多出口分流";
    if ($("receiptMeta")) $("receiptMeta").hidden = true;
  }
  let storedAnomaly = null;
  if (ui.tab && typeof ui.tab.id === "number") {
    try {
      const got = await chrome.storage.session.get(DIRECT_ANOMALY_PREFIX + ui.tab.id);
      storedAnomaly = (got && got[DIRECT_ANOMALY_PREFIX + ui.tab.id]) || null;
    } catch {
      storedAnomaly = null;
    }
  }
  let nextHost = inspectableHost(ui.tab && ui.tab.url, ui.pairing.routerOrigin);
  if (!nextHost && ui.tab && isChromeErrorPageUrl(ui.tab.url)) {
    nextHost = (storedAnomaly && storedAnomaly.host) || String(fallbackHost || "").trim();
  }
  if (nextHost !== ui.host) {
    resetRelatedDomainsUI();
  }
  ui.host = nextHost;
  ui.tabAnomaly = storedAnomaly && (!storedAnomaly.host || storedAnomaly.host === nextHost) ? storedAnomaly : null;
  if (!ui.host) {
    renderLocalPageView();
    return;
  }
  showState(`正在查询 ${ui.host} 的出口…`);
  try {
    await loadCachedRouterGroups();
    const grp = findHighRiskGroup(ui.host, ui.routerGroups);
    const [res, pf, webrtcPolicy] = await Promise.all([
      inspectDomain(ui.host),
      guardPreflight(ui.host, {
        relatedDomains: grp ? grp.domains : [],
        highRiskHint: Boolean(grp),
        serviceGroup: grp ? grp.name : "",
      }).catch(() => null),
      readWebRTCProtectionState().catch(() => null),
    ]);
    ui.inspect = res;
    ui.preflight = pf;
    if (webrtcPolicy && webrtcPolicy.protected) {
      ui.webrtcStatus = resolveEffectiveWebRTCStatus(null, webrtcPolicy);
    }
    if (res && res.role && ui.pairing) {
      const nextRole = normalizePairingRole(res.role);
      if (normalizePairingRole(ui.pairing.role) !== nextRole) {
        ui.pairing = { ...ui.pairing, role: nextRole };
        savePairing(ui.pairing).catch(() => {});
      }
    }
    const consistency = await recordAndEvaluateExit(ui.host, res);
    ui.consistency = consistency;

    const cardData = buildRouteDetailsCardData({
      host: ui.host,
      paired: true,
      preflight: pf,
      inspectResult: res,
      exitProfile: ui.lastRawExitProfile || ui.vaultExitProfile || null,
      routerGroups: ui.routerGroups,
      brandName: (ui.branding && ui.branding.brand_name) || "成蹊",
      browserTimeZone: getLocalBrowserTimeZone(),
      browserLanguage: getLocalBrowserLanguage(),
      webrtcStatus: ui.webrtcStatus,
    });
    if (ui.authState !== "connected") {
      renderHeaderStatus(ui.pairing, "connected");
    }
    renderPurityCard(cardData, res, consistency);
    recomputePurityUI();
    await checkSlowHint();
    await reportToBadge(res);
    const role = normalizePairingRole(ui.pairing && ui.pairing.role);
    if (
      role !== "member" &&
      !cardData.isLocked &&
      isDirectOrUnassignedRoute(res) &&
      ui.directRescueProbeHost !== ui.host &&
      chrome.runtime &&
      typeof chrome.runtime.sendMessage === "function"
    ) {
      const probedHost = ui.host;
      ui.directRescueProbeHost = probedHost;
      chrome.runtime
        .sendMessage({
          type: "collect-related-domains",
          tabId: ui.tab ? ui.tab.id : undefined,
          host: probedHost,
          preflight: pf,
          inspectResult: res,
        })
        .then((relRes) => {
          if (!relRes || !relRes.ok || ui.host !== probedHost) return;
          ui.relatedData = relRes;
          ui.relatedLoadedHost = probedHost;
          ui.selectedRelatedHosts = new Set(
            (Array.isArray(relRes.failedDomains) ? relRes.failedDomains : [])
              .filter((d) => d && d.defaultChecked !== false)
              .map((d) => d.host),
          );
          if (ui.relatedOpen) renderRelatedDomainsPanel(relRes);
          else renderDirectRescueBar();
        })
        .catch(() => {});
    }
  } catch (err) {
    if (err instanceof RouterError && isReinheritableAuthError(err)) {
      await handleAuthError(err);
    } else if (err instanceof RouterError && err.status === 403) {
      showState(err.message, { retry: true });
    } else {
      showState(`查询出口失败：${err.message}`, { retry: true });
    }
  }
}

if (chrome.storage && chrome.storage.onChanged) {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "session" && changes[NOTIF_STORAGE_KEY]) {
      renderNotifications(changes[NOTIF_STORAGE_KEY].newValue || null);
    }
    if (area === "local" && changes[PAIRING_STORAGE_KEY]) {
      const next = changes[PAIRING_STORAGE_KEY].newValue || null;
      const curToken = ui.pairing ? ui.pairing.token : "";
      const curOrigin = ui.pairing ? ui.pairing.routerOrigin : "";
      if (next && next.routerOrigin && next.token) {
        if (next.token !== curToken || next.routerOrigin !== curOrigin) {
          ui.pairing = next;
          start();
        }
      } else if (ui.pairing && !next) {
        ui.pairing = null;
        renderHeaderStatus(null, "unpaired");
        renderPairForm(ui.lastRouterOrigin);
      }
    }
    if (area === "local" && changes[PENDING_PAIR_KEY] && !ui.pairing) {
      renderPendingPairState(changes[PENDING_PAIR_KEY].newValue || null);
    }
    if (area === "local" && changes[WEBRTC_GUARD_PREF_KEY] && ui.pairing) {
      runEnvSelfCheck({ forceProfile: false }).catch(() => {});
    }
    if (area === "local" && changes[AI_VAULT_SETTINGS_KEY]) {
      loadVaultPanel(false).catch(() => {});
    }
    if (area === "local" && changes[BRANDING_CACHE_KEY]) {
      syncBranding("").catch(() => {});
    }
    if (area === "session" && changes[GUARD_PROTECTED_CACHE_KEY]) {
      loadCachedRouterGroups().then(() => rerenderPurityCardWithExitProfile());
    }
    if (area === "session" && changes[PENDING_PAIR_NOTICE_KEY] && !ui.pairing) {
      const notice = changes[PENDING_PAIR_NOTICE_KEY].newValue || null;
      if (notice && notice.error) {
        setError("quickPairError", notice.error);
      }
    }
  });
}

async function start() {
  await syncBranding("");
  ui.lastRouterOrigin = await loadLastRouterOrigin();
  ui.pairing = await loadPairing();
  if (!ui.pairing) {
    const autoInherited = await tryAutoInheritLocalPairing().catch(() => null);
    if (autoInherited && autoInherited.ok && autoInherited.pairing) {
      ui.pairing = autoInherited.pairing;
    }
  }
  if (!ui.pairing) {
    renderHeaderStatus(null, "unpaired");
    const pending = await loadPendingPair(chrome.storage.local).catch(() => null);
    renderPairForm("", pending);
    if (isPendingPairActive(pending)) {
      const check = await chrome.runtime.sendMessage({ type: "check-pending-pair" }).catch(() => null);
      if (check && check.pairing && check.pairing.token) {
        return start();
      }
      if (check && !isPendingPairActive(check.pending)) {
        renderPendingPairState(null);
      }
    }
    try {
      const got = await chrome.storage.session.get(PENDING_PAIR_NOTICE_KEY);
      const notice = got && got[PENDING_PAIR_NOTICE_KEY];
      if (notice && notice.error && Date.now() - Number(notice.ts || 0) < 5 * 60 * 1000) {
        setError("quickPairError", notice.error);
      }
      if (notice) await chrome.storage.session.remove(PENDING_PAIR_NOTICE_KEY).catch(() => {});
    } catch {
      /* ignore */
    }
    return;
  }

  renderHeaderStatus(ui.pairing, "connected");
  fetchExtStatus()
    .then((st) => {
      ui.extStatus = st || null;
      if (st && st.ui_theme_explicit === true) {
        syncThemeFromRouterStatus(st).catch(() => {});
      }
      if (!st || !st.role || !ui.pairing) return;
      const nextRole = normalizePairingRole(st.role);
      if (normalizePairingRole(ui.pairing.role) !== nextRole) {
        ui.pairing = { ...ui.pairing, role: nextRole };
        savePairing(ui.pairing).catch(() => {});
        if (ui.cardData) renderPurityCard(ui.cardData, ui.inspect, ui.consistency);
      }
    })
    .catch((err) => {
      if (err instanceof RouterError && isReinheritableAuthError(err)) {
        handleAuthError(err).catch(() => {});
      }
    });

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  ui.tab = tab || null;
  syncBranding(ui.pairing.routerOrigin).catch(() => {});
  loadCachedRouterGroups().catch(() => {});
  loadVaultPanel(false).catch(() => {});
  runEnvSelfCheck({ forceProfile: false }).catch(() => {});
  await syncMutePrefUI();
  syncNotifications();
  await loadRoute();
}

function scheduleActiveTabRefresh(delayMs = 250) {
  if (activeTabRefreshTimer) clearTimeout(activeTabRefreshTimer);
  activeTabRefreshTimer = setTimeout(async () => {
    activeTabRefreshTimer = null;
    if (!ui.pairing || ui.authState === "invalid") return;
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab) return;
      ui.tab = tab;
      renderVaultPanel();
      await loadRoute({ keepReceipt: false });
    } catch {
      /* ignore transient tab switch errors */
    }
  }, delayMs);
}

if (typeof chrome !== "undefined" && chrome.tabs) {
  if (chrome.tabs.onActivated && typeof chrome.tabs.onActivated.addListener === "function") {
    chrome.tabs.onActivated.addListener(() => {
      if (ui.pairing) scheduleActiveTabRefresh(250);
    });
  }
  if (chrome.tabs.onUpdated && typeof chrome.tabs.onUpdated.addListener === "function") {
    chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
      if (!ui.pairing || !changeInfo) return;
      if (!changeInfo.url && changeInfo.status !== "complete") return;
      const isCurrentActive = Boolean((tab && tab.active) || (ui.tab && tabId === ui.tab.id));
      if (!isCurrentActive) return;
      scheduleActiveTabRefresh(250);
    });
  }
}

start();
