import { describeAiUsage, loadDefaultConfig } from "../lib/ai-usage.js";
import {
  formatDlpGuardPillState,
  loadLocalDlpPolicy,
  mergeDlpPolicies,
} from "../lib/ai-dlp.js";
import {
  AI_VAULT_SETTINGS_KEY,
  areTimezonesEquivalent,
  buildVaultChecklistItems,
  evaluateVaultHealth,
  formatExitProfileSummary,
  loadVaultSettings,
  normalizeExitProfile,
  requestManagementPermission,
  saveVaultSettings,
  scanThirdPartyExtensions,
  shouldAutoEnableVaultShield,
  shouldBlockPageInjection,
  shouldShowDailyReverseGuide,
} from "../lib/ai-vault.js";
import {
  applyBrandingToDocument,
  BRANDING_CACHE_KEY,
  loadCachedBranding,
} from "../lib/branding.js";
import {
  evaluateEnvSelfCheck,
  getLocalBrowserLanguage,
  getLocalBrowserLocale,
  getLocalBrowserTimeZone,
} from "../lib/env-selfcheck.js";
import { buildRouteDetailsCardData } from "../lib/context-menu.js";
import {
  DLP_POLICY_KEY,
  GUARD_PROTECTED_CACHE_KEY,
  NOTIF_STORAGE_KEY,
  PAIRING_STORAGE_KEY,
  SIDEPANEL_ACTION_KEY,
  SLOW_TAB_PREFIX,
} from "../lib/storage-keys.js";
import { runLocalWebRTCProbe } from "../lib/webrtc-probe.js";
import { consistencyBadgeMeta, recordAndEvaluateExit } from "../lib/exit-history.js";
import {
  candidateRouterOrigins,
  inspectableHost,
  jumpURL,
  normalizeRouterOrigin,
} from "../lib/host.js";
import { effectiveMuteState, loadNotifPrefs, saveNotifPrefs } from "../lib/notif-prefs.js";
import {
  evaluateMonitorBaseStatus,
  loadFeatureState,
  setFeatureEnabled,
} from "../lib/feature-hub.js";
import {
  isPendingPairActive,
  loadPendingPair,
  PENDING_PAIR_KEY,
  PENDING_PAIR_NOTICE_KEY,
} from "../lib/pending-pair.js";
import {
  buildLocalPageCardData,
  compactStatusBadge,
  formatLockBarState,
  formatUsageSummaryHint,
  pickDefaultSwitchTarget,
  resolveHeaderStatusView,
  shouldShowEnvRow,
  shouldShowManualSwitch,
} from "../lib/popup-view.js";
import { findHighRiskGroup } from "../lib/preflight-guard.js";
import {
  buildAiCustomizePrefill,
  getBuiltinMonitorTemplates,
  isHttpMonitorUrl,
  resolveTemplateForActivation,
} from "../lib/monitor-builtin-templates.js";
import {
  buildCustomRulePrompt,
  buildMonitorExportBundle,
  buildMonitorRecipePrompt,
  buildMonitorRepairPrompt,
  isSameMonitorTargetUrl,
  mergeRepairedExtractFromAiReply,
  MONITOR_BUNDLE_SCHEMA,
  normalizeMonitorImportResult,
  parseMonitorImportPayload,
  parseRecipeFromAiReply,
  sampleSanitizedPageSkeleton,
} from "../lib/monitor-recipe.js";
import { extractInPageForMonitor, MONITOR_AUTH_ALERTS_KEY } from "../lib/monitor-runner.js";
import {
  checkRouterPluginStatus,
  defaultClientName,
  deleteMonitorRecipe,
  dismissNotification,
  exchangePairCode,
  exportMonitorRecipes,
  fetchAiDlpPolicy,
  fetchAiUsage,
  fetchExitProfile,
  fetchExtStatus,
  fetchMonitorRecipes,
  fetchMonitorTemplatesWithFallback,
  fetchNotifications,
  generateMonitorRecipe,
  getOrCreateInstanceId,
  guardLock,
  guardPreflight,
  importMonitorRecipes,
  inspectDomain,
  installRouterPlugin,
  isReinheritableAuthError,
  loadLastRouterOrigin,
  loadPairing,
  normalizePairingRole,
  RouterError,
  saveMonitorRecipe,
  savePairing,
  setDomainExit,
  startRouterPlugin,
  undoChange,
} from "../lib/router-api.js";
import { sendUntrustedAiBusChat } from "../lib/ai-bus.js";
import { formatReadableError, formatReadableText } from "../lib/readable-text.js";
import {
  executeInheritPairing,
  probeLocalDesktopPairing,
  tryAutoInheritLocalPairing,
  trySilentReinheritOn401,
} from "../lib/local-pairing.js";
import {
  autoEnableWebRTCProtectionIfPermitted,
  enableWebRTCProtection,
  readWebRTCProtectionState,
  requestWebRTCPrivacyPermission,
  resolveEffectiveWebRTCStatus,
  WEBRTC_GUARD_PREF_KEY,
} from "../lib/webrtc-guard.js";

const $ = (id) => document.getElementById(id);
const SLOW_PREFIX = SLOW_TAB_PREFIX;

const ui = {
  pairing: null,
  lastRouterOrigin: "",
  defaultRouterOrigin: "",
  tab: null,
  host: "",
  inspect: null,
  preflight: null,
  cardData: null,
  dlpPolicy: null,
  receipt: null,
  notifPayload: null,
  consistency: null,
  webrtcStatus: null,
  pairPendingOrigin: "",
  monitorRecipes: [],
  monitorAuthAlerts: [],
  monitorSample: null,
  monitorDraftRecipe: null,
  monitorRepairTarget: null,
  monitorRepairedRecipe: null,
  monitorTemplates: [],
  monitorTemplatesLoaded: false,
  featureState: { "web-monitor": true },
  monitorBaseStatus: null,
  todayAiRequests: 0,
  vaultSettings: null,
  vaultExitProfile: null,
  vaultExtScan: null,
  vaultHealth: null,
  authState: "unpaired",
  envSelfCheck: null,
  envSelfCheckSeq: 0,
  lastRawExitProfile: null,
  extStatus: null,
  routerGroups: [],
  branding: null,
};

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
  const cached = await loadCachedBranding(chrome.storage.local, { expectedOrigin: routerOrigin }).catch(() => null);
  if (cached) {
    ui.branding = applyBrandingToDocument(cached);
  }
  if (routerOrigin && chrome.runtime && typeof chrome.runtime.sendMessage === "function") {
    const res = await chrome.runtime
      .sendMessage({ type: "branding-sync", routerOrigin })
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
  const wrap = $("routerLabel");
  const textEl = $("routerLabelText");
  ui.authState = authState;
  const view = resolveHeaderStatusView({ pairing, authState });
  wrap.classList.remove("ok", "warn", "error");
  if (view.tone) wrap.classList.add(view.tone);
  textEl.textContent = view.text;
  wrap.title = view.title;
  wrap.hidden = !view.visible;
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

function openSidePanel({ diagnose = false } = {}) {
  if (diagnose && chrome.storage && chrome.storage.session) {
    chrome.storage.session
      .set({
        [SIDEPANEL_ACTION_KEY]: {
          type: "diagnose",
          host: ui.host || "",
          ts: Date.now(),
        },
      })
      .catch(() => {});
  }
  // When already running inside Chrome's full-height Side Panel, switch directly to the AI chat view.
  if (typeof window !== "undefined" && window.location && typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.getURL) {
    window.location.href = chrome.runtime.getURL("src/sidepanel/sidepanel.html");
    return;
  }
  if (!chrome.sidePanel || !chrome.sidePanel.open) return;
  const openWithWindow = (winId) => {
    if (typeof winId !== "number") return;
    chrome.sidePanel
      .open({ windowId: winId })
      .then(() => window.close())
      .catch(() => {});
  };
  if (ui.tab && typeof ui.tab.windowId === "number") {
    openWithWindow(ui.tab.windowId);
    return;
  }
  chrome.windows.getCurrent().then((win) => openWithWindow(win && win.id)).catch(() => {});
}

$("openSettingsBtn").addEventListener("click", () => {
  if (chrome.runtime && chrome.runtime.openOptionsPage) {
    chrome.runtime.openOptionsPage();
  }
});

if ($("siteDetailToggleBtn")) {
  $("siteDetailToggleBtn").addEventListener("click", () => {
    const card = $("siteCard");
    if (!card) return;
    const nextOpen = card.hidden;
    card.hidden = !nextOpen;
    $("siteDetailToggleBtn").setAttribute("aria-expanded", nextOpen ? "true" : "false");
    $("siteDetailToggleBtn").textContent = nextOpen ? "收起 ⌄" : "详情 ›";
  });
}

$("openSidePanelBtn").addEventListener("click", () => openSidePanel({ diagnose: false }));
$("pairSidePanelBtn").addEventListener("click", () => openSidePanel({ diagnose: false }));
$("diagActionBtn").addEventListener("click", () => openSidePanel({ diagnose: true }));
$("slowDiagBtn").addEventListener("click", () => openSidePanel({ diagnose: true }));

async function reportToBadge(result) {
  if (!ui.tab || !ui.host) return;
  try {
    await chrome.runtime.sendMessage({ type: "inspection", tabId: ui.tab.id, host: ui.host, result });
  } catch {
    /* the worker restarts on the next tab event */
  }
}

// Local-only zero-STUN WebRTC probe is imported from SSOT ../lib/webrtc-probe.js (ADR-012).

// ---------- unified notifications strip & message center ----------

async function dismissNotifItem(notifId, btn) {
  const list = (ui.notifPayload && ui.notifPayload.notifications) || [];
  if (!notifId) return;
  busy(btn, true);
  try {
    const res = await dismissNotification(notifId);
    const nextList = Array.isArray(res && res.notifications)
      ? res.notifications.slice(0, 10)
      : list.filter((item) => item.id !== notifId);
    const payload = {
      ...(ui.notifPayload || {}),
      ts: Date.now(),
      notifSeq: Number(res && res.notif_seq) || Number(ui.notifPayload && ui.notifPayload.notifSeq) || 0,
      activeCount:
        res && typeof res.active_count === "number"
          ? Number(res.active_count)
          : Math.max(0, (Number(ui.notifPayload && ui.notifPayload.activeCount) || list.length) - 1),
      highestSeverity: (res && res.highest_severity) || "",
      notifications: nextList,
    };
    renderNotifications(payload);
    chrome.runtime.sendMessage({ type: "notifications-updated", payload }).catch(() => {});
  } catch {
    /* ignore */
  } finally {
    busy(btn, false);
  }
}

function renderNotifications(payload) {
  ui.notifPayload = payload || null;
  const wrap = $("notifWrap");
  const list = payload && Array.isArray(payload.notifications) ? payload.notifications : [];
  if (!ui.pairing || list.length === 0) {
    wrap.hidden = true;
    $("notifDrawer").hidden = true;
    $("notifToggleBtn").textContent = "全部";
    return;
  }
  const top = list[0];
  const count = Number(payload.activeCount || list.length);
  $("notifCount").textContent = String(Math.min(count, 99));
  $("notifTitle").textContent = top.title || top.detail || "路由器告警";
  $("notifTitle").title = [top.title, top.detail].filter(Boolean).join("：") || "路由器告警";
  $("notifOpenBtn").hidden = !(top.jump && top.jump.tab);
  $("notifDismissBtn").hidden = top.dismissible === false;

  const listEl = $("notifList");
  listEl.replaceChildren();
  for (const item of list) {
    const row = document.createElement("div");
    row.className = "notif-item";
    const text = document.createElement("span");
    text.className = "notif-item-text";
    text.textContent = item.title || item.detail || "路由器告警";
    text.title = [item.title, item.detail].filter(Boolean).join("：") || "路由器告警";
    row.appendChild(text);

    const acts = document.createElement("div");
    acts.className = "notif-actions";
    if (item.jump && item.jump.tab) {
      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "mini";
      openBtn.textContent = "查看";
      openBtn.addEventListener("click", () => {
        openRouterPage({
          target_tab: item.jump.tab,
          target_sub_tab: item.jump.sub,
          target_selector: item.jump.selector,
        });
      });
      acts.appendChild(openBtn);
    }
    if (item.dismissible !== false && item.id) {
      const readBtn = document.createElement("button");
      readBtn.type = "button";
      readBtn.className = "mini";
      readBtn.textContent = "已读";
      readBtn.addEventListener("click", () => dismissNotifItem(item.id, readBtn));
      acts.appendChild(readBtn);
    }
    row.appendChild(acts);
    listEl.appendChild(row);
  }
  wrap.hidden = false;
}

async function syncMutePrefUI() {
  const pref = await loadNotifPrefs();
  const st = effectiveMuteState(pref);
  $("muteModeSelect").value = st.mode;
}

$("notifToggleBtn").addEventListener("click", () => {
  const drawer = $("notifDrawer");
  drawer.hidden = !drawer.hidden;
  $("notifToggleBtn").textContent = drawer.hidden ? "全部" : "收起";
});

$("muteModeSelect").addEventListener("change", async () => {
  await saveNotifPrefs($("muteModeSelect").value);
});

async function syncNotifications() {
  if (!ui.pairing) {
    renderNotifications(null);
    return;
  }
  try {
    const got = await chrome.storage.session.get(NOTIF_STORAGE_KEY);
    if (got[NOTIF_STORAGE_KEY]) renderNotifications(got[NOTIF_STORAGE_KEY]);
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
        ui.dlpPolicy = null;
        renderDlpGuardPill();
        renderHeaderStatus(null, "unpaired");
        renderPairForm(ui.lastRouterOrigin);
      }
    }
    if (area === "local" && changes[PENDING_PAIR_KEY] && !ui.pairing) {
      renderPendingPairState(changes[PENDING_PAIR_KEY].newValue || null);
    }
    if (area === "local" && changes[WEBRTC_GUARD_PREF_KEY]) {
      if (ui.inspect && ui.host) {
        refreshWebRTCStatusAndPills();
      }
      if (ui.pairing) {
        runEnvSelfCheck({ forceProfile: false }).catch(() => {});
      }
    }
    if (area === "local" && changes[MONITOR_AUTH_ALERTS_KEY]) {
      renderMonitorAuthBanner(changes[MONITOR_AUTH_ALERTS_KEY].newValue || []);
    }
    if (area === "local" && changes[AI_VAULT_SETTINGS_KEY]) {
      loadVaultPanel(false).catch(() => {});
    }
    if (area === "local" && changes[DLP_POLICY_KEY]) {
      syncDlpPolicy().catch(() => {});
    }
    if (area === "local" && changes[BRANDING_CACHE_KEY]) {
      syncBranding("").catch(() => {});
    }
    if (area === "session" && changes[GUARD_PROTECTED_CACHE_KEY]) {
      loadCachedRouterGroups().then(() => {
        if (ui.inspect && ui.host) rerenderSiteCardWithExitProfile();
      });
    }
    if (area === "session" && changes[PENDING_PAIR_NOTICE_KEY] && !ui.pairing) {
      const notice = changes[PENDING_PAIR_NOTICE_KEY].newValue || null;
      if (notice && notice.error) {
        setError("quickPairError", notice.error);
      }
    }
  });
}

$("notifOpenBtn").addEventListener("click", () => {
  const list = ui.notifPayload && ui.notifPayload.notifications;
  const top = list && list[0];
  if (!top || !top.jump) return;
  openRouterPage({
    target_tab: top.jump.tab,
    target_sub_tab: top.jump.sub,
    target_selector: top.jump.selector,
  });
});

$("notifDismissBtn").addEventListener("click", async () => {
  const list = ui.notifPayload && ui.notifPayload.notifications;
  const top = list && list[0];
  if (!top || !top.id) return;
  await dismissNotifItem(top.id, $("notifDismissBtn"));
});

// ---------- pairing (code-free primary via background.js + 8-char code fallback) ----------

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
  $("quickWaitText").textContent = `已向 ${host} 发送授权申请，等待路由器批准…（在管理页“异地组网 → 终端配对与授权”点“批准配对”即可，关闭本弹窗不会中断）`;
  $("quickWaitBox").hidden = false;
}

let localInheritCandidate = null;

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
    // Synchronously request site permission inside the click gesture before any await (MV3 requirement).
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
  const initial = prefill || (pending && pending.routerOrigin) || ui.lastRouterOrigin || ui.defaultRouterOrigin || "";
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
    setError("quickPairError", "路由器地址格式不对，请填写管理页地址，例如 192.168.123.1");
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
    setError("pairError", "路由器地址格式不对，请填写管理页地址，例如 192.168.123.1");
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

// ---------- security pills SVG helper (aligned with inline route card) ----------

const SEC_ICON_MARKUP = {
  ok: '<svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.4 6.2L4.9 8.7L9.6 3.5"/></svg>',
  error: '<svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.2 3.2L8.8 8.8M8.8 3.2L3.2 8.8"/></svg>',
  warn: '<svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 2.8V6.7"/><circle cx="6" cy="9.1" r="0.75" fill="currentColor" stroke="none"/></svg>',
  muted: '<svg viewBox="0 0 12 12" fill="none" aria-hidden="true"><circle cx="6" cy="6" r="2.1" fill="currentColor"/></svg>',
};

function createSecIconSvg(tone) {
  const tpl = document.createElement("template");
  tpl.innerHTML = SEC_ICON_MARKUP[tone] || SEC_ICON_MARKUP.muted;
  return tpl.content.firstElementChild;
}

async function refreshWebRTCStatusAndPills() {
  const policyState = await readWebRTCProtectionState();
  if (policyState.protected) {
    ui.webrtcStatus = resolveEffectiveWebRTCStatus(null, policyState);
  } else {
    const probe = await runLocalWebRTCProbe();
    ui.webrtcStatus = resolveEffectiveWebRTCStatus(probe, policyState);
  }
  if (!ui.inspect || !ui.host) return;
  const updated = buildRouteDetailsCardData({
    host: ui.host,
    paired: true,
    preflight: ui.preflight,
    inspectResult: ui.inspect,
    exitProfile: ui.lastRawExitProfile || ui.vaultExitProfile || null,
    routerGroups: ui.routerGroups,
    browserTimeZone: getLocalBrowserTimeZone(),
    browserLanguage: getLocalBrowserLanguage(),
    webrtcStatus: ui.webrtcStatus,
  });
  if (updated.viewMode === "overseas") {
    renderSecurityPills(updated.securityItems || []);
  }
}

function handleWebRTCQuickProtectClick(btn) {
  setError("guardLockError", "");
  // Must call chrome.permissions.request synchronously in the click handler to preserve user gesture.
  const permissionPromise = requestWebRTCPrivacyPermission();
  busy(btn, true);
  enableWebRTCProtection({ permissionPromise })
    .then((res) => {
      if (!res || !res.ok) {
        setError("guardLockError", (res && res.error) || "开启 WebRTC 防泄露失败，请重试");
        busy(btn, false);
        return;
      }
      ui.webrtcStatus = resolveEffectiveWebRTCStatus(ui.webrtcStatus, {
        protected: true,
        policyValue: res.policyValue,
      });
      if (ui.inspect && ui.host) {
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
        if (updated.viewMode === "overseas") {
          renderSecurityPills(updated.securityItems || []);
        }
      }
    })
    .catch((err) => {
      setError("guardLockError", (err && err.message) || "开启 WebRTC 防泄露失败，请重试");
      busy(btn, false);
    });
}

function renderSecurityPills(items) {
  const box = $("securityPills");
  box.replaceChildren();
  for (const item of Array.isArray(items) ? items : []) {
    const tone = ["ok", "warn", "error", "muted"].includes(item.tone) ? item.tone : "muted";
    const isActionableWebRTC = item.key === "webrtc" && (tone === "warn" || item.actionable);
    const pill = document.createElement(isActionableWebRTC ? "button" : "span");
    if (isActionableWebRTC) {
      pill.type = "button";
      pill.setAttribute("aria-label", "开启 WebRTC 防泄露");
      pill.addEventListener("click", () => handleWebRTCQuickProtectClick(pill));
    }
    pill.className = `sec-pill ${tone}`;
    if (item.key) pill.dataset.secKey = item.key;
    pill.title = isActionableWebRTC
      ? "WebRTC 暴露本地 IP，点击开启防泄露保护"
      : item.title || item.label || "";
    pill.append(createSecIconSvg(tone), document.createTextNode(item.label || ""));
    box.appendChild(pill);
  }
}

function renderDlpGuardPill() {
  const dlpGuardPill = $("dlpGuardPill");
  if (!dlpGuardPill) return;
  const view = formatDlpGuardPillState(ui.dlpPolicy);
  dlpGuardPill.textContent = view.text;
  dlpGuardPill.title = view.title;
  dlpGuardPill.className = view.className;
}

async function syncDlpPolicy() {
  const localDlp = await loadLocalDlpPolicy().catch(() => null);
  if (!ui.pairing) {
    ui.dlpPolicy = mergeDlpPolicies(null, localDlp);
    renderDlpGuardPill();
    return;
  }
  let remoteDlp = null;
  try {
    const fetched = await fetchAiDlpPolicy();
    remoteDlp = fetched === null ? { legacyUnsupported: true } : fetched;
  } catch {
    remoteDlp = { syncError: true };
  }
  ui.dlpPolicy = mergeDlpPolicies(remoteDlp, localDlp);
  renderDlpGuardPill();
}

function rerenderSiteCardWithExitProfile() {
  if (!ui.inspect || !ui.host) return;
  const updated = buildRouteDetailsCardData({
    host: ui.host,
    paired: true,
    preflight: ui.preflight,
    inspectResult: ui.inspect,
    exitProfile: ui.lastRawExitProfile || ui.vaultExitProfile || null,
    routerGroups: ui.routerGroups,
    browserTimeZone: getLocalBrowserTimeZone(),
    browserLanguage: getLocalBrowserLanguage(),
    webrtcStatus: ui.webrtcStatus,
  });
  renderSiteCard(updated, ui.inspect, ui.consistency);
}

// ---------- core site card rendering ----------

function renderSiteCard(cardData, inspectRes, consistency) {
  ui.cardData = cardData;
  const viewMode = cardData.viewMode || "overseas";
  const slot = (inspectRes && inspectRes.slot) || null;
  const client = (inspectRes && inspectRes.client) || {};
  const managed = !!client.managed;

  // Header: domain + risk badge + status pill
  $("domainText").textContent = cardData.domain || "";
  $("domainText").title = cardData.domain || "";

  const riskEl = $("riskBadge");
  if (cardData.riskBadge) {
    riskEl.textContent = cardData.riskBadge;
    riskEl.className = `risk-tag ${cardData.riskLevel === "high" ? "high" : "normal"}`;
    riskEl.hidden = false;
  } else {
    riskEl.hidden = true;
  }

  const pill = $("statusPill");
  const pillTone = ["ok", "warn", "error", "muted"].includes(cardData.statusTone) ? cardData.statusTone : "muted";
  pill.className = `status-pill ${pillTone}`;
  $("statusPillText").textContent = compactStatusBadge(cardData.statusBadge || "");

  // Update 1-line compact network status capsule bar & anomaly CTA highlight
  const summaryDot = $("siteSummaryDot");
  const summaryTextEl = $("siteSummaryText");
  const exitSummaryLine = cardData.lineText || compactStatusBadge(cardData.statusBadge || "") || "已连接";
  const latStr =
    viewMode === "overseas" && Number((slot && slot.latency_ms) || 0) > 0
      ? ` · ${Math.round(Number(slot.latency_ms))}ms`
      : "";
  const compactSummary = `${cardData.domain || ui.host || "当前页面"} · ${exitSummaryLine}${latStr}`;
  if (summaryDot) summaryDot.className = `site-summary-dot ${pillTone}`;
  if (summaryTextEl) {
    summaryTextEl.textContent = compactSummary;
    summaryTextEl.title = compactSummary;
  }
  const exitGuardPill = $("exitGuardPill");
  if (exitGuardPill) {
    if (viewMode === "domestic" || viewMode === "local") {
      exitGuardPill.textContent = "本地直连";
      exitGuardPill.className = "guard-pill muted";
    } else if (slot && slot.pinned) {
      exitGuardPill.textContent = "🔒 固定出口护航";
      exitGuardPill.className = "guard-pill ok";
    } else if (pillTone === "warn" || pillTone === "error") {
      exitGuardPill.textContent = "出口需关注";
      exitGuardPill.className = `guard-pill ${pillTone === "error" ? "bad" : "warn"}`;
    } else {
      exitGuardPill.textContent = "安全出口在线";
      exitGuardPill.className = "guard-pill ok";
    }
  }
  renderDlpGuardPill();
  if ($("diagActionBtn")) {
    const isAnomaly = pillTone === "warn" || pillTone === "error";
    $("diagActionBtn").classList.toggle("warn-cta", isAnomaly);
  }

  // Row 1: Exit line + IP (single occurrence) + Copy + Latency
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

  // Domestic / Local 2-row minimal view vs Overseas 4-row view
  if (viewMode === "domestic" || viewMode === "local") {
    $("geoRow").hidden = true;
    $("securityRow").hidden = true;
    $("envRow").hidden = true;
    $("envAdviceBox").hidden = true;
    $("domesticGuardRow").hidden = false;
    if (viewMode === "domestic") {
      $("domesticGuardLabel").textContent = "防护";
      const guardText = cardData.networkGuardText || "DNS 正常接管";
      $("domesticGuardText").textContent = guardText;
      $("domesticGuardText").title = guardText;
      $("domesticGuardText").className = `site-val single-line ${cardData.networkGuardTone || "ok"}`;
    } else {
      $("domesticGuardLabel").textContent = "策略";
      const policyText = cardData.policyText || "非公网页面，无需分流出口";
      $("domesticGuardText").textContent = policyText;
      $("domesticGuardText").title = policyText;
      $("domesticGuardText").className = "site-val single-line muted";
    }
  } else {
    $("domesticGuardRow").hidden = true;

    // Row 2: Geo + IP attribute
    const geoText = String(cardData.geoAttrText || "").trim();
    if (geoText && geoText !== "—") {
      $("exitGeoText").textContent = geoText;
      $("exitGeoText").title = geoText;
      $("geoRow").hidden = false;
    } else {
      $("geoRow").hidden = true;
    }

    // Row 3: 4 compact security pills
    $("securityRow").hidden = false;
    renderSecurityPills(cardData.securityItems || []);

    // Row 4: Environment (hidden when normal/matched)
    const showEnv = shouldShowEnvRow(cardData);
    $("envRow").hidden = !showEnv;
    $("envAdviceBox").hidden = true;
    if (showEnv) {
      $("envCheckText").textContent = cardData.envCheckText;
      $("envCheckText").title = cardData.envCheckAdvice || cardData.envCheckText;
      const envVal = $("envRow").querySelector(".env-val");
      envVal.className = `site-val env-val ${cardData.envCheckTone || "warn"}`;
      const hasAdvice = Boolean(cardData.envCheckAdvice);
      $("envInfoBtn").hidden = !hasAdvice;
      $("envInfoBtn").title = cardData.envCheckAdvice || "查看建议";
      $("envAdviceBox").textContent = cardData.envCheckAdvice || "";
    }
  }

  // Inline warnings (only when active)
  const meta = consistencyBadgeMeta(consistency);
  const showChangeWarn = Boolean(viewMode === "overseas" && consistency && consistency.status === "changed");
  $("ipChangeWarn").hidden = !showChangeWarn;
  $("ipChangeWarn").textContent = showChangeWarn ? meta.detailText : "";

  const tripped = slot && slot.pin_tripped;
  $("pinWarn").hidden = !(viewMode === "overseas" && tripped);
  $("pinWarn").textContent = tripped ? `出口防漂移已熔断：${tripped}。请检查该线路状态。` : "";

  $("unmanagedHint").hidden = viewMode === "local" || !inspectRes || managed;

  // Bottom 1-row lock bar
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

  // More Tools: manual exit switch (strictly hidden on high-risk, locked sites, or member role)
  const allowSwitch = shouldShowManualSwitch({
    managed,
    viewMode,
    isHighRisk: cardData.riskLevel === "high" || Boolean(grp),
    isLocked: Boolean(cardData.isLocked),
    role,
  });
  $("switchForm").hidden = !allowSwitch;
  if (allowSwitch && inspectRes) {
    renderTargets(inspectRes);
  }
  applyFeatureVisibility();

  show("routeView");
}

function renderLocalPageView() {
  ui.inspect = null;
  ui.preflight = null;
  ui.consistency = null;
  const localData = buildLocalPageCardData(ui.tab);
  renderSiteCard(localData, null, null);
}

// ---------- interactions: copy IP, env advice, lock/unlock, manual exit switch ----------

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

$("envInfoBtn").addEventListener("click", () => {
  const box = $("envAdviceBox");
  if (!box.textContent) return;
  box.hidden = !box.hidden;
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
  } catch (err) {
    handleAuthError(err);
    setError("guardLockError", (err && err.message) || "操作失败，请检查路由器连接");
  } finally {
    busy(btn, false);
  }
}

$("guardLockBtn").addEventListener("click", () => handleGuardLockAction(false));
$("guardUnlockBtn").addEventListener("click", () => handleGuardLockAction(true));

function currentRuleTarget(res) {
  const rule = (res && res.matched_rule) || {};
  if (rule.kind !== "domain_slot_rule" || rule.scope !== "device") return "";
  return (res.slot && res.slot.id) || "";
}

function renderTargets(res) {
  const sel = $("targetSelect");
  sel.replaceChildren();
  const currentRule = currentRuleTarget(res);
  const activeSlotId = (res && res.slot && res.slot.id) || "";
  const targets = Array.isArray(res && res.available_targets) ? res.available_targets : [];
  for (const t of targets) {
    const parts = [t.label];
    if (t.kind === "slot") {
      if (t.exit_country) parts.push(t.exit_country);
      if (t.pin_tripped) parts.push("已熔断");
      if (t.expired) parts.push("已到期");
    }
    if (t.id === currentRule || (!currentRule && t.id === activeSlotId)) parts.push("当前");
    const opt = new Option(parts.join(" · "), t.id);
    sel.add(opt);
  }
  const preferred = pickDefaultSwitchTarget(targets, currentRule, activeSlotId);
  if (preferred) sel.value = preferred;
  updateApplyButtonState();
}

function updateApplyButtonState() {
  const sel = $("targetSelect");
  const currentRule = currentRuleTarget(ui.inspect);
  const activeSlotId = (ui.inspect && ui.inspect.slot && ui.inspect.slot.id) || "";
  const val = sel.value;
  const unchanged = Boolean(val && (val === currentRule || (!currentRule && val === activeSlotId)));
  $("applyBtn").disabled = !val || unchanged;
}

$("targetSelect").addEventListener("change", updateApplyButtonState);

$("switchForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  setError("switchError", "");
  const target = $("targetSelect").value;
  if (!target || !ui.host) return;
  const btn = $("applyBtn");
  busy(btn, true);
  try {
    const res = await setDomainExit(ui.host, target, "device");
    renderReceipt(res.whitebox_receipt, res.snapshot_id);
    await loadRoute({ keepReceipt: true });
  } catch (err) {
    handleAuthError(err);
    setError("switchError", (err && err.message) || "切换出口失败");
  } finally {
    busy(btn, false);
    updateApplyButtonState();
  }
});

// ---------- white-box receipt ----------

function renderReceipt(receipt, snapshotId) {
  ui.receipt = receipt ? { ...receipt, snapshot_id: receipt.snapshot_id || snapshotId || "" } : null;
  const card = $("receiptCard");
  if (!ui.receipt) {
    card.hidden = true;
    return;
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
    renderReceipt(res.whitebox_receipt, res.snapshot_id);
    $("receiptCard").querySelector(".receipt-title").textContent = "已撤回本次修改";
    await loadRoute({ keepReceipt: true });
  } catch (err) {
    handleAuthError(err);
    setError("undoError", (err && err.message) || "撤回失败");
    busy(btn, false);
  }
});

$("reloadBtn").addEventListener("click", () => {
  if (ui.tab) chrome.tabs.reload(ui.tab.id);
  window.close();
});

// ---------- Web Monitor Toggle & Router Monitor Base Linkage (v4.3.0) ----------

function applyFeatureVisibility() {
  const monitorOn = Boolean(ui.featureState && ui.featureState["web-monitor"]);
  const toggle = $("monitorEnableToggle");
  if (toggle) toggle.checked = monitorOn;
  if ($("monitorBody")) $("monitorBody").hidden = !monitorOn;
  if ($("monitorDisabledHint")) $("monitorDisabledHint").hidden = monitorOn;
  if ($("monitorCreateBtn")) $("monitorCreateBtn").hidden = !monitorOn;
  if ($("monitorAuthBanner")) {
    $("monitorAuthBanner").hidden = !monitorOn || !ui.pairing || (ui.monitorAuthAlerts || []).length === 0;
  }
}

if ($("monitorEnableToggle")) {
  $("monitorEnableToggle").addEventListener("change", async () => {
    const nextEnabled = Boolean($("monitorEnableToggle").checked);
    const res = await setFeatureEnabled("web-monitor", nextEnabled);
    if (res && res.ok) {
      ui.featureState = res.state;
      applyFeatureVisibility();
      if (nextEnabled) {
        checkMonitorBaseStatus();
        loadMonitorDashboard();
      }
    }
  });
}

function renderMonitorBaseBar(status) {
  ui.monitorBaseStatus = status || null;
  const bar = $("monitorBaseBar");
  const readyPill = $("monitorBaseReadyPill");
  const textEl = $("monitorBaseText");
  const btn = $("monitorBaseActionBtn");
  const msgEl = $("monitorBaseMsg");
  if (!bar) return;

  if (!status || status.state === "running") {
    bar.hidden = true;
    if (readyPill) {
      readyPill.hidden = !(status && status.state === "running");
      readyPill.title = (status && status.label) || "";
    }
    return;
  }

  if (readyPill) readyPill.hidden = true;
  if (textEl) textEl.textContent = status.label || "路由器监控底座未就绪";
  if (btn) {
    btn.textContent = status.actionLabel || "前往应用市场查看";
    btn.hidden = !status.actionLabel;
  }
  if (msgEl) {
    msgEl.textContent = "";
    msgEl.hidden = true;
  }
  bar.hidden = false;
}

async function checkMonitorBaseStatus() {
  if (!ui.pairing || !ui.featureState || !ui.featureState["web-monitor"]) return;
  try {
    const res = await checkRouterPluginStatus("native-web-monitor");
    const status = evaluateMonitorBaseStatus(res.handshake, "native-web-monitor");
    renderMonitorBaseBar(status);
  } catch {
    renderMonitorBaseBar(null);
  }
}

if ($("monitorBaseActionBtn")) {
  $("monitorBaseActionBtn").addEventListener("click", async () => {
    const status = ui.monitorBaseStatus;
    const btn = $("monitorBaseActionBtn");
    const msgEl = $("monitorBaseMsg");
    if (!status) return;
    if (!status.canAutoAction) {
      openRouterPage({ target_tab: "plugins", target_sub_tab: "market" });
      return;
    }
    busy(btn, true);
    if (msgEl) {
      msgEl.textContent = status.state === "stopped" ? "正在启动路由器监控底座…" : "正在从官方应用市场安装并启动 24×7 监控底座…";
      msgEl.hidden = false;
    }
    try {
      const res =
        status.state === "stopped"
          ? await startRouterPlugin("native-web-monitor")
          : await installRouterPlugin("native-web-monitor");
      if (res && res.ok) {
        if (msgEl) {
          const receiptSummary =
            (res.whitebox_receipt && res.whitebox_receipt.summary) ||
            "路由器 24×7 监控底座已 3 秒静默装好并启动，正在刷新列表…";
          msgEl.textContent = receiptSummary;
          msgEl.hidden = false;
        }
        await checkMonitorBaseStatus();
        await loadMonitorDashboard();
      } else if (res && res.needsAdminAuth) {
        if (msgEl) {
          msgEl.textContent = "当前为普通成员令牌，安装路由器底座需管理员授权。";
          msgEl.hidden = false;
        }
      } else if (msgEl) {
        msgEl.textContent = formatReadableError(res && res.error, "启用监控底座失败，请前往路由器应用市场操作");
        msgEl.hidden = false;
      }
    } catch (err) {
      if (msgEl) {
        msgEl.textContent = formatReadableError(err, "连接路由器失败，请稍后重试");
        msgEl.hidden = false;
      }
    } finally {
      busy(btn, false);
    }
  });
}

// ---------- this device's AI usage today (inside More Tools) ----------

function renderAiUsage(view) {
  const hint = formatUsageSummaryHint(view);
  if ($("statsUsageHint")) {
    $("statsUsageHint").textContent = hint || "本机暂无调用";
    $("statsUsageHint").hidden = false;
  }

  const parsedReqs = view && view.ok ? parseInt(String(view.requests || "0").replace(/[^\d]/g, ""), 10) || 0 : 0;
  ui.todayAiRequests = parsedReqs;

  $("aiUsageNumbers").hidden = !view.ok;
  $("aiUsagePartial").hidden = !(view.ok && view.partial);
  $("aiUsageReason").hidden = view.ok;
  $("aiUsageReason").textContent = view.ok ? "" : view.reason;
  if (view.ok) {
    $("aiUsageCost").textContent = view.cost;
    $("aiUsageRequests").textContent = view.requests;
    $("aiUsageHitRate").textContent = view.hitRate;
    $("aiUsageSaved").textContent = view.saved;
  }
  $("aiUsageMeta").textContent = view.meta;
  $("aiUsageMeta").hidden = !view.meta;
}

if ($("aiUsageRefreshBtn")) {
  $("aiUsageRefreshBtn").addEventListener("click", () => loadAiUsage());
}

async function loadAiUsage() {
  if (!ui.pairing) {
    if ($("statsUsageHint")) $("statsUsageHint").hidden = true;
    return;
  }
  renderAiUsage({ ok: false, reason: "正在读取本机今天的 AI 用量…", meta: "" });
  try {
    const res = await fetchAiUsage();
    renderAiUsage(describeAiUsage(res));
  } catch (err) {
    if (err instanceof RouterError && isReinheritableAuthError(err)) {
      if ($("statsUsageHint")) $("statsUsageHint").hidden = true;
      return;
    }
    renderAiUsage(describeAiUsage(null, err));
  }
}

// ---------- load ----------

let authErrorRecoveryPromise = null;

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

async function loadRoute({ keepReceipt = false, fromRetry = false } = {}) {
  if (!fromRetry && ui.authState === "invalid") return;
  if (!keepReceipt) {
    ui.receipt = null;
    $("receiptCard").hidden = true;
    $("receiptCard").querySelector(".receipt-title").textContent = "已写入按域名多出口分流";
  }
  ui.host = inspectableHost(ui.tab && ui.tab.url, ui.pairing.routerOrigin);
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
      browserTimeZone: getLocalBrowserTimeZone(),
      browserLanguage: getLocalBrowserLanguage(),
      webrtcStatus: ui.webrtcStatus,
    });
    if (ui.authState !== "connected") {
      renderHeaderStatus(ui.pairing, "connected");
    }
    renderSiteCard(cardData, res, consistency);
    await checkSlowHint();
    await reportToBadge(res);

    if (cardData.viewMode === "overseas" && (!ui.webrtcStatus || !ui.webrtcStatus.policyProtected)) {
      runLocalWebRTCProbe().then((webrtcRes) => {
        ui.webrtcStatus = resolveEffectiveWebRTCStatus(webrtcRes, webrtcPolicy);
        if (!ui.inspect || !ui.host) return;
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
        if (updated.viewMode === "overseas") {
          renderSecurityPills(updated.securityItems || []);
        }
      });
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

async function start() {
  await syncBranding("");
  ui.lastRouterOrigin = await loadLastRouterOrigin();
  ui.pairing = await loadPairing();
  if (!ui.pairing) {
    // Zero-touch inherit pairing from same-machine Cairn Desktop Helper (127.0.0.1:18618)
    const autoInherited = await tryAutoInheritLocalPairing().catch(() => null);
    if (autoInherited && autoInherited.ok && autoInherited.pairing) {
      ui.pairing = autoInherited.pairing;
    }
  }
  if (!ui.pairing) {
    renderHeaderStatus(null, "unpaired");
    ui.defaultRouterOrigin = (await loadDefaultConfig()).routerUrl;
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
      if (!st || !st.role || !ui.pairing) return;
      const nextRole = normalizePairingRole(st.role);
      if (normalizePairingRole(ui.pairing.role) !== nextRole) {
        ui.pairing = { ...ui.pairing, role: nextRole };
        savePairing(ui.pairing).catch(() => {});
        if (ui.cardData) renderSiteCard(ui.cardData, ui.inspect, ui.consistency);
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
  syncDlpPolicy().catch(() => {});
  loadVaultPanel(false).catch(() => {});
  runEnvSelfCheck({ forceProfile: false }).catch(() => {});
  ui.featureState = await loadFeatureState().catch(() => ({
    "web-monitor": true,
  }));
  applyFeatureVisibility();
  await syncMutePrefUI();
  syncNotifications();
  loadAiUsage();
  if (ui.featureState["web-monitor"]) {
    prefillMonitorCurrentTabUrl();
    renderMonitorTemplates(getBuiltinMonitorTemplates());
    checkMonitorBaseStatus();
    loadMonitorDashboard();
  }
  await loadRoute();
}

// ---------- Unified Web Monitor Dashboard & 4-step AI Wizard ----------

function formatMonitorShortTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
}

function summarizeMonitorValues(recipe) {
  const rt = (recipe && recipe.runtime) || {};
  if (rt.last_status === "auth_expired") return { text: "登录态过期，需刷新登录", tone: "warn" };
  if (rt.last_status === "selector_broken") return { text: "规则需修复（未提取到值）", tone: "warn" };
  if (rt.last_status === "network_error") return { text: "采集失败（网络异常）", tone: "error" };
  const vals = rt.last_values && typeof rt.last_values === "object" ? rt.last_values : null;
  if (!vals || Object.keys(vals).length === 0) return { text: "等待首次采集", tone: "" };
  const parts = [];
  for (const field of Array.isArray(recipe.extract) ? recipe.extract.slice(0, 2) : []) {
    const v = vals[field.key];
    if (v === null || v === undefined || v === "") continue;
    parts.push(`${field.label}: ${v}${field.unit ? ` ${field.unit}` : ""}`);
  }
  return { text: parts.join(" · ") || "已采集", tone: "" };
}

function renderMonitorAuthBanner(alerts) {
  ui.monitorAuthAlerts = Array.isArray(alerts) ? alerts : [];
  const banner = $("monitorAuthBanner");
  if (!banner) return;
  if (!ui.pairing || ui.monitorAuthAlerts.length === 0) {
    banner.hidden = true;
    return;
  }
  const top = ui.monitorAuthAlerts[0];
  $("monitorAuthText").textContent = `${top.name || top.recipe_id} 需刷新登录态`;
  $("monitorAuthText").title = `${top.name || top.recipe_id} 登录态已过期，点击打开页面重新登录即可自动恢复`;
  banner.hidden = false;
}

function renderMonitorList(recipes) {
  ui.monitorRecipes = Array.isArray(recipes) ? recipes : [];
  const listEl = $("monitorList");
  const badge = $("monitorCountBadge");
  const emptyEl = $("monitorEmpty");
  if (!listEl) return;

  listEl.replaceChildren();
  badge.textContent = String(ui.monitorRecipes.length);
  badge.hidden = ui.monitorRecipes.length === 0;
  emptyEl.hidden = ui.monitorRecipes.length > 0;
  if ($("monitorSummaryHint")) {
    $("monitorSummaryHint").textContent =
      ui.monitorRecipes.length > 0 ? `${ui.monitorRecipes.length} 项运行中` : "暂无监控";
  }

  for (const recipe of ui.monitorRecipes) {
    const meta = (recipe && recipe.meta) || {};
    const runner = (recipe && recipe.runner) || {};
    const rt = (recipe && recipe.runtime) || {};
    const item = document.createElement("div");
    item.className = "monitor-item";

    const head = document.createElement("div");
    head.className = "monitor-item-head";

    const name = document.createElement("span");
    name.className = "monitor-item-name";
    name.textContent = meta.name || meta.id || "未命名监控";
    name.title = `${meta.name || meta.id}${meta.visibility === "private" ? "（仅自己可见）" : "（团队共享）"}`;

    const metaWrap = document.createElement("div");
    metaWrap.className = "monitor-item-meta";

    const track = document.createElement("span");
    const isBrowser = runner.mode === "browser";
    track.className = `monitor-track-badge ${isBrowser ? "browser" : "router"}`;
    track.textContent = isBrowser ? "浏览器" : "路由器";

    if (rt.last_status === "selector_broken") {
      const brokenTag = document.createElement("span");
      brokenTag.className = "monitor-status-badge";
      brokenTag.textContent = "规则需修复";
      metaWrap.append(brokenTag);
    }

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "monitor-del-btn";
    delBtn.textContent = "×";
    delBtn.title = "删除该监控";
    delBtn.addEventListener("click", async () => {
      busy(delBtn, true);
      try {
        const res = await chrome.runtime.sendMessage({ type: "monitor:delete", id: meta.id }).catch(() => null);
        if (!res || !res.ok) {
          const clientId = await getOrCreateInstanceId().catch(() => "");
          await deleteMonitorRecipe(meta.id, clientId);
        }
        await loadMonitorDashboard();
      } catch (err) {
        setError("monitorError", (err && err.message) || "删除失败");
      } finally {
        busy(delBtn, false);
      }
    });

    metaWrap.append(track, delBtn);
    head.append(name, metaWrap);

    const foot = document.createElement("div");
    foot.className = "monitor-item-foot";
    const summary = summarizeMonitorValues(recipe);
    const valEl = document.createElement("span");
    valEl.className = `monitor-item-val${summary.tone ? ` ${summary.tone}` : ""}`;
    valEl.textContent = summary.text;
    valEl.title = summary.text;

    if (rt.last_status === "selector_broken") {
      const repairBtn = document.createElement("button");
      repairBtn.type = "button";
      repairBtn.className = "monitor-repair-btn";
      repairBtn.textContent = "AI 一键修复";
      repairBtn.title = "重新采样目标页 DOM 骨架，仅修复失效的 extract 选择器并试跑预览";
      repairBtn.addEventListener("click", () => startMonitorRepair(recipe));
      foot.append(valEl, repairBtn);
    } else {
      const timeEl = document.createElement("span");
      timeEl.textContent = formatMonitorShortTime(rt.last_run_at) || (meta.visibility === "private" ? "私有" : "团队");
      foot.append(valEl, timeEl);
    }

    item.append(head, foot);

    if (rt.last_ai_summary && String(rt.last_ai_summary).trim()) {
      const sumText = String(rt.last_ai_summary).trim();
      const details = document.createElement("details");
      details.className = "monitor-ai-summary";

      const sumHead = document.createElement("summary");
      const aiTag = document.createElement("span");
      aiTag.className = "monitor-ai-tag";
      aiTag.textContent = "AI 摘要";

      const preview = document.createElement("span");
      preview.className = "monitor-ai-preview";
      preview.textContent = sumText.replace(/\s+/g, " ");
      preview.title = sumText;

      const changedTime = formatMonitorShortTime(rt.last_changed_at);
      sumHead.append(aiTag, preview);
      if (changedTime) {
        const tSpan = document.createElement("span");
        tSpan.className = "monitor-ai-time";
        tSpan.textContent = changedTime;
        sumHead.append(tSpan);
      }

      const body = document.createElement("div");
      body.className = "monitor-ai-summary-body";
      body.textContent = sumText;

      details.append(sumHead, body);
      item.append(details);
    }

    listEl.appendChild(item);
  }
}

async function loadMonitorDashboard() {
  if (!ui.pairing) return;
  try {
    const res = await chrome.runtime.sendMessage({ type: "monitor:list" }).catch(() => null);
    if (res && res.ok) {
      renderMonitorAuthBanner(res.authAlerts || []);
      renderMonitorList(res.recipes || []);
      return;
    }
    if (res && Array.isArray(res.authAlerts)) {
      renderMonitorAuthBanner(res.authAlerts);
    }
    const clientId = await getOrCreateInstanceId().catch(() => "");
    const direct = await fetchMonitorRecipes(clientId);
    const recipes = Array.isArray(direct && direct.recipes) ? direct.recipes : Array.isArray(direct) ? direct : [];
    renderMonitorList(recipes);
  } catch {
    renderMonitorList([]);
  }
}

function prefillMonitorCurrentTabUrl({ force = false } = {}) {
  const urlInput = $("monitorAiUrlInput");
  if (!urlInput) return false;
  const tabUrl = String((ui.tab && ui.tab.url) || "").trim();
  if (!isHttpMonitorUrl(tabUrl)) return false;
  if (force || !urlInput.value.trim()) {
    urlInput.value = tabUrl;
  }
  return true;
}

function resetMonitorWizard() {
  ui.monitorSample = null;
  ui.monitorDraftRecipe = null;
  if ($("monitorPreviewBox")) $("monitorPreviewBox").hidden = true;
  if ($("monitorSampleInfo")) {
    $("monitorSampleInfo").textContent = "";
    $("monitorSampleInfo").hidden = true;
  }
  if ($("monitorCustomPromptWrap")) $("monitorCustomPromptWrap").hidden = true;
  if ($("monitorAiGoalInput")) $("monitorAiGoalInput").value = "";
  setMonitorToolsFeedback({});
}

$("monitorAuthOpenBtn").addEventListener("click", async () => {
  const top = ui.monitorAuthAlerts[0];
  if (!top) return;
  if (top.url) chrome.tabs.create({ url: top.url });
  await chrome.runtime.sendMessage({ type: "monitor:clear-auth-alert", recipeId: top.recipe_id }).catch(() => {});
  renderMonitorAuthBanner(ui.monitorAuthAlerts.slice(1));
});

$("monitorAuthDismissBtn").addEventListener("click", async () => {
  const top = ui.monitorAuthAlerts[0];
  if (!top) return;
  await chrome.runtime.sendMessage({ type: "monitor:clear-auth-alert", recipeId: top.recipe_id }).catch(() => {});
  renderMonitorAuthBanner(ui.monitorAuthAlerts.slice(1));
});

for (const chip of document.querySelectorAll(".monitor-chip")) {
  chip.addEventListener("click", () => {
    const goalEl = $("monitorAiGoalInput");
    if (!goalEl) return;
    goalEl.value = chip.dataset.goal || chip.textContent || "";
    goalEl.focus();
  });
}

if ($("monitorFillCurrentUrlBtn")) {
  $("monitorFillCurrentUrlBtn").addEventListener("click", () => {
    setMonitorToolsFeedback({});
    const ok = prefillMonitorCurrentTabUrl({ force: true });
    if (!ok) {
      setMonitorToolsFeedback({ error: "当前标签页不是普通网页，请手动粘贴 http(s) 网址" });
      if ($("monitorAiUrlInput")) $("monitorAiUrlInput").focus();
      return;
    }
    if ($("monitorAiGoalInput")) $("monitorAiGoalInput").focus();
  });
}

$("monitorCancelBtn").addEventListener("click", () => resetMonitorWizard());

$("monitorCreateBtn").addEventListener("click", () => {
  switchMonitorToolsTab("ai");
  setMonitorToolsFeedback({});
  if ($("monitorPreviewBox")) $("monitorPreviewBox").hidden = true;
  ui.monitorDraftRecipe = null;
  const filled = prefillMonitorCurrentTabUrl({ force: true });
  const wb = $("monitorWorkbench");
  if (wb && typeof wb.scrollIntoView === "function") {
    wb.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
  if (!filled) {
    setMonitorToolsFeedback({ msg: "请粘贴任意想监控的 http(s) 网址，再说一句你想盯什么" });
    if ($("monitorAiUrlInput")) $("monitorAiUrlInput").focus();
    return;
  }
  setMonitorToolsFeedback({ msg: "已填入当前网页，说一句你想盯什么或点下方灵感胶囊即可生成" });
  if ($("monitorAiGoalInput")) $("monitorAiGoalInput").focus();
});

function renderMonitorDraftPreview(recipe, exec = null) {
  ui.monitorDraftRecipe = recipe;
  const modeLabel = recipe.runner && recipe.runner.mode === "browser" ? "浏览器轨" : "路由器 24×7 轨";
  $("monitorPreviewTitle").textContent = `${recipe.meta.name}（${modeLabel}）`;
  const box = $("monitorPreviewValues");
  box.replaceChildren();
  if (exec && exec.values && Object.keys(exec.values).length > 0) {
    for (const field of recipe.extract) {
      const val = exec.values[field.key];
      const line = document.createElement("div");
      line.className = "monitor-preview-item";
      const ok = val !== null && val !== undefined && val !== "";
      line.textContent = ok
        ? `✅ ${field.label}：${val}${field.unit ? ` ${field.unit}` : ""}`
        : `⚠️ ${field.label}：暂未抓到值，保存后可按需微调`;
      box.appendChild(line);
    }
  } else {
    const urlLine = document.createElement("div");
    urlLine.className = "monitor-preview-item";
    urlLine.textContent = `目标网址：${recipe.source && recipe.source.url ? recipe.source.url : ""}`;
    box.appendChild(urlLine);
    const fieldsLine = document.createElement("div");
    fieldsLine.className = "monitor-preview-item";
    const labels = (recipe.extract || []).map((f) => f.label || f.key).filter(Boolean).join("、");
    fieldsLine.textContent = `将自动盯住：${labels || "页面关键内容变化"}`;
    box.appendChild(fieldsLine);
  }
  $("monitorPreviewBox").hidden = false;
}

$("monitorGenerateBtn").addEventListener("click", async () => {
  setMonitorToolsFeedback({});
  if ($("monitorPreviewBox")) $("monitorPreviewBox").hidden = true;
  if ($("monitorCustomPromptWrap")) $("monitorCustomPromptWrap").hidden = true;
  ui.monitorDraftRecipe = null;

  let targetUrl = ($("monitorAiUrlInput") && $("monitorAiUrlInput").value.trim()) || "";
  if (!targetUrl && prefillMonitorCurrentTabUrl({ force: true })) {
    targetUrl = $("monitorAiUrlInput").value.trim();
  }
  if (!isHttpMonitorUrl(targetUrl)) {
    setMonitorToolsFeedback({ error: "请先填入合法的 http(s) 网页地址" });
    if ($("monitorAiUrlInput")) $("monitorAiUrlInput").focus();
    return;
  }

  const goal =
    (($("monitorAiGoalInput") && $("monitorAiGoalInput").value.trim()) || "") ||
    "盯住这个网页的关键内容更新或价格变动并提醒我";
  const visibility = ($("monitorVisibilitySelect") && $("monitorVisibilitySelect").value) || "team";
  const btn = $("monitorGenerateBtn");
  const sampleInfoEl = $("monitorSampleInfo");
  busy(btn, true);

  try {
    const clientId = await getOrCreateInstanceId().catch(() => "");
    const activeUrl = String((ui.tab && ui.tab.url) || "").trim();
    const isCurrentTab = Boolean(
      ui.tab && typeof ui.tab.id === "number" && isHttpMonitorUrl(activeUrl) && isSameMonitorTargetUrl(activeUrl, targetUrl),
    );

    if (isCurrentTab) {
      const vault = await loadVaultSettings(chrome.storage.local).catch(() => ({ enabled: false }));
      if (shouldBlockPageInjection({ vaultEnabled: vault.enabled, urlOrHost: activeUrl }).blocked) {
        throw new Error("当前处于「AI 安全舱」零页面注入模式，已禁止向页面注入监控采样脚本。请改用路由器 24×7 模式或在日常浏览器创建。");
      }
      if (sampleInfoEl) {
        sampleInfoEl.textContent = "1/3 正在安全读取当前网页结构（已自动脱敏）…";
        sampleInfoEl.hidden = false;
      }
      const injected = await chrome.scripting.executeScript({
        target: { tabId: ui.tab.id },
        func: sampleSanitizedPageSkeleton,
        args: [8192],
      });
      const sample = (injected && injected[0] && injected[0].result) || null;
      if (!sample || !sample.url) {
        throw new Error("未能读取当前页内容，请刷新网页后重试");
      }
      ui.monitorSample = sample;
      const mode = sample.suggestedMode === "browser" ? "browser" : "router";

      if (sampleInfoEl) {
        sampleInfoEl.textContent = "2/3 正在让 AI 生成监控规则…";
      }
      const prompt = buildMonitorRecipePrompt({
        sample,
        userGoal: goal,
        visibility,
        clientId,
        mode,
      });
      const aiRes = await sendUntrustedAiBusChat({
        message: prompt,
        taskType: "monitor_generate",
        pageContext: { host: ui.host || "", url: sample.url || "" },
      });
      const replyText = formatReadableText(aiRes, { fallback: "" });
      const parsed = parseRecipeFromAiReply(replyText, {
        url: sample.url,
        visibility,
        clientId,
        mode,
      });
      if (!parsed.ok) {
        throw new Error(`AI 生成规则未通过校验：${parsed.errors.join("；")}`);
      }

      if (sampleInfoEl) {
        sampleInfoEl.textContent = "3/3 正在当前页试跑预览…";
      }
      const vaultDry = await loadVaultSettings(chrome.storage.local).catch(() => ({ enabled: false }));
      if (shouldBlockPageInjection({ vaultEnabled: vaultDry.enabled, urlOrHost: activeUrl }).blocked) {
        throw new Error("当前处于「AI 安全舱」零页面注入模式，已禁止向页面注入试跑脚本。");
      }
      const dryRes = await chrome.scripting.executeScript({
        target: { tabId: ui.tab.id },
        func: extractInPageForMonitor,
        args: [parsed.recipe.extract, ""],
      });
      const exec = (dryRes && dryRes[0] && dryRes[0].result) || { values: {}, matchedCount: 0 };
      if (sampleInfoEl) sampleInfoEl.hidden = true;
      renderMonitorDraftPreview(parsed.recipe, exec);
      return;
    }

    // Non-active URL: try router /recipes/generate first, gracefully fall back to AI Bus
    if (sampleInfoEl) {
      sampleInfoEl.textContent = "正在让 AI 为目标网址生成监控规则…";
      sampleInfoEl.hidden = false;
    }
    let draftRecipe = null;
    try {
      const res = await generateMonitorRecipe(null, {
        url: targetUrl,
        requirement: goal,
        visibility,
        autoImport: false,
        overwrite: false,
        clientId,
      });
      if (res && res.ai_configured === false) {
        const fallbackPrompt =
          String(res.prompt || "").trim() || buildCustomRulePrompt({ url: targetUrl, requirement: goal, visibility });
        if ($("monitorCustomPromptBox")) $("monitorCustomPromptBox").value = fallbackPrompt;
        if ($("monitorCustomPromptWrap")) $("monitorCustomPromptWrap").hidden = false;
        if (sampleInfoEl) sampleInfoEl.hidden = true;
        setMonitorToolsFeedback({
          msg: "路由器暂未配置 AI，已为你生成提示词，复制发给外部 AI 后再粘到下方「导入 / 导出规则」即可",
        });
        return;
      }
      if (res && res.recipe) {
        const check = parseMonitorImportPayload(res.recipe, { defaultClientId: clientId });
        if (check.ok && check.recipes.length > 0) {
          draftRecipe = check.recipes[0];
        }
      }
    } catch {
      draftRecipe = null;
    }

    if (!draftRecipe) {
      const prompt = buildCustomRulePrompt({ url: targetUrl, requirement: goal, visibility });
      const aiRes = await sendUntrustedAiBusChat({
        message: prompt,
        taskType: "monitor_generate",
        pageContext: { host: ui.host || "", url: targetUrl },
      });
      const replyText = formatReadableText(aiRes, { fallback: "" });
      const parsed = parseRecipeFromAiReply(replyText, {
        url: targetUrl,
        visibility,
        clientId,
        mode: "router",
      });
      if (!parsed.ok) {
        throw new Error(`AI 生成规则未通过校验：${parsed.errors.join("；")}`);
      }
      draftRecipe = parsed.recipe;
    }

    if (sampleInfoEl) sampleInfoEl.hidden = true;
    renderMonitorDraftPreview(draftRecipe, null);
  } catch (err) {
    if (sampleInfoEl) sampleInfoEl.hidden = true;
    const fallbackPrompt = buildCustomRulePrompt({ url: targetUrl, requirement: goal, visibility });
    if ($("monitorCustomPromptBox")) $("monitorCustomPromptBox").value = fallbackPrompt;
    if ($("monitorCustomPromptWrap")) $("monitorCustomPromptWrap").hidden = false;
    setMonitorToolsFeedback({ error: (err && err.message) || "AI 生成或试跑失败，请稍后重试" });
  } finally {
    busy(btn, false);
  }
});

$("monitorSaveBtn").addEventListener("click", async () => {
  if (!ui.monitorDraftRecipe) return;
  setError("monitorError", "");
  const btn = $("monitorSaveBtn");
  const draft = ui.monitorDraftRecipe;

  // Request persistent host permission synchronously in the click gesture for Track-B (browser) recipes.
  if (
    draft.runner &&
    draft.runner.mode === "browser" &&
    draft.source &&
    draft.source.url &&
    chrome.permissions &&
    typeof chrome.permissions.request === "function"
  ) {
    let originPattern = "";
    try {
      originPattern = `${new URL(draft.source.url).origin}/*`;
    } catch {
      originPattern = "";
    }
    if (originPattern) {
      busy(btn, true);
      try {
        const granted = await chrome.permissions.request({ origins: [originPattern] });
        if (!granted) {
          setError("monitorError", "需要授权访问该网站才能在后台定时采集，请允许权限后重试");
          busy(btn, false);
          return;
        }
      } catch {
        setError("monitorError", "需要授权访问该网站才能在后台定时采集，请允许权限后重试");
        busy(btn, false);
        return;
      }
    }
  }

  busy(btn, true);
  try {
    const res = await chrome.runtime.sendMessage({ type: "monitor:save", recipe: draft }).catch(() => null);
    if (!res || !res.ok) {
      await saveMonitorRecipe(draft);
    }
    const savedName = (draft && draft.meta && draft.meta.name) || "网页监控";
    resetMonitorWizard();
    setMonitorToolsFeedback({ msg: `已开启「${savedName}」24×7 监控` });
    await loadMonitorDashboard();
  } catch (err) {
    setError("monitorError", (err && err.message) || "保存监控规则失败");
  } finally {
    busy(btn, false);
  }
});

// ---------- Phase 2: selector_broken AI One-Click Repair Flow ----------

function resetMonitorRepairPanel() {
  ui.monitorRepairTarget = null;
  ui.monitorRepairedRecipe = null;
  const panel = $("monitorRepairPanel");
  if (panel) panel.hidden = true;
  const navRow = $("monitorRepairNavRow");
  if (navRow) navRow.hidden = true;
  const preview = $("monitorRepairPreview");
  if (preview) preview.hidden = true;
  setError("monitorRepairError", "");
}

async function startMonitorRepair(recipe) {
  if (!recipe || !recipe.meta || !recipe.source) return;
  resetMonitorWizard();
  ui.monitorRepairTarget = recipe;
  ui.monitorRepairedRecipe = null;

  const panel = $("monitorRepairPanel");
  const titleEl = $("monitorRepairTitle");
  const statusEl = $("monitorRepairStatus");
  const navRow = $("monitorRepairNavRow");
  const previewEl = $("monitorRepairPreview");
  setError("monitorRepairError", "");
  previewEl.hidden = true;
  navRow.hidden = true;
  panel.hidden = false;
  titleEl.textContent = `AI 一键修复：${recipe.meta.name || recipe.meta.id}`;

  // Refresh active tab reference in case user navigated.
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tabs && tabs[0]) ui.tab = tabs[0];
  } catch {
    /* keep existing ui.tab */
  }

  const activeUrl = (ui.tab && ui.tab.url) || "";
  if (!ui.tab || typeof ui.tab.id !== "number" || !isSameMonitorTargetUrl(activeUrl, recipe.source.url)) {
    statusEl.textContent = `请先打开目标监控页面（${recipe.source.url}），再在目标页点「AI 一键修复」完成 DOM 采样与试跑。`;
    navRow.hidden = false;
    return;
  }

  statusEl.textContent = "1/3 正在目标页采样脱敏 DOM 骨架（≤8KB）…";
  try {
    const vaultRepair = await loadVaultSettings(chrome.storage.local).catch(() => ({ enabled: false }));
    if (shouldBlockPageInjection({ vaultEnabled: vaultRepair.enabled, urlOrHost: activeUrl }).blocked) {
      throw new Error("当前处于「AI 安全舱」零页面注入模式，已禁止向页面注入修复脚本。");
    }
    const injected = await chrome.scripting.executeScript({
      target: { tabId: ui.tab.id },
      func: sampleSanitizedPageSkeleton,
      args: [8192],
    });
    const sample = (injected && injected[0] && injected[0].result) || null;
    if (!sample || !sample.skeleton) {
      throw new Error("未能采集到当前页脱敏骨架，请等待页面加载完成后重试");
    }

    statusEl.textContent = "2/3 正在调用 AI 修复失效选择器（仅替换 extract 字段）…";
    const prompt = buildMonitorRepairPrompt({ recipe, sample });
    const aiRes = await sendUntrustedAiBusChat({
      message: prompt,
      taskType: "monitor_repair",
      pageContext: { host: ui.host || "" },
    });
    const replyText = formatReadableText(aiRes, { fallback: "" });
    const merged = mergeRepairedExtractFromAiReply(recipe, replyText);
    if (!merged.ok) {
      throw new Error(`AI 修复结果校验未通过：${merged.errors.join("；")}`);
    }

    statusEl.textContent = "3/3 正在目标页执行 Dry-Run 试跑验证…";
    const vaultRepairDry = await loadVaultSettings(chrome.storage.local).catch(() => ({ enabled: false }));
    if (shouldBlockPageInjection({ vaultEnabled: vaultRepairDry.enabled, urlOrHost: activeUrl }).blocked) {
      throw new Error("当前处于「AI 安全舱」零页面注入模式，已禁止向页面注入试跑脚本。");
    }
    const dryRes = await chrome.scripting.executeScript({
      target: { tabId: ui.tab.id },
      func: extractInPageForMonitor,
      args: [merged.recipe.extract, merged.recipe.runner.wait_selector || ""],
    });
    const exec = (dryRes && dryRes[0] && dryRes[0].result) || { values: {}, matchedCount: 0 };

    ui.monitorRepairedRecipe = merged.recipe;
    const box = $("monitorRepairPreviewValues");
    box.replaceChildren();
    for (const field of merged.recipe.extract) {
      const val = exec.values ? exec.values[field.key] : null;
      const line = document.createElement("div");
      line.className = "monitor-preview-item";
      const ok = val !== null && val !== undefined && val !== "";
      line.textContent = ok
        ? `✅ 修复预览：${field.label} = ${val}${field.unit ? ` ${field.unit}` : ""}`
        : `⚠️ ${field.label}：仍未提取到值（${field.selector}）`;
      box.appendChild(line);
    }

    statusEl.textContent = exec.matchedCount > 0
      ? "试跑成功！仅更新 extract 提取规则，确认后将写回路由器。"
      : "试跑未提取到有效值，请检查页面状态或稍后重试。";
    previewEl.hidden = false;
  } catch (err) {
    statusEl.textContent = "修复流程未完成";
    setError("monitorRepairError", (err && err.message) || "AI 一键修复失败");
  }
}

$("monitorRepairCloseBtn").addEventListener("click", () => resetMonitorRepairPanel());
$("monitorRepairCancelBtn").addEventListener("click", () => resetMonitorRepairPanel());

$("monitorRepairOpenTargetBtn").addEventListener("click", () => {
  const target = ui.monitorRepairTarget;
  if (target && target.source && target.source.url) {
    chrome.tabs.create({ url: target.source.url });
  }
});

$("monitorRepairRetryBtn").addEventListener("click", () => {
  if (ui.monitorRepairTarget) {
    startMonitorRepair(ui.monitorRepairTarget);
  }
});

$("monitorRepairSaveBtn").addEventListener("click", async () => {
  if (!ui.monitorRepairedRecipe) return;
  setError("monitorRepairError", "");
  const btn = $("monitorRepairSaveBtn");
  busy(btn, true);
  try {
    const res = await chrome.runtime.sendMessage({ type: "monitor:save", recipe: ui.monitorRepairedRecipe }).catch(() => null);
    if (!res || !res.ok) {
      await saveMonitorRecipe(ui.monitorRepairedRecipe);
    }
    resetMonitorRepairPanel();
    await loadMonitorDashboard();
  } catch (err) {
    setError("monitorRepairError", (err && err.message) || "保存修复后的规则失败");
  } finally {
    busy(btn, false);
  }
});

// ---------- Phase 3 (v4.3.1): 2-Tab AI Workbench, Popular Templates & Discreet Import/Export ----------

const MONITOR_CATEGORY_LABELS = {
  usage: "额度",
  update: "更新",
  price: "价格",
  custom: "状态",
};

function setMonitorToolsFeedback({ msg = "", error = "" } = {}) {
  const msgEl = $("monitorToolsMsg");
  if (msgEl) {
    msgEl.textContent = msg || "";
    msgEl.hidden = !msg;
  }
  setError("monitorError", error || "");
}

function switchMonitorToolsTab(tabKey) {
  const tabs = [
    { key: "ai", btnId: "monitorTabAi", paneId: "monitorPaneAi" },
    { key: "templates", btnId: "monitorTabTemplates", paneId: "monitorPaneTemplates" },
  ];
  for (const t of tabs) {
    const active = t.key === tabKey;
    const btn = $(t.btnId);
    const pane = $(t.paneId);
    if (btn) {
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    }
    if (pane) pane.hidden = !active;
  }
  setMonitorToolsFeedback({});
}

for (const btn of document.querySelectorAll("[data-monitor-tab]")) {
  btn.addEventListener("click", () => {
    const key = btn.dataset.monitorTab || "ai";
    switchMonitorToolsTab(key);
    if (key === "templates") {
      if (ui.monitorTemplates.length === 0) {
        renderMonitorTemplates(getBuiltinMonitorTemplates());
      }
      if (!ui.monitorTemplatesLoaded) {
        loadMonitorTemplates();
      }
    }
  });
}

async function copyTextSafe(text) {
  if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") return false;
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function triggerJsonDownload(filename, text) {
  try {
    const blob = new Blob([text], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return true;
  } catch {
    return false;
  }
}

async function importRecipesWithFallback(recipes, { overwrite = false, clientId = "" } = {}) {
  const payload = {
    schema: MONITOR_BUNDLE_SCHEMA,
    recipes,
  };
  try {
    const res = await importMonitorRecipes(null, { payload, overwrite, clientId });
    return normalizeMonitorImportResult(res);
  } catch (err) {
    if (err instanceof RouterError && (err.status === 404 || err.status === 401 || err.status === 403)) {
      const imported = [];
      const errors = [];
      for (const r of recipes) {
        const rid = (r && r.meta && r.meta.id) || "";
        try {
          await saveMonitorRecipe(r);
          imported.push(rid || `item-${imported.length + 1}`);
        } catch (saveErr) {
          errors.push({ id: rid, error: (saveErr && saveErr.message) || "保存规则失败" });
        }
      }
      return { imported, skipped: [], errors };
    }
    throw err;
  }
}

function summarizeImportOutcome(result, { templateName = "", showOverwriteHint = false } = {}) {
  const importedCount = Array.isArray(result && result.imported) ? result.imported.length : 0;
  const skippedList = Array.isArray(result && result.skipped) ? result.skipped : [];
  const errorList = Array.isArray(result && result.errors) ? result.errors : [];

  if (errorList.length > 0) {
    const errDetail = errorList
      .map((e) => (e.id ? `${e.id}: ${e.error}` : e.error))
      .filter(Boolean)
      .join("；");
    const prefix = importedCount > 0 ? `已启用 ${importedCount} 条，但 ${errorList.length} 条失败：` : `启用失败：`;
    return {
      ok: false,
      shouldClearInput: false,
      shouldRefresh: importedCount > 0,
      msg: "",
      error: `${prefix}${errDetail || "请确认路由器网页监控底座已启动"}`,
    };
  }

  if (skippedList.length > 0) {
    const reasons = [...new Set(skippedList.map((s) => s.reason || "规则已存在"))].join("、");
    const hint = showOverwriteHint ? "，如需覆盖请勾选「覆盖同名」" : "";
    if (importedCount === 0) {
      return {
        ok: false,
        shouldClearInput: false,
        shouldRefresh: false,
        msg: "",
        error: `已跳过 ${skippedList.length} 条（${reasons}）${hint}`,
      };
    }
    return {
      ok: false,
      shouldClearInput: false,
      shouldRefresh: true,
      msg: `已导入 ${importedCount} 条，跳过 ${skippedList.length} 条（${reasons}）${hint}`,
      error: "",
    };
  }

  if (importedCount > 0) {
    return {
      ok: true,
      shouldClearInput: true,
      shouldRefresh: true,
      msg: templateName ? `已开启「${templateName}」24×7 监控` : `成功导入 ${importedCount} 条监控规则`,
      error: "",
    };
  }

  return {
    ok: false,
    shouldClearInput: false,
    shouldRefresh: false,
    msg: "",
    error: "未导入任何规则，请检查规则内容后重试",
  };
}

function applyTemplateToAiWorkbench(tpl) {
  const currentTabUrl = String((ui.tab && ui.tab.url) || "").trim();
  const prefill = buildAiCustomizePrefill(tpl, { currentTabUrl });
  switchMonitorToolsTab("ai");
  if ($("monitorPreviewBox")) $("monitorPreviewBox").hidden = true;
  ui.monitorDraftRecipe = null;
  const urlEl = $("monitorAiUrlInput");
  const goalEl = $("monitorAiGoalInput");
  if (urlEl) urlEl.value = prefill.url || "";
  if (goalEl) {
    goalEl.value = prefill.requirement || "";
    goalEl.focus();
    if (typeof goalEl.setSelectionRange === "function") {
      goalEl.setSelectionRange(0, goalEl.value.length);
    }
  }
  setMonitorToolsFeedback({
    msg: `已填入「${prefill.title}」，可补充你的微调需求后点「✨ AI 生成并试跑」`,
  });
}

function renderMonitorTemplates(templates) {
  ui.monitorTemplates = Array.isArray(templates) && templates.length > 0 ? templates : getBuiltinMonitorTemplates();
  const listEl = $("monitorTemplateList");
  if (!listEl) return;
  listEl.replaceChildren();

  for (const tpl of ui.monitorTemplates) {
    if (!tpl || typeof tpl !== "object") continue;
    const recipe = tpl.recipe && typeof tpl.recipe === "object" ? tpl.recipe : tpl;
    const meta = (recipe && recipe.meta) || {};
    const catKey = String(tpl.category || meta.category || "custom");
    const nameText = String(tpl.name || meta.name || tpl.id || meta.id || "未命名模板");
    const descText = String(tpl.description || tpl.ai_requirement || "一键启用 24×7 自动巡检").trim();
    const needsUrl = Boolean(tpl.needs_url);

    const item = document.createElement("div");
    item.className = "monitor-tpl-item";

    const row = document.createElement("div");
    row.className = "monitor-tpl-row";

    const info = document.createElement("div");
    info.className = "monitor-tpl-info";

    const cat = document.createElement("span");
    cat.className = "monitor-tpl-cat";
    cat.textContent = MONITOR_CATEGORY_LABELS[catKey] || catKey;

    const name = document.createElement("span");
    name.className = "monitor-tpl-name";
    name.textContent = nameText;
    name.title = `${nameText} — ${descText}`;

    info.append(cat, name);
    row.append(info);
    item.appendChild(row);

    const desc = document.createElement("p");
    desc.className = "monitor-tpl-desc";
    desc.textContent = descText;
    desc.title = descText;
    item.appendChild(desc);

    const actions = document.createElement("div");
    actions.className = "monitor-tpl-actions";

    const enableBtn = document.createElement("button");
    enableBtn.type = "button";
    enableBtn.className = "mini primary";
    enableBtn.textContent = "一键启用";

    const aiEditBtn = document.createElement("button");
    aiEditBtn.type = "button";
    aiEditBtn.className = "mini";
    aiEditBtn.textContent = "AI 改一改";
    aiEditBtn.addEventListener("click", () => applyTemplateToAiWorkbench(tpl));

    actions.append(enableBtn, aiEditBtn);
    item.appendChild(actions);

    const doActivateTemplate = async (customUrl, triggerBtn) => {
      setMonitorToolsFeedback({});
      const currentTabUrl = String((ui.tab && ui.tab.url) || "").trim();
      const resolved = resolveTemplateForActivation(tpl, { currentTabUrl, customUrl });
      if (!resolved.ok) {
        setMonitorToolsFeedback({ error: resolved.error || "模板地址无效" });
        return;
      }
      const targetRecipe = resolved.recipe;

      // Request host permission synchronously inside the click gesture BEFORE any await (MV3 requirement).
      if (
        targetRecipe.runner &&
        targetRecipe.runner.mode === "browser" &&
        targetRecipe.source &&
        targetRecipe.source.url &&
        chrome.permissions &&
        typeof chrome.permissions.request === "function"
      ) {
        let originPattern = "";
        try {
          originPattern = `${new URL(targetRecipe.source.url).origin}/*`;
        } catch {
          originPattern = "";
        }
        if (originPattern) {
          let permPromise = null;
          try {
            permPromise = chrome.permissions.request({ origins: [originPattern] });
          } catch {
            setMonitorToolsFeedback({ error: "需要允许访问该网站才能在后台定时巡检，请允许后重试" });
            return;
          }
          try {
            const granted = await permPromise;
            if (!granted) {
              setMonitorToolsFeedback({ error: "需要允许访问该网站才能在后台定时巡检，请允许后重试" });
              return;
            }
          } catch {
            setMonitorToolsFeedback({ error: "需要允许访问该网站才能在后台定时巡检，请允许后重试" });
            return;
          }
        }
      }

      const clientId = await getOrCreateInstanceId().catch(() => "");
      if (clientId) {
        if (targetRecipe.meta && targetRecipe.meta.visibility === "private" && !targetRecipe.meta.owner_client) {
          targetRecipe.meta.owner_client = clientId;
        }
        if (targetRecipe.runner && targetRecipe.runner.mode === "browser" && !targetRecipe.runner.assigned_client) {
          targetRecipe.runner.assigned_client = clientId;
        }
      }

      busy(triggerBtn, true);
      try {
        const check = parseMonitorImportPayload(targetRecipe, { defaultClientId: clientId });
        if (!check.ok) {
          throw new Error(check.errors.join("；"));
        }
        const importRes = await importRecipesWithFallback(check.recipes, { overwrite: true, clientId });
        const outcome = summarizeImportOutcome(importRes, { templateName: nameText, showOverwriteHint: false });
        setMonitorToolsFeedback({ msg: outcome.msg, error: outcome.error });
        if (outcome.shouldRefresh) {
          await loadMonitorDashboard();
        }
      } catch (err) {
        setMonitorToolsFeedback({ error: (err && err.message) || "启用模板失败，请确认路由器监控底座已就绪" });
      } finally {
        busy(triggerBtn, false);
      }
    };

    if (needsUrl) {
      const urlRow = document.createElement("div");
      urlRow.className = "monitor-tpl-url-row";
      urlRow.hidden = true;

      const urlInput = document.createElement("input");
      urlInput.type = "text";
      urlInput.inputMode = "url";
      urlInput.autocomplete = "off";
      urlInput.spellcheck = false;
      urlInput.placeholder = tpl.url_placeholder || (recipe.source && recipe.source.url) || "输入目标网页 URL";
      urlInput.value = (recipe.source && recipe.source.url) || "";

      const confirmBtn = document.createElement("button");
      confirmBtn.type = "button";
      confirmBtn.className = "mini primary";
      confirmBtn.textContent = "确认启用";
      confirmBtn.addEventListener("click", () => doActivateTemplate(urlInput.value.trim(), confirmBtn));

      urlRow.append(urlInput, confirmBtn);
      item.appendChild(urlRow);

      enableBtn.addEventListener("click", () => {
        urlRow.hidden = !urlRow.hidden;
        if (!urlRow.hidden) urlInput.focus();
      });
    } else {
      enableBtn.addEventListener("click", () => doActivateTemplate("", enableBtn));
    }

    listEl.appendChild(item);
  }
}

async function loadMonitorTemplates() {
  const btn = $("monitorTemplatesRefreshBtn");
  const statusEl = $("monitorTemplatesStatus");
  busy(btn, true);
  setMonitorToolsFeedback({});
  try {
    const res = ui.pairing
      ? await fetchMonitorTemplatesWithFallback()
      : {
          ok: true,
          templates: getBuiltinMonitorTemplates(),
          source: "local_fallback",
          routerCount: 0,
          fallbackNotice: "已加载本地精选模板",
        };
    ui.monitorTemplatesLoaded = true;
    renderMonitorTemplates(res.templates);
    if (statusEl) {
      statusEl.textContent =
        res.source === "merged"
          ? `已同步路由器与本地精选模板（共 ${res.templates.length} 个）`
          : res.fallbackNotice || "已加载本地精选模板";
    }
  } catch {
    ui.monitorTemplatesLoaded = true;
    renderMonitorTemplates(getBuiltinMonitorTemplates());
    if (statusEl) statusEl.textContent = "已加载本地精选模板";
  } finally {
    busy(btn, false);
  }
}

if ($("monitorTemplatesRefreshBtn")) {
  $("monitorTemplatesRefreshBtn").addEventListener("click", () => loadMonitorTemplates());
}

if ($("monitorCustomCopyPromptBtn")) {
  $("monitorCustomCopyPromptBtn").addEventListener("click", async () => {
    setMonitorToolsFeedback({});
    const url = ($("monitorAiUrlInput") && $("monitorAiUrlInput").value.trim()) || "";
    const requirement = ($("monitorAiGoalInput") && $("monitorAiGoalInput").value.trim()) || "";
    const visibility = ($("monitorVisibilitySelect") && $("monitorVisibilitySelect").value) || "team";
    const prompt = ($("monitorCustomPromptBox") && $("monitorCustomPromptBox").value.trim()) ||
      buildCustomRulePrompt({ url, requirement, visibility });
    if ($("monitorCustomPromptBox")) $("monitorCustomPromptBox").value = prompt;
    if ($("monitorCustomPromptWrap")) $("monitorCustomPromptWrap").hidden = false;
    const copied = await copyTextSafe(prompt);
    setMonitorToolsFeedback({
      msg: copied
        ? "已复制，发给任意 AI 后把 JSON 粘到下方「导入 / 导出规则」即可导入"
        : "已生成提示词，请全选复制发给任意 AI",
    });
  });
}

if ($("monitorExportBtn")) {
  $("monitorExportBtn").addEventListener("click", async () => {
    setMonitorToolsFeedback({});
    const btn = $("monitorExportBtn");
    busy(btn, true);
    try {
      const clientId = await getOrCreateInstanceId().catch(() => "");
      let bundle = null;
      try {
        const res = await exportMonitorRecipes(null, { clientId });
        if (res && res.schema === MONITOR_BUNDLE_SCHEMA && Array.isArray(res.recipes)) {
          bundle = buildMonitorExportBundle(res.recipes);
        } else if (res && res.bundle && Array.isArray(res.bundle.recipes)) {
          bundle = buildMonitorExportBundle(res.bundle.recipes);
        } else if (res && Array.isArray(res.recipes)) {
          bundle = buildMonitorExportBundle(res.recipes);
        }
      } catch {
        bundle = null;
      }
      if (!bundle) {
        bundle = buildMonitorExportBundle(ui.monitorRecipes || []);
      }
      if (bundle.count === 0) {
        setMonitorToolsFeedback({ error: "当前没有可导出的监控规则" });
        return;
      }
      const jsonText = JSON.stringify(bundle, null, 2);
      const copied = await copyTextSafe(jsonText);
      const downloaded = triggerJsonDownload("cairn-monitor-recipes.json", jsonText);
      const parts = [];
      if (downloaded) parts.push("已下载 JSON 文件");
      if (copied) parts.push("已复制到剪贴板");
      setMonitorToolsFeedback({
        msg: `已脱敏导出 ${bundle.count} 条规则${parts.length ? `（${parts.join("，")}）` : ""}`,
      });
    } catch (err) {
      setMonitorToolsFeedback({ error: (err && err.message) || "导出规则失败" });
    } finally {
      busy(btn, false);
    }
  });
}

if ($("monitorImportBtn")) {
  $("monitorImportBtn").addEventListener("click", async () => {
    setMonitorToolsFeedback({});
    const rawText = $("monitorImportTextarea").value;
    const overwrite = Boolean($("monitorImportOverwriteCheck").checked);
    const btn = $("monitorImportBtn");
    busy(btn, true);
    try {
      const clientId = await getOrCreateInstanceId().catch(() => "");
      const parsed = parseMonitorImportPayload(rawText, { defaultClientId: clientId });
      if (!parsed.ok) {
        setMonitorToolsFeedback({ error: parsed.errors.join("；") });
        return;
      }
      const importRes = await importRecipesWithFallback(parsed.recipes, { overwrite, clientId });
      const outcome = summarizeImportOutcome(importRes, { showOverwriteHint: true });
      if (outcome.shouldClearInput) {
        $("monitorImportTextarea").value = "";
      }
      setMonitorToolsFeedback({ msg: outcome.msg, error: outcome.error });
      if (outcome.shouldRefresh) {
        await loadMonitorDashboard();
      }
    } catch (err) {
      setMonitorToolsFeedback({ error: (err && err.message) || "导入监控规则失败" });
    } finally {
      busy(btn, false);
    }
  });
}

// ---------- Zero-Injection AI Vault Shield Panel (ADR-061) ----------

function renderVaultPanel() {
  const card = $("vaultCard");
  if (!card) return;
  const settings = ui.vaultSettings || { enabled: false, dailyReverseGuide: true, dailyReverseGuideMuteUntil: 0 };
  const profile = ui.vaultExitProfile;
  const extScan = ui.vaultExtScan || { granted: false, extensions: [], enabledCount: 0 };
  const health = ui.vaultHealth;

  const toggle = $("vaultEnableToggle");
  const toggleLabel = $("vaultEnableLabel");
  const dot = $("vaultLightDot");
  const pill = $("vaultStatusPill");
  const profileLine = $("vaultProfileLine");
  const activeControls = $("vaultActiveControls");
  const extBox = $("vaultExtAlertBox");
  const extTitle = $("vaultExtAlertTitle");
  const extList = $("vaultExtList");
  const reverseBar = $("vaultReverseGuideBar");
  const reverseText = $("vaultReverseGuideText");

  if (toggle) toggle.checked = Boolean(settings.enabled);
  if (toggleLabel) toggleLabel.textContent = settings.enabled ? "护航中" : "关闭";

  card.classList.remove("state-green", "state-red");
  if (settings.enabled && health) {
    const isGreen = health.status === "green";
    card.classList.add(isGreen ? "state-green" : "state-red");
    if (dot) dot.className = `vault-light-dot ${isGreen ? "ok" : "error"}`;
    if (pill) {
      pill.className = `vault-pill ${isGreen ? "ok" : "error"}`;
      pill.textContent = health.headline;
    }
  } else {
    if (dot) dot.className = "vault-light-dot muted";
    if (pill) {
      pill.className = "vault-pill muted";
      pill.textContent = "未开启";
    }
  }

  if (profileLine) {
    const localTz = getLocalBrowserTimeZone();
    if (profile && profile.bound) {
      const summary = formatExitProfileSummary(profile);
      const tzTag = profile.ianaTimezone && localTz && !areTimezonesEquivalent(profile.ianaTimezone, localTz)
        ? `（本机 ${localTz}）`
        : "";
      profileLine.textContent = `${summary}${tzTag}`;
      profileLine.title = [
        profile.slotLabel ? `线路：${profile.slotLabel}` : "",
        profile.countryCode ? `地区：${profile.countryCode}` : "",
        profile.ianaTimezone ? `出口时区：${profile.ianaTimezone}` : "",
        localTz ? `本机时区：${localTz}` : "",
        profile.exitIp ? `出口 IP：${profile.exitIp}` : "",
      ].filter(Boolean).join(" · ");
    } else if (!ui.pairing) {
      profileLine.textContent = "配对路由器后自动同步指定固定出口画像";
      profileLine.title = profileLine.textContent;
    } else {
      profileLine.textContent = "尚未检测到已绑定的指定固定出口画像";
      profileLine.title = profileLine.textContent;
    }
  }

  if (activeControls) activeControls.hidden = !settings.enabled;
  const grantMgmtBtn = $("vaultGrantMgmtBtn");
  if (grantMgmtBtn) {
    grantMgmtBtn.hidden = !settings.enabled || Boolean(extScan && extScan.granted);
  }

  const checklistEl = $("vaultChecklist");
  if (checklistEl) {
    const items = buildVaultChecklistItems({
      settings,
      health,
      extScan,
      isIncognitoWindow: Boolean(ui.tab && ui.tab.incognito),
      notificationsAvailable: Boolean(
        typeof chrome !== "undefined" && chrome.notifications && typeof chrome.notifications.create === "function",
      ),
    });
    checklistEl.replaceChildren();
    for (const item of items) {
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
  if (ui.vaultExitProfile && ui.inspect && ui.host) {
    rerenderSiteCardWithExitProfile();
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
    // Request optional "management" permission synchronously inside user click gesture.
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

// ---------- Environment Consistency 6-Item One-Click Self-Check (v4.5.0) ----------

function renderEnvSelfCheck(result) {
  const card = $("envSelfCheckCard");
  const dot = $("envSelfCheckDot");
  const badge = $("envSelfCheckBadge");
  const listEl = $("envSelfCheckList");
  if (!card || !listEl) return;

  card.classList.remove("state-ok", "state-warn", "state-error");

  if (!result || !Array.isArray(result.items)) {
    if (dot) dot.className = "vault-light-dot muted";
    if (badge) {
      badge.className = "vault-pill muted";
      badge.textContent = "体检中…";
    }
    return;
  }

  const { summary, items } = result;
  card.classList.add(`state-${summary.overallTone}`);
  if (dot) dot.className = `vault-light-dot ${summary.overallTone}`;
  if (badge) {
    badge.className = `vault-pill ${summary.overallTone}`;
    badge.textContent = summary.headline;
  }

  listEl.replaceChildren();
  for (const item of items) {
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
        // Request optional privacy permission synchronously inside the user gesture turn.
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

async function runEnvSelfCheck({ forceProfile = false } = {}) {
  const seq = ++ui.envSelfCheckSeq;
  const btn = $("envSelfCheckBtn");
  setError("envSelfCheckError", "");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "体检中…";
  }

  try {
    const fallbackProfile = ui.lastRawExitProfile || ui.vaultExitProfile || null;
    const profilePromise = ui.pairing
      ? withSoftTimeout(fetchExitProfile(), 1600, fallbackProfile)
      : Promise.resolve(null);
    const webrtcPolicyPromise = withSoftTimeout(readWebRTCProtectionState(), 500, null);

    let [rawProfile, webrtcPolicyState] = await Promise.all([profilePromise, webrtcPolicyPromise]);
    if (seq !== ui.envSelfCheckSeq) return null;

    // Auto-fix WebRTC leak silently when privacy permission is granted and user did not opt out.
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
    if (!webrtcPolicyState || !webrtcPolicyState.protected) {
      webrtcProbeResult = await withSoftTimeout(runLocalWebRTCProbe(), 250, null);
      if (seq !== ui.envSelfCheckSeq) return null;
    }

    const effectiveRawProfile = rawProfile || fallbackProfile;
    if (rawProfile) {
      ui.lastRawExitProfile = rawProfile;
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
      checkedAt: Date.now(),
    });

    if (forceProfile && effectiveRawProfile) {
      ui.vaultExitProfile = normalizeExitProfile(effectiveRawProfile);
    }
    ui.envSelfCheck = result;
    renderEnvSelfCheck(result);
    if (effectiveRawProfile && ui.inspect && ui.host) {
      rerenderSiteCardWithExitProfile();
    }
    return result;
  } catch (err) {
    if (seq === ui.envSelfCheckSeq) {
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

start();
