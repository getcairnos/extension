import { describeAiUsage, loadDefaultConfig } from "../lib/ai-usage.js";
import {
  buildRouteDetailsCardData,
  classifyWebRTCCandidates,
  getLocalBrowserLanguage,
  getLocalBrowserTimeZone,
} from "../lib/context-menu.js";
import { consistencyBadgeMeta, recordAndEvaluateExit } from "../lib/exit-history.js";
import {
  candidateRouterOrigins,
  inspectableHost,
  jumpURL,
  normalizeRouterOrigin,
} from "../lib/host.js";
import { effectiveMuteState, loadNotifPrefs, saveNotifPrefs } from "../lib/notif-prefs.js";
import {
  addCleanerSelector,
  buildCleanerCss,
  clearCleanerRules,
  loadCleanerRules,
  removeCleanerSelector,
  setCleanerEnabled,
  syncCleanerForTab,
} from "../lib/page-cleaner.js";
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
  shouldShowEnvRow,
  shouldShowManualSwitch,
} from "../lib/popup-view.js";
import { findHighRiskGroup } from "../lib/preflight-guard.js";
import {
  defaultClientName,
  dismissNotification,
  exchangePairCode,
  fetchAiUsage,
  fetchExtStatus,
  fetchNotifications,
  getOrCreateInstanceId,
  guardLock,
  guardPreflight,
  inspectDomain,
  loadLastRouterOrigin,
  loadPairing,
  normalizePairingRole,
  RouterError,
  savePairing,
  setDomainExit,
  undoChange,
} from "../lib/router-api.js";
import {
  enableWebRTCProtection,
  readWebRTCProtectionState,
  requestWebRTCPrivacyPermission,
  resolveEffectiveWebRTCStatus,
  WEBRTC_GUARD_PREF_KEY,
} from "../lib/webrtc-guard.js";

const $ = (id) => document.getElementById(id);
const NOTIF_STORAGE_KEY = "notifications:latest";
const SLOW_PREFIX = "slow:";
const SIDEPANEL_ACTION_KEY = "sidepanel:pending_action";

const ui = {
  pairing: null,
  lastRouterOrigin: "",
  defaultRouterOrigin: "",
  tab: null,
  host: "",
  inspect: null,
  preflight: null,
  cardData: null,
  receipt: null,
  notifPayload: null,
  consistency: null,
  webrtcStatus: null,
  pairPendingOrigin: "",
};

function show(view) {
  for (const id of ["pairView", "stateView", "routeView"]) $(id).hidden = id !== view;
}

function renderHeaderStatus(pairing) {
  const wrap = $("routerLabel");
  const textEl = $("routerLabelText");
  if (!pairing || !pairing.routerOrigin) {
    wrap.hidden = true;
    textEl.textContent = "";
    wrap.title = "";
    return;
  }
  const host = pairing.routerOrigin.replace(/^https?:\/\//, "");
  textEl.textContent = "已连接";
  wrap.title = `已连接 ${host}`;
  wrap.hidden = false;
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
  el.textContent = msg || "";
  el.hidden = !msg;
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

// ---------- lightweight local-only WebRTC probe (zero external STUN, 150ms cap) ----------

function runLocalWebRTCProbe() {
  return new Promise((resolve) => {
    if (typeof RTCPeerConnection !== "function") {
      resolve(classifyWebRTCCandidates([], { supported: false }));
      return;
    }
    let pc = null;
    let settled = false;
    const candidates = [];
    const finish = (res) => {
      if (settled) return;
      settled = true;
      try {
        if (pc) {
          pc.onicecandidate = null;
          pc.close();
        }
      } catch {
        /* ignore */
      }
      resolve(res);
    };
    const timer = setTimeout(() => {
      finish(classifyWebRTCCandidates(candidates, { supported: true }));
    }, 150);
    try {
      pc = new RTCPeerConnection({ iceServers: [] });
      pc.createDataChannel("cairn-probe");
      pc.onicecandidate = (ev) => {
        if (!ev || !ev.candidate) {
          clearTimeout(timer);
          finish(classifyWebRTCCandidates(candidates, { supported: true }));
          return;
        }
        const cand = ev.candidate.candidate || "";
        if (cand) {
          candidates.push(cand);
          const check = classifyWebRTCCandidates(candidates, { supported: true });
          if (check.leaked) {
            clearTimeout(timer);
            finish(check);
          }
        }
      };
      pc.createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => {
          clearTimeout(timer);
          finish(classifyWebRTCCandidates([], { supported: false, error: true }));
        });
    } catch {
      clearTimeout(timer);
      finish(classifyWebRTCCandidates([], { supported: false, error: true }));
    }
  });
}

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
    if (area === "local" && changes.pairing) {
      const next = changes.pairing.newValue || null;
      if (!ui.pairing && next && next.routerOrigin && next.token) {
        start();
      } else if (ui.pairing && !next) {
        ui.pairing = null;
        renderHeaderStatus(null);
        renderPairForm(ui.lastRouterOrigin);
      }
    }
    if (area === "local" && changes[PENDING_PAIR_KEY] && !ui.pairing) {
      renderPendingPairState(changes[PENDING_PAIR_KEY].newValue || null);
    }
    if (area === "local" && changes[WEBRTC_GUARD_PREF_KEY] && ui.inspect && ui.host) {
      refreshWebRTCStatusAndPills();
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

function renderPairForm(prefill, pending = null) {
  const initial = prefill || (pending && pending.routerOrigin) || ui.lastRouterOrigin || ui.defaultRouterOrigin || "";
  $("quickRouterInput").value = initial;
  $("routerInput").value = initial;
  setError("quickPairError", "");
  setError("pairError", "");
  renderNotifications(null);
  renderPendingPairState(pending);
  show("pairView");
}

$("quickPairBtn").addEventListener("click", () => {
  setError("quickPairError", "");
  const rawInput = $("quickRouterInput").value.trim();
  if (rawInput && !normalizeRouterOrigin(rawInput)) {
    setError("quickPairError", "路由器地址格式不对，请填写管理页地址，例如 192.168.101.1");
    $("quickRouterInput").focus();
    return;
  }
  const candidates = rawInput
    ? [normalizeRouterOrigin(rawInput)]
    : candidateRouterOrigins("", ui.lastRouterOrigin);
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
    setError("pairError", "路由器地址格式不对，请填写管理页地址，例如 192.168.101.1");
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
$("retryBtn").addEventListener("click", () => loadRoute());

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
  const grp = ui.host ? findHighRiskGroup(ui.host) : null;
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
  $("cleanerSection").hidden = !ui.host;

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
      `确认解除 ${ui.host} 的固定海外住宅 IP 锁定吗？\n\n解除后该站点可能回退至默认分流或直连，存在真实 IP 泄露或账号风控风险。`,
    );
    if (!confirmed) return;
  }
  setError("guardLockError", "");
  const btn = unlock ? $("guardUnlockBtn") : $("guardLockBtn");
  busy(btn, true);
  try {
    const grp = findHighRiskGroup(ui.host);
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

// ---------- pure-white on-demand page element cleaner (inside More Tools) ----------

async function renderCleanerUI(host) {
  setError("cleanerError", "");
  $("cleanerStatus").hidden = true;
  if (!host) return;
  const rules = await loadCleanerRules(host);
  const listEl = $("cleanerSelectorList");
  listEl.replaceChildren();
  for (const sel of rules.selectors) {
    const tag = document.createElement("span");
    tag.className = "cleaner-tag";
    const code = document.createElement("code");
    code.textContent = sel;
    code.title = sel;
    const rm = document.createElement("button");
    rm.type = "button";
    rm.textContent = "×";
    rm.title = "删除该选择器";
    rm.addEventListener("click", async () => {
      const prevCss = buildCleanerCss(rules.selectors);
      await removeCleanerSelector(host, sel);
      if (ui.tab && typeof ui.tab.id === "number") {
        await syncCleanerForTab(ui.tab.id, host, prevCss);
      }
      await renderCleanerUI(host);
    });
    tag.append(code, rm);
    listEl.appendChild(tag);
  }
  const hasRules = rules.selectors.length > 0;
  $("cleanerToggleBtn").textContent = rules.enabled ? "暂停净化" : "开启净化";
  $("cleanerToggleBtn").disabled = !hasRules;
  $("cleanerClearBtn").disabled = !hasRules;
  if (hasRules) {
    $("cleanerStatus").textContent = rules.enabled
      ? `已启用 ${rules.selectors.length} 条自定义净化选择器`
      : `已保存 ${rules.selectors.length} 条选择器（当前已暂停）`;
    $("cleanerStatus").hidden = false;
  }
}

async function handleAddCleanerSelector() {
  if (!ui.host) return;
  setError("cleanerError", "");
  const input = $("cleanerSelectorInput");
  const cur = await loadCleanerRules(ui.host);
  const prevCss = buildCleanerCss(cur.selectors);
  const added = await addCleanerSelector(ui.host, input.value);
  if (!added.ok) {
    setError("cleanerError", added.error || "添加失败");
    return;
  }
  input.value = "";
  if (ui.tab && typeof ui.tab.id === "number") {
    const syncRes = await syncCleanerForTab(ui.tab.id, ui.host, prevCss);
    if (!syncRes.ok && syncRes.error) setError("cleanerError", syncRes.error);
  }
  await renderCleanerUI(ui.host);
}

$("cleanerAddBtn").addEventListener("click", handleAddCleanerSelector);
$("cleanerSelectorInput").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter") {
    ev.preventDefault();
    handleAddCleanerSelector();
  }
});

$("cleanerToggleBtn").addEventListener("click", async () => {
  if (!ui.host) return;
  setError("cleanerError", "");
  const cur = await loadCleanerRules(ui.host);
  const prevCss = buildCleanerCss(cur.selectors);
  await setCleanerEnabled(ui.host, !cur.enabled);
  if (ui.tab && typeof ui.tab.id === "number") {
    const syncRes = await syncCleanerForTab(ui.tab.id, ui.host, prevCss);
    if (!syncRes.ok && syncRes.error) setError("cleanerError", syncRes.error);
  }
  await renderCleanerUI(ui.host);
});

$("cleanerClearBtn").addEventListener("click", async () => {
  if (!ui.host) return;
  setError("cleanerError", "");
  const cleared = await clearCleanerRules(ui.host);
  if (ui.tab && typeof ui.tab.id === "number" && cleared.prevCss) {
    await syncCleanerForTab(ui.tab.id, ui.host, cleared.prevCss);
  }
  await renderCleanerUI(ui.host);
});

// ---------- this device's AI usage today (inside More Tools) ----------

function renderAiUsage(view) {
  const hint = formatUsageSummaryHint(view);
  $("moreToolsUsageHint").textContent = hint;
  $("moreToolsUsageHint").hidden = !hint;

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

async function loadAiUsage() {
  if (!ui.pairing) {
    $("moreToolsUsageHint").hidden = true;
    return;
  }
  renderAiUsage({ ok: false, reason: "正在读取本机今天的 AI 用量…", meta: "" });
  try {
    const res = await fetchAiUsage();
    renderAiUsage(describeAiUsage(res));
  } catch (err) {
    if (err instanceof RouterError && err.status === 401) {
      $("moreToolsUsageHint").hidden = true;
      return;
    }
    renderAiUsage(describeAiUsage(null, err));
  }
}

// ---------- load ----------

function handleAuthError(err) {
  if (err instanceof RouterError && err.status === 401) {
    showState("配对已失效（可能已在路由器上吊销），请重新配对。", { repair: true });
  }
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

async function loadRoute({ keepReceipt = false } = {}) {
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
    const grp = findHighRiskGroup(ui.host);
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
      browserTimeZone: getLocalBrowserTimeZone(),
      browserLanguage: getLocalBrowserLanguage(),
      webrtcStatus: ui.webrtcStatus,
    });
    renderSiteCard(cardData, res, consistency);
    await checkSlowHint();
    await renderCleanerUI(ui.host);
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
    if (err instanceof RouterError && err.status === 401) {
      handleAuthError(err);
    } else if (err instanceof RouterError && err.status === 403) {
      showState(err.message, { retry: true, repair: true });
    } else {
      showState(`查询出口失败：${err.message}`, { retry: true });
    }
  }
}

async function start() {
  ui.lastRouterOrigin = await loadLastRouterOrigin();
  ui.pairing = await loadPairing();
  if (!ui.pairing) {
    renderHeaderStatus(null);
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
  renderHeaderStatus(ui.pairing);
  fetchExtStatus()
    .then((st) => {
      if (!st || !st.role || !ui.pairing) return;
      const nextRole = normalizePairingRole(st.role);
      if (normalizePairingRole(ui.pairing.role) !== nextRole) {
        ui.pairing = { ...ui.pairing, role: nextRole };
        savePairing(ui.pairing).catch(() => {});
        if (ui.cardData) renderSiteCard(ui.cardData, ui.inspect, ui.consistency);
      }
    })
    .catch(() => {});
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  ui.tab = tab || null;
  await syncMutePrefUI();
  syncNotifications();
  loadAiUsage();
  await loadRoute();
}

start();
