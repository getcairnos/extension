import { loadDefaultConfig } from "../lib/ai-usage.js";
import { loadVaultSettings, shouldBlockPageInjection } from "../lib/ai-vault.js";
import {
  applyBrandingToDocument,
  BRANDING_CACHE_KEY,
  loadCachedBranding,
} from "../lib/branding.js";
import { badgeFor, exitSummary, tierLabel } from "../lib/badge.js";
import { candidateRouterOrigins, inspectableHost, jumpURL, normalizeRouterOrigin, summarizeSlowResources } from "../lib/host.js";
import {
  confirmAiPlan,
  fetchAiDlpPolicy,
  fetchAiStatus,
  fetchClientHandshake,
  fetchDiagContext,
  guardLock,
  inspectDomain,
  isMemberRole,
  isReinheritableAuthError,
  loadLastRouterOrigin,
  loadPairing,
  normalizePairingRole,
  pingRouter,
  pollCodeFreePairStatus,
  reportAiDlpAlert,
  reportL7Signal,
  requestCodeFreePair,
  RouterError,
  saveLastRouterOrigin,
  saveMonitorRecipe,
  savePairing,
  streamAiChat,
  undoChange,
} from "../lib/router-api.js";
import { getUnifiedAiBusStatus } from "../lib/ai-bus.js";
import { formatReadableError, formatReadableText } from "../lib/readable-text.js";
import {
  dispatchIntentPlan,
  planAiBusIntent,
  pollHandoffStatus,
  requestHandoffUndo,
} from "../lib/intent-handoff.js";
import { executeInheritPairing, probeLocalDesktopPairing, trySilentReinheritOn401 } from "../lib/local-pairing.js";
import {
  createDlpStreamRestorer,
  DlpSessionVault,
  evaluateDlpBeforeSend,
  loadLocalDlpPolicy,
  mergeDlpPolicies,
  restoreDlpText,
} from "../lib/ai-dlp.js";
import {
  GUARD_PROTECTED_CACHE_KEY,
  PAIRING_STORAGE_KEY,
  SIDEPANEL_ACTION_KEY,
  SLOW_TAB_PREFIX,
} from "../lib/storage-keys.js";
import { renderMarkdown } from "../lib/markdown.js";
import {
  buildAttachmentsPayload,
  compressDataUrlImage,
  compressImageBlob,
  countAttachmentFrames,
  extractVideoKeyframes,
  formatVideoBadge,
  MAX_ATTACHMENTS,
  MAX_TOTAL_FRAMES,
  resolveChatPromptWithAttachments,
  summarizeAttachmentsForHistory,
  validateAttachmentList,
} from "../lib/media-attachments.js";
import {
  buildContextualRepairProposal,
  filterSafeSuggestedActions,
  normalizePendingPlanModel,
  normalizeReceiptModel,
} from "../lib/sidepanel-actions.js";
import { buildWebAiDiagPrompt, WEB_AI_PLATFORMS } from "../lib/web-ai-assist.js";
import { mountResidentLine } from "../lib/resident-line.js";

const $ = (id) => document.getElementById(id);
const SLOW_PREFIX = SLOW_TAB_PREFIX;

const sp = {
  pairing: null,
  lastRouterOrigin: "",
  defaultRouterOrigin: "",
  aiStatus: null,
  tab: null,
  host: "",
  inspect: null,
  l7Summary: "",
  slowSubHosts: [],
  history: [],
  attachments: [],
  busyMedia: false,
  busyChat: false,
  chatAbortCtrl: null,
  autoScroll: true,
  busyWebAi: false,
  busyRecheck: false,
  pairPollTimer: null,
  pairPendingOrigin: "",
  handshake: null,
  dlpPolicy: null,
  dlpVault: new DlpSessionVault(),
  routerGroups: [],
  branding: null,
};

async function loadCachedRouterGroups() {
  try {
    const got = await chrome.storage.session.get(GUARD_PROTECTED_CACHE_KEY);
    const cached = got && got[GUARD_PROTECTED_CACHE_KEY];
    sp.routerGroups = cached && Array.isArray(cached.groups) ? cached.groups : [];
  } catch {
    sp.routerGroups = [];
  }
  return sp.routerGroups;
}

async function syncSidepanelBranding(routerOrigin = "") {
  const cached = await loadCachedBranding(chrome.storage.local, { expectedOrigin: routerOrigin }).catch(() => null);
  if (cached) sp.branding = applyBrandingToDocument(cached);
  if (routerOrigin && chrome.runtime && typeof chrome.runtime.sendMessage === "function") {
    const res = await chrome.runtime
      .sendMessage({ type: "branding-sync", routerOrigin })
      .catch(() => null);
    if (res && res.ok && res.branding) {
      sp.branding = applyBrandingToDocument(res.branding);
    }
  }
}

function tierClass(res) {
  const b = badgeFor(res);
  if (!b) return "";
  if (b.text === "停" || b.text === "!") return "stop";
  if (res.decision === "transit_direct") return "transit";
  if (res.decision === "direct") return "direct";
  if (res.decision === "slot") return "slot";
  return "";
}

function setChatError(msg) {
  const el = $("chatError");
  const text = msg ? formatReadableError(msg, "") : "";
  el.textContent = text;
  el.hidden = !text;
}

function setL3Feedback(msg, isErr = false) {
  const text = msg ? (isErr ? formatReadableError(msg, "") : formatReadableText(msg, { fallback: "" })) : "";
  for (const id of ["l3Status", "l3FoldStatus"]) {
    const el = $(id);
    if (!el) continue;
    el.textContent = text;
    el.hidden = !text;
    el.className = isErr ? "error" : "hint";
  }
}

function setPairStatus(msg, isErr = false) {
  const el = $("spPairStatus");
  if (!el) return;
  const text = msg ? (isErr ? formatReadableError(msg, "") : formatReadableText(msg, { fallback: "" })) : "";
  el.textContent = text;
  el.hidden = !text;
  el.className = isErr ? "error" : "hint";
}

function stopPairPolling() {
  if (sp.pairPollTimer) {
    clearInterval(sp.pairPollTimer);
    sp.pairPollTimer = null;
  }
  sp.pairPendingOrigin = "";
  const box = $("spPairWaitBox");
  if (box) box.hidden = true;
}

async function copyToClipboard(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fallback below */
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return !!ok;
  } catch {
    return false;
  }
}

function openRouterLoc(loc) {
  const url = jumpURL(sp.pairing && sp.pairing.routerOrigin, loc);
  if (url) chrome.tabs.create({ url });
}

// ---------- active tab context capsule ----------

async function refreshTabCapsule() {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => []);
  sp.tab = tab || null;
  sp.inspect = null;
  sp.l7Summary = "";

  const origin = sp.pairing ? sp.pairing.routerOrigin : "";
  sp.host = inspectableHost(tab && tab.url, origin);
  const tierEl = $("tabTierBadge");
  const warnEl = $("tabL7Note");
  warnEl.hidden = true;

  if (!tab) {
    $("tabDomain").textContent = "暂无活动标签页";
    $("tabMeta").textContent = "切换或打开任意网页后自动同步";
    tierEl.hidden = true;
    return;
  }

  if (!sp.host) {
    $("tabDomain").textContent = tab.title || "浏览器内部页 / 局域网页面";
    $("tabMeta").textContent = "非公网网站页面，无需分流出口";
    tierEl.hidden = true;
    return;
  }

  $("tabDomain").textContent = sp.host;

  // Check passive slow-load signal recorded by background worker
  try {
    const got = await chrome.storage.session.get(SLOW_PREFIX + tab.id);
    const hit = got[SLOW_PREFIX + tab.id];
    if (hit && hit.host === sp.host) {
      const sec = Math.max(8, Math.round((hit.elapsedMs || 8000) / 1000));
      sp.l7Summary = `页面加载超过 ${sec} 秒`;
      warnEl.textContent = `最近异常：${sp.l7Summary}`;
      warnEl.hidden = false;
    }
  } catch {
    /* ignore */
  }

  if (!sp.pairing) {
    $("tabMeta").textContent = "未配对路由器 · 仅显示本地网页信息";
    tierEl.hidden = true;
    return;
  }

  $("tabMeta").textContent = "正在查询出口路由…";
  try {
    const res = await inspectDomain(sp.host);
    sp.inspect = res;
    tierEl.textContent = tierLabel(res);
    tierEl.className = `badge ${tierClass(res)}`;
    tierEl.hidden = false;

    const exitDesc = exitSummary(res.slot) || tierLabel(res);
    const ruleTag = (res.matched_rule && res.matched_rule.rule_tag) || "默认策略";
    $("tabMeta").textContent = `出口：${exitDesc} · 规则：${ruleTag}`;

    if (res.slot && res.slot.pin_tripped) {
      sp.l7Summary = `出口防漂移熔断（${res.slot.pin_tripped}）`;
      warnEl.textContent = `最近异常：${sp.l7Summary}`;
      warnEl.hidden = false;
    }
  } catch (err) {
    tierEl.hidden = true;
    $("tabMeta").textContent = (err && err.message) || "查询出口失败";
  }
}

function buildPageContextPayload() {
  const routeSummary = sp.inspect
    ? `${tierLabel(sp.inspect)} · ${exitSummary(sp.inspect.slot) || "默认"}`
    : "";
  return {
    host: sp.host || "",
    url: (sp.tab && sp.tab.url) || "",
    title: (sp.tab && sp.tab.title) || "",
    route_summary: routeSummary,
    l7_summary: sp.l7Summary || "",
  };
}

// ---------- router AI brain status ----------

function renderBrainMode() {
  const badge = $("brainBadge");
  const unpaired = $("unpairedBanner");
  const l3Primary = $("l3PrimaryCard");
  const chatSec = $("chatSection");
  const openSettingsBtn = $("openRouterAiSettingsBtn");

  if (!sp.pairing) {
    badge.textContent = "未配对";
    badge.className = "badge";
    unpaired.hidden = false;
    const routerInput = $("spRouterInput");
    const prefill = sp.lastRouterOrigin || sp.defaultRouterOrigin;
    if (routerInput && !routerInput.value && prefill) {
      routerInput.value = prefill;
    }
    l3Primary.hidden = false;
    chatSec.hidden = true;
    openSettingsBtn.hidden = true;
    return;
  }

  stopPairPolling();
  setPairStatus("");
  unpaired.hidden = true;
  const st = sp.aiStatus;
  if (st && st.ready) {
    badge.textContent = st.mode === "l1_host" ? "L1 算力就绪" : "L2 云端就绪";
    badge.className = st.mode === "l1_host" ? "badge direct" : "badge slot";
    $("brainSummary").textContent = st.summary || "路由器 AI 大脑已就绪";
    l3Primary.hidden = true;
    chatSec.hidden = false;
    return;
  }

  badge.textContent = "L3 零 Key 助诊";
  badge.className = "badge transit";
  $("l3Hint").textContent =
    (st && st.summary) ||
    "路由器暂未接入算力机或云端 Key，已自动生成脱敏诊断上下文。点击下方已登录 AI 网页版即可零 Key 借力助诊。";
  l3Primary.hidden = false;
  chatSec.hidden = true;
  openSettingsBtn.hidden = false;
}

async function refreshAll() {
  sp.lastRouterOrigin = await loadLastRouterOrigin();
  sp.pairing = await loadPairing();
  if (!sp.pairing && !sp.defaultRouterOrigin) {
    sp.defaultRouterOrigin = (await loadDefaultConfig()).routerUrl;
  }
  if (sp.pairing) {
    try {
      sp.aiStatus = await getUnifiedAiBusStatus();
    } catch {
      sp.aiStatus = { ok: false, ready: false, mode: "l3_web_only", summary: "暂未连通路由器 AI 状态，可先使用 L3 零 Key 网页版助诊" };
    }
    try {
      sp.handshake = await fetchClientHandshake();
    } catch {
      sp.handshake = null;
    }
    const localDlp = await loadLocalDlpPolicy();
    let remoteDlp = null;
    try {
      const fetched = await fetchAiDlpPolicy();
      remoteDlp = fetched === null ? { legacyUnsupported: true } : fetched;
    } catch {
      remoteDlp = { syncError: true };
    }
    sp.dlpPolicy = mergeDlpPolicies(remoteDlp, localDlp);
  } else {
    sp.aiStatus = null;
    sp.handshake = null;
    sp.dlpPolicy = await loadLocalDlpPolicy();
    probeSidepanelInheritPairing();
  }
  renderBrainMode();
  await refreshTabCapsule();
}

// ---------- L1/L2 chat, live SSE streaming & white-box receipt rendering ----------

function isNearBottom(box) {
  if (!box) return true;
  return box.scrollHeight - box.scrollTop - box.clientHeight < 48;
}

function scrollChatIfPinned() {
  if (!sp.autoScroll) return;
  const box = $("chatMessages");
  if (box) box.scrollTop = box.scrollHeight;
}

$("chatMessages").addEventListener("scroll", () => {
  sp.autoScroll = isNearBottom($("chatMessages"));
});

function formatFriendlyPhaseText(stage, rawText) {
  const txt = String(rawText || "").trim();
  if (!txt) {
    if (stage === "tool") return "正在检测网络与路由环境…";
    if (stage === "finalizing") return "正在生成回复…";
    return "正在思考…";
  }
  // Never leak raw internal function names (snake_case or plugin.xxx) to users.
  if (/\b(?:bus_|plugin\.|[a-z]+_[a-z_]+)\b/.test(txt)) {
    return "正在检测网络与路由环境…";
  }
  return txt;
}

function attachReceiptBox(container, receipt, { rollbackSnapshotId = "" } = {}) {
  const model = normalizeReceiptModel(receipt, rollbackSnapshotId);
  if (!model) return null;
  const rb = document.createElement("div");
  rb.className = "receipt-box";

  const headRow = document.createElement("div");
  headRow.className = "receipt-head-row";
  const head = document.createElement("div");
  head.className = "receipt-head";
  head.textContent = model.summary;
  const tag = document.createElement("span");
  tag.className = "badge direct";
  tag.textContent = "已生效";
  headRow.append(head, tag);
  rb.appendChild(headRow);

  if (model.diffText) {
    const diff = document.createElement("div");
    diff.className = "receipt-diff";
    diff.textContent = model.extraChangeCount > 0 ? `${model.diffText}（共 ${model.extraChangeCount + 1} 项）` : model.diffText;
    rb.appendChild(diff);
  }

  if (model.menuPath) {
    const path = document.createElement("div");
    path.className = "receipt-path";
    path.textContent = model.menuPath;
    path.title = model.menuPath;
    rb.appendChild(path);
  }

  const actions = document.createElement("div");
  actions.className = "receipt-actions";

  if (model.targetLoc) {
    const jumpBtn = document.createElement("button");
    jumpBtn.type = "button";
    jumpBtn.className = "mini";
    jumpBtn.textContent = "前往路由器查看";
    jumpBtn.addEventListener("click", () => openRouterLoc(model.targetLoc));
    actions.appendChild(jumpBtn);
  }

  if (model.canUndo && !isMemberRole(sp.pairing)) {
    const undoBtn = document.createElement("button");
    undoBtn.type = "button";
    undoBtn.className = "mini";
    undoBtn.textContent = "撤回本次修改";
    undoBtn.addEventListener("click", async () => {
      undoBtn.disabled = true;
      undoBtn.textContent = "撤回中…";
      setChatError("");
      try {
        const undoRes = await undoChange(model.rollbackSnapshotId);
        head.textContent = (undoRes.whitebox_receipt && undoRes.whitebox_receipt.summary) || "已撤回本次修改";
        tag.className = "badge";
        tag.textContent = "已撤回";
        rb.classList.add("undone");
        undoBtn.textContent = "已撤回";
        await refreshTabCapsule();
      } catch (err) {
        undoBtn.disabled = false;
        undoBtn.textContent = "撤回本次修改";
        setChatError((err && err.message) || "撤回失败，请前往路由器管理页快照恢复");
      }
    });
    actions.appendChild(undoBtn);
  }

  if (actions.childNodes.length > 0) rb.appendChild(actions);
  container.appendChild(rb);
  return rb;
}

function attachPendingPlanBox(container, pendingPlan) {
  const model = normalizePendingPlanModel(pendingPlan);
  if (!model) return null;

  const box = document.createElement("div");
  box.className = "proposal-box";

  const head = document.createElement("div");
  head.className = "proposal-head";
  head.textContent = model.title;
  box.appendChild(head);

  if (model.summary) {
    const sum = document.createElement("p");
    sum.className = "proposal-summary";
    sum.textContent = model.summary;
    box.appendChild(sum);
  }

  if (model.steps.length > 0) {
    const ul = document.createElement("ul");
    ul.className = "proposal-steps";
    for (const s of model.steps) {
      const li = document.createElement("li");
      li.textContent = s;
      ul.appendChild(li);
    }
    box.appendChild(ul);
  }

  if (isMemberRole(sp.pairing)) {
    const note = document.createElement("p");
    note.className = "proposal-note";
    note.textContent = "当前为普通成员授权，仅管理员可执行此修改。";
    box.appendChild(note);
    container.appendChild(box);
    return box;
  }

  const actions = document.createElement("div");
  actions.className = "proposal-actions";

  const applyBtn = document.createElement("button");
  applyBtn.type = "button";
  applyBtn.className = "mini primary";
  applyBtn.textContent = "立即修复";

  const cancelBtn = document.createElement("button");
  cancelBtn.type = "button";
  cancelBtn.className = "mini";
  cancelBtn.textContent = "取消";

  applyBtn.addEventListener("click", async () => {
    applyBtn.disabled = true;
    cancelBtn.disabled = true;
    applyBtn.textContent = "执行中…";
    setChatError("");
    try {
      const res = await confirmAiPlan(model.id, true);
      box.remove();
      if (res && res.whitebox_receipt) {
        attachReceiptBox(container, res.whitebox_receipt, {
          rollbackSnapshotId: res.rollback_snapshot_id || "",
        });
      } else {
        const doneNote = document.createElement("div");
        doneNote.className = "receipt-box";
        const h = document.createElement("div");
        h.className = "receipt-head";
        h.textContent = formatReadableText(res && res.reply, { fallback: "修复方案已执行" });
        doneNote.appendChild(h);
        container.appendChild(doneNote);
      }
      await refreshTabCapsule();
      scrollChatIfPinned();
    } catch (err) {
      applyBtn.disabled = false;
      cancelBtn.disabled = false;
      applyBtn.textContent = "立即修复";
      setChatError((err && err.message) || "执行修复失败，请前往路由器管理页操作");
    }
  });

  cancelBtn.addEventListener("click", async () => {
    applyBtn.disabled = true;
    cancelBtn.disabled = true;
    setChatError("");
    try {
      await confirmAiPlan(model.id, false);
    } catch {
      /* ignore */
    }
    box.classList.add("cancelled");
    actions.remove();
    const note = document.createElement("p");
    note.className = "proposal-note";
    note.textContent = "已取消该修复方案。";
    box.appendChild(note);
  });

  actions.append(applyBtn, cancelBtn);
  box.appendChild(actions);
  container.appendChild(box);
  return box;
}

function attachContextualGuardProposal(container, proposal) {
  if (!proposal || proposal.kind !== "guard_lock" || !proposal.domain) return null;
  if (isMemberRole(sp.pairing)) return null;
  const box = document.createElement("div");
  box.className = "proposal-box";

  const head = document.createElement("div");
  head.className = "proposal-head";
  head.textContent = proposal.title;
  box.appendChild(head);

  if (proposal.summary) {
    const sum = document.createElement("p");
    sum.className = "proposal-summary";
    sum.textContent = proposal.summary;
    box.appendChild(sum);
  }

  const actions = document.createElement("div");
  actions.className = "proposal-actions";
  const fixBtn = document.createElement("button");
  fixBtn.type = "button";
  fixBtn.className = "mini primary";
  fixBtn.textContent = proposal.actionLabel || "立即修复";

  fixBtn.addEventListener("click", async () => {
    fixBtn.disabled = true;
    fixBtn.textContent = "锁定中…";
    setChatError("");
    try {
      const res = await guardLock({
        domain: proposal.domain,
        includeRelated: true,
        extraDomains: proposal.extraDomains || [],
        scope: "device",
        unlock: false,
      });
      box.remove();
      attachReceiptBox(container, res.whitebox_receipt, {
        rollbackSnapshotId: res.snapshot_id || "",
      });
      chrome.runtime.sendMessage({ type: "guard_refresh_protected" }).catch(() => {});
      await refreshTabCapsule();
      scrollChatIfPinned();
    } catch (err) {
      fixBtn.disabled = false;
      fixBtn.textContent = proposal.actionLabel || "立即修复";
      setChatError((err && err.message) || "锁定失败，请检查路由器连接");
    }
  });

  actions.appendChild(fixBtn);
  box.appendChild(actions);
  container.appendChild(box);
  return box;
}

function attachSuggestedActions(container, rawActions) {
  const isLocked = Boolean(sp.inspect && sp.inspect.slot && sp.inspect.slot.pinned === true);
  const actions = filterSafeSuggestedActions(rawActions, {
    host: sp.host,
    isLocked,
    routerGroups: sp.routerGroups,
  });
  if (!actions.length) return null;

  const bar = document.createElement("div");
  bar.className = "suggested-actions-bar";
  for (const act of actions) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = act.style === "primary" ? "mini primary" : "mini";
    btn.textContent = act.label;
    btn.addEventListener("click", () => {
      if (act.kind === "prompt" && act.prompt) {
        submitChatMessage(act.prompt);
      } else if (act.kind === "tab" || act.kind === "open_settings") {
        openRouterLoc({
          target_tab: act.tab || "settings",
          target_sub_tab: act.sub_tab || "",
          target_selector: act.selector || "",
        });
      } else if (act.kind === "guard_lock") {
        const targetDomain = (act.payload && act.payload.domain) || sp.host;
        if (!targetDomain) return;
        btn.disabled = true;
        guardLock({ domain: targetDomain, includeRelated: true, scope: "device", unlock: false })
          .then(async (res) => {
            bar.remove();
            attachReceiptBox(container, res.whitebox_receipt, {
              rollbackSnapshotId: res.snapshot_id || "",
            });
            chrome.runtime.sendMessage({ type: "guard_refresh_protected" }).catch(() => {});
            await refreshTabCapsule();
            scrollChatIfPinned();
          })
          .catch((err) => {
            btn.disabled = false;
            setChatError((err && err.message) || "执行修复失败");
          });
      }
    });
    bar.appendChild(btn);
  }
  container.appendChild(bar);
  return bar;
}

function appendMessage(role, text, { receipt = null, attachments = [] } = {}) {
  const box = $("chatMessages");
  const div = document.createElement("div");
  div.className = `msg ${role}`;
  if (role === "assistant") {
    const body = document.createElement("div");
    body.className = "msg-body md-body";
    body.innerHTML = renderMarkdown(text);
    div.appendChild(body);
  } else {
    if (Array.isArray(attachments) && attachments.length > 0) {
      const grid = document.createElement("div");
      grid.className = "msg-attachments";
      for (const att of attachments) {
        const tile = document.createElement("div");
        tile.className = "msg-att-tile";
        tile.title = att.name || "";
        const img = document.createElement("img");
        img.src = att.thumbUrl || att.data_url || (att.frames && att.frames[0] && att.frames[0].data_url) || "";
        img.alt = att.name || "附件预览";
        tile.appendChild(img);
        if (att.kind === "video_frames") {
          const badge = document.createElement("span");
          badge.className = "att-badge";
          badge.textContent = formatVideoBadge(att);
          tile.appendChild(badge);
        }
        grid.appendChild(tile);
      }
      div.appendChild(grid);
    }
    if (text) {
      const textEl = document.createElement("div");
      textEl.className = "msg-user-text";
      textEl.textContent = text;
      div.appendChild(textEl);
    }
  }
  attachReceiptBox(div, receipt);
  box.appendChild(div);
  scrollChatIfPinned();
  return div;
}

function createStreamingAssistantBubble(initialStatus = "正在连接路由器…") {
  const box = $("chatMessages");
  const div = document.createElement("div");
  div.className = "msg assistant";

  const statusRow = document.createElement("div");
  statusRow.className = "msg-status";
  const dot = document.createElement("span");
  dot.className = "pulse-dot";
  dot.setAttribute("aria-hidden", "true");
  const statusText = document.createElement("span");
  statusText.className = "status-text";
  statusText.textContent = initialStatus;
  statusRow.append(dot, statusText);

  const body = document.createElement("div");
  body.className = "msg-body md-body";
  body.hidden = true;

  div.append(statusRow, body);
  box.appendChild(div);
  scrollChatIfPinned();

  let rafPending = false;
  let latestMarkdown = "";

  const flushRender = () => {
    rafPending = false;
    if (!latestMarkdown) return;
    body.hidden = false;
    statusRow.classList.add("has-body");
    body.innerHTML = renderMarkdown(latestMarkdown);
    scrollChatIfPinned();
  };

  return {
    el: div,
    setStatus(label) {
      statusText.textContent = label;
      scrollChatIfPinned();
    },
    setContent(mdText, { immediate = false } = {}) {
      latestMarkdown = String(mdText || "");
      if (immediate) {
        rafPending = false;
        body.hidden = !latestMarkdown;
        if (latestMarkdown) {
          body.innerHTML = renderMarkdown(latestMarkdown);
        }
        scrollChatIfPinned();
        return;
      }
      if (!rafPending) {
        rafPending = true;
        requestAnimationFrame(flushRender);
      }
    },
    finish(finalText, { receipt = null, rollbackSnapshotId = "", pendingPlan = null, suggestedActions = null, contextualProposal = null } = {}) {
      statusRow.remove();
      latestMarkdown = String(finalText || "已完成处理。");
      body.hidden = false;
      body.innerHTML = renderMarkdown(latestMarkdown);
      if (receipt) {
        attachReceiptBox(div, receipt, { rollbackSnapshotId });
      }
      if (pendingPlan) {
        attachPendingPlanBox(div, pendingPlan);
      } else if (contextualProposal) {
        attachContextualGuardProposal(div, contextualProposal);
      }
      if (Array.isArray(suggestedActions) && suggestedActions.length > 0) {
        attachSuggestedActions(div, suggestedActions);
      }
      scrollChatIfPinned();
    },
    markStopped(partialText) {
      statusRow.remove();
      if (partialText && partialText.trim()) {
        body.hidden = false;
        body.innerHTML = renderMarkdown(partialText);
        const note = document.createElement("div");
        note.className = "msg-stopped-note";
        note.textContent = "（已停止生成）";
        div.appendChild(note);
      } else {
        body.hidden = false;
        body.innerHTML = "";
        const note = document.createElement("div");
        note.className = "msg-stopped-note";
        note.textContent = "已停止本次回复。";
        div.appendChild(note);
      }
      scrollChatIfPinned();
    },
  };
}

function setStreamingUIState(active) {
  sp.busyChat = active;
  $("sendBtn").disabled = active || sp.busyMedia;
  $("sendBtn").hidden = active;
  const uploadBtn = $("uploadMediaBtn");
  const captureBtn = $("captureTabBtn");
  if (uploadBtn) uploadBtn.disabled = active || sp.busyMedia;
  if (captureBtn) captureBtn.disabled = active || sp.busyMedia;
  const stopBtn = $("stopBtn");
  if (stopBtn) stopBtn.hidden = !active;
}

function setAttachmentProgress(msg) {
  const el = $("attachmentProgress");
  if (!el) return;
  el.textContent = msg || "";
  el.hidden = !msg;
}

function renderAttachmentStrip() {
  const strip = $("attachmentStrip");
  if (!strip) return;
  strip.replaceChildren();
  if (!sp.attachments.length) {
    strip.hidden = true;
    return;
  }
  strip.hidden = false;
  for (const att of sp.attachments) {
    const tile = document.createElement("div");
    tile.className = "att-tile";
    tile.title = att.name || "";

    const img = document.createElement("img");
    img.className = "att-thumb";
    img.src = att.thumbUrl || att.data_url || (att.frames && att.frames[0] && att.frames[0].data_url) || "";
    img.alt = att.name || "附件预览";
    tile.appendChild(img);

    if (att.kind === "video_frames") {
      const badge = document.createElement("span");
      badge.className = "att-badge";
      badge.textContent = formatVideoBadge(att);
      tile.appendChild(badge);
    }

    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "att-remove";
    rm.textContent = "×";
    rm.title = `移除 ${att.name || "附件"}`;
    rm.setAttribute("aria-label", `移除 ${att.name || "附件"}`);
    rm.addEventListener("click", () => {
      sp.attachments = sp.attachments.filter((item) => item.id !== att.id);
      renderAttachmentStrip();
      setChatError("");
    });
    tile.appendChild(rm);
    strip.appendChild(tile);
  }
}

async function addMediaFiles(rawFiles) {
  const files = Array.from(rawFiles || []).filter(Boolean);
  if (!files.length || sp.busyChat) return;
  setChatError("");
  sp.busyMedia = true;
  setStreamingUIState(sp.busyChat);

  try {
    for (const file of files) {
      if (sp.attachments.length >= MAX_ATTACHMENTS) {
        setChatError(`单条消息最多添加 ${MAX_ATTACHMENTS} 个附件`);
        break;
      }
      const remainingFrames = MAX_TOTAL_FRAMES - countAttachmentFrames(sp.attachments);
      if (remainingFrames <= 0) {
        setChatError(`单次最多发送 ${MAX_TOTAL_FRAMES} 帧画面（含视频关键帧）`);
        break;
      }

      const mime = String(file.type || "").toLowerCase();
      const name = String(file.name || "");
      const isVideo = mime.startsWith("video/") || /\.(mp4|webm|mov|m4v|ogv)$/i.test(name);
      const isImage = mime.startsWith("image/") || /\.(png|jpe?g|webp|gif|bmp)$/i.test(name);

      if (isImage) {
        setAttachmentProgress(`正在压缩图片“${name || "截图"}”…`);
        const item = await compressImageBlob(file);
        sp.attachments.push(item);
        renderAttachmentStrip();
      } else if (isVideo) {
        setAttachmentProgress("正在提取视频关键帧…");
        const desiredFrames = remainingFrames >= 5 ? 5 : remainingFrames;
        const item = await extractVideoKeyframes(file, {
          desiredFrames,
          frameBudget: remainingFrames,
          onProgress: ({ current, total }) => {
            setAttachmentProgress(`正在提取视频关键帧 (${current}/${total})…`);
          },
        });
        sp.attachments.push(item);
        renderAttachmentStrip();
      } else {
        setChatError(`不支持的文件“${name || "未知文件"}”，请上传图片或 MP4/WebM/MOV 视频`);
      }
    }
  } catch (err) {
    setChatError((err && err.message) || "处理媒体文件失败，请检查文件是否完整");
  } finally {
    sp.busyMedia = false;
    setAttachmentProgress("");
    setStreamingUIState(sp.busyChat);
  }
}

async function captureCurrentTabScreenshot() {
  if (sp.busyChat || sp.busyMedia) return;
  if (sp.attachments.length >= MAX_ATTACHMENTS) {
    setChatError(`单条消息最多添加 ${MAX_ATTACHMENTS} 个附件`);
    return;
  }
  if (countAttachmentFrames(sp.attachments) >= MAX_TOTAL_FRAMES) {
    setChatError(`单次最多发送 ${MAX_TOTAL_FRAMES} 帧画面（含视频关键帧）`);
    return;
  }
  setChatError("");
  sp.busyMedia = true;
  setStreamingUIState(sp.busyChat);
  setAttachmentProgress("正在截取当前页面…");
  try {
    const winId = sp.tab && typeof sp.tab.windowId === "number" ? sp.tab.windowId : null;
    const rawDataUrl = await chrome.tabs.captureVisibleTab(winId, { format: "jpeg", quality: 85 });
    if (!rawDataUrl) {
      throw new Error("未能获取到当前页面画面");
    }
    const labelHost = sp.host ? sp.host.replace(/[^a-zA-Z0-9.-]/g, "_") : "page";
    const item = await compressDataUrlImage(rawDataUrl, { name: `${labelHost}-screen.jpg` });
    sp.attachments.push(item);
    renderAttachmentStrip();
  } catch {
    setChatError("无法截取当前页面（浏览器内部页或未授权），可直接 Ctrl+V 粘贴截图或点击上传图片");
  } finally {
    sp.busyMedia = false;
    setAttachmentProgress("");
    setStreamingUIState(sp.busyChat);
  }
}

async function submitChatMessage(rawText) {
  if (sp.busyChat || sp.busyMedia) return;
  const pendingAttachments = sp.attachments.slice();
  const message = resolveChatPromptWithAttachments(rawText, pendingAttachments);
  if (!message) return;
  if (!sp.pairing) {
    setChatError("请先与路由器配对后再发起对话");
    return;
  }

  const check = validateAttachmentList(pendingAttachments);
  if (!check.ok) {
    setChatError(check.error);
    return;
  }

  // Local-only AI DLP check before leaving browser (off / warn_only / auto_mask / strict_block).
  const dlpEval = evaluateDlpBeforeSend(message, sp.dlpPolicy, sp.dlpVault, { siteHost: sp.host });
  if (dlpEval.blocked) {
    setChatError((dlpEval.banner && dlpEval.banner.detail) || "检测到敏感信息，已按严格拦截策略阻止发送");
    if (dlpEval.alertSummary && sp.pairing) {
      reportAiDlpAlert(dlpEval.alertSummary).catch(() => {});
    }
    return;
  }

  const outboundMessage = dlpEval.action === "mask" ? dlpEval.sanitizedText : message;
  if (dlpEval.action === "mask" && dlpEval.alertSummary && sp.pairing) {
    reportAiDlpAlert(dlpEval.alertSummary).catch(() => {});
  }
  const wireAttachments = buildAttachmentsPayload(pendingAttachments);
  const rawDisplayUserText = String(rawText || "").trim() || (pendingAttachments.length ? message : "");
  const historyUserText = [
    dlpEval.action === "mask" ? dlpEval.sanitizedText : String(rawText || "").trim(),
    summarizeAttachmentsForHistory(pendingAttachments),
  ]
    .filter(Boolean)
    .join(" ");

  sp.autoScroll = true;
  setChatError(dlpEval.action === "warn" && dlpEval.banner ? dlpEval.banner.detail : "");
  $("chatInput").value = "";
  sp.attachments = [];
  renderAttachmentStrip();
  setStreamingUIState(true);

  appendMessage("user", rawDisplayUserText, {
    attachments: pendingAttachments,
  });
  const streamBubble = createStreamingAssistantBubble(
    dlpEval.action === "mask" ? "已本地脱敏，正在连接路由器…" : "正在连接路由器…",
  );
  const abortCtrl = new AbortController();
  sp.chatAbortCtrl = abortCtrl;

  const dlpRestorer = createDlpStreamRestorer(sp.dlpVault);
  let streamedText = "";
  let rawStreamedText = "";
  let receivedFirstDelta = false;

  try {
    // v4.2 Unified Entry ("有事只管开口"): try POST /api/ai-bus/intent (4-tier seamless resolution) first.
    let intentHandled = false;
    if (sp.pairing && outboundMessage) {
      try {
        streamBubble.setStatus("正在识别意图并匹配最佳执行端…");
        const intentRaw = await planAiBusIntent({
          query: outboundMessage,
          pageContext: buildPageContextPayload(),
          host: sp.host || "",
          attachments: wireAttachments,
        });
        if (intentRaw && !intentRaw.legacy) {
          const dispatched = await dispatchIntentPlan(intentRaw, {
            query: outboundMessage,
            host: sp.host || "",
            payload: wireAttachments.length ? { attachments: wireAttachments } : null,
          });
          if (dispatched && !dispatched.passthroughChat) {
            intentHandled = true;
            if (streamBubble && streamBubble.el) streamBubble.el.remove();
            renderIntentHandoffCard(dispatched);
            sp.history.push({ role: "user", content: historyUserText });
            sp.history.push({ role: "assistant", content: dispatched.summary || dispatched.title || "已自动分拣处理" });
            if (sp.history.length > 24) sp.history = sp.history.slice(-24);
          }
        }
      } catch {
        // Fall through smoothly to direct streamAiChat if intent router is unavailable
      }
    }
    if (intentHandled) {
      return;
    }

    const res = await streamAiChat({
      message: outboundMessage,
      pageContext: buildPageContextPayload(),
      history: sp.history,
      attachments: wireAttachments,
      signal: abortCtrl.signal,
      onStatus: ({ stage, text } = {}) => {
        streamBubble.setStatus(formatFriendlyPhaseText(stage, text));
      },
      onDelta: (chunk) => {
        if (!receivedFirstDelta) {
          receivedFirstDelta = true;
          streamBubble.setStatus("正在生成回复…");
        }
        rawStreamedText += String(chunk || "");
        const restoredChunk = dlpRestorer.push(chunk);
        if (restoredChunk) {
          streamedText += restoredChunk;
          streamBubble.setContent(streamedText);
        }
      },
    });

    const tail = dlpRestorer.flush();
    if (tail) {
      streamedText += tail;
      streamBubble.setContent(streamedText);
    }

    const rawReply = formatReadableText(res && (res.reply ?? res), { fallback: "" });
    const replyText = (rawReply ? restoreDlpText(rawReply, sp.dlpVault) : streamedText || "已完成处理。").trim();
    const receipt = (res && res.whitebox_receipt) || null;
    const rollbackSnapshotId = String((res && res.rollback_snapshot_id) || "").trim();
    const pendingPlan = (res && res.pending_plan) || null;
    const suggestedActions = (res && Array.isArray(res.suggested_actions) ? res.suggested_actions : null);
    const contextualProposal = buildContextualRepairProposal({
      host: sp.host,
      inspect: sp.inspect,
      replyText,
      hasReceipt: Boolean(receipt),
      hasPendingPlan: Boolean(pendingPlan),
      routerGroups: sp.routerGroups,
    });
    streamBubble.finish(replyText, {
      receipt,
      rollbackSnapshotId,
      pendingPlan,
      suggestedActions,
      contextualProposal,
    });

    // Keep history strictly in masked/unrestored form so restored secrets never re-enter future prompts.
    const safeAssistantHistory = (rawReply || rawStreamedText || "已完成处理。").trim();
    sp.history.push({ role: "user", content: historyUserText || outboundMessage });
    sp.history.push({ role: "assistant", content: safeAssistantHistory });
    if (sp.history.length > 16) sp.history = sp.history.slice(-16);

    if (receipt) await refreshTabCapsule();
  } catch (err) {
    if (err && err.name === "AbortError") {
      const abortTail = dlpRestorer.flush();
      if (abortTail) streamedText += abortTail;
      streamBubble.markStopped(streamedText);
      if (rawStreamedText.trim()) {
        sp.history.push({ role: "user", content: historyUserText || outboundMessage });
        sp.history.push({ role: "assistant", content: rawStreamedText.trim() });
        if (sp.history.length > 16) sp.history = sp.history.slice(-16);
      }
      return;
    }
    streamBubble.el.remove();
    if (err instanceof RouterError && isReinheritableAuthError(err)) {
      const healed = await trySilentReinheritOn401({
        failedToken: sp.pairing ? sp.pairing.token : "",
        failedOrigin: sp.pairing ? sp.pairing.routerOrigin : "",
        error: err,
      }).catch(() => ({ ok: false }));
      if (healed && healed.ok && healed.pairing) {
        sp.pairing = healed.pairing;
        refreshAll().catch(() => {});
        setChatError("已从本机电脑助手自动恢复配对，请重新发送");
      } else {
        setChatError(err.status === 403 && err.message ? err.message : "配对已失效，请点击工具栏图标重新配对");
      }
    } else {
      setChatError((err && err.message) || "请求路由器 AI 失败，请重试");
    }
  } finally {
    if (sp.chatAbortCtrl === abortCtrl) sp.chatAbortCtrl = null;
    setStreamingUIState(false);
  }
}

$("stopBtn").addEventListener("click", () => {
  if (sp.chatAbortCtrl) {
    sp.chatAbortCtrl.abort();
  }
});

$("chatForm").addEventListener("submit", (ev) => {
  ev.preventDefault();
  submitChatMessage($("chatInput").value);
});

$("chatInput").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing) {
    ev.preventDefault();
    submitChatMessage($("chatInput").value);
  }
});

// Multimodal upload, Ctrl+V clipboard image paste, drag-and-drop & tab screenshot
$("uploadMediaBtn").addEventListener("click", () => {
  if (sp.busyChat || sp.busyMedia) return;
  const input = $("mediaFileInput");
  if (input) {
    input.value = "";
    input.click();
  }
});

$("mediaFileInput").addEventListener("change", (ev) => {
  const files = ev.target && ev.target.files;
  if (files && files.length) addMediaFiles(files);
});

$("captureTabBtn").addEventListener("click", () => {
  captureCurrentTabScreenshot();
});

$("chatInput").addEventListener("paste", (ev) => {
  const items = ev.clipboardData && ev.clipboardData.items;
  if (!items || !items.length) return;
  const imageFiles = [];
  for (const item of items) {
    if (item.kind === "file" && String(item.type || "").startsWith("image/")) {
      const f = item.getAsFile();
      if (f) imageFiles.push(f);
    }
  }
  if (imageFiles.length > 0) {
    ev.preventDefault();
    addMediaFiles(imageFiles);
  }
});

for (const dropEl of [$("chatForm"), $("chatMessages")]) {
  if (!dropEl) continue;
  let dragDepth = 0;
  dropEl.addEventListener("dragenter", (ev) => {
    if (!ev.dataTransfer || !Array.from(ev.dataTransfer.types || []).includes("Files")) return;
    ev.preventDefault();
    dragDepth += 1;
    dropEl.classList.add("drop-active");
  });
  dropEl.addEventListener("dragover", (ev) => {
    if (!ev.dataTransfer || !Array.from(ev.dataTransfer.types || []).includes("Files")) return;
    ev.preventDefault();
    ev.dataTransfer.dropEffect = "copy";
  });
  dropEl.addEventListener("dragleave", () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) dropEl.classList.remove("drop-active");
  });
  dropEl.addEventListener("drop", (ev) => {
    ev.preventDefault();
    dragDepth = 0;
    dropEl.classList.remove("drop-active");
    const files = ev.dataTransfer && ev.dataTransfer.files;
    if (files && files.length) addMediaFiles(files);
  });
}

$("clearChatBtn").addEventListener("click", () => {
  sp.history = [];
  if (sp.dlpVault) sp.dlpVault.clear();
  $("chatMessages").replaceChildren();
  setChatError("");
});

for (const chip of document.querySelectorAll(".quick-chips .chip[data-quick-prompt]")) {
  chip.addEventListener("click", () => {
    submitChatMessage(chip.dataset.quickPrompt);
  });
}

// ---------- Anomaly quick-diagnosis chips (moved from Popup) ----------

function setSpDiagError(msg) {
  const el = $("spDiagError");
  if (!el) return;
  el.textContent = msg || "";
  el.hidden = !msg;
}

for (const chip of document.querySelectorAll(".anomaly-chip[data-signal]")) {
  chip.addEventListener("click", () => {
    setSpDiagError("");
    const signalType = chip.dataset.signal || "user_report";
    const label = chip.textContent.trim();
    const prompt = chip.dataset.quickPrompt || label;
    if (sp.pairing && sp.host) {
      reportL7Signal({
        host: sp.host,
        signalType,
        httpStatus: signalType === "blocked_403" ? 403 : 0,
        detail: label,
      }).catch(() => {});
    }
    if (sp.pairing && sp.aiStatus && sp.aiStatus.ready) {
      submitChatMessage(prompt);
    } else {
      const q = $("l3QuestionInput");
      if (q) {
        q.value = label;
        q.focus();
      }
    }
  });
}

$("spSubDiagCloseBtn").addEventListener("click", () => {
  $("spSubDiagBox").hidden = true;
  setSpDiagError("");
});

$("spSubDiagBtn").addEventListener("click", async () => {
  setSpDiagError("");
  if (!sp.tab || typeof sp.tab.id !== "number" || !sp.host) {
    setSpDiagError("当前页面不是公网网站，无法扫描第三方子域名耗时。");
    return;
  }
  const btn = $("spSubDiagBtn");
  btn.disabled = true;
  try {
    const vault = await loadVaultSettings(chrome.storage.local).catch(() => ({ enabled: false }));
    if (shouldBlockPageInjection({ vaultEnabled: vault.enabled, urlOrHost: (sp.tab && sp.tab.url) || sp.host }).blocked) {
      setSpDiagError("当前处于「AI 安全舱」零页面注入模式，已禁止向页面注入诊断脚本。");
      return;
    }
    const injected = await chrome.scripting.executeScript({
      target: { tabId: sp.tab.id },
      func: () => {
        const list = performance.getEntriesByType("resource") || [];
        return list.map((e) => ({
          name: e.name,
          duration: Math.round(e.duration || 0),
          transferSize: Number(e.transferSize) || 0,
          responseStatus: Number(e.responseStatus) || 0,
        }));
      },
    });
    const entries = (injected && injected[0] && injected[0].result) || [];
    const slowSubs = summarizeSlowResources(entries, sp.host, sp.pairing ? sp.pairing.routerOrigin : "");
    sp.slowSubHosts = slowSubs;

    const listEl = $("spSubHostList");
    listEl.replaceChildren();
    if (slowSubs.length === 0) {
      $("spSubDiagSummary").textContent = `已扫描 ${entries.length} 个资源请求，未发现明显卡顿或失败的第三方子域名。`;
      $("spSubAskAiBtn").hidden = true;
    } else {
      $("spSubDiagSummary").textContent = `发现 ${slowSubs.length} 个较慢或失败的第三方子域名：`;
      for (const s of slowSubs) {
        const row = document.createElement("div");
        row.className = "sub-host-item";
        const name = document.createElement("span");
        name.className = "sub-host-name";
        name.textContent = s.host;
        name.title = s.host;
        const meta = document.createElement("span");
        meta.className = "sub-host-meta";
        meta.textContent = s.failedCount > 0 ? `${s.failedCount} 失败 · ${s.maxDurationMs}ms` : `${s.maxDurationMs}ms`;
        row.append(name, meta);
        listEl.appendChild(row);
      }
      $("spSubAskAiBtn").hidden = false;
    }
    $("spSubDiagBox").hidden = false;
  } catch (err) {
    setSpDiagError(`无法读取当前页资源耗时：${(err && err.message) || "浏览器未授权该页面"}`);
  } finally {
    btn.disabled = false;
  }
});

$("spSubAskAiBtn").addEventListener("click", () => {
  if (!sp.slowSubHosts.length) return;
  const summary = sp.slowSubHosts
    .slice(0, 6)
    .map((s) => `${s.host}(${s.failedCount > 0 ? `${s.failedCount}失败,` : ""}${s.maxDurationMs}ms)`)
    .join("、");
  const prompt = `深度诊断发现 ${sp.host} 存在卡顿或失败的第三方子域名：${summary}。请分析原因并给出排查建议。`;
  if (sp.pairing && sp.aiStatus && sp.aiStatus.ready) {
    submitChatMessage(prompt);
  } else {
    const q = $("l3QuestionInput");
    if (q) {
      q.value = prompt.slice(0, 200);
      q.focus();
    }
  }
});

async function consumePendingSidepanelAction() {
  try {
    const got = await chrome.storage.session.get(SIDEPANEL_ACTION_KEY);
    const act = got && got[SIDEPANEL_ACTION_KEY];
    if (!act || Date.now() - Number(act.ts || 0) > 15000) return;
    await chrome.storage.session.remove(SIDEPANEL_ACTION_KEY).catch(() => {});
    if (act.type === "diagnose") {
      const bar = $("anomalyQuickBar");
      if (bar) {
        bar.classList.add("highlight");
        bar.scrollIntoView({ behavior: "smooth", block: "nearest" });
        setTimeout(() => bar.classList.remove("highlight"), 2200);
      }
    }
  } catch {
    /* ignore */
  }
}

// ---------- L3 zero-key web AI assist ----------

async function buildCurrentWebAiPrompt() {
  let routerDiagText = "";
  if (sp.pairing) {
    try {
      const diag = await fetchDiagContext(sp.host);
      if (diag && diag.summary_text) routerDiagText = diag.summary_text;
    } catch {
      /* continue with local tab context */
    }
  }
  const routeSummary = sp.inspect
    ? `${tierLabel(sp.inspect)} · ${exitSummary(sp.inspect.slot) || "默认"}`
    : "";
  const extraSecrets = sp.pairing && sp.pairing.token ? [sp.pairing.token] : [];
  return buildWebAiDiagPrompt({
    question: $("l3QuestionInput") ? $("l3QuestionInput").value : "",
    host: sp.host,
    url: (sp.tab && sp.tab.url) || "",
    title: (sp.tab && sp.tab.title) || "",
    routeSummary,
    l7Summary: sp.l7Summary,
    routerDiagText,
    extraSecrets,
    brandName: (sp.branding && sp.branding.brand_name) || "成蹊",
  });
}

async function launchWebAiPlatform(platformId) {
  const target = WEB_AI_PLATFORMS[platformId];
  if (!target || sp.busyWebAi) return;
  sp.busyWebAi = true;

  const btns = Array.from(document.querySelectorAll(".web-ai-btn"));
  for (const b of btns) b.disabled = true;

  try {
    // Request single-origin host permission on user click gesture (optional; clipboard fallback always works).
    if (chrome.permissions && chrome.permissions.request) {
      await chrome.permissions.request({ origins: [`${target.origin}/*`] }).catch(() => false);
    }

    setL3Feedback(`正在生成脱敏诊断摘要并打开 ${target.label}…`);
    const prompt = await buildCurrentWebAiPrompt();
    const copied = await copyToClipboard(prompt);

    const launchRes = await chrome.runtime.sendMessage({
      type: "web-ai-assist-launch",
      targetId: platformId,
      prompt,
    });

    if (!launchRes || launchRes.ok === false) {
      setL3Feedback(
        copied
          ? `诊断内容已复制到剪贴板，但打开 ${target.label} 失败：${(launchRes && launchRes.error) || ""}`
          : (launchRes && launchRes.error) || `打开 ${target.label} 失败`,
        true,
      );
      return;
    }

    if (launchRes.prefilled) {
      setL3Feedback(`已复制到剪贴板并预填至 ${target.label} 输入框，请核对后亲自点击发送。`);
    } else {
      setL3Feedback(`诊断内容已复制到剪贴板并打开 ${target.label}，按 Ctrl+V 粘贴后即可发送。`);
    }
  } catch (err) {
    setL3Feedback((err && err.message) || "启动网页版助诊失败", true);
  } finally {
    sp.busyWebAi = false;
    for (const b of btns) b.disabled = false;
  }
}

for (const btn of document.querySelectorAll(".web-ai-btn[data-platform]")) {
  btn.addEventListener("click", () => launchWebAiPlatform(btn.dataset.platform));
}

$("l3CopyOnlyBtn").addEventListener("click", async () => {
  const prompt = await buildCurrentWebAiPrompt();
  const ok = await copyToClipboard(prompt);
  setL3Feedback(ok ? "脱敏诊断上下文已复制到剪贴板，可直接粘贴给任意 AI 助手。" : "复制失败，请检查剪贴板权限。", !ok);
});

$("openRouterAiSettingsBtn").addEventListener("click", () => {
  if (!sp.pairing) return;
  openRouterLoc({ target_tab: "settings", target_sub_tab: "ai" });
});

$("refreshAllBtn").addEventListener("click", () => refreshAll());

// ---------- v4.2.0 4-Tier Intent Handoff Card & Same-Machine Inherit Pairing ----------

function renderIntentHandoffCard(result) {
  const box = $("chatMessages");
  if (!box || !result) return;
  const wrap = document.createElement("div");
  wrap.className = "intent-card";
  wrap.dataset.intentPath = String(result.path || result.target || "");

  const head = document.createElement("div");
  head.className = "intent-head";
  const titleEl = document.createElement("strong");
  titleEl.className = "intent-title";
  titleEl.textContent = result.title || "已自动分拣处理";
  const badgeEl = document.createElement("span");
  badgeEl.className = "intent-route-badge";
  badgeEl.textContent = result.targetLabel || "智能处理";
  head.append(titleEl, badgeEl);
  wrap.append(head);

  const statusRow = document.createElement("div");
  statusRow.className = `intent-status-row ${result.statusTone || (result.ok ? "ok" : "warn")}`;
  const updateStatusRow = (st) => {
    statusRow.className = `intent-status-row ${st.statusTone || (st.ok ? "ok" : "warn")}`;
    const transportTag = st.transport === "local_loopback" ? "同机直传" : st.transport === "router" ? "路由器接力" : "";
    const parts = [st.statusIcon || (st.ok ? "✅" : "⚠️"), st.statusLabel || (st.ok ? "已办结" : "需处理")];
    if (transportTag) parts.push(`· ${transportTag}`);
    statusRow.textContent = parts.join(" ");
  };
  updateStatusRow(result);
  wrap.append(statusRow);

  const summaryEl = document.createElement("p");
  summaryEl.className = "intent-summary";
  summaryEl.textContent =
    result.pendingApproval && result.approvalPrompt
      ? result.approvalPrompt
      : result.summary || result.error || "";
  wrap.append(summaryEl);

  const previewEl = document.createElement("pre");
  previewEl.className = "intent-preview";
  if (result.outputPreview) {
    previewEl.textContent = result.outputPreview;
  } else {
    previewEl.hidden = true;
  }
  wrap.append(previewEl);

  const actions = document.createElement("div");
  actions.className = "intent-actions";

  // Browser path: one-click save monitor recipe
  if (result.path === "browser" && result.recipe) {
    const applyBtn = document.createElement("button");
    applyBtn.type = "button";
    applyBtn.className = "mini primary";
    applyBtn.textContent = "保存并启用监控";
    applyBtn.addEventListener("click", async () => {
      applyBtn.disabled = true;
      try {
        const saved = await saveMonitorRecipe(result.recipe);
        if (saved && saved.ok !== false) {
          summaryEl.textContent = `已将「${(result.recipe.meta && result.recipe.meta.name) || "监控配方"}」保存并启用。`;
          applyBtn.textContent = "已启用";
        } else {
          summaryEl.textContent = (saved && saved.error) || "保存监控配方失败";
          applyBtn.disabled = false;
        }
      } catch (err) {
        summaryEl.textContent = (err && err.message) || "保存监控配方失败";
        applyBtn.disabled = false;
      }
    });
    actions.append(applyBtn);
  }

  // Router path: white-box undo
  if (result.path === "router" && result.rollbackSnapshotId) {
    const undoBtn = document.createElement("button");
    undoBtn.type = "button";
    undoBtn.className = "mini";
    undoBtn.textContent = "撤回";
    undoBtn.addEventListener("click", async () => {
      undoBtn.disabled = true;
      try {
        await undoChange(result.rollbackSnapshotId);
        summaryEl.textContent = "已撤回本次路由器变更。";
        undoBtn.textContent = "已撤回";
      } catch (err) {
        summaryEl.textContent = (err && err.message) || "撤回失败";
        undoBtn.disabled = false;
      }
    });
    actions.append(undoBtn);
  }

  // Desktop / local_agent_cli path: [打开结果] + [撤回] + live polling for pending_approval 🔴
  const openBtn = document.createElement("button");
  openBtn.type = "button";
  openBtn.className = "mini primary";
  openBtn.textContent = "打开结果";
  openBtn.hidden = !result.canOpenResult;
  openBtn.addEventListener("click", () => {
    const targetUrl = result.resultUrl || "";
    if (targetUrl && /^https?:\/\//i.test(targetUrl)) {
      chrome.tabs.create({ url: targetUrl }).catch(() => {});
    } else if (result.resultPath) {
      summaryEl.textContent = `结果位于本机：${result.resultPath}`;
    }
  });

  const handoffUndoBtn = document.createElement("button");
  handoffUndoBtn.type = "button";
  handoffUndoBtn.className = "mini";
  handoffUndoBtn.textContent = "撤回";
  handoffUndoBtn.hidden = !(result.path === "desktop" || result.path === "local_agent_cli") || !result.canUndo;
  handoffUndoBtn.addEventListener("click", async () => {
    handoffUndoBtn.disabled = true;
    try {
      await requestHandoffUndo({
        taskId: result.taskId,
        snapshotId: result.rollbackSnapshotId || "",
        transport: result.transport || "router",
      });
      updateStatusRow({ ok: true, statusTone: "muted", statusIcon: "↩️", statusLabel: "已撤回", transport: result.transport });
      summaryEl.textContent = "已撤回本次本机任务变更。";
      handoffUndoBtn.textContent = "已撤回";
    } catch (err) {
      summaryEl.textContent = (err && err.message) || "撤回失败";
      handoffUndoBtn.disabled = false;
    }
  });

  if (result.path === "desktop" || result.path === "local_agent_cli") {
    actions.append(openBtn, handoffUndoBtn);
  }
  if (actions.childElementCount > 0) wrap.append(actions);

  box.append(wrap);
  if (sp.autoScroll) box.scrollTop = box.scrollHeight;

  // Poll live status while queued / running / pending_approval
  if (
    (result.path === "desktop" || result.path === "local_agent_cli") &&
    result.taskId &&
    (result.status === "queued" || result.status === "running" || result.status === "pending_approval")
  ) {
    let attempts = 0;
    const pollTimer = setInterval(async () => {
      attempts += 1;
      if (attempts > 30 || !wrap.isConnected) {
        clearInterval(pollTimer);
        return;
      }
      try {
        const next = await pollHandoffStatus({
          taskId: result.taskId,
          transport: result.transport || "router",
          target: result.target,
          runnerMode: result.runnerMode,
        });
        updateStatusRow(next);
        if (next.pendingApproval && next.approvalPrompt) {
          summaryEl.textContent = next.approvalPrompt;
        } else if (next.summary) {
          summaryEl.textContent = next.summary;
        }
        if (next.outputPreview) {
          previewEl.textContent = next.outputPreview;
          previewEl.hidden = false;
        }
        if (next.canOpenResult) {
          result.resultUrl = next.resultUrl;
          result.resultPath = next.resultPath;
          openBtn.hidden = false;
        }
        if (next.rollbackSnapshotId) {
          result.rollbackSnapshotId = next.rollbackSnapshotId;
        }
        if (next.canUndo) handoffUndoBtn.hidden = false;
        if (next.status === "completed" || next.status === "failed" || next.status === "undone" || next.status === "cancelled") {
          clearInterval(pollTimer);
        }
      } catch {
        clearInterval(pollTimer);
      }
    }, 2000);
  }
}

let spInheritCandidate = null;

async function probeSidepanelInheritPairing() {
  const box = $("spInheritPairBox");
  if (!box) return;
  spInheritCandidate = null;
  box.hidden = true;
  try {
    const res = await probeLocalDesktopPairing();
    if (res && res.available && res.paired && res.routerOrigin && res.supportsInheritPairing !== false) {
      spInheritCandidate = res;
      if ($("spInheritPairDesc")) {
        const hostLabel = res.routerOrigin.replace(/^https?:\/\//, "");
        $("spInheritPairDesc").textContent = `检测到本机电脑助手已连接 ${hostLabel}，点一下即可在托盘确认并免输码继承配对。`;
      }
      box.hidden = false;
    }
  } catch {
    box.hidden = true;
  }
}

if ($("spInheritPairBtn")) {
  $("spInheritPairBtn").addEventListener("click", () => {
    const btn = $("spInheritPairBtn");
    const origin = (spInheritCandidate && spInheritCandidate.routerOrigin) || "";
    if (!origin) return;
    btn.disabled = true;
    setPairStatus("正在请求访问局域网路由器权限…");
    const permPromise =
      typeof chrome !== "undefined" && chrome.permissions && typeof chrome.permissions.request === "function"
        ? chrome.permissions.request({ origins: [origin + "/*"] })
        : Promise.resolve(true);
    permPromise
      .then(async (granted) => {
        if (!granted) {
          setPairStatus("需要允许访问该路由器地址才能完成继承配对，请再点一次并选择允许", true);
          return;
        }
        setPairStatus("已向本机电脑助手发起请求，请在电脑托盘点「确认」…");
        const res = await executeInheritPairing({ routerOrigin: origin });
        if (res && res.ok) {
          setPairStatus("继承配对成功！");
          await refreshAll();
        }
      })
      .catch((err) => {
        setPairStatus((err && err.message) || "一键继承配对失败，请改用下方免码授权", true);
      })
      .finally(() => {
        btn.disabled = false;
      });
  });
}

// ---------- inline code-free pairing inside #unpairedBanner ----------

$("spQuickPairBtn").addEventListener("click", () => {
  stopPairPolling();
  setPairStatus("");
  const routerInput = $("spRouterInput");
  const rawInput = routerInput ? routerInput.value.trim() : "";
  if (rawInput && !normalizeRouterOrigin(rawInput)) {
    setPairStatus("路由器地址格式不对，请填写管理页地址，例如 192.168.123.1", true);
    if (routerInput) routerInput.focus();
    return;
  }

  const candidates = rawInput
    ? [normalizeRouterOrigin(rawInput)]
    : candidateRouterOrigins("", sp.lastRouterOrigin, (sp.branding && sp.branding.lan_domain) || "");
  const patterns = candidates.map((o) => o + "/*");
  const btn = $("spQuickPairBtn");
  btn.disabled = true;
  btn.textContent = "探测并申请中…";
  setPairStatus("正在请求访问局域网路由器权限…");

  // permissions.request must run synchronously inside the click gesture.
  chrome.permissions
    .request({ origins: patterns })
    .then(async (granted) => {
      if (!granted) {
        setPairStatus("需要允许访问局域网路由器地址才能自动探测与授权，请再点一次并选择允许", true);
        return;
      }
      const brandName = (sp.branding && sp.branding.brand_name) || "成蹊";
      setPairStatus(`正在探测局域网内的${brandName}路由器…`);
      let foundOrigin = "";
      for (const origin of candidates) {
        try {
          if (await pingRouter(origin, 1500)) {
            foundOrigin = origin;
            break;
          }
        } catch {
          /* try next candidate */
        }
      }
      if (!foundOrigin) {
        setPairStatus("未在常见网关探测到成蹊路由器，请在上方输入路由器实际管理页地址后重试", true);
        return;
      }

      await saveLastRouterOrigin(foundOrigin);
      sp.lastRouterOrigin = foundOrigin;
      if (routerInput) routerInput.value = foundOrigin;

      setPairStatus("已发现路由器，正在发起免码授权申请…");
      const req = await requestCodeFreePair(foundOrigin, "AI浏览器助手");
      sp.pairPendingOrigin = foundOrigin;
      setPairStatus("");
      $("spPairWaitText").textContent = `已向 ${foundOrigin.replace(/^https?:\/\//, "")} 发送授权申请，请在路由器管理页“异地组网 → 终端配对与授权”点“批准配对”（约 ${req.expires_in || 300} 秒内有效）…`;
      $("spPairWaitBox").hidden = false;

      const requestId = req.request_id;
      const pollOnce = async () => {
        try {
          const st = await pollCodeFreePairStatus(foundOrigin, requestId);
          if (st.status === "approved" && st.token) {
            stopPairPolling();
            await savePairing({
              routerOrigin: foundOrigin,
              token: st.token,
              pairingId: st.pairing_id,
              deviceIp: st.device_ip,
              name: st.name || "AI浏览器助手",
              role: normalizePairingRole(st.role),
            });
            await refreshAll();
          } else if (st.status === "rejected") {
            stopPairPolling();
            setPairStatus("路由器管理员已拒绝本次授权申请", true);
          } else if (st.status === "expired") {
            stopPairPolling();
            setPairStatus("授权申请已过期，请重新点击“自动探测并申请授权”", true);
          }
        } catch (err) {
          stopPairPolling();
          setPairStatus((err && err.message) || "查询审批状态失败，请重试", true);
        }
      };
      sp.pairPollTimer = setInterval(pollOnce, 2000);
    })
    .catch((err) => setPairStatus((err && err.message) || "发起授权失败，请重试", true))
    .finally(() => {
      btn.disabled = false;
      btn.textContent = "自动探测并申请授权";
    });
});

$("spOpenApproveBtn").addEventListener("click", () => {
  if (sp.pairPendingOrigin) {
    chrome.tabs.create({ url: `${sp.pairPendingOrigin}/#overview` });
  }
});

$("spCancelWaitBtn").addEventListener("click", () => {
  stopPairPolling();
  setPairStatus("已取消等待，可随时重新点击“自动探测并申请授权”。");
});

$("recheckPairBtn").addEventListener("click", async () => {
  if (sp.busyRecheck) return;
  sp.busyRecheck = true;
  const btn = $("recheckPairBtn");
  btn.disabled = true;
  btn.textContent = "检测中…";
  setPairStatus("正在检测路由器配对状态…");
  try {
    await refreshAll();
    if (!sp.pairing) {
      setPairStatus("尚未检测到已配对路由器，请直接点击“自动探测并申请授权”");
    }
  } finally {
    sp.busyRecheck = false;
    btn.disabled = false;
    btn.textContent = "重新检测";
  }
});

window.addEventListener("unload", stopPairPolling);

// Keep tab capsule synchronized when the user switches or navigates tabs.
chrome.tabs.onActivated.addListener(() => {
  refreshTabCapsule();
});
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (sp.tab && tabId === sp.tab.id && (changeInfo.url || changeInfo.status === "complete")) {
    refreshTabCapsule();
  }
});
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes[PAIRING_STORAGE_KEY]) {
    refreshAll().then(() => syncSidepanelBranding(sp.pairing && sp.pairing.routerOrigin));
  }
  if (area === "local" && changes[BRANDING_CACHE_KEY]) {
    syncSidepanelBranding("");
  }
  if (area === "session" && changes[SIDEPANEL_ACTION_KEY] && changes[SIDEPANEL_ACTION_KEY].newValue) {
    consumePendingSidepanelAction();
  }
});

syncSidepanelBranding("");
loadCachedRouterGroups().catch(() => {});
refreshAll()
  .then(() => {
    syncSidepanelBranding(sp.pairing && sp.pairing.routerOrigin).catch(() => {});
    return consumePendingSidepanelAction();
  });

mountResidentLine({
  wrap: document.getElementById("residentLine"),
  textEl: document.getElementById("residentText"),
});
