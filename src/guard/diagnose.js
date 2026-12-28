import { applyBrandingToDocument, loadCachedBranding } from "../lib/branding.js";
import { jumpURL } from "../lib/host.js";
import { GUARD_DIAG_RESULT_KEY } from "../lib/preflight-guard.js";
import { guardLock, loadPairing, undoChange } from "../lib/router-api.js";
import { formatReadableError } from "../lib/readable-text.js";

const $ = (id) => document.getElementById(id);

const state = {
  pairing: null,
  sourceTabId: null,
  result: null,
  errorSignals: [],
  snapshotId: "",
};

function showError(msg) {
  const el = $("diagError");
  const text = msg ? formatReadableError(msg, "") : "";
  el.textContent = text;
  el.hidden = !text;
}

async function init() {
  state.pairing = await loadPairing();
  const origin = (state.pairing && state.pairing.routerOrigin) || "";
  const cachedBrand = await loadCachedBranding(chrome.storage.local, { expectedOrigin: origin }).catch(() => null);
  if (cachedBrand) applyBrandingToDocument(cachedBrand);
  if (origin && chrome.runtime && typeof chrome.runtime.sendMessage === "function") {
    chrome.runtime
      .sendMessage({ type: "branding-sync", routerOrigin: origin })
      .then((res) => {
        if (res && res.ok && res.branding) applyBrandingToDocument(res.branding);
      })
      .catch(() => {});
  }
  const got = await chrome.storage.session.get(GUARD_DIAG_RESULT_KEY);
  const payload = got && got[GUARD_DIAG_RESULT_KEY];
  if (!payload || !payload.result) {
    $("diagTitle").textContent = "暂无诊断结果";
    $("diagExplanation").textContent = payload && payload.error
      ? formatReadableError(payload.error, "诊断失败，请检查路由器连接")
      : "请在目标异常网页上右键选择“诊断并修复当前页面异常”。";
    $("severityPill").textContent = "提示";
    return;
  }
  state.sourceTabId = typeof payload.sourceTabId === "number" ? payload.sourceTabId : null;
  state.result = payload.result;
  state.errorSignals = Array.isArray(payload.errorSignals) ? payload.errorSignals : [];

  const r = state.result;
  $("diagDomain").textContent = r.domain || "-";
  $("diagTitle").textContent = r.root_cause_title || "诊断完成";
  $("diagExplanation").textContent = r.explanation || "";

  const sevMap = { critical: "严重风险", high: "高风险", medium: "中风险", info: "状态正常" };
  const sevClassMap = { critical: "pill danger", high: "pill danger", medium: "pill warn", info: "pill ok" };
  $("severityPill").textContent = sevMap[r.severity] || "已诊断";
  $("severityPill").className = sevClassMap[r.severity] || "pill info";

  if (state.errorSignals.length > 0) {
    $("signalsLabel").hidden = false;
    $("signalsText").hidden = false;
    $("signalsText").textContent = state.errorSignals.join(" · ");
  }

  const rows = Array.isArray(r.inspected_domains) ? r.inspected_domains : [];
  if (rows.length > 0) {
    $("splitLabel").hidden = false;
    const splitEl = $("splitSummary");
    splitEl.hidden = false;
    splitEl.textContent = "";
    const list = document.createElement("div");
    list.className = "split-list";
    for (const item of rows.slice(0, 8)) {
      const rowEl = document.createElement("div");
      rowEl.className = "split-row";
      const domEl = document.createElement("span");
      domEl.className = "split-domain";
      domEl.textContent = String(item.domain || "-");
      domEl.title = String(item.domain || "");
      const routeEl = document.createElement("span");
      routeEl.className = "split-route";
      const slotEl = document.createElement("span");
      slotEl.textContent = String(item.slot_label || item.decision || "-");
      const tagEl = document.createElement("span");
      tagEl.className = item.same_exit ? "split-tag ok" : "split-tag warn";
      tagEl.textContent = item.same_exit ? "一致" : "不一致";
      routeEl.append(slotEl, tagEl);
      rowEl.append(domEl, routeEl);
      list.appendChild(rowEl);
    }
    splitEl.appendChild(list);
  }

  const action = r.recommended_action;
  if (action && action.can_auto_fix) {
    $("applyFixBtn").hidden = false;
    $("applyFixBtn").textContent = action.label || "立即修复并刷新页面";
  }
}

$("applyFixBtn").addEventListener("click", async () => {
  const action = state.result && state.result.recommended_action;
  if (!action || !action.can_auto_fix) return;
  showError("");
  $("applyFixBtn").disabled = true;
  try {
    const params = action.params || {};
    const res = await guardLock({
      domain: params.domain || state.result.domain,
      includeRelated: params.include_related !== false,
      extraDomains: Array.isArray(params.extra_domains) ? params.extra_domains : [],
      scope: params.scope || "device",
      targetOutbound: params.target_outbound || "",
    });
    state.snapshotId = res.snapshot_id || "";
    const count = Array.isArray(res.locked_domains) ? res.locked_domains.length : 1;
    $("receiptText").textContent = `已将 ${count} 个域名统一锁定到固定出口“${res.target_slot_label || res.target_outbound}”并刷新路由器 DNS 缓存。`;
    $("receiptBox").hidden = false;
    chrome.runtime.sendMessage({ type: "guard_refresh_protected" }).catch(() => {});
    if (state.sourceTabId !== null) {
      chrome.tabs.reload(state.sourceTabId).catch(() => {});
    }
  } catch (err) {
    showError(err && err.message ? err.message : "自动修复失败");
  } finally {
    $("applyFixBtn").disabled = false;
  }
});

$("undoBtn").addEventListener("click", async () => {
  if (!state.snapshotId) return;
  showError("");
  try {
    await undoChange(state.snapshotId);
    $("receiptText").textContent = "已撤回本次修复修改，路由器规则已恢复到变更前快照。";
    $("undoBtn").hidden = true;
    chrome.runtime.sendMessage({ type: "guard_refresh_protected" }).catch(() => {});
  } catch (err) {
    showError(err && err.message ? err.message : "撤回失败");
  }
});

$("reloadSourceBtn").addEventListener("click", () => {
  if (state.sourceTabId !== null) {
    chrome.tabs.reload(state.sourceTabId).catch(() => {});
  }
});

$("openRouterBtn").addEventListener("click", () => {
  const loc = (state.result && state.result.jump) || {
    target_tab: "settings",
    target_sub_tab: "policy",
    target_selector: "#domainSlotRulesCard",
  };
  const url = jumpURL(state.pairing && state.pairing.routerOrigin, loc);
  if (url) chrome.tabs.create({ url });
});

$("closeBtn").addEventListener("click", () => {
  window.close();
});

init();
