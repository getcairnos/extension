import { applyBrandingToDocument, loadCachedBranding } from "../lib/branding.js";
import { jumpURL } from "../lib/host.js";
import {
  GUARD_ALLOW_ONCE_KEY,
  normalizeDomain,
  pruneLocalAllowOnce,
  reasonTitleForPreflight,
} from "../lib/preflight-guard.js";
import { guardAllowOnce, guardLock, loadPairing, undoChange } from "../lib/router-api.js";
import { formatReadableError } from "../lib/readable-text.js";

const $ = (id) => document.getElementById(id);

const state = {
  targetUrl: "",
  domain: "",
  preflight: null,
  pairing: null,
  lastSnapshotId: "",
};

function showError(msg) {
  const el = $("guardError");
  const text = msg ? formatReadableError(msg, "") : "";
  el.textContent = text;
  el.hidden = !text;
}

function setButtonsDisabled(disabled) {
  for (const id of ["lockAndOpenBtn", "allowOnceBtn", "openRouterBtn"]) {
    const b = $(id);
    if (b) b.disabled = disabled;
  }
}

async function grantLocalAllowOnce(domain, ttlSec = 600) {
  const key = normalizeDomain(domain);
  const got = await chrome.storage.session.get(GUARD_ALLOW_ONCE_KEY);
  const cur = pruneLocalAllowOnce(got && got[GUARD_ALLOW_ONCE_KEY], Date.now());
  cur[key] = Date.now() + ttlSec * 1000;
  await chrome.storage.session.set({ [GUARD_ALLOW_ONCE_KEY]: cur });
}

async function init() {
  const params = new URLSearchParams(window.location.search);
  const token = params.get("k") || "";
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

  if (token) {
    const got = await chrome.storage.session.get(token);
    const payload = got && got[token];
    if (payload) {
      state.targetUrl = String(payload.targetUrl || "");
      state.domain = String(payload.domain || "");
      state.preflight = payload.preflight || null;
    }
  }
  if (!state.domain) {
    state.domain = normalizeDomain(params.get("domain") || "");
  }
  if (!state.targetUrl) {
    state.targetUrl = String(params.get("url") || "");
  }

  const pf = state.preflight || {};
  const reasonCode = pf.reason_code || "";
  $("guardTitle").textContent = reasonTitleForPreflight(reasonCode);
  const defaultMsg = reasonCode === "ai_region_unsupported" || reasonCode === "region_policy_mismatch"
    ? "当前出口与路由器策略一致性校验不通过，已暂停打开页面，请核对或绑定指定固定出口。"
    : "为保持网络环境一致，已暂停访问目标站点，请先确认当前出口配置。";
  $("guardMessage").textContent = pf.message || defaultMsg;
  $("targetDomain").textContent = state.domain || "-";

  if (pf.service_group) {
    $("serviceGroupBadge").textContent = `受保护服务组：${pf.service_group}`;
    $("serviceGroupBadge").hidden = false;
  }

  const mp = pf.matched_policy || {};
  const policyText = [
    mp.slot_label || (mp.decision === "direct" ? "本地直连" : mp.decision || "未知"),
    mp.country ? `(${mp.country})` : "",
    mp.healthy === false ? "· 线路异常" : "",
  ]
    .filter(Boolean)
    .join(" ");
  $("matchedPolicy").textContent = policyText || "-";

  if (pf.expected_ip || pf.current_ip) {
    $("ipCompareLabel").hidden = false;
    $("ipCompareValue").hidden = false;
    if (pf.expected_ip && pf.current_ip && pf.expected_ip !== pf.current_ip) {
      $("ipCompareValue").textContent = `${pf.expected_ip}  →  ${pf.current_ip}（发生漂移）`;
    } else {
      $("ipCompareValue").textContent = pf.current_ip || pf.expected_ip;
    }
  }

  const related = Array.isArray(pf.related_domains) ? pf.related_domains : [];
  if (related.length > 0) {
    $("relatedLabel").hidden = false;
    $("relatedList").hidden = false;
    $("relatedList").textContent = related.join("、");
    $("lockOptionRow").hidden = false;
  }

  // For IP drift or residential outage on an already-locked site, hide "lock" button to respect
  // the fixed-exit-IP rule (never switch landing IP automatically).
  if (reasonCode === "ip_drifted" || reasonCode === "residential_down") {
    $("lockAndOpenBtn").hidden = true;
    $("lockOptionRow").hidden = true;
  } else if (!pf.suggested_residential) {
    $("lockAndOpenBtn").textContent = "去路由器配置固定业务出口";
  }
}

$("lockAndOpenBtn").addEventListener("click", async () => {
  showError("");
  const pf = state.preflight || {};
  if (!pf.suggested_residential) {
    const url = jumpURL(state.pairing && state.pairing.routerOrigin, {
      target_tab: "proxies",
      target_selector: "#proxiesCard",
    });
    if (url) chrome.tabs.create({ url });
    return;
  }
  setButtonsDisabled(true);
  try {
    const includeRelated = $("includeRelatedChk") ? $("includeRelatedChk").checked : true;
    const extraDomains = includeRelated && Array.isArray(pf.related_domains) ? pf.related_domains : [];
    const res = await guardLock({
      domain: state.domain,
      includeRelated,
      extraDomains,
      scope: "device",
      targetOutbound: pf.suggested_residential.id || "",
    });
    state.lastSnapshotId = res.snapshot_id || "";
    const count = Array.isArray(res.locked_domains) ? res.locked_domains.length : 1;
    $("receiptText").textContent = `已将 ${state.domain} 等 ${count} 个域名锁定至固定出口“${res.target_slot_label || res.target_outbound}”，并刷新路由器 DNS 缓存。`;
    $("receiptBox").hidden = false;
    // Notify background to refresh protected list cache.
    chrome.runtime.sendMessage({ type: "guard_refresh_protected" }).catch(() => {});
    if (state.targetUrl) {
      setTimeout(() => {
        window.location.replace(state.targetUrl);
      }, 900);
    }
  } catch (err) {
    showError(err && err.message ? err.message : "锁定失败，请检查路由器连接");
  } finally {
    setButtonsDisabled(false);
  }
});

$("allowOnceBtn").addEventListener("click", async () => {
  showError("");
  setButtonsDisabled(true);
  try {
    await guardAllowOnce(state.domain, 600);
    await grantLocalAllowOnce(state.domain, 600);
    if (state.targetUrl) {
      window.location.replace(state.targetUrl);
    }
  } catch (err) {
    // Even if router call fails transiently, allow local fallback only if user explicitly confirmed.
    showError(err && err.message ? err.message : "临时放行请求失败");
    setButtonsDisabled(false);
  }
});

$("openRouterBtn").addEventListener("click", () => {
  const pf = state.preflight || {};
  const loc = pf.jump || { target_tab: "settings", target_sub_tab: "policy", target_selector: "#domainSlotRulesCard" };
  const url = jumpURL(state.pairing && state.pairing.routerOrigin, loc);
  if (url) chrome.tabs.create({ url });
});

$("undoLockBtn").addEventListener("click", async () => {
  if (!state.lastSnapshotId) return;
  showError("");
  try {
    await undoChange(state.lastSnapshotId);
    $("receiptText").textContent = "已撤回刚才的锁定修改，恢复变更前快照。";
    $("undoLockBtn").hidden = true;
    chrome.runtime.sendMessage({ type: "guard_refresh_protected" }).catch(() => {});
  } catch (err) {
    showError(err && err.message ? err.message : "撤回失败");
  }
});

$("proceedNowBtn").addEventListener("click", () => {
  if (state.targetUrl) window.location.replace(state.targetUrl);
});

init();
