import { jumpURL } from "../lib/host.js";
import {
  buildFailClosedPreflight,
  findHighRiskGroup,
  GUARD_ALLOW_ONCE_KEY,
  normalizeDomain,
  parseGuardLocationTarget,
  pruneLocalAllowOnce,
  reasonTitleForPreflight,
  shouldInterceptPreflight,
} from "../lib/preflight-guard.js";
import { guardAllowOnce, guardLock, guardPreflight, loadPairing, undoChange } from "../lib/router-api.js";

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
  el.textContent = msg || "";
  el.hidden = !msg;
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
  const parsedLoc = parseGuardLocationTarget(window.location.search, window.location.hash);
  const token = parsedLoc.token || "";
  state.pairing = await loadPairing();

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
    state.domain = parsedLoc.domain || "";
  }
  if (!state.targetUrl) {
    state.targetUrl = parsedLoc.targetUrl || "";
  }

  // Synchronous MV3 DNR redirect path: browser redirected main_frame to guard.html?url=...
  // BEFORE sending any packet to the remote host. Run live preflight here (Fail-Closed on error).
  if (!state.preflight && state.domain) {
    const grp = findHighRiskGroup(state.domain);
    $("guardTitle").textContent = "正在执行发包前出口安全预检…";
    $("guardMessage").textContent = `已暂缓向 ${state.domain} 发起连接，正在向路由器核验固定出口状态…`;
    $("targetDomain").textContent = state.domain;
    setButtonsDisabled(true);
    try {
      const pf = await guardPreflight(state.domain, {
        relatedDomains: grp ? grp.domains : [],
        highRiskHint: !!grp,
        serviceGroup: grp ? grp.name : "",
      });
      if (!shouldInterceptPreflight(pf, { strictHighRisk: true })) {
        await chrome.runtime.sendMessage({
          type: "guard_verified_allow",
          domain: state.domain,
          ttlSec: 60,
        }).catch(() => {});
        if (state.targetUrl) {
          window.location.replace(state.targetUrl);
          return;
        }
      }
      state.preflight = pf;
    } catch (err) {
      state.preflight = buildFailClosedPreflight(state.domain, err, { group: grp });
    } finally {
      setButtonsDisabled(false);
    }
  }

  const pf = state.preflight || {};
  const reasonCode = pf.reason_code || "";
  $("guardTitle").textContent = reasonTitleForPreflight(reasonCode);
  const defaultMsg = reasonCode === "ai_region_unsupported"
    ? "当前出口位于 AI 服务不支持地区，已发包前严格拦截以防风控，请锁定到固定海外住宅 IP。"
    : "为避免账号风控，已暂停向目标站点发包，请先确认出口状态。";
  $("guardMessage").textContent = pf.message || defaultMsg;
  $("targetDomain").textContent = state.domain || "-";

  if (pf.service_group) {
    $("serviceGroupBadge").textContent = `高风控服务组：${pf.service_group}`;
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

  // For IP drift, residential outage, or Fail-Closed preflight failure, hide "lock" button to
  // respect the fixed-exit-IP rule and Fail-Closed boundary. When the router is unreachable or
  // pairing expired, also hide allowOnceBtn to avoid presenting an always-failing action.
  if (
    reasonCode === "ip_drifted" ||
    reasonCode === "residential_down" ||
    reasonCode === "preflight_failed" ||
    reasonCode === "auth_expired"
  ) {
    $("lockAndOpenBtn").hidden = true;
    $("lockOptionRow").hidden = true;
    if (reasonCode === "preflight_failed" || reasonCode === "auth_expired") {
      if ($("allowOnceBtn")) $("allowOnceBtn").hidden = true;
      if ($("openRouterBtn")) {
        $("openRouterBtn").textContent = reasonCode === "auth_expired" ? "前往路由器检查/重新配对" : "前往路由器排查连接";
      }
    }
  } else if (!pf.suggested_residential) {
    $("lockAndOpenBtn").textContent = "去路由器添加海外住宅线路";
  }
}

$("lockAndOpenBtn").addEventListener("click", async () => {
  showError("");
  const pf = state.preflight || {};
  if (!pf.suggested_residential) {
    const url = jumpURL(state.pairing && state.pairing.routerOrigin, {
      target_tab: "slots",
      target_selector: "#slotTableView",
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
    // Notify background to refresh protected list cache and grant verified pass for the newly locked domain.
    await chrome.runtime.sendMessage({ type: "guard_refresh_protected" }).catch(() => {});
    await chrome.runtime.sendMessage({ type: "guard_verified_allow", domain: state.domain, ttlSec: 60 }).catch(() => {});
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
    await chrome.runtime.sendMessage({ type: "guard_allow_once", domain: state.domain, ttlSec: 600 }).catch(() => {});
    if (state.targetUrl) {
      window.location.replace(state.targetUrl);
    }
  } catch (err) {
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
