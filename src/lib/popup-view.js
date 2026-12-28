// Pure view-model helpers for the slim single-screen Popup dashboard.
// Keeps Popup rendering logic deterministic and directly unit-testable in Node.

export function compactStatusBadge(statusBadge = "") {
  const raw = String(statusBadge || "").trim();
  if (!raw) return "";
  if (raw === "固定业务出口 · 已绑定") return "固定出口 · 已绑定";
  return raw;
}

// Manual exit switching is strictly forbidden on high-risk or already-locked sites,
// forbidden for read-only member pairings, and irrelevant on domestic direct, local/LAN, or unmanaged devices.
export function shouldShowManualSwitch({
  managed = false,
  viewMode = "overseas",
  isHighRisk = false,
  isLocked = false,
  role = "admin",
} = {}) {
  if (String(role || "").trim().toLowerCase() === "member") return false;
  return Boolean(managed && viewMode === "overseas" && !isHighRisk && !isLocked);
}

// Prefer keeping the currently matched target selected so the user never accidentally
// clicks "Apply" and switches to a shared transit / boost node.
export function pickDefaultSwitchTarget(availableTargets = [], currentRuleTargetId = "", activeSlotId = "") {
  const list = Array.isArray(availableTargets) ? availableTargets : [];
  const preferred = String(currentRuleTargetId || activeSlotId || "").trim();
  if (preferred && list.some((t) => t && t.id === preferred)) {
    return preferred;
  }
  const def = list.find((t) => t && t.kind === "default");
  if (def && def.id) return def.id;
  return "";
}

// Only display the Environment row when there is an actionable mismatch (warn/info).
// Normal / matched / no-impact states stay hidden to preserve zero-scroll height.
export function shouldShowEnvRow(cardData) {
  if (!cardData || cardData.viewMode !== "overseas") return false;
  const tone = String(cardData.envCheckTone || "").trim();
  const text = String(cardData.envCheckText || "").trim();
  return Boolean(text && (tone === "warn" || tone === "info"));
}

// Formats the single-line bottom lock bar inside the current-site card.
export function formatLockBarState({
  viewMode = "overseas",
  managed = false,
  host = "",
  isLocked = false,
  highRiskGroup = null,
  role = "admin",
} = {}) {
  const isMember = String(role || "").trim().toLowerCase() === "member";
  if (!managed || viewMode !== "overseas" || !String(host || "").trim()) {
    return isMember
      ? { visible: false, locked: false, readOnly: true, text: "", actionText: "" }
      : { visible: false, locked: false, text: "", actionText: "" };
  }
  if (isLocked) {
    const count =
      highRiskGroup && Array.isArray(highRiskGroup.domains) ? highRiskGroup.domains.length : 0;
    const baseText = count > 1 ? `已同步锁定 ${count} 个关联域名` : "已绑定固定业务出口";
    if (isMember) {
      return {
        visible: true,
        locked: true,
        readOnly: true,
        text: `${baseText}（普通成员只读）`,
        actionText: "",
      };
    }
    return {
      visible: true,
      locked: true,
      text: baseText,
      actionText: "解除",
    };
  }
  if (isMember) {
    return { visible: false, locked: false, readOnly: true, text: "", actionText: "" };
  }
  const grpName = highRiskGroup && highRiskGroup.name ? String(highRiskGroup.name).trim() : "";
  return {
    visible: true,
    locked: false,
    text: grpName ? `受保护站点 · ${grpName}` : "未绑定固定业务出口",
    actionText: "绑定指定固定业务出口",
  };
}

// Minimal 2-row card model for browser internal pages, local files, or LAN addresses.
export function buildLocalPageCardData(tab = null) {
  let label = "当前页面";
  const rawUrl = String((tab && tab.url) || "").trim();
  if (rawUrl) {
    try {
      const u = new URL(rawUrl);
      if (u.protocol === "http:" || u.protocol === "https:") {
        label = u.hostname || label;
      } else if (tab && tab.title) {
        label = String(tab.title).trim().slice(0, 32) || label;
      }
    } catch {
      if (tab && tab.title) label = String(tab.title).trim().slice(0, 32) || label;
    }
  }
  return {
    viewMode: "local",
    domain: label,
    riskLevel: "",
    riskBadge: "",
    statusTone: "muted",
    statusBadge: "局域网 / 本地页面",
    lineText: "本地直通 · 不经过外部出口",
    policyText: "非公网页面，无需分流出口",
    exitIp: "",
    geoAttrText: "",
    securityItems: [],
    envCheckText: "",
    envCheckTone: "muted",
    envCheckAdvice: "",
    isLocked: false,
    canLock: false,
  };
}

// Compact hint displayed on the right of the collapsed "更多工具" header when today's AI calls > 0.
export function formatUsageSummaryHint(usageView) {
  if (!usageView || !usageView.ok) return "";
  const count = Number(usageView.requests);
  if (!Number.isFinite(count) || count <= 0) return "";
  return `今日 AI ${Math.floor(count)} 次`;
}

// Top-bar connection status pill view-model.
// Guarantees the header pill NEVER stays green ("已连接") when pairing is invalid (401/403) or unpaired.
export function resolveHeaderStatusView({ pairing = null, authState = "connected" } = {}) {
  const host = pairing && pairing.routerOrigin ? String(pairing.routerOrigin).replace(/^https?:\/\//, "") : "";
  if (authState === "invalid") {
    return {
      visible: true,
      tone: "error",
      text: "配对失效",
      title: host ? `配对已失效（${host}），请重新配对` : "配对已失效，请重新配对",
    };
  }
  if (!pairing || !pairing.routerOrigin || authState === "unpaired") {
    return {
      visible: true,
      tone: "warn",
      text: "未连接",
      title: "尚未与路由器配对",
    };
  }
  return {
    visible: true,
    tone: "ok",
    text: "已连接",
    title: `已连接 ${host}`,
  };
}
