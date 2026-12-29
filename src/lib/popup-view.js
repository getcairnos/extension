// Pure view-model helpers for the slim 2-card Security Sentinel Popup (ADR-087).
// Keeps Popup rendering logic deterministic and directly unit-testable in Node.
// @FROZEN[ADR-087]: Card 1 unified purity status is the single source of truth — top badge
// and 6-item self-check share the exact same live exit status verdict (zero green-vs-red contradiction).

import { normalizeExitProfile } from "./ai-vault.js";

export function compactStatusBadge(statusBadge = "") {
  const raw = String(statusBadge || "").trim();
  if (!raw) return "";
  if (raw === "固定业务出口 · 已绑定" || raw === "指定固定出口 · 已绑定") return "固定出口 · 已绑定";
  return raw;
}

// Single Source of Truth for Card 1's top status badge (dot + pill text + tone).
// Guarantees the header badge NEVER shows green ("安全出口在线" / "固定出口护航") when the
// fixed exit is offline, unreachable, drifted, unbound, or unhealthy.
export function resolveUnifiedPurityStatus({
  pairing = null,
  cardData = null,
  exitProfile = null,
  envSelfCheck = null,
  inspectResult = null,
} = {}) {
  if (!pairing || !pairing.routerOrigin) {
    return { tone: "warn", text: "尚未配对", exitHealthy: false };
  }

  const profile = exitProfile ? normalizeExitProfile(exitProfile) : null;
  const items = envSelfCheck && Array.isArray(envSelfCheck.items) ? envSelfCheck.items : [];
  const exitItem = items.find((it) => it && it.key === "exit_ip") || null;
  const summary = envSelfCheck && envSelfCheck.summary ? envSelfCheck.summary : null;
  const slot = (inspectResult && inspectResult.slot) || null;
  const viewMode = (cardData && cardData.viewMode) || "overseas";

  // 1. Authoritative fixed-exit failure states ALWAYS win (red/error, never green).
  const pinTripped = Boolean(slot && String(slot.pin_tripped || "").trim());
  const drifted = Boolean(
    pinTripped ||
      (profile && profile.drifted) ||
      (exitItem && exitItem.status === "error" && /漂移/.test(String(exitItem.shortValue || ""))),
  );
  if (drifted) {
    return { tone: "error", text: "出口 IP 漂移", exitHealthy: false };
  }

  const exitOffline = Boolean(
    (profile && profile.bound && !profile.online) ||
      (slot && slot.healthy === false) ||
      (exitItem && exitItem.status === "error" && /离线|不可用/.test(String(exitItem.shortValue || ""))) ||
      (cardData && cardData.statusTone === "error" && /离线|异常/.test(String(cardData.statusBadge || ""))),
  );
  if (exitOffline) {
    return { tone: "error", text: "固定出口离线", exitHealthy: false };
  }

  const rawUnbound = Boolean(
    exitProfile &&
      typeof exitProfile === "object" &&
      (exitProfile.bound === false || (exitProfile.exit_profile && exitProfile.exit_profile.bound === false)),
  );
  const exitUnbound = Boolean(
    rawUnbound ||
      (profile && !profile.bound) ||
      (exitItem && exitItem.status === "error" && /未绑定/.test(String(exitItem.shortValue || ""))),
  );
  if (exitUnbound) {
    return { tone: "error", text: "未绑定固定出口", exitHealthy: false };
  }

  if (exitItem && exitItem.status === "error") {
    return { tone: "error", text: String(exitItem.shortValue || "固定出口异常"), exitHealthy: false };
  }

  if (cardData && cardData.statusTone === "error") {
    return {
      tone: "error",
      text: compactStatusBadge(cardData.statusBadge) || "出口异常",
      exitHealthy: false,
    };
  }

  // 2. Non-exit errors in the 6-item purity check (e.g., DNS/IPv6/timezone/locale/WebRTC leak).
  if (summary && summary.errorCount > 0) {
    return {
      tone: "error",
      text: `${summary.passCount}/${summary.total} · ${summary.errorCount} 项异常`,
      exitHealthy: true,
    };
  }

  // 3. Warnings (non-fixed exit, language/region diff, WebRTC not yet locked, etc.).
  if (summary && summary.warnCount > 0) {
    if (viewMode === "domestic") {
      return { tone: "warn", text: `本地直连 · ${summary.warnCount} 项待优化`, exitHealthy: true };
    }
    if (viewMode === "local") {
      return { tone: "warn", text: `本地页面 · ${summary.warnCount} 项待优化`, exitHealthy: true };
    }
    return {
      tone: "warn",
      text: `${summary.passCount}/${summary.total} · ${summary.warnCount} 项待优化`,
      exitHealthy: true,
    };
  }

  if (cardData && cardData.statusTone === "warn") {
    return {
      tone: "warn",
      text: compactStatusBadge(cardData.statusBadge) || "常规出口",
      exitHealthy: true,
    };
  }

  // 4. All checks green (or domestic/local with healthy exit).
  if (summary && summary.overallTone === "ok") {
    if (viewMode === "domestic") {
      return { tone: "ok", text: `本地直连 · ${summary.passCount}/${summary.total} 绿灯`, exitHealthy: true };
    }
    if (viewMode === "local") {
      return { tone: "ok", text: `${summary.passCount}/${summary.total} · 全部就绪`, exitHealthy: true };
    }
    if (cardData && cardData.isLocked) {
      return { tone: "ok", text: `固定出口 · ${summary.passCount}/${summary.total} 绿灯`, exitHealthy: true };
    }
    return { tone: "ok", text: `${summary.passCount}/${summary.total} · 全部就绪`, exitHealthy: true };
  }

  // 5. While 6-item self-check is still in flight (summary === null), never prematurely show green
  //    unless we have a confirmed healthy cardData/profile; default to neutral loading state.
  if (viewMode === "domestic") {
    return { tone: "muted", text: "本地直连 · 体检中…", exitHealthy: true };
  }
  if (viewMode === "local") {
    return { tone: "muted", text: "本地页面 · 体检中…", exitHealthy: true };
  }
  return { tone: "muted", text: "体检中…", exitHealthy: true };
}

// Manual exit switching is strictly forbidden on high-risk or already-locked sites,
// forbidden for read-only member pairings, and irrelevant on domestic direct (unless an
// explicit domain_slot_rule exists), local/LAN, or unmanaged devices.
export function shouldShowManualSwitch({
  managed = false,
  viewMode = "overseas",
  isHighRisk = false,
  isLocked = false,
  role = "admin",
  hasExplicitRule = false,
} = {}) {
  if (String(role || "").trim().toLowerCase() === "member") return false;
  if (!managed || isHighRisk || isLocked) return false;
  if (viewMode === "overseas") return true;
  if (viewMode === "domestic" && hasExplicitRule) return true;
  return false;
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
export function shouldShowEnvRow(cardData) {
  if (!cardData || cardData.viewMode !== "overseas") return false;
  const tone = String(cardData.envCheckTone || "").trim();
  const text = String(cardData.envCheckText || "").trim();
  return Boolean(text && (tone === "warn" || tone === "info"));
}

// Formats the single-line bottom lock bar inside Card 1.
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
    actionText: "一键锁定固定出口",
  };
}

// Minimal local-page card model for browser internal pages, local files, or LAN addresses.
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
