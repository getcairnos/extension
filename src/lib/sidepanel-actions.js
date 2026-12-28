// Pure view-model helpers for Sidepanel AI White-Box Receipts & Action Proposals.
// Enforces the Fixed Exit IP Iron Rule: never proposes switching final landing exit IP
// for high-risk or already-locked overseas domains.

import { findHighRiskGroup, normalizeDomain } from "./preflight-guard.js";

const UNSAFE_SWITCH_EXIT_RE = /(?:切换|更换|换一个|轮换).*(?:出口|节点|线路|IP)/i;

// normalizeReceiptModel extracts a crisp, narrow-panel-safe display model from a router WhiteBoxActionReceipt.
export function normalizeReceiptModel(receipt, explicitRollbackSnapshotId = "") {
  if (!receipt || typeof receipt !== "object") return null;
  const changes = Array.isArray(receipt.changes) ? receipt.changes.filter(Boolean) : [];
  const first = changes[0] || null;

  const beforeVal = first && first.before_value ? String(first.before_value).trim() : "";
  const afterVal = first && first.after_value ? String(first.after_value).trim() : "";
  const diffText = beforeVal || afterVal ? `${beforeVal || "-"} → ${afterVal || "-"}` : "";

  const menuPath = first && first.menu_path ? String(first.menu_path).trim() : "";
  const fieldLabel = first && first.field_label ? String(first.field_label).trim() : "";
  const summary = String(receipt.summary || "").trim() || (fieldLabel ? `已更新 ${fieldLabel}` : "已同步写入路由器配置");

  const targetLoc =
    first && first.target_tab
      ? {
          target_tab: first.target_tab,
          target_sub_tab: first.target_sub_tab || "",
          target_selector: first.target_selector || "",
        }
      : null;

  // Prefer explicit rollback_snapshot_id from /api/ext/ai-chat or /api/ext/ai-plan/confirm;
  // fall back to receipt.snapshot_id for direct /api/ext/guard/lock or legacy router responses.
  const snapId = String(
    explicitRollbackSnapshotId ||
      receipt.rollback_snapshot_id ||
      receipt.snapshot_id ||
      "",
  ).trim();

  return {
    summary,
    menuPath,
    fieldLabel,
    diffText,
    extraChangeCount: Math.max(0, changes.length - 1),
    targetLoc,
    rollbackSnapshotId: snapId,
    canUndo: Boolean(snapId),
  };
}

// normalizePendingPlanModel turns a router pending_plan into a compact Action Proposal Card model.
export function normalizePendingPlanModel(plan) {
  if (!plan || typeof plan !== "object") return null;
  const id = String(plan.id || "").trim();
  if (!id) return null;

  const actions = Array.isArray(plan.actions) ? plan.actions.filter(Boolean) : [];
  const steps = actions
    .map((a) => String(a.title || a.summary || a.label || "").trim())
    .filter(Boolean)
    .slice(0, 4);

  return {
    id,
    title: String(plan.title || "").trim() || "建议执行以下修复",
    summary: String(plan.summary || "").trim(),
    steps,
  };
}

// isUnsafeExitSwitchProposal returns true if an action tries to switch the landing IP
// for a high-risk or already-locked domain (forbidden by the Fixed Exit IP Iron Rule).
export function isUnsafeExitSwitchProposal(action, { isHighRisk = false, isLocked = false } = {}) {
  if (!action || typeof action !== "object") return true;
  if (!isHighRisk && !isLocked) return false;
  const text = `${action.label || ""} ${action.prompt || ""}`;
  return UNSAFE_SWITCH_EXIT_RE.test(text);
}

// filterSafeSuggestedActions keeps only safe, actionable Sidepanel repair suggestions.
export function filterSafeSuggestedActions(
  actions,
  { host = "", isHighRisk = false, isLocked = false, routerGroups = null } = {},
) {
  if (!Array.isArray(actions) || actions.length === 0) return [];
  const domain = normalizeDomain(host);
  const highRisk = Boolean(isHighRisk || (domain && findHighRiskGroup(domain, routerGroups)));
  const seen = new Set();
  const out = [];

  for (const raw of actions) {
    if (!raw || typeof raw !== "object") continue;
    const kind = String(raw.kind || "").trim().toLowerCase();
    const label = String(raw.label || "").trim();
    if (!label) continue;
    if (kind !== "prompt" && kind !== "tab" && kind !== "guard_lock" && kind !== "open_settings") continue;
    if (kind === "guard_lock" && isLocked) continue;
    if (isUnsafeExitSwitchProposal(raw, { isHighRisk: highRisk, isLocked })) continue;
    const dedupKey = `${kind}:${label}`;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);
    out.push({
      kind,
      label,
      prompt: String(raw.prompt || "").trim(),
      tab: String(raw.tab || "").trim(),
      sub_tab: String(raw.sub_tab || "").trim(),
      selector: String(raw.selector || "").trim(),
      payload: raw.payload && typeof raw.payload === "object" ? raw.payload : null,
      style: String(raw.style || "").trim(),
    });
    if (out.length >= 3) break;
  }
  return out;
}

// buildContextualRepairProposal returns a safe one-click fixed-exit lock proposal when the user
// is diagnosing an UNLOCKED protected domain and no receipt/plan was already returned.
export function buildContextualRepairProposal({
  host = "",
  inspect = null,
  replyText = "",
  hasReceipt = false,
  hasPendingPlan = false,
  routerGroups = null,
} = {}) {
  if (hasReceipt || hasPendingPlan) return null;
  const domain = normalizeDomain(host);
  if (!domain) return null;
  const grp = findHighRiskGroup(domain, routerGroups);
  if (!grp) return null;

  const slot = (inspect && inspect.slot) || null;
  const client = (inspect && inspect.client) || {};
  if (inspect && client.managed === false) return null;
  if (slot && slot.pinned === true) return null;

  // Only suggest when the reply actually discusses policy, locking, IP, or access issues.
  const text = String(replyText || "");
  if (!/(?:锁定|固定出口|策略|403|验证|地区|分流|出口|DNS|诊断|异常)/i.test(text)) {
    return null;
  }

  return {
    kind: "guard_lock",
    domain,
    serviceGroup: grp.name || "",
    extraDomains: Array.isArray(grp.domains) ? [...grp.domains] : [],
    title: `可将 ${domain} 绑定至指定固定业务出口`,
    summary: `将 ${domain} 及其关联域名固定到指定业务出口线路，保持网络出口一致（支持随时撤回）。`,
    actionLabel: "立即修复",
  };
}
