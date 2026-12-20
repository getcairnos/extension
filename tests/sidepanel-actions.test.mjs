import assert from "node:assert/strict";
import { test } from "node:test";

import {
  buildContextualRepairProposal,
  filterSafeSuggestedActions,
  isUnsafeExitSwitchProposal,
  normalizePendingPlanModel,
  normalizeReceiptModel,
} from "../src/lib/sidepanel-actions.js";

test("normalizeReceiptModel formats diff, menu path, and prefers explicit rollback_snapshot_id", () => {
  const model = normalizeReceiptModel(
    {
      executed: true,
      summary: "已写入按域名多出口分流",
      snapshot_id: "snap-inner",
      changes: [
        {
          module_id: "domain_slot_rules",
          menu_path: "规则与分流 → 按域名多出口分流",
          before_value: "默认分流",
          after_value: "claude.ai → 美国静态住宅 #1",
          target_tab: "routing",
          target_sub_tab: "domain_slots",
          target_selector: "#domainSlotRulesCard",
        },
        {
          module_id: "domain_slot_rules",
          before_value: "默认分流",
          after_value: "anthropic.com → 美国静态住宅 #1",
        },
      ],
    },
    "snap-explicit",
  );

  assert.equal(model.summary, "已写入按域名多出口分流");
  assert.equal(model.diffText, "默认分流 → claude.ai → 美国静态住宅 #1");
  assert.equal(model.menuPath, "规则与分流 → 按域名多出口分流");
  assert.equal(model.extraChangeCount, 1);
  assert.equal(model.rollbackSnapshotId, "snap-explicit");
  assert.equal(model.canUndo, true);
  assert.deepEqual(model.targetLoc, {
    target_tab: "routing",
    target_sub_tab: "domain_slots",
    target_selector: "#domainSlotRulesCard",
  });

  // Without explicit rollback_snapshot_id, undo button MUST stay hidden even if receipt.snapshot_id is present.
  const noUndoModel = normalizeReceiptModel({
    executed: true,
    summary: "已修改系统配置",
    snapshot_id: "snap-system-not-ext-owned",
    changes: [{ module_id: "system", before_value: "A", after_value: "B" }],
  });
  assert.equal(noUndoModel.rollbackSnapshotId, "");
  assert.equal(noUndoModel.canUndo, false);
});

test("normalizePendingPlanModel extracts plan id, title, summary, and capped steps", () => {
  const model = normalizePendingPlanModel({
    id: "plan_abc123",
    title: "修复 DNS 冲突并锁定高风控域名",
    summary: "将移除冲突规则并锁定 claude.ai 到住宅线路",
    actions: [
      { title: "清理 DNS 冲突规则" },
      { summary: "锁定 claude.ai 到美国住宅 #1" },
    ],
  });
  assert.equal(model.id, "plan_abc123");
  assert.equal(model.title, "修复 DNS 冲突并锁定高风控域名");
  assert.deepEqual(model.steps, ["清理 DNS 冲突规则", "锁定 claude.ai 到美国住宅 #1"]);
  assert.equal(normalizePendingPlanModel({ title: "no id" }), null);
});

test("filterSafeSuggestedActions enforces Fixed Exit IP Iron Rule for high-risk and locked sites", () => {
  const raw = [
    { kind: "prompt", label: "切换美国节点提速", prompt: "请切换落地线路到另一个美国节点" },
    { kind: "prompt", label: "检查前置中转抖动", prompt: "请帮我排查前置中转节点延迟与丢包" },
    { kind: "guard_lock", label: "锁定到海外住宅 IP", payload: { domain: "claude.ai" } },
    { kind: "tab", label: "查看 DNS 设置", tab: "dns" },
  ];

  // Unlocked high-risk site: unsafe exit switch blocked; safe transit check, guard_lock, and tab kept.
  const unlocked = filterSafeSuggestedActions(raw, { host: "claude.ai", isLocked: false });
  assert.deepEqual(
    unlocked.map((a) => a.label),
    ["检查前置中转抖动", "锁定到海外住宅 IP", "查看 DNS 设置"],
  );

  // Already-locked high-risk site: both exit switch AND guard_lock are filtered out.
  const locked = filterSafeSuggestedActions(raw, { host: "claude.ai", isLocked: true });
  assert.deepEqual(
    locked.map((a) => a.label),
    ["检查前置中转抖动", "查看 DNS 设置"],
  );

  assert.equal(
    isUnsafeExitSwitchProposal({ label: "更换落地 IP", prompt: "换一个美国出口 IP" }, { isHighRisk: true }),
    true,
  );
});

test("buildContextualRepairProposal only proposes locking unlocked high-risk domains", () => {
  const proposal = buildContextualRepairProposal({
    host: "claude.ai",
    inspect: { client: { managed: true }, slot: { pinned: false } },
    replyText: "检测到当前访问 claude.ai 存在风控风险，建议锁定到固定海外住宅 IP。",
    hasReceipt: false,
    hasPendingPlan: false,
  });
  assert.ok(proposal);
  assert.equal(proposal.kind, "guard_lock");
  assert.equal(proposal.domain, "claude.ai");
  assert.equal(proposal.actionLabel, "立即修复");

  // Already locked -> MUST NOT propose
  assert.equal(
    buildContextualRepairProposal({
      host: "claude.ai",
      inspect: { client: { managed: true }, slot: { pinned: true } },
      replyText: "当前访问存在 403 风控验证。",
    }),
    null,
  );

  // Already has receipt or pending plan -> MUST NOT duplicate proposal
  assert.equal(
    buildContextualRepairProposal({
      host: "claude.ai",
      inspect: { client: { managed: true }, slot: { pinned: false } },
      replyText: "建议锁定到固定海外住宅 IP。",
      hasReceipt: true,
    }),
    null,
  );
});
