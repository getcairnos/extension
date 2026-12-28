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
          after_value: "app.example.org → 固定业务出口 #1",
          target_tab: "routing",
          target_sub_tab: "domain_slots",
          target_selector: "#domainSlotRulesCard",
        },
        {
          module_id: "domain_slot_rules",
          before_value: "默认分流",
          after_value: "api.example.org → 固定业务出口 #1",
        },
      ],
    },
    "snap-explicit",
  );

  assert.equal(model.summary, "已写入按域名多出口分流");
  assert.equal(model.diffText, "默认分流 → app.example.org → 固定业务出口 #1");
  assert.equal(model.menuPath, "规则与分流 → 按域名多出口分流");
  assert.equal(model.extraChangeCount, 1);
  assert.equal(model.rollbackSnapshotId, "snap-explicit");
  assert.equal(model.canUndo, true);
  assert.deepEqual(model.targetLoc, {
    target_tab: "routing",
    target_sub_tab: "domain_slots",
    target_selector: "#domainSlotRulesCard",
  });
});

test("normalizePendingPlanModel extracts plan id, title, summary, and capped steps", () => {
  const model = normalizePendingPlanModel({
    id: "plan_abc123",
    title: "修复 DNS 冲突并锁定受保护域名",
    summary: "将移除冲突规则并锁定 app.example.org 到固定业务出口",
    actions: [
      { title: "清理 DNS 冲突规则" },
      { summary: "锁定 app.example.org 到固定业务出口 #1" },
    ],
  });
  assert.equal(model.id, "plan_abc123");
  assert.equal(model.title, "修复 DNS 冲突并锁定受保护域名");
  assert.deepEqual(model.steps, ["清理 DNS 冲突规则", "锁定 app.example.org 到固定业务出口 #1"]);
  assert.equal(normalizePendingPlanModel({ title: "no id" }), null);
});

test("filterSafeSuggestedActions enforces Fixed Exit IP Iron Rule for protected and locked sites", () => {
  const routerGroups = [{ id: "corp_app", name: "Corp App", domains: ["app.example.org"] }];
  const raw = [
    { kind: "prompt", label: "切换出口节点提速", prompt: "请切换出口线路到另一个节点" },
    { kind: "prompt", label: "检查前置中转抖动", prompt: "请帮我排查前置中转节点延迟与丢包" },
    { kind: "guard_lock", label: "绑定指定固定业务出口", payload: { domain: "app.example.org" } },
    { kind: "tab", label: "查看 DNS 设置", tab: "dns" },
  ];

  // Unlocked protected site: unsafe exit switch blocked; safe transit check, guard_lock, and tab kept.
  const unlocked = filterSafeSuggestedActions(raw, { host: "app.example.org", isLocked: false, routerGroups });
  assert.deepEqual(
    unlocked.map((a) => a.label),
    ["检查前置中转抖动", "绑定指定固定业务出口", "查看 DNS 设置"],
  );

  // Already-locked protected site: both exit switch AND guard_lock are filtered out.
  const locked = filterSafeSuggestedActions(raw, { host: "app.example.org", isLocked: true, routerGroups });
  assert.deepEqual(
    locked.map((a) => a.label),
    ["检查前置中转抖动", "查看 DNS 设置"],
  );

  assert.equal(
    isUnsafeExitSwitchProposal({ label: "更换出口 IP", prompt: "换一个出口 IP" }, { isHighRisk: true }),
    true,
  );
});

test("buildContextualRepairProposal only proposes locking unlocked router-protected domains", () => {
  const routerGroups = [{ id: "corp_app", name: "Corp App", domains: ["app.example.org"] }];

  // Without routerGroups -> zero hardcoded fallback -> null
  assert.equal(
    buildContextualRepairProposal({
      host: "app.example.org",
      inspect: { client: { managed: true }, slot: { pinned: false } },
      replyText: "建议锁定到指定固定出口。",
    }),
    null,
  );

  const proposal = buildContextualRepairProposal({
    host: "app.example.org",
    inspect: { client: { managed: true }, slot: { pinned: false } },
    replyText: "检测到当前访问 app.example.org 存在策略异常，建议锁定到指定固定出口。",
    hasReceipt: false,
    hasPendingPlan: false,
    routerGroups,
  });
  assert.ok(proposal);
  assert.equal(proposal.kind, "guard_lock");
  assert.equal(proposal.domain, "app.example.org");
  assert.equal(proposal.actionLabel, "立即修复");

  // Already locked -> MUST NOT propose
  assert.equal(
    buildContextualRepairProposal({
      host: "app.example.org",
      inspect: { client: { managed: true }, slot: { pinned: true } },
      replyText: "当前访问存在 403 验证异常。",
      routerGroups,
    }),
    null,
  );

  // Already has receipt or pending plan -> MUST NOT duplicate proposal
  assert.equal(
    buildContextualRepairProposal({
      host: "app.example.org",
      inspect: { client: { managed: true }, slot: { pinned: false } },
      replyText: "建议锁定到指定固定出口。",
      hasReceipt: true,
      routerGroups,
    }),
    null,
  );
});
