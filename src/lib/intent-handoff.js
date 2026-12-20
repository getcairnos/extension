// Unified Intent Entry ("有事只管开口") & 4-Tier Seamless Handoff Engine (v4.2.0, ADR-045).
//
// 4 seamless resolution paths:
//   1. "browser"         -> Local 5-primitive capability recipe + immediate Dry-Run preview
//   2. "router"          -> Admin X-Ext-Token 3s silent install/start via /api/plugins/catalog/install
//                           & /api/plugins/action (official signed getcairnos/apps) + whitebox_receipt
//   3. "desktop"         -> Same-host 127.0.0.1:18618 direct transfer (>256 KiB zero router RAM)
//                           + POST /api/handoff/receipts compact receipt; fallback to /api/handoff/tasks (<=256 KiB)
//   4. "local_agent_cli" -> Same dual-path handoff with runner_mode: "local_agent_cli" (supports pending_approval 🔴)
//
// Security invariants:
//   - Hardcoded loopback origin ONLY (http://127.0.0.1:18618) — zero SSRF surface.
//   - Hard 256 KiB UTF-8 byte cap on router /api/handoff/tasks (protects embedded router RAM).
//   - Compact metadata-only receipts (<= 2 KiB) on /api/handoff/receipts.

import { validateMonitorRecipe } from "./monitor-recipe.js";
import { formatReadableError, formatReadableText } from "./readable-text.js";
import {
  actionRouterPlugin,
  createHandoffTask,
  fetchHandoffTask,
  installRouterPlugin,
  planAiBusIntent,
  syncHandoffReceipt,
  undoHandoffTask,
} from "./router-api.js";

export const LOCAL_DESKTOP_HELPER_ORIGIN = "http://127.0.0.1:18618";
export const HANDOFF_ROUTER_MAX_BYTES = 256 * 1024; // 256 KiB hard limit for router RAM safety
export const HANDOFF_RECEIPT_MAX_BYTES = 2048;
export const LOCAL_HANDOFF_PROBE_TIMEOUT_MS = 900;
export const LOCAL_HANDOFF_POST_TIMEOUT_MS = 15000;

export const INTENT_TARGETS = Object.freeze(["browser", "router", "desktop", "local_agent_cli"]);

const TARGET_LABELS = Object.freeze({
  browser: "网页原语",
  router: "路由器 24×7",
  desktop: "电脑助手",
  local_agent_cli: "本机 Agent CLI",
});

const STATUS_META = Object.freeze({
  queued: { label: "排队中", tone: "muted", icon: "⏳" },
  running: { label: "执行中", tone: "muted", icon: "⚙️" },
  pending_approval: { label: "待电脑端确认", tone: "warn", icon: "🔴" },
  completed: { label: "已办结", tone: "ok", icon: "✅" },
  failed: { label: "执行失败", tone: "bad", icon: "⚠️" },
  undone: { label: "已撤回", tone: "muted", icon: "↩️" },
  cancelled: { label: "已取消", tone: "muted", icon: "✕" },
});

const utf8Encoder = new TextEncoder();

export function measureJsonUtf8Bytes(value) {
  try {
    return utf8Encoder.encode(JSON.stringify(value ?? null)).byteLength;
  } catch {
    return Infinity;
  }
}

export function getIntentTargetLabel(target) {
  return TARGET_LABELS[String(target || "").trim()] || "智能处理";
}

export function getHandoffStatusMeta(status) {
  const key = String(status || "queued").trim().toLowerCase();
  return STATUS_META[key] || { label: key || "处理中", tone: "muted", icon: "⏳" };
}

// normalizeIntentPlan validates and normalizes a router cairn.intent.plan/v1 response.
export function normalizeIntentPlan(raw) {
  if (!raw || typeof raw !== "object") return null;
  if (raw.legacy) return { legacy: true, target: "chat" };
  const plan = raw.plan && typeof raw.plan === "object" ? raw.plan : raw;
  const target = String(plan.route_target || plan.target || plan.route || plan.path || "").trim().toLowerCase();
  if (!INTENT_TARGETS.includes(target)) {
    return {
      legacy: false,
      target: "chat",
      reason: String(plan.reason || plan.summary || "").trim(),
    };
  }
  const recPlugin =
    plan.recommended_plugin && typeof plan.recommended_plugin === "object"
      ? plan.recommended_plugin
      : null;
  const defaultPluginAction =
    recPlugin && recPlugin.already_installed
      ? recPlugin.running
        ? "already_running"
        : "start"
      : "install";
  const handoffTpl =
    plan.handoff_template && typeof plan.handoff_template === "object"
      ? plan.handoff_template
      : null;
  return {
    legacy: false,
    schema: String(plan.schema || "cairn.intent.plan/v1"),
    target,
    targetLabel: getIntentTargetLabel(target),
    fulfillmentTier: String(plan.fulfillment_tier || "").trim(),
    agentMode: String(plan.agent_mode || "").trim(),
    title: String(plan.title || (recPlugin && recPlugin.title) || plan.summary || "").trim(),
    summary: String(plan.summary || plan.reason || "").trim(),
    pluginId: String(plan.plugin_id || plan.pluginId || (recPlugin && recPlugin.plugin_id) || "").trim(),
    pluginAction: String(plan.plugin_action || plan.action || defaultPluginAction).trim().toLowerCase(),
    runnerMode:
      target === "local_agent_cli"
        ? "local_agent_cli"
        : String(plan.runner_mode || (handoffTpl && handoffTpl.runner_mode) || "desktop_primitive").trim(),
    preferredAgentCli: String(plan.preferred_agent_cli || "").trim(),
    sameMachineMatched: Boolean(plan.same_machine_matched),
    sameMachineReady: Boolean(plan.same_machine_ready),
    approvalLevel: String(plan.approval_level || (target === "local_agent_cli" ? "red" : "yellow")).trim(),
    recipe: plan.recipe || plan.capability_recipe || plan.recipe_template || null,
    payload: plan.payload && typeof plan.payload === "object" ? plan.payload : handoffTpl || {},
    prompt: String(plan.prompt || plan.query || "").trim(),
  };
}

// probeLocalDesktopForHandoff silently checks if same-machine Desktop Assistant is listening on 127.0.0.1:18618.
export async function probeLocalDesktopForHandoff({
  timeoutMs = LOCAL_HANDOFF_PROBE_TIMEOUT_MS,
  fetchImpl = fetch,
} = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), Math.max(200, Math.min(3000, Number(timeoutMs) || 900)));
  try {
    const resp = await fetchImpl(`${LOCAL_DESKTOP_HELPER_ORIGIN}/api/local/status`, {
      method: "GET",
      headers: { Accept: "application/json", "X-Cairn-Client": "browser" },
      credentials: "omit",
      cache: "no-store",
      signal: ctrl.signal,
    });
    if (!resp.ok) return { available: false };
    const data = await resp.json().catch(() => null);
    if (!data || data.ok === false) return { available: false };
    const rawOrigin = String(data.router_origin || "").trim();
    let safeOrigin = "";
    try {
      const u = new URL(rawOrigin);
      const h = u.hostname.toLowerCase();
      const okHost =
        h === "localhost" ||
        h === "127.0.0.1" ||
        /^192\.168\.\d{1,3}\.\d{1,3}$/.test(h) ||
        /^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h) ||
        /^172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}$/.test(h) ||
        /^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}$/.test(h) ||
        /\.(?:local|lan|internal|home\.arpa)$/.test(h);
      if ((u.protocol === "http:" || u.protocol === "https:") && !u.username && !u.password && okHost) {
        safeOrigin = u.origin;
      }
    } catch {
      safeOrigin = "";
    }
    return {
      available: true,
      paired: Boolean((data.paired || safeOrigin) && safeOrigin),
      routerOrigin: safeOrigin,
      helperVersion: String(data.version || "").trim(),
      supportsLocalAgentCli: Boolean(data.supports_local_agent_cli ?? true),
    };
  } catch {
    return { available: false };
  } finally {
    clearTimeout(timer);
  }
}

// buildCompactHandoffReceipt trims a local direct-handoff outcome into a byte-sized white-box receipt
// (<= 2 KiB, zero raw payload) for POST /api/handoff/receipts.
export function buildCompactHandoffReceipt({
  taskId = "",
  target = "desktop",
  runnerMode = "desktop_primitive",
  status = "completed",
  summary = "",
  approvalLevel = "yellow",
  resultPath = "",
  rollbackSnapshotId = "",
} = {}) {
  const receipt = {
    schema: "cairn.handoff.receipt/v1",
    task_id: String(taskId || `local-${Date.now()}`).slice(0, 64),
    source: "browser",
    transport: "local_loopback",
    target: String(target || "desktop").slice(0, 32),
    runner_mode: String(runnerMode || "desktop_primitive").slice(0, 32),
    status: String(status || "completed").slice(0, 32),
    approval_level: String(approvalLevel || "yellow").slice(0, 16),
    summary: String(summary || "已由本机电脑助手办结").slice(0, 200),
    result_ref: String(resultPath || "").slice(0, 160),
    rollback_snapshot_id: String(rollbackSnapshotId || "").slice(0, 64),
    created_at: new Date().toISOString(),
  };
  if (measureJsonUtf8Bytes(receipt) > HANDOFF_RECEIPT_MAX_BYTES) {
    receipt.summary = receipt.summary.slice(0, 80);
    receipt.result_ref = "";
  }
  return receipt;
}

// normalizeHandoffTaskState standardizes task status responses from both local loopback and router /api/handoff/tasks.
export function normalizeHandoffTaskState(raw, { transport = "router", target = "desktop", runnerMode = "desktop_primitive" } = {}) {
  const t = (raw && raw.task && typeof raw.task === "object" ? raw.task : raw) || {};
  const status = String(t.status || "queued").trim().toLowerCase();
  const meta = getHandoffStatusMeta(status);
  const resultUrl = String(t.result_url || t.open_url || "").trim();
  const resultPath = String(t.result_path || t.output_path || "").trim();
  const wb = t.whitebox_receipt || t.receipt || null;
  const undoId = String(
    t.rollback_snapshot_id ||
      t.undo_id ||
      t.snapshot_id ||
      (wb && typeof wb === "object" ? wb.snapshot_id || wb.rollback_snapshot_id : "") ||
      "",
  ).trim();
  const isUndone = Boolean(t.undone || status === "undone");
  return {
    ok: true,
    taskId: String(t.id || t.task_id || "").trim(),
    transport,
    target: String(t.target || target),
    targetLabel: getIntentTargetLabel(t.target || target),
    runnerMode: String(t.runner_mode || runnerMode),
    status,
    statusLabel: meta.label,
    statusTone: meta.tone,
    statusIcon: meta.icon,
    pendingApproval: status === "pending_approval",
    approvalPrompt: String(t.approval_prompt || (status === "pending_approval" ? "请在电脑端托盘弹窗确认放行后继续执行" : "")).trim(),
    summary: formatReadableText(t.summary || t.result_summary || t.message, { fallback: "" }),
    outputPreview: formatReadableText(t.output_preview || t.output, { fallback: "", maxLen: 600 }),
    resultUrl,
    resultPath,
    canOpenResult: Boolean(resultUrl || resultPath || t.can_open_result),
    rollbackSnapshotId: undoId,
    canUndo: Boolean(!isUndone && (undoId || t.can_undo)),
    whiteboxReceipt: wb,
  };
}

// submitDesktopOrCliHandoff implements the dual-path handoff strategy:
// 1. Probe local 127.0.0.1:18618 first -> direct POST (supports >256 KiB with zero router RAM)
//    and sync compact receipt to router POST /api/handoff/receipts.
// 2. If local helper unavailable -> enforce <=256 KiB UTF-8 byte limit and fall back to router POST /api/handoff/tasks.
export async function submitDesktopOrCliHandoff(
  {
    target = "desktop",
    runnerMode = "",
    title = "",
    prompt = "",
    payload = {},
    sourceHost = "",
    approvalLevel = "",
  } = {},
  {
    cfg = null,
    fetchImpl = fetch,
    probeFn = probeLocalDesktopForHandoff,
    createTaskFn = createHandoffTask,
    syncReceiptFn = syncHandoffReceipt,
  } = {},
) {
  const effectiveTarget = target === "local_agent_cli" ? "local_agent_cli" : "desktop";
  const effectiveRunnerMode =
    String(runnerMode || "").trim() ||
    (effectiveTarget === "local_agent_cli" ? "local_agent_cli" : "desktop_primitive");

  const body = {
    schema: "cairn.handoff.task/v1",
    source: "browser",
    target: effectiveTarget,
    runner_mode: effectiveRunnerMode,
    title: String(title || "浏览器接力任务").slice(0, 120),
    prompt: String(prompt || "").slice(0, 8000),
    source_host: String(sourceHost || "").slice(0, 120),
    approval_level: String(approvalLevel || (effectiveTarget === "local_agent_cli" ? "red" : "yellow")),
    payload: payload && typeof payload === "object" ? payload : {},
  };

  const payloadBytes = measureJsonUtf8Bytes(body);

  // Path 1: Prefer same-machine Desktop Assistant direct loopback (zero router RAM)
  const localProbe = await probeFn({ fetchImpl });
  if (localProbe && localProbe.available) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), LOCAL_HANDOFF_POST_TIMEOUT_MS);
    try {
      const resp = await fetchImpl(`${LOCAL_DESKTOP_HELPER_ORIGIN}/api/local/handoff`, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-Cairn-Client": "browser",
        },
        body: JSON.stringify(body),
        credentials: "omit",
        cache: "no-store",
        signal: ctrl.signal,
      });
      const data = await resp.json().catch(() => null);
      if (resp.ok && data && data.ok !== false) {
        const state = normalizeHandoffTaskState(data, {
          transport: "local_loopback",
          target: effectiveTarget,
          runnerMode: effectiveRunnerMode,
        });
        // Sync compact byte-sized white-box receipt to router (best-effort, non-blocking failure)
        const compactReceipt = buildCompactHandoffReceipt({
          taskId: state.taskId,
          target: effectiveTarget,
          runnerMode: effectiveRunnerMode,
          status: state.status,
          summary: state.summary || body.title,
          approvalLevel: body.approval_level,
          resultPath: state.resultPath || state.resultUrl,
          rollbackSnapshotId: state.rollbackSnapshotId,
        });
        let receiptSynced = false;
        try {
          await syncReceiptFn(compactReceipt, cfg);
          receiptSynced = true;
        } catch {
          receiptSynced = false;
        }
        return {
          ...state,
          payloadBytes,
          receiptSynced,
          compactReceipt,
        };
      }
    } catch {
      // Fall through to router fallback if local POST fails
    } finally {
      clearTimeout(timer);
    }
  }

  // Path 2: Cross-machine / local-offline fallback via router POST /api/handoff/tasks (<= 256 KiB)
  if (payloadBytes > HANDOFF_ROUTER_MAX_BYTES) {
    return {
      ok: false,
      oversized: true,
      payloadBytes,
      maxBytes: HANDOFF_ROUTER_MAX_BYTES,
      transport: "router",
      target: effectiveTarget,
      targetLabel: getIntentTargetLabel(effectiveTarget),
      runnerMode: effectiveRunnerMode,
      status: "failed",
      statusLabel: "载荷超过跨机上限",
      statusTone: "warn",
      statusIcon: "⚠️",
      error: `当前任务载荷 ${Math.ceil(payloadBytes / 1024)} KiB 超过路由器跨机接力上限（256 KiB），请在本机启动成蹊电脑助手后直传处理`,
    };
  }

  const res = await createTaskFn(body, cfg);
  return {
    ...normalizeHandoffTaskState(res, {
      transport: "router",
      target: effectiveTarget,
      runnerMode: effectiveRunnerMode,
    }),
    payloadBytes,
  };
}

// dispatchIntentPlan executes a normalized cairn.intent.plan/v1 across all 4 seamless paths.
export async function dispatchIntentPlan(
  planInput,
  {
    query = "",
    host = "",
    payload = null,
    cfg = null,
    fetchImpl = fetch,
    installPluginFn = installRouterPlugin,
    actionPluginFn = actionRouterPlugin,
    probeFn = probeLocalDesktopForHandoff,
    createTaskFn = createHandoffTask,
    syncReceiptFn = syncHandoffReceipt,
  } = {},
) {
  const plan = normalizeIntentPlan(planInput);
  if (!plan || plan.legacy || plan.target === "chat") {
    return { ok: false, passthroughChat: true, target: "chat" };
  }

  // Path 1: browser (monitor recipe + immediate preview)
  if (plan.target === "browser") {
    let validRecipe = null;
    let validationErrors = [];
    if (plan.recipe) {
      const checked = validateMonitorRecipe(plan.recipe);
      if (checked.ok) {
        validRecipe = checked.recipe || plan.recipe;
      } else {
        validationErrors = checked.errors || ["配方校验未通过"];
      }
    }
    return {
      ok: Boolean(validRecipe || !plan.recipe),
      path: "browser",
      target: "browser",
      targetLabel: getIntentTargetLabel("browser"),
      title: plan.title || (validRecipe && validRecipe.meta && validRecipe.meta.name) || "网页监控配方",
      summary: plan.summary || "已生成网页监控配方，点击即可保存并启用",
      recipe: validRecipe,
      validationErrors,
    };
  }

  // Path 2: router (admin X-Ext-Token 3s silent install/start/stop + whitebox_receipt)
  if (plan.target === "router") {
    const pid = plan.pluginId || "native-web-monitor";
    const act = plan.pluginAction || "install";
    if (act === "already_running") {
      return {
        ok: true,
        path: "router",
        target: "router",
        targetLabel: getIntentTargetLabel("router"),
        pluginId: pid,
        alreadyRunning: true,
        title: plan.title || `${pid} 已在路由器运行中`,
        summary: plan.summary || `${pid} 已安装并正在运行，无需重复安装`,
        whiteboxReceipt: null,
        rollbackSnapshotId: "",
        canUndo: false,
      };
    }
    if (act !== "install" && act !== "start" && act !== "stop") {
      return {
        ok: false,
        path: "router",
        target: "router",
        targetLabel: getIntentTargetLabel("router"),
        pluginId: pid,
        error: `已拦截不受支持的路由器插件动作：${act}（仅允许 install / start / stop）`,
      };
    }
    const res =
      act === "start" || act === "stop"
        ? await actionPluginFn(pid, act, cfg)
        : await installPluginFn(pid, cfg);
    if (res && res.ok) {
      return {
        ok: true,
        path: "router",
        target: "router",
        targetLabel: getIntentTargetLabel("router"),
        pluginId: pid,
        title: plan.title || `已为路由器启用 ${pid}`,
        summary:
          (res.whitebox_receipt && res.whitebox_receipt.summary) ||
          plan.summary ||
          `已从官方验签源静默启用 ${pid}，无需跳转路由器后台`,
        whiteboxReceipt: res.whitebox_receipt || null,
        rollbackSnapshotId: res.rollback_snapshot_id || "",
        canUndo: Boolean(res.rollback_snapshot_id),
      };
    }
    return {
      ok: false,
      path: "router",
      target: "router",
      targetLabel: getIntentTargetLabel("router"),
      pluginId: pid,
      needsAdminAuth: Boolean(res && res.needsAdminAuth),
      fallbackLoc: (res && res.fallbackLoc) || { target_tab: "plugins", target_sub_tab: "market" },
      error: formatReadableError(res && res.error, "启用路由器能力失败"),
    };
  }

  // Path 3 & 4: desktop / local_agent_cli
  const handoff = await submitDesktopOrCliHandoff(
    {
      target: plan.target,
      runnerMode: plan.runnerMode,
      title: plan.title || query.slice(0, 60),
      prompt: plan.prompt || query,
      payload: payload && typeof payload === "object" ? payload : plan.payload || {},
      sourceHost: host,
      approvalLevel: plan.approvalLevel,
    },
    { cfg, fetchImpl, probeFn, createTaskFn, syncReceiptFn },
  );
  return {
    ...handoff,
    path: plan.target,
  };
}

// pollHandoffStatus polls either local 127.0.0.1:18618 or router /api/handoff/tasks/:id.
export async function pollHandoffStatus(
  { taskId, transport = "router", target = "desktop", runnerMode = "desktop_primitive" } = {},
  { cfg = null, fetchImpl = fetch, fetchTaskFn = fetchHandoffTask } = {},
) {
  const id = String(taskId || "").trim();
  if (!id) throw new Error("缺少任务 ID");
  if (transport === "local_loopback") {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 3000);
    try {
      const resp = await fetchImpl(`${LOCAL_DESKTOP_HELPER_ORIGIN}/api/local/handoff/${encodeURIComponent(id)}`, {
        method: "GET",
        headers: { Accept: "application/json", "X-Cairn-Client": "browser" },
        credentials: "omit",
        cache: "no-store",
        signal: ctrl.signal,
      });
      const data = await resp.json().catch(() => null);
      if (!resp.ok || !data || data.ok === false) {
        throw new Error(formatReadableError(data, "查询本机任务状态失败"));
      }
      return normalizeHandoffTaskState(data, { transport: "local_loopback", target, runnerMode });
    } finally {
      clearTimeout(timer);
    }
  }
  const res = await fetchTaskFn(id, cfg);
  return normalizeHandoffTaskState(res, { transport: "router", target, runnerMode });
}

// requestHandoffUndo triggers undo/rollback for either local loopback or router handoff task.
export async function requestHandoffUndo(
  { taskId, snapshotId = "", transport = "router" } = {},
  { cfg = null, fetchImpl = fetch, undoTaskFn = undoHandoffTask } = {},
) {
  const id = String(taskId || "").trim();
  if (!id) throw new Error("缺少任务 ID");
  if (transport === "local_loopback") {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    try {
      const resp = await fetchImpl(`${LOCAL_DESKTOP_HELPER_ORIGIN}/api/local/handoff/${encodeURIComponent(id)}/undo`, {
        method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/json", "X-Cairn-Client": "browser" },
        body: JSON.stringify({ action: "undo" }),
        credentials: "omit",
        cache: "no-store",
        signal: ctrl.signal,
      });
      const data = await resp.json().catch(() => null);
      if (!resp.ok || !data || data.ok === false) {
        throw new Error(formatReadableError(data, "撤回本机任务失败"));
      }
      return { ok: true, status: "undone", data };
    } finally {
      clearTimeout(timer);
    }
  }
  const res = await undoTaskFn(id, { action: "undo", snapshotId }, cfg);
  return { ok: true, status: "undone", data: res };
}

export { planAiBusIntent };
