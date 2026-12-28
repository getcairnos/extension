// Unified AI Shared Bus client & Untrusted Content Hard Isolation Gate (v4.3.0, ADR-044).
//
// Invariants:
// 1. Model tier routing:
//    - Lightweight tasks (summary, translate, quick_query) -> "cairn-fast"
//    - Heavy/structural tasks (monitor_generate, monitor_repair, selector_repair, recipe_generate) -> "cairn-strong"
//    - General interactive chat -> "cairn-auto"
// 2. Indirect Prompt Injection Hard Isolation (ADR-044):
//    - ANY request containing external untrusted webpage text, DOM skeleton, or RSS content
//      MUST explicitly carry { untrusted_content: true, tool_mode: "none" }.
//    - Callers CANNOT override tool_mode when untrusted content is flagged.

import { fetchAiBusStatus, postAiBusChat, shouldPreservePairingOnError } from "./router-api.js";
import { formatReadableText } from "./readable-text.js";
import { AI_MODEL_PREFS_KEY } from "./storage-keys.js";

export { AI_MODEL_PREFS_KEY };

export const AI_BUS_MODELS = Object.freeze({
  AUTO: "cairn-auto",
  FAST: "cairn-fast",
  STRONG: "cairn-strong",
});

export const AI_FAST_TIMEOUT_MS = 35000;
export const AI_STRONG_TIMEOUT_MS = 125000;

export const DEFAULT_AI_MODEL_PREFS = Object.freeze({
  fastModel: "",
  strongModel: "",
  fastDisableThinking: true,
});

const VALID_MODELS = new Set(Object.values(AI_BUS_MODELS));
const SAFE_MODEL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,119}$/;

function sanitizeModelId(raw, defaultAlias = "") {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (defaultAlias && s === defaultAlias) return "";
  if (!SAFE_MODEL_ID_RE.test(s)) return "";
  return s;
}

export function normalizeAiModelPrefs(raw) {
  if (!raw || typeof raw !== "object") {
    return { ...DEFAULT_AI_MODEL_PREFS };
  }
  return {
    fastModel: sanitizeModelId(raw.fastModel, AI_BUS_MODELS.FAST),
    strongModel: sanitizeModelId(raw.strongModel, AI_BUS_MODELS.STRONG),
    fastDisableThinking:
      typeof raw.fastDisableThinking === "boolean"
        ? raw.fastDisableThinking
        : DEFAULT_AI_MODEL_PREFS.fastDisableThinking,
  };
}

function resolveStorage(storage) {
  if (storage && typeof storage.get === "function") return storage;
  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    return chrome.storage.local;
  }
  return null;
}

export async function loadAiModelPrefs(storage = null) {
  const store = resolveStorage(storage);
  if (!store) return { ...DEFAULT_AI_MODEL_PREFS };
  try {
    const got = await store.get(AI_MODEL_PREFS_KEY);
    return normalizeAiModelPrefs(got && got[AI_MODEL_PREFS_KEY]);
  } catch {
    return { ...DEFAULT_AI_MODEL_PREFS };
  }
}

export async function saveAiModelPrefs(prefs, storage = null) {
  const next = normalizeAiModelPrefs(prefs);
  const store = resolveStorage(storage);
  if (store && typeof store.set === "function") {
    await store.set({ [AI_MODEL_PREFS_KEY]: next });
  }
  return next;
}

export async function resetAiModelPrefs(storage = null) {
  return saveAiModelPrefs(DEFAULT_AI_MODEL_PREFS, storage);
}

export const LIGHT_AI_TASKS = Object.freeze(
  new Set(["summary", "translate", "quick_query"]),
);

export const HEAVY_AI_TASKS = Object.freeze(
  new Set([
    "selector_repair",
    "recipe_generate",
    "monitor_generate",
    "monitor_repair",
  ]),
);

export const UNTRUSTED_AI_TASKS = Object.freeze(
  new Set([
    "selector_repair",
    "recipe_generate",
    "monitor_generate",
    "monitor_repair",
    "web_content",
  ]),
);

// selectAiBusTier classifies a taskType into "fast" | "strong" | "auto".
export function selectAiBusTier(taskType = "") {
  const task = String(taskType || "").trim().toLowerCase();
  if (HEAVY_AI_TASKS.has(task)) return "strong";
  if (LIGHT_AI_TASKS.has(task)) return "fast";
  return "auto";
}

// selectAiBusModel maps task complexity (plus optional user tier preferences) to a concrete model or tier alias.
export function selectAiBusModel(taskType = "", explicitModel = "", prefs = null) {
  const manual = String(explicitModel || "").trim();
  if (manual && (VALID_MODELS.has(manual) || SAFE_MODEL_ID_RE.test(manual))) {
    return manual;
  }
  const normPrefs = prefs ? normalizeAiModelPrefs(prefs) : null;
  const tier = selectAiBusTier(taskType);
  if (tier === "strong") {
    return (normPrefs && normPrefs.strongModel) || AI_BUS_MODELS.STRONG;
  }
  if (tier === "fast") {
    return (normPrefs && normPrefs.fastModel) || AI_BUS_MODELS.FAST;
  }
  return AI_BUS_MODELS.AUTO;
}

// computeFastTierMaxTokens scales max_tokens to input text length [256, 1024], unless explicitly overridden.
export function computeFastTierMaxTokens(inputLen = 0, overrideMaxTokens = 0) {
  const override = Number(overrideMaxTokens);
  if (Number.isFinite(override) && override > 0) {
    return Math.min(4096, Math.max(64, Math.floor(override)));
  }
  const len = Math.max(0, Number(inputLen) || 0);
  return Math.min(1024, Math.max(256, Math.ceil(len * 4)));
}

// isUntrustedAiTask returns true whenever the task processes external webpage/DOM/package content.
export function isUntrustedAiTask(taskType = "", explicitUntrusted = false) {
  if (explicitUntrusted === true) return true;
  const task = String(taskType || "").trim().toLowerCase();
  return UNTRUSTED_AI_TASKS.has(task);
}

// buildAiBusChatPayload constructs a normalized POST /api/ai-bus/chat body.
// Enforces untrusted_content=true & tool_mode="none" whenever external web/DOM/archive content is present.
export function buildAiBusChatPayload({
  message = "",
  messages = null,
  taskType = "",
  model = "",
  untrusted = false,
  toolMode = "",
  pageContext = null,
  history = [],
  attachments = [],
  prefs = null,
  maxTokens = 0,
  disableThinking = null,
} = {}) {
  const forceUntrusted = isUntrustedAiTask(taskType, untrusted);
  const tier = selectAiBusTier(taskType);
  const normPrefs = prefs ? normalizeAiModelPrefs(prefs) : null;
  const chosenModel = selectAiBusModel(taskType, model, normPrefs);
  const payload = {
    model: chosenModel,
    task_type: String(taskType || "chat").trim() || "chat",
  };

  if (Array.isArray(messages) && messages.length > 0) {
    payload.messages = messages;
    const lastUser = [...messages].reverse().find((m) => m && m.role === "user");
    if (lastUser && typeof lastUser.content === "string") {
      payload.message = lastUser.content;
    }
  } else {
    const text = String(message || "");
    payload.message = text;
    payload.messages = [{ role: "user", content: text }];
  }

  if (pageContext && typeof pageContext === "object") {
    payload.page_context = pageContext;
  }
  if (Array.isArray(history) && history.length > 0) {
    payload.history = history.slice(-12);
  }
  if (Array.isArray(attachments) && attachments.length > 0) {
    payload.attachments = attachments;
  }

  const parsedMaxTokens = Number(maxTokens);
  if (Number.isFinite(parsedMaxTokens) && parsedMaxTokens > 0) {
    payload.max_tokens = Math.min(4096, Math.max(64, Math.floor(parsedMaxTokens)));
  }

  const shouldDisableThinking =
    typeof disableThinking === "boolean"
      ? disableThinking
      : tier === "fast" && (normPrefs ? normPrefs.fastDisableThinking !== false : true);
  if (shouldDisableThinking) {
    payload.reasoning_effort = "none";
    payload.thinking = { type: "disabled" };
  }

  if (forceUntrusted) {
    // Hard isolation gate: physically strip all control-plane and local agent tool handles.
    payload.untrusted_content = true;
    payload.tool_mode = "none";
  } else {
    payload.untrusted_content = false;
    if (toolMode) payload.tool_mode = String(toolMode).trim();
  }

  return payload;
}

// extractAiBusReplyText extracts plain text reply across /api/ai-bus/chat, /v1/chat/completions,
// and legacy /api/ext/ai-chat response shapes (including array content parts & nested data).
export function extractAiBusReplyText(res) {
  if (!res) return "";
  if (typeof res === "string") return formatReadableText(res, { fallback: "" });
  if (typeof res !== "object") return "";
  if (res.reply !== undefined && res.reply !== null) {
    const t = formatReadableText(res.reply, { fallback: "" });
    if (t) return t;
  }
  if (Array.isArray(res.choices) && res.choices[0]) {
    const c = res.choices[0];
    if (c && typeof c === "object") {
      if (c.message && c.message.content !== undefined) {
        const t = formatReadableText(c.message.content, { fallback: "" });
        if (t) return t;
      }
      if (c.text !== undefined) {
        const t = formatReadableText(c.text, { fallback: "" });
        if (t) return t;
      }
    }
  }
  for (const key of ["content", "text", "output", "message", "data", "result"]) {
    if (res[key] !== undefined && res[key] !== null) {
      const t = formatReadableText(res[key], { fallback: "" });
      if (t) return t;
    }
  }
  return "";
}

// sendUntrustedAiBusChat is the mandatory single entry for all webpage/DOM/archive AI calls.
// It ALWAYS forces untrusted_content: true and tool_mode: "none" (ignoring any caller attempt to enable tools).
export async function sendUntrustedAiBusChat(
  {
    message,
    messages = null,
    taskType = "web_content",
    model = "",
    pageContext = null,
    timeoutMs,
    maxTokens = 0,
    selectedLen = 0,
    disableThinking = null,
    stream = false,
    onDelta = null,
    onStatus = null,
    onMeta = null,
  } = {},
  { cfg = null, postFn = postAiBusChat, prefs = null, storage = null } = {},
) {
  const resolvedPrefs = prefs ? normalizeAiModelPrefs(prefs) : await loadAiModelPrefs(storage);
  const tier = selectAiBusTier(taskType);
  const effectiveMaxTokens =
    maxTokens > 0
      ? maxTokens
      : tier === "fast"
        ? computeFastTierMaxTokens(selectedLen || String(message || "").length)
        : 0;
  const effectiveTimeoutMs =
    Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) > 0
      ? Number(timeoutMs)
      : tier === "fast"
        ? AI_FAST_TIMEOUT_MS
        : AI_STRONG_TIMEOUT_MS;

  const payload = buildAiBusChatPayload({
    message,
    messages,
    taskType,
    model,
    untrusted: true,
    toolMode: "none",
    pageContext,
    prefs: resolvedPrefs,
    maxTokens: effectiveMaxTokens,
    disableThinking,
  });
  // Double-lock invariant before network dispatch.
  payload.untrusted_content = true;
  payload.tool_mode = "none";

  const postOpts = {
    timeoutMs: effectiveTimeoutMs,
  };
  if (stream) postOpts.stream = true;
  if (typeof onDelta === "function") postOpts.onDelta = onDelta;
  if (typeof onStatus === "function") postOpts.onStatus = onStatus;
  if (typeof onMeta === "function") postOpts.onMeta = onMeta;

  const res = await postFn(payload, cfg, postOpts);
  const reply = extractAiBusReplyText(res);
  const aiMeta = (res && res.aiMeta && typeof res.aiMeta === "object") ? res.aiMeta : null;
  const resolvedModel = String((res && res.model) || (aiMeta && aiMeta.model) || payload.model);
  const resolvedProvider = String((res && res.provider) || (aiMeta && aiMeta.provider) || "").trim();
  const resolvedProviderTier = String(
    (res && res.providerTier) || (aiMeta && aiMeta.providerTier) || "",
  ).trim();
  const resolvedCacheHit = Boolean(
    (res && res.cacheHit) || (aiMeta && aiMeta.cacheHit),
  );
  const resolvedUsage = (res && res.usage) || (aiMeta && aiMeta.usage) || null;

  return {
    ...(res && typeof res === "object" ? res : {}),
    ok: true,
    reply,
    model: resolvedModel,
    requestedModel: payload.model,
    tier,
    provider: resolvedProvider,
    providerTier: resolvedProviderTier,
    cacheHit: resolvedCacheHit,
    usage: resolvedUsage,
    aiMeta: {
      model: resolvedModel,
      provider: resolvedProvider,
      providerTier: resolvedProviderTier,
      cacheHit: resolvedCacheHit,
      usage: resolvedUsage,
    },
    untrusted_content: true,
    tool_mode: "none",
  };
}

// getUnifiedAiBusStatus queries GET /api/ai-bus/status (with fallback to /api/ext/ai-status)
// and normalizes readiness, active route, vision support, and roaming compatibility.
export async function getUnifiedAiBusStatus({ cfg = null, fetchFn = fetchAiBusStatus } = {}) {
  const raw = await fetchFn(cfg);
  const ready = Boolean(raw && (raw.ready || raw.available || (raw.tier && raw.tier !== "l3_web_only")));
  const tier = String((raw && raw.tier) || (ready ? "l1_bus" : "l3_web_only"));
  const mode = String(
    (raw && raw.mode) ||
      (tier === "l1_bus" || tier === "l1_host" ? "l1_host" : ready ? "l2_cloud" : "l3_web_only"),
  );
  return {
    ...(raw && typeof raw === "object" ? raw : {}),
    ready,
    tier,
    mode,
    supportsVision: Boolean(raw && (raw.supports_vision ?? raw.supportsVision ?? true)),
    roamingCompatible: true,
  };
}

export { shouldPreservePairingOnError };
