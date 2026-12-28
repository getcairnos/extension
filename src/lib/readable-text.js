// Unified human-readable text & error extraction utilities (v4.2.1).
// Prevents "[object Object]" from ever appearing in Shadow DOM overlays, toasts,
// popup/sidepanel error boxes, or RouterError messages across all API response shapes.

const BOGUS_OBJECT_RE = /^\[object\s+[A-Za-z0-9_]+\]$/;

function isBogusObjectString(str) {
  return BOGUS_OBJECT_RE.test(String(str || "").trim());
}

function compactJsonSnippet(value, maxLen = 240) {
  try {
    const raw = JSON.stringify(value);
    if (!raw || raw === "{}" || raw === "[]" || raw === "null" || raw === '""') return "";
    return raw.length > maxLen ? `${raw.slice(0, Math.max(0, maxLen - 1))}…` : raw;
  } catch {
    return "";
  }
}

function extractTextInternal(value, seen, depth, preferError) {
  if (value === null || value === undefined) return "";
  if (depth > 6) return "";

  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed && !isBogusObjectString(trimmed) ? trimmed : "";
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? String(value) : "";
  }
  if (typeof value === "boolean") {
    return String(value);
  }
  if (typeof value !== "object") {
    return "";
  }

  if (seen.has(value)) return "";
  seen.add(value);

  if (Array.isArray(value)) {
    const parts = [];
    for (const item of value) {
      const text = extractTextInternal(item, seen, depth + 1, preferError);
      if (text) parts.push(text);
    }
    return parts.join("\n").trim();
  }

  // Error instances: check own message first, then nested structured fields.
  if (value instanceof Error) {
    const msg = extractTextInternal(value.message, seen, depth + 1, true);
    if (msg) return msg;
    for (const key of ["error", "detail", "reason", "cause"]) {
      if (key in value) {
        const sub = extractTextInternal(value[key], seen, depth + 1, true);
        if (sub) return sub;
      }
    }
    return "";
  }

  // Standard compatible / AI-Bus choices shape: { choices: [{ message: { content }, text }] }
  if (!preferError && Array.isArray(value.choices) && value.choices.length > 0) {
    const first = value.choices[0];
    if (first && typeof first === "object") {
      if (first.message && typeof first.message === "object") {
        const mc = extractTextInternal(first.message.content, seen, depth + 1, false);
        if (mc) return mc;
      }
      const ct = extractTextInternal(first.text, seen, depth + 1, false);
      if (ct) return ct;
    }
  }

  const orderedKeys = preferError
    ? ["message", "detail", "error", "reason", "description", "errors", "msg", "text", "content", "summary", "code"]
    : ["reply", "text", "content", "output", "summary", "message", "detail", "data", "result", "error", "reason", "description"];

  for (const key of orderedKeys) {
    if (Object.prototype.hasOwnProperty.call(value, key)) {
      const candidate = value[key];
      if (candidate === null || candidate === undefined) continue;
      if (key === "code") {
        if (typeof candidate === "string" || (typeof candidate === "number" && Number.isFinite(candidate))) {
          const codeStr = String(candidate).trim();
          if (codeStr) return `错误码：${codeStr}`;
        }
        continue;
      }
      // Skip boolean/number flags (e.g. { error: true, reason: "..." } or { error: false, data: "..." })
      if (typeof candidate === "boolean" || typeof candidate === "number") {
        continue;
      }
      const extracted = extractTextInternal(candidate, seen, depth + 1, preferError || key === "error" || key === "errors");
      if (extracted) return extracted;
    }
  }

  // Fallback: compact JSON snippet for unknown non-empty objects (never "[object Object]").
  return compactJsonSnippet(value, 240);
}

/**
 * Extracts clean human-readable text from any string, content-part array, AI response, or object.
 * Never returns "[object Object]".
 */
export function formatReadableText(value, { fallback = "", maxLen = 16000 } = {}) {
  const cap = Math.max(1, Number(maxLen) || 16000);
  const extracted = extractTextInternal(value, new WeakSet(), 0, false);
  const text = extracted || String(fallback || "").trim();
  if (!text || isBogusObjectString(text)) return "";
  return text.length > cap ? `${text.slice(0, Math.max(0, cap - 1))}…` : text;
}

/**
 * Extracts a clean human-readable error message from Error, RouterError, nested `{ error: { message } }`,
 * `{ detail }`, `{ errors: [...] }`, or arbitrary objects.
 * Never returns "[object Object]".
 */
export function formatReadableError(err, fallback = "操作失败，请稍后重试", { maxLen = 400 } = {}) {
  const cap = Math.max(1, Number(maxLen) || 400);
  const safeFallback =
    fallback === undefined || fallback === null ? "操作失败，请稍后重试" : String(fallback).trim();
  const extracted = extractTextInternal(err, new WeakSet(), 0, true);
  if (!extracted || isBogusObjectString(extracted)) {
    return safeFallback.slice(0, cap);
  }
  return extracted.length > cap ? `${extracted.slice(0, Math.max(0, cap - 1))}…` : extracted;
}
