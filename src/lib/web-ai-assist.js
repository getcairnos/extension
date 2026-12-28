// L3 zero-key web AI assistance: strictly redacted diagnostic context builder + web AI target.
// Security invariant: NEVER auto-submits or presses Enter; 100% human-confirmed send, with clipboard fallback.

export const WEB_AI_PLATFORMS = Object.freeze({
  deepseek: Object.freeze({
    id: "deepseek",
    label: "DeepSeek",
    url: "https://chat.deepseek.com/",
    origin: "https://chat.deepseek.com",
    matchUrls: ["https://chat.deepseek.com/*"],
    inputSelectors: [
      "textarea#chat-input",
      'textarea[placeholder*="DeepSeek"]',
      'textarea[placeholder*="发送消息"]',
      'div[contenteditable="true"][role="textbox"]',
      "textarea",
    ],
  }),
});

export const WEB_AI_PLATFORM_LIST = Object.freeze([
  WEB_AI_PLATFORMS.deepseek,
]);

const SENSITIVE_QUERY_PARAM_RE =
  /^(?:token|access_token|refresh_token|id_token|bridge_token|mcp_token|ext_token|auth|auth_token|api_key|apikey|key|secret|client_secret|password|passwd|pwd|pass|session|session_id|sid|cookie|jwt|sig|signature|code|credential)$/i;

export function redactSecrets(rawText, extraSecrets = []) {
  let out = String(rawText || "");
  if (!out) return "";
  // Strip Bearer tokens, sk-* API keys, and inline user:pass@ credentials.
  out = out.replace(/Bearer\s+[A-Za-z0-9._\-+/=]{8,}/gi, "Bearer [REDACTED]");
  out = out.replace(/\bsk-[A-Za-z0-9_\-]{12,}\b/g, "[REDACTED]");
  out = out.replace(/(https?|socks5h?|socks):\/\/([^/\s:@]+):([^/\s@]+)@/gi, "$1://[REDACTED]@");
  for (const secret of extraSecrets || []) {
    const s = String(secret || "").trim();
    if (s.length >= 8) {
      out = out.split(s).join("[REDACTED]");
    }
  }
  return out;
}

export function sanitizeDiagnosticUrl(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) return "";
  try {
    const u = new URL(s);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    u.username = "";
    u.password = "";
    const kept = [];
    for (const [k, v] of u.searchParams.entries()) {
      if (SENSITIVE_QUERY_PARAM_RE.test(k) || /(?:token|key|secret|pass|auth|cookie|jwt|sig)/i.test(k)) {
        continue;
      }
      kept.push([k, v.length > 64 ? v.slice(0, 64) + "..." : v]);
    }
    u.search = "";
    for (const [k, v] of kept.slice(0, 8)) {
      u.searchParams.append(k, v);
    }
    u.hash = "";
    return redactSecrets(u.toString());
  } catch {
    return redactSecrets(s.split("?")[0]);
  }
}

export function buildWebAiDiagPrompt({
  question = "",
  host = "",
  url = "",
  title = "",
  routeSummary = "",
  l7Summary = "",
  routerDiagText = "",
  brandName = "成蹊",
  extraSecrets = [],
} = {}) {
  const cleanQuestion = redactSecrets(String(question || "").trim(), extraSecrets) || "帮我诊断并修复当前网页或网络异常";
  const safeUrl = sanitizeDiagnosticUrl(url);
  let resolvedHost = String(host || "").trim().toLowerCase();
  if (!resolvedHost && safeUrl) {
    try {
      resolvedHost = new URL(safeUrl).hostname.toLowerCase();
    } catch {
      resolvedHost = "";
    }
  }
  const safeTitle = redactSecrets(String(title || "").trim(), extraSecrets).slice(0, 120);
  const safeRoute = redactSecrets(String(routeSummary || "").trim(), extraSecrets);
  const safeL7 = redactSecrets(String(l7Summary || "").trim(), extraSecrets);
  const safeRouterDiag = redactSecrets(String(routerDiagText || "").trim(), extraSecrets);

  const lines = [
    "你好，请帮我诊断以下网页或网络异常（上下文已由AI浏览器助手自动脱敏，不含任何密钥或凭证）：",
    "",
    "【需要解决的问题】",
    cleanQuestion,
    "",
    "【当前网页信息】",
    `- 主域名：${resolvedHost || "未识别（非普通网页）"}`,
    `- 脱敏 URL：${safeUrl || "无"}`,
    `- 页面标题：${safeTitle || "无"}`,
    `- 当前分流策略：${safeRoute || "未知"}`,
    `- 最近异常反馈：${safeL7 || "暂无"}`,
    "",
    `【${String(brandName || "").trim() || "成蹊"}路由器诊断摘要（已脱敏）】`,
    safeRouterDiag || "- 路由器尚未配对或未返回详细摘要",
    "",
    "请基于以上信息分析可能原因（DNS 解析、路由策略、网络连通性、TLS 证书或目标站点异常），并给出清晰、可落地的排查与修复步骤。",
  ];

  return redactSecrets(lines.join("\n"), extraSecrets);
}
