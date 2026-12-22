import { buildVaultChecklistItems, parseVaultBlockedParams } from "../lib/ai-vault.js";

const $ = (id) => document.getElementById(id);

function showStatus(title, text) {
  const box = $("blockedStatusBox");
  const err = $("blockedError");
  if (err) err.hidden = true;
  if (!box) return;
  $("blockedStatusTitle").textContent = title;
  $("blockedStatusText").textContent = text;
  box.hidden = false;
}

function showError(msg) {
  const box = $("blockedStatusBox");
  const err = $("blockedError");
  if (box) box.hidden = true;
  if (!err) return;
  err.textContent = msg;
  err.hidden = false;
}

async function copyText(text) {
  if (!text) return false;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      /* fallback below */
    }
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return Boolean(ok);
  } catch {
    return false;
  }
}

function renderGuardChecklist(items) {
  const el = $("vaultGuardChecklist");
  if (!el) return;
  el.replaceChildren();
  for (const item of Array.isArray(items) ? items : []) {
    const row = document.createElement("div");
    row.className = "vault-guard-check-item";
    row.dataset.checkKey = item.key;
    row.title = item.title || "";

    const left = document.createElement("span");
    left.className = "vault-guard-check-left";
    const dot = document.createElement("span");
    dot.className = `vault-guard-dot ${item.tone}`;
    dot.setAttribute("aria-hidden", "true");
    const label = document.createElement("span");
    label.className = "vault-guard-label";
    label.textContent = item.label;
    left.append(dot, label);

    const val = document.createElement("span");
    val.className = `vault-guard-val ${item.tone}`;
    val.textContent = item.text;

    row.append(left, val);
    el.appendChild(row);
  }
}

async function loadGuardChecklist(reason) {
  const notificationsAvailable = Boolean(
    typeof chrome !== "undefined" && chrome.notifications && typeof chrome.notifications.create === "function",
  );
  // Render sensible baseline immediately so there is zero layout jump.
  renderGuardChecklist(
    buildVaultChecklistItems({
      settings: { enabled: true, strictWhitelistOnly: reason === "not_whitelisted" },
      dnr: { ok: true, ruleCount: 1 },
      extScan: { granted: false, enabledCount: 0 },
      notificationsAvailable,
    }),
  );

  if (typeof chrome === "undefined" || !chrome.runtime || typeof chrome.runtime.sendMessage !== "function") {
    return;
  }
  try {
    const synced = await chrome.runtime.sendMessage({ type: "vault-sync", forceProfile: false });
    if (synced && synced.ok) {
      let isIncognitoWindow = false;
      if (chrome.tabs && typeof chrome.tabs.getCurrent === "function") {
        const curTab = await chrome.tabs.getCurrent().catch(() => null);
        isIncognitoWindow = Boolean(curTab && curTab.incognito);
      }
      renderGuardChecklist(
        buildVaultChecklistItems({
          settings: synced.settings,
          health: synced.health,
          dnr: synced.dnr,
          extScan: synced.extScan,
          isIncognitoWindow,
          notificationsAvailable,
        }),
      );
    }
  } catch {
    /* keep baseline render */
  }
}

function init() {
  const { safeUrl, host, reason } = parseVaultBlockedParams(window.location.href);
  loadGuardChecklist(reason).catch(() => {});

  if (reason === "not_whitelisted") {
    $("blockedTitle").textContent = "已为您拦截非白名单访问";
    $("blockedReasonText").textContent = "严格仅放行白名单模式（仅放行海外 AI 与必要鉴权/支付域名）";
    $("blockedMessage").textContent =
      "当前窗口已开启「严格仅放行白名单模式」。为确保高价值 AI 账号环境 100% 纯净，非白名单网站已在发包前底层拦截，未发送任何网络请求。";
  } else {
    $("blockedTitle").textContent = "已为您拦截国内站点访问";
    $("blockedReasonText").textContent = "国内高频误触站点防关联拦截";
  }

  $("blockedDomain").textContent = host || "未提供有效域名";
  $("blockedUrlCode").textContent = safeUrl || "未检测到有效 HTTP/HTTPS 网址";

  const copyBtn = $("copyUrlBtn");
  const allowBtn = $("allowSessionBtn");
  const backBtn = $("goBackBtn");

  if (!safeUrl) {
    copyBtn.disabled = true;
    allowBtn.disabled = true;
  }

  copyBtn.addEventListener("click", async () => {
    if (!safeUrl) return;
    const ok = await copyText(safeUrl);
    if (ok) {
      copyBtn.textContent = "已复制链接 ✓";
      showStatus("链接已复制到剪贴板", "请切换到日常浏览器窗口粘贴打开，保持当前 AI 安全舱纯净。");
      setTimeout(() => {
        copyBtn.textContent = "一键复制链接去日常浏览器打开";
      }, 2400);
    } else {
      showError("复制失败，请手动选中上方网址复制。");
    }
  });

  allowBtn.addEventListener("click", async () => {
    if (!safeUrl || !host) return;
    allowBtn.disabled = true;
    allowBtn.textContent = "正在更新放行规则…";
    try {
      const resp =
        typeof chrome !== "undefined" && chrome.runtime && typeof chrome.runtime.sendMessage === "function"
          ? await chrome.runtime.sendMessage({
              type: "vault-allow-session-domain",
              domain: host,
            })
          : { ok: false, error: "当前处于独立预览模式，请在已加载的浏览器助手插件中操作。" };

      if (!resp || !resp.ok) {
        throw new Error((resp && resp.error) || "更新放行白名单失败");
      }
      showStatus("已加入本次放行白名单", `正在为您放行 ${host} 并打开原网页（关闭浏览器后自动失效）…`);
      window.location.replace(safeUrl);
    } catch (err) {
      allowBtn.disabled = false;
      allowBtn.textContent = "加入本次放行白名单";
      showError((err && err.message) || "加入白名单失败，请重试。");
    }
  });

  backBtn.addEventListener("click", () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.close();
    }
  });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init, { once: true });
} else {
  init();
}
