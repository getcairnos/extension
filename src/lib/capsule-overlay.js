// Self-contained functions injected via chrome.scripting.executeScript into inspected pages.
// IMPORTANT: Each exported function must remain strictly self-contained (no outer closures).

// Lightweight DOM probe: checks whether the page currently renders a visible password input.
export function detectPasswordFieldInPage() {
  try {
    const inputs = document.querySelectorAll('input[type="password"]');
    for (const el of inputs) {
      if (!el || typeof el.getBoundingClientRect !== "function") continue;
      const rect = el.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) continue;
      const style = window.getComputedStyle(el);
      if (style.display === "none" || style.visibility === "hidden" || Number(style.opacity) === 0) continue;
      return true;
    }
  } catch {
    /* ignore */
  }
  return false;
}

// Mounts or updates the isolated Shadow DOM exit-IP capsule in the bottom-right corner.
export function mountCairnCapsule(payload) {
  if (!payload || !document || !document.documentElement) return { mounted: false };

  const HOST_ID = "cairn-exit-capsule-host";
  const isAlert = payload.priority === "alert";
  const hostKey = String(payload.host || "").toLowerCase();

  // Respect user's per-page dismiss unless escalated to a high-priority alert.
  if (!isAlert && window.__cairnCapsuleDismissedHost === hostKey) {
    return { mounted: false, reason: "dismissed" };
  }

  let hostEl = document.getElementById(HOST_ID);
  if (!hostEl) {
    hostEl = document.createElement("div");
    hostEl.id = HOST_ID;
    hostEl.style.cssText = [
      "position: fixed !important",
      "right: 16px !important",
      "bottom: 16px !important",
      "z-index: 2147483647 !important",
      "pointer-events: auto !important",
      "margin: 0 !important",
      "padding: 0 !important",
      "border: 0 !important",
      "background: transparent !important",
    ].join("; ");
    document.documentElement.appendChild(hostEl);
  }

  const shadow = hostEl.shadowRoot || hostEl.attachShadow({ mode: "open" });
  const themePref = payload.theme === "light" || payload.theme === "dark" ? payload.theme : "auto";
  if (themePref === "light" || themePref === "dark") {
    hostEl.setAttribute("data-theme", themePref);
  } else {
    hostEl.removeAttribute("data-theme");
  }

  const tone = payload.tone || (isAlert ? "warn" : "ok");
  const dotColor =
    tone === "danger" ? "#e5484d" : tone === "warn" ? "#ffb224" : tone === "ok" ? "#30a46c" : "#2563eb";
  const dotColorDark =
    tone === "danger" ? "#e5484d" : tone === "warn" ? "#ffb224" : tone === "ok" ? "#30a46c" : "#4d8eff";
  const borderLight =
    tone === "danger"
      ? "rgba(229, 72, 77, 0.36)"
      : tone === "warn"
        ? "rgba(180, 83, 9, 0.34)"
        : "#e2e8f0";
  const borderDark =
    tone === "danger"
      ? "rgba(255, 99, 105, 0.44)"
      : tone === "warn"
        ? "rgba(255, 197, 61, 0.44)"
        : "#283042";
  const bgLight =
    tone === "danger"
      ? "rgba(255, 250, 250, 0.97)"
      : tone === "warn"
        ? "rgba(255, 252, 245, 0.97)"
        : "rgba(255, 255, 255, 0.96)";
  const bgDark =
    tone === "danger"
      ? "rgba(28, 14, 18, 0.95)"
      : tone === "warn"
        ? "rgba(28, 22, 14, 0.95)"
        : "rgba(17, 19, 24, 0.94)";
  const badgeBgLight =
    tone === "danger"
      ? "rgba(229, 72, 77, 0.12)"
      : tone === "warn"
        ? "rgba(255, 178, 36, 0.16)"
        : tone === "ok"
          ? "rgba(4, 120, 87, 0.12)"
          : "rgba(37, 99, 235, 0.11)";
  const badgeBgDark =
    tone === "danger"
      ? "rgba(229, 72, 77, 0.18)"
      : tone === "warn"
        ? "rgba(255, 178, 36, 0.18)"
        : tone === "ok"
          ? "rgba(48, 164, 108, 0.18)"
          : "rgba(77, 142, 255, 0.18)";
  const badgeTextLight =
    tone === "danger" ? "#b91c1c" : tone === "warn" ? "#b45309" : tone === "ok" ? "#047857" : "#1d4ed8";
  const badgeTextDark =
    tone === "danger" ? "#ff6369" : tone === "warn" ? "#ffc53d" : tone === "ok" ? "#57c26c" : "#e2e8f0";

  const country = String(payload.country || "").trim();
  const exitIp = String(payload.exitIp || "").trim();
  const city = String(payload.city || "").trim();
  const ipType = String(payload.ipType || "").trim();
  const slotLabel = String(payload.slotLabel || "").trim() || (payload.decision === "direct" ? "本地直连" : "默认线路");
  const latencyMs = Number(payload.latencyMs) || 0;
  const statusText = String(payload.statusText || "").trim();
  const changeBanner = String(payload.changeBanner || "").trim();

  const darkVars = `
      color-scheme: dark;
      --cap-bg: ${bgDark};
      --cap-border: ${borderDark};
      --cap-shadow: 0 10px 28px rgba(0, 0, 0, 0.42), 0 2px 6px rgba(0, 0, 0, 0.26);
      --cap-text: #f8fafc;
      --cap-text-2: #e2e8f0;
      --cap-meta: #cbd5e1;
      --cap-muted: #9aa3b2;
      --cap-sep: #7a869a;
      --cap-dot: ${dotColorDark};
      --cap-badge-bg: ${badgeBgDark};
      --cap-badge-text: ${badgeTextDark};
      --cap-btn-bg: rgba(255, 255, 255, 0.07);
      --cap-btn-border: rgba(148, 163, 184, 0.30);
      --cap-btn-text: #ffffff;
      --cap-btn-hover-bg: rgba(77, 142, 255, 0.22);
      --cap-btn-hover-border: rgba(77, 142, 255, 0.55);
      --cap-act-bg: rgba(255, 255, 255, 0.06);
      --cap-act-border: rgba(148, 163, 184, 0.28);
      --cap-act-text: #e2e8f0;
      --cap-act-hover-bg: rgba(255, 255, 255, 0.16);
      --cap-act-hover-border: rgba(226, 232, 240, 0.55);
      --cap-ico-hover-bg: rgba(255, 255, 255, 0.12);
      --cap-ico-hover-text: #ffffff;
  `;

  const style = document.createElement("style");
  style.textContent = `
    :host {
      all: initial;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans SC", system-ui, sans-serif;
      color-scheme: light;
      --cap-bg: ${bgLight};
      --cap-border: ${borderLight};
      --cap-shadow: 0 10px 30px -6px rgba(9, 9, 11, 0.16), 0 4px 12px rgba(9, 9, 11, 0.08);
      --cap-text: #0f172b;
      --cap-text-2: #0f172b;
      --cap-meta: #2d384d;
      --cap-muted: #526075;
      --cap-sep: #94a3b9;
      --cap-dot: ${dotColor};
      --cap-badge-bg: ${badgeBgLight};
      --cap-badge-text: ${badgeTextLight};
      --cap-btn-bg: #f8fafc;
      --cap-btn-border: #cbd5e1;
      --cap-btn-text: #0f172b;
      --cap-btn-hover-bg: rgba(37, 99, 235, 0.11);
      --cap-btn-hover-border: rgba(37, 99, 235, 0.36);
      --cap-act-bg: #f8fafc;
      --cap-act-border: #cbd5e1;
      --cap-act-text: #0f172b;
      --cap-act-hover-bg: #e2e8f0;
      --cap-act-hover-border: #cbd5e1;
      --cap-ico-hover-bg: #f1f5f9;
      --cap-ico-hover-text: #0f172b;
    }
    @media (prefers-color-scheme: dark) {
      :host(:not([data-theme="light"])) {${darkVars}}
    }
    :host([data-theme="dark"]) {${darkVars}}
    * { box-sizing: border-box; }
    .wrap {
      color: var(--cap-text);
      background: var(--cap-bg);
      border: 1px solid var(--cap-border);
      border-radius: 10px;
      box-shadow: var(--cap-shadow);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      padding: 10px 12px;
      min-width: 256px;
      max-width: 380px;
      font-size: 12px;
      line-height: 1.4;
      user-select: none;
      -webkit-font-smoothing: antialiased;
    }
    .wrap.collapsed {
      min-width: 0;
      padding: 6px;
      border-radius: 999px;
      cursor: pointer;
    }
    .dot-btn {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      border: 0;
      background: transparent;
      color: var(--cap-text);
      font: inherit;
      padding: 0 4px 0 2px;
      cursor: pointer;
    }
    .dot {
      width: 8px;
      height: 8px;
      border-radius: 999px;
      background: var(--cap-dot);
      box-shadow: 0 0 0 3px color-mix(in srgb, var(--cap-dot) 22%, transparent);
      flex-shrink: 0;
    }
    .alert-bar {
      margin-bottom: 8px;
      padding: 5px 8px;
      border-radius: 6px;
      background: var(--cap-badge-bg);
      color: var(--cap-badge-text);
      font-weight: 500;
      font-size: 11px;
      word-break: break-all;
    }
    .row {
      display: flex;
      align-items: center;
      gap: 6px;
      min-width: 0;
      min-height: 24px;
    }
    .row + .row {
      margin-top: 4px;
    }
    .row-main {
      justify-content: space-between;
    }
    .line1-left {
      display: flex;
      align-items: center;
      gap: 6px;
      min-width: 0;
      flex: 1 1 auto;
      overflow: hidden;
    }
    .cc {
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.02em;
      color: var(--cap-text-2);
      flex-shrink: 0;
    }
    .ip-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      height: 22px;
      border: 1px solid var(--cap-btn-border);
      background: var(--cap-btn-bg);
      color: var(--cap-btn-text);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-variant-numeric: tabular-nums;
      font-size: 11px;
      font-weight: 500;
      line-height: 1;
      padding: 0 7px;
      border-radius: 6px;
      cursor: pointer;
      white-space: nowrap;
      transition: background-color 0.15s ease, border-color 0.15s ease;
    }
    .ip-btn:hover {
      background: var(--cap-btn-hover-bg);
      border-color: var(--cap-btn-hover-border);
    }
    .meta {
      color: var(--cap-meta);
      font-size: 12px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      min-width: 0;
    }
    .sep {
      color: var(--cap-sep);
      flex-shrink: 0;
    }
    .status-pill {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      height: 22px;
      padding: 0 8px;
      border-radius: 999px;
      background: var(--cap-badge-bg);
      color: var(--cap-badge-text);
      font-size: 11px;
      font-weight: 500;
      line-height: 1;
      white-space: nowrap;
      flex-shrink: 0;
    }
    .lat {
      color: var(--cap-muted);
      font-size: 11px;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
      flex-shrink: 0;
    }
    .acts {
      display: flex;
      align-items: center;
      gap: 4px;
      flex-shrink: 0;
      margin-left: auto;
    }
    .act-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      height: 22px;
      border: 1px solid var(--cap-act-border);
      background: var(--cap-act-bg);
      color: var(--cap-act-text);
      font-size: 11px;
      font-weight: 500;
      line-height: 1;
      padding: 0 8px;
      border-radius: 6px;
      cursor: pointer;
      white-space: nowrap;
    }
    .act-btn:hover {
      background: var(--cap-act-hover-bg);
      border-color: var(--cap-act-hover-border);
    }
    .icon-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 22px;
      height: 22px;
      border: 0;
      background: transparent;
      color: var(--cap-muted);
      font-size: 13px;
      line-height: 1;
      padding: 0;
      border-radius: 6px;
      cursor: pointer;
    }
    .icon-btn:hover {
      color: var(--cap-ico-hover-text);
      background: var(--cap-ico-hover-bg);
    }
  `;

  const wrap = document.createElement("div");
  wrap.className = "wrap";

  function renderExpanded() {
    wrap.className = "wrap";
    wrap.replaceChildren();

    if (changeBanner) {
      const alertBar = document.createElement("div");
      alertBar.className = "alert-bar";
      alertBar.textContent = changeBanner;
      wrap.appendChild(alertBar);
    }

    // Row 1: status dot + country + exit IP (click to copy) + city/ipType + collapse/close buttons
    const row1 = document.createElement("div");
    row1.className = "row row-main";

    const left1 = document.createElement("div");
    left1.className = "line1-left";

    const dot = document.createElement("span");
    dot.className = "dot";
    left1.appendChild(dot);

    if (country) {
      const ccEl = document.createElement("span");
      ccEl.className = "cc";
      ccEl.textContent = country;
      left1.appendChild(ccEl);
    }

    if (exitIp) {
      const ipBtn = document.createElement("button");
      ipBtn.type = "button";
      ipBtn.className = "ip-btn";
      ipBtn.textContent = exitIp;
      ipBtn.title = "点击复制出口 IP";
      ipBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(exitIp).then(
            () => {
              ipBtn.textContent = "已复制";
              setTimeout(() => {
                ipBtn.textContent = exitIp;
              }, 1200);
            },
            () => {},
          );
        }
      });
      left1.appendChild(ipBtn);
    }

    const tailMeta = [city, ipType].filter(Boolean).join(" · ");
    if (tailMeta) {
      const metaEl = document.createElement("span");
      metaEl.className = "meta";
      metaEl.textContent = tailMeta;
      metaEl.title = tailMeta;
      left1.appendChild(metaEl);
    }

    const ctrl = document.createElement("div");
    ctrl.className = "acts";

    const minBtn = document.createElement("button");
    minBtn.type = "button";
    minBtn.className = "icon-btn";
    minBtn.textContent = "−";
    minBtn.title = "收起成圆点";
    minBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      renderCollapsed();
    });

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "icon-btn";
    closeBtn.textContent = "×";
    closeBtn.title = "关闭当前页提示";
    closeBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      window.__cairnCapsuleDismissedHost = hostKey;
      hostEl.remove();
    });

    ctrl.append(minBtn, closeBtn);
    row1.append(left1, ctrl);
    wrap.appendChild(row1);

    // Row 2: slot label + latency + consistency badge + verify button
    const row2 = document.createElement("div");
    row2.className = "row";

    const slotEl = document.createElement("span");
    slotEl.className = "meta";
    slotEl.textContent = slotLabel;
    slotEl.title = slotLabel;
    row2.appendChild(slotEl);

    if (latencyMs > 0) {
      const latEl = document.createElement("span");
      latEl.className = "lat";
      latEl.textContent = `${latencyMs} ms`;
      row2.appendChild(latEl);
    }

    if (statusText) {
      const stEl = document.createElement("span");
      stEl.className = "status-pill";
      stEl.textContent = statusText;
      row2.appendChild(stEl);
    }

    const verifyActs = document.createElement("div");
    verifyActs.className = "acts";
    const verifyBtn = document.createElement("button");
    verifyBtn.type = "button";
    verifyBtn.className = "act-btn";
    verifyBtn.textContent = "去路由器核验";
    verifyBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      try {
        chrome.runtime.sendMessage({ type: "open-router-verify", loc: payload.ruleLocator || null });
      } catch {
        /* ignore */
      }
    });
    verifyActs.appendChild(verifyBtn);
    row2.appendChild(verifyActs);
    wrap.appendChild(row2);
  }

  function renderCollapsed() {
    wrap.className = "wrap collapsed";
    wrap.replaceChildren();
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "dot-btn";
    const brandPrefix = String(payload.brandName || "").trim();
    btn.title = [country, exitIp, slotLabel, statusText].filter(Boolean).join(" · ") || `展开${brandPrefix || "路由器"}出口信息`;
    const dot = document.createElement("span");
    dot.className = "dot";
    btn.appendChild(dot);
    if (country) {
      const cc = document.createElement("span");
      cc.className = "cc";
      cc.textContent = country;
      btn.appendChild(cc);
    }
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      renderExpanded();
    });
    wrap.appendChild(btn);
  }

  shadow.replaceChildren(style, wrap);
  renderExpanded();
  return { mounted: true, priority: payload.priority };
}
