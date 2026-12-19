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

  const tone = payload.tone || (isAlert ? "warn" : "ok");
  const dotColor =
    tone === "danger" ? "#e5484d" : tone === "warn" ? "#ffb224" : tone === "ok" ? "#30a46c" : "#4d8eff";
  const borderColor =
    tone === "danger"
      ? "rgba(255, 99, 105, 0.44)"
      : tone === "warn"
        ? "rgba(255, 197, 61, 0.44)"
        : "#283042";
  const bgGradient =
    tone === "danger"
      ? "rgba(28, 14, 18, 0.95)"
      : tone === "warn"
        ? "rgba(28, 22, 14, 0.95)"
        : "rgba(17, 19, 24, 0.94)";
  const badgeBg =
    tone === "danger"
      ? "rgba(229, 72, 77, 0.18)"
      : tone === "warn"
        ? "rgba(255, 178, 36, 0.18)"
        : tone === "ok"
          ? "rgba(48, 164, 108, 0.18)"
          : "rgba(77, 142, 255, 0.18)";
  const badgeText =
    tone === "danger" ? "#ff6369" : tone === "warn" ? "#ffc53d" : tone === "ok" ? "#57c26c" : "#e2e8f0";

  const country = String(payload.country || "").trim();
  const exitIp = String(payload.exitIp || "").trim();
  const city = String(payload.city || "").trim();
  const ipType = String(payload.ipType || "").trim();
  const slotLabel = String(payload.slotLabel || "").trim() || (payload.decision === "direct" ? "本地直连" : "默认线路");
  const latencyMs = Number(payload.latencyMs) || 0;
  const statusText = String(payload.statusText || "").trim();
  const changeBanner = String(payload.changeBanner || "").trim();

  const style = document.createElement("style");
  style.textContent = `
    :host { all: initial; font-family: system-ui, -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
    * { box-sizing: border-box; }
    .wrap {
      color: #f8fafc;
      background: ${bgGradient};
      border: 1px solid ${borderColor};
      border-radius: 10px;
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.36), 0 2px 6px rgba(0, 0, 0, 0.22);
      backdrop-filter: blur(10px);
      -webkit-backdrop-filter: blur(10px);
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
      color: #f8fafc;
      font: inherit;
      padding: 0 4px 0 2px;
      cursor: pointer;
    }
    .dot {
      width: 8px;
      height: 8px;
      border-radius: 999px;
      background: ${dotColor};
      box-shadow: 0 0 0 3px ${dotColor}33;
      flex-shrink: 0;
    }
    .alert-bar {
      margin-bottom: 8px;
      padding: 5px 8px;
      border-radius: 6px;
      background: ${badgeBg};
      color: ${badgeText};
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
      color: #e2e8f0;
      flex-shrink: 0;
    }
    .ip-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      height: 22px;
      border: 1px solid rgba(148, 163, 184, 0.3);
      background: rgba(255, 255, 255, 0.07);
      color: #ffffff;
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
      background: rgba(56, 189, 248, 0.22);
      border-color: rgba(56, 189, 248, 0.65);
    }
    .meta {
      color: #cbd5e1;
      font-size: 12px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      min-width: 0;
    }
    .sep {
      color: #7a869a;
      flex-shrink: 0;
    }
    .status-pill {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      height: 22px;
      padding: 0 8px;
      border-radius: 999px;
      background: ${badgeBg};
      color: ${badgeText};
      font-size: 11px;
      font-weight: 500;
      line-height: 1;
      white-space: nowrap;
      flex-shrink: 0;
    }
    .lat {
      color: #9aa3b2;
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
      border: 1px solid rgba(148, 163, 184, 0.28);
      background: rgba(255, 255, 255, 0.06);
      color: #e2e8f0;
      font-size: 11px;
      font-weight: 500;
      line-height: 1;
      padding: 0 8px;
      border-radius: 6px;
      cursor: pointer;
      white-space: nowrap;
    }
    .act-btn:hover {
      background: rgba(255, 255, 255, 0.16);
      border-color: rgba(226, 232, 240, 0.55);
    }
    .icon-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 22px;
      height: 22px;
      border: 0;
      background: transparent;
      color: #9aa3b2;
      font-size: 13px;
      line-height: 1;
      padding: 0;
      border-radius: 6px;
      cursor: pointer;
    }
    .icon-btn:hover {
      color: #ffffff;
      background: rgba(255, 255, 255, 0.12);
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
      ipBtn.title = "点击复制出口落地 IP";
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
    btn.title = [country, exitIp, slotLabel, statusText].filter(Boolean).join(" · ") || "展开成蹊出口信息";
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
