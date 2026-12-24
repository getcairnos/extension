// Pure mapping from a /api/ext/route-inspect result to the toolbar badge.

export const BADGE_COLORS = {
  slot: "#0f6e8c", // exit line: teal blue
  transit: "#6d4fc2", // transit direct: violet
  direct: "#2e8540", // local direct: green
  stop: "#c62828", // blocked / paused / exit pin tripped: red
  unknown: "#6b7280", // no line configured: gray
};

const MODE_LABELS = {
  global: "全局",
  cn_whitelist: "智能分流",
  split: "指定网站",
  paused: "暂停",
  unmanaged: "未纳管",
};

export function modeLabel(mode) {
  return MODE_LABELS[mode] || "未纳管";
}

export function scopeLabel(scope) {
  if (scope === "device") return "仅本机";
  if (scope === "global") return "全局";
  return "内置保护";
}

function lineCode(slot) {
  const cc = String((slot && (slot.exit_country || slot.country_code)) || "").trim().toUpperCase();
  if (/^[A-Z]{2}$/.test(cc)) return cc;
  const label = String((slot && slot.label) || "").trim();
  const ascii = label.replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  if (ascii) return ascii.slice(0, 3);
  return label ? Array.from(label).slice(0, 2).join("") : "出";
}

// exitSummary joins line label, exit country (unless the label already names it) and exit IP.
export function exitSummary(slot) {
  if (!slot) return "";
  const label = String(slot.label || slot.id || "").trim();
  const cc = String(slot.exit_country || "").trim().toUpperCase();
  const parts = [label];
  if (cc && !new RegExp(`(^|[^A-Z])${cc}([^A-Z]|$)`).test(label.toUpperCase())) parts.push(cc);
  if (slot.exit_ip) parts.push(slot.exit_ip);
  return parts.filter(Boolean).join(" · ");
}

// tierLabel describes the egress layer of a decision.
export function tierLabel(res) {
  switch (res && res.decision) {
    case "transit_direct":
      return "前置高速通道";
    case "slot":
      return "出口线路";
    case "direct":
      return res.ip_dependent ? "本地直连（按目的地址判定）" : "本地直连";
    case "blocked":
      return "已拦截";
    case "no_slot":
      return "尚未配置线路";
    default:
      return "未知";
  }
}

// badgeFor returns {text, color, title} for a route-inspect result; null clears the badge.
export function badgeFor(res) {
  if (!res || res.ok !== true) return null;
  const slot = res.slot || null;
  const tripped = slot && String(slot.pin_tripped || "").trim() !== "";
  const domain = res.normalized_domain || res.domain || "";
  const rule = (res.matched_rule && res.matched_rule.rule_tag) || "";
  const title = (summary) => `AI浏览器助手 · ${domain}\n${summary}${rule ? `\n命中规则：${rule}` : ""}`;
  if (res.decision === "blocked") {
    return { text: "停", color: BADGE_COLORS.stop, title: title("已拦截") };
  }
  if (tripped) {
    return { text: "!", color: BADGE_COLORS.stop, title: title(`出口防漂移已熔断：${slot.label || slot.id}`) };
  }
  if (res.decision === "transit_direct") {
    return { text: "速", color: BADGE_COLORS.transit, title: title(exitSummary(slot) || "前置高速通道") };
  }
  if (res.decision === "direct") {
    return { text: "直", color: BADGE_COLORS.direct, title: title(tierLabel(res)) };
  }
  if (res.decision === "slot" && slot) {
    return { text: lineCode(slot), color: BADGE_COLORS.slot, title: title(`出口线路：${exitSummary(slot)}`) };
  }
  if (res.decision === "no_slot") {
    return { text: "?", color: BADGE_COLORS.unknown, title: title("当前设备尚未配置出口线路") };
  }
  return null;
}
