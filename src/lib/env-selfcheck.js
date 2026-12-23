// Environment Purity 6-Item One-Click Self-Check (v4.5.0, ADR-061 Zero-Injection + ADR-051 Pure-White).
// Pure evaluation helpers + zero-injection local environment readers.
// Strictly read-only: NEVER injects scripts or touches web page DOM.

import { areTimezonesEquivalent, normalizeExitProfile } from "./ai-vault.js";

// Strictly 2 zero-ad, neutral technical third-party audit links (collapsible optional footer).
export const THIRD_PARTY_AUDIT_LINKS = Object.freeze([
  Object.freeze({
    id: "browserleaks",
    label: "BrowserLeaks",
    desc: "IP / DNS / WebRTC 深度核验",
    url: "https://browserleaks.com/ip",
  }),
  Object.freeze({
    id: "pixelscan",
    label: "Pixelscan",
    desc: "时区 / 语言 / 浏览器一致性自查",
    url: "https://pixelscan.net/",
  }),
]);

export function getLocalBrowserTimeZone() {
  try {
    return String(Intl.DateTimeFormat().resolvedOptions().timeZone || "").trim();
  } catch {
    return "";
  }
}

export function getLocalBrowserLocale() {
  try {
    return String(Intl.DateTimeFormat().resolvedOptions().locale || "").trim();
  } catch {
    return "";
  }
}

export function getLocalBrowserLanguage() {
  try {
    if (typeof navigator === "undefined") return "";
    return String(navigator.language || (Array.isArray(navigator.languages) && navigator.languages[0]) || "").trim();
  } catch {
    return "";
  }
}

function parseLocaleParts(tag) {
  const cleaned = String(tag || "").trim().replace(/_/g, "-");
  if (!cleaned) return { raw: "", lang: "", region: "" };
  const parts = cleaned.split("-").filter(Boolean);
  const lang = (parts[0] || "").toLowerCase();
  let region = "";
  for (let i = 1; i < parts.length; i++) {
    const p = parts[i];
    if (p.length === 1) break; // Stop before BCP 47 extension singletons (-u-, -t-, -x-)
    if (/^[a-zA-Z]{2}$/.test(p) || /^\d{3}$/.test(p)) {
      region = p.toUpperCase();
      break;
    }
  }
  return { raw: cleaned, lang, region };
}

// Compare navigator.language against Intl.DateTimeFormat().resolvedOptions().locale.
// Catches mismatches such as en-US vs zh-CN with clear plain-language guidance.
export function compareLanguageAndLocale(browserLanguage = "", browserLocale = "") {
  const nav = parseLocaleParts(browserLanguage);
  const intl = parseLocaleParts(browserLocale);

  if (!nav.raw && !intl.raw) {
    return {
      status: "warn",
      shortValue: "未能读取语言",
      reason: "浏览器未返回语言与区域格式信息，请刷新页面后重试。",
      detail: "navigator.language 与 Intl Locale 均为空",
    };
  }
  if (!nav.raw || !intl.raw) {
    const present = nav.raw || intl.raw;
    return {
      status: "ok",
      shortValue: `${present} 一致`,
      reason: "",
      detail: `当前浏览器语言环境：${present}`,
    };
  }
  if (nav.lang !== intl.lang) {
    return {
      status: "error",
      shortValue: `${nav.raw} ≠ ${intl.raw}`,
      reason: `浏览器界面语言（${nav.raw}）与区域格式（${intl.raw}）冲突，容易触发环境异常校验，建议保持语言与系统区域一致。`,
      detail: `navigator.language=${nav.raw} · Intl.locale=${intl.raw}`,
    };
  }
  if (nav.region && intl.region && nav.region !== intl.region) {
    return {
      status: "warn",
      shortValue: `${nav.raw} / ${intl.raw}`,
      reason: `语言与区域地区后缀略有差异（${nav.raw} vs ${intl.raw}），建议在系统或安全舱中统一地区设置。`,
      detail: `navigator.language=${nav.raw} · Intl.locale=${intl.raw}`,
    };
  }
  return {
    status: "ok",
    shortValue: nav.raw === intl.raw ? `${nav.raw} 一致` : `${nav.raw} / ${intl.raw}`,
    reason: "",
    detail: `浏览器语言（${nav.raw}）与区域格式（${intl.raw}）一致`,
  };
}

function readOptionalBool(obj, keys) {
  if (!obj || typeof obj !== "object") return undefined;
  for (const k of keys) {
    if (typeof obj[k] === "boolean") return obj[k];
  }
  return undefined;
}

// Normalizes /api/ext/exit-profile response while preserving forward-compatible
// DNS / IPv6 leak fields if/when the router reports them explicitly.
export function normalizeSelfCheckProfile(rawProfile, extStatus = null) {
  const base = normalizeExitProfile(rawProfile);
  if (!base) return null;

  const root = rawProfile && typeof rawProfile === "object" ? rawProfile : {};
  const src =
    root.exit_profile && typeof root.exit_profile === "object"
      ? root.exit_profile
      : root.profile && typeof root.profile === "object"
        ? root.profile
        : root;
  const st = extStatus && typeof extStatus === "object" ? extStatus : {};

  const explicitFixedRes = readOptionalBool(src, ["fixed_residential", "fixedResidential"]);
  const fixedResidential =
    explicitFixedRes !== undefined ? explicitFixedRes : Boolean(base.bound && base.isResidential);

  const explicitReady = readOptionalBool(src, ["ready", "is_ready"]);
  const ready =
    explicitReady !== undefined ? explicitReady : Boolean(base.bound && base.online && !base.drifted);

  // Explicit DNS leak / guard fields (optional; falls back to ready && online + guard status).
  const dnsLeak = readOptionalBool(src, ["dns_leak", "dnsLeaked", "dns_leaked"]);
  const dnsProtected =
    readOptionalBool(src, ["dns_protected", "dns_guard_ok", "dns_no_leak", "dnsNoLeak"]) ??
    readOptionalBool(st, ["dns_protected", "dns_guard_ok"]);

  // Explicit IPv6 leak / fail-closed fields (optional; falls back to ready && online).
  const ipv6Leak = readOptionalBool(src, ["ipv6_leak", "ipv6Leaked", "ipv6_leaked"]);
  const ipv6FailClosed =
    readOptionalBool(src, ["ipv6_fail_closed", "ipv6FailClosed", "ipv6_blocked", "ipv6_protected", "ipv6_no_leak"]) ??
    readOptionalBool(st, ["ipv6_fail_closed", "ipv6_blocked", "ipv6_protected"]);

  return {
    ...base,
    ready,
    fixedResidential,
    dnsLeak,
    dnsProtected,
    ipv6Leak,
    ipv6FailClosed,
  };
}

function formatLocationLabel(profile) {
  if (!profile) return "";
  const parts = [];
  if (profile.countryCode) parts.push(profile.countryCode);
  if (profile.city && profile.city.toLowerCase() !== profile.countryCode.toLowerCase()) {
    parts.push(profile.city);
  } else if (profile.countryName && profile.countryName.toLowerCase() !== profile.countryCode.toLowerCase()) {
    parts.push(profile.countryName);
  }
  return parts.join(" · ");
}

function evaluateExitIpItem(pairing, profile) {
  if (!pairing || !pairing.routerOrigin) {
    return {
      key: "exit_ip",
      index: 1,
      label: "固定出口 IP 与归属地",
      status: "error",
      shortValue: "未配对路由器",
      reason: "尚未连接路由器，请先完成配对后再执行体检。",
      detail: "未连接路由器",
      actionable: null,
    };
  }
  if (!profile) {
    return {
      key: "exit_ip",
      index: 1,
      label: "固定出口 IP 与归属地",
      status: "error",
      shortValue: "画像获取失败",
      reason: "无法从路由器读取 /api/ext/exit-profile，请检查局域网连接。",
      detail: "路由器出口画像不可用",
      actionable: null,
    };
  }

  const loc = formatLocationLabel(profile);
  const ipAndLoc = [profile.exitIp, loc].filter(Boolean).join(" · ");

  if (profile.drifted) {
    return {
      key: "exit_ip",
      index: 1,
      label: "固定出口 IP 与归属地",
      status: "error",
      shortValue: "出口 IP 漂移",
      reason: "检测到固定住宅出口 IP 发生漂移，请先在路由器后台核验线路状态。",
      detail: ipAndLoc || "出口已触发防漂移告警",
      actionable: null,
    };
  }
  if (!profile.bound) {
    return {
      key: "exit_ip",
      index: 1,
      label: "固定出口 IP 与归属地",
      status: "error",
      shortValue: "未绑定出口",
      reason: "当前设备尚未绑定固定住宅出口线路，请在路由器“我的设备”中分配。",
      detail: "设备未绑定固定出口",
      actionable: null,
    };
  }
  if (!profile.online) {
    return {
      key: "exit_ip",
      index: 1,
      label: "固定出口 IP 与归属地",
      status: "error",
      shortValue: "出口离线",
      reason: `固定出口${profile.slotLabel ? `（${profile.slotLabel}）` : ""}当前离线或不可达，请检查路由器线路。`,
      detail: ipAndLoc || "出口离线",
      actionable: null,
    };
  }
  if (profile.ready && profile.fixedResidential && profile.online) {
    const shortVal = profile.exitIp
      ? `${profile.exitIp}${loc ? ` · ${loc}` : ""}`
      : loc
        ? `${loc} · 固定住宅`
        : "固定住宅在线";
    return {
      key: "exit_ip",
      index: 1,
      label: "固定出口 IP 与归属地",
      status: "ok",
      shortValue: shortVal,
      reason: "",
      detail: `固定住宅出口在线：${ipAndLoc || profile.slotLabel || "已就绪"}`,
      actionable: null,
    };
  }
  if (profile.fixedResidential && !profile.ready) {
    return {
      key: "exit_ip",
      index: 1,
      label: "固定出口 IP 与归属地",
      status: "warn",
      shortValue: profile.exitIp ? `${profile.exitIp} · 检测中` : "住宅出口未就绪",
      reason: "固定住宅出口已在线但路由器尚未标记完全就绪，建议稍候片刻再点「重新体检」。",
      detail: ipAndLoc || profile.slotLabel || "固定住宅出口未就绪",
      actionable: null,
    };
  }
  return {
    key: "exit_ip",
    index: 1,
    label: "固定出口 IP 与归属地",
    status: "warn",
    shortValue: profile.exitIp ? `${profile.exitIp} · 非住宅` : "非固定住宅出口",
    reason: "当前出口在线但未标记为固定住宅属性，高风控 AI 账号建议绑定固定住宅 IP。",
    detail: ipAndLoc || profile.slotLabel || "常规在线出口",
    actionable: null,
  };
}

function evaluateDnsItem(pairing, profile, inspectResult) {
  if (!pairing || !pairing.routerOrigin || !profile) {
    return {
      key: "dns_leak",
      index: 2,
      label: "DNS 无国内泄露",
      status: "error",
      shortValue: "无法核验",
      reason: "未获取到路由器防泄露状态，请确认路由器在线且已配对。",
      detail: "等待路由器出口画像",
      actionable: null,
    };
  }

  const inspectDns = inspectResult && typeof inspectResult === "object" ? inspectResult.dns_guard : null;
  const inspectDnsBad =
    inspectDns && typeof inspectDns === "object" && inspectDns.leaked === true;

  if (profile.dnsLeak === true || profile.dnsProtected === false || inspectDnsBad) {
    return {
      key: "dns_leak",
      index: 2,
      label: "DNS 无国内泄露",
      status: "error",
      shortValue: "存在泄露风险",
      reason: "路由器报告 DNS 可能未完全接管，存在国内 DNS 泄露风险，请检查路由器网络防护设置。",
      detail: "检测到 DNS 泄露告警",
      actionable: null,
    };
  }
  if (profile.dnsLeak === false || profile.dnsProtected === true) {
    return {
      key: "dns_leak",
      index: 2,
      label: "DNS 无国内泄露",
      status: "ok",
      shortValue: "无泄露 · 已接管",
      reason: "",
      detail: "路由器已确认 DNS 正常接管，无国内泄露",
      actionable: null,
    };
  }
  if (profile.ready && profile.online && !profile.drifted) {
    return {
      key: "dns_leak",
      index: 2,
      label: "DNS 无国内泄露",
      status: "ok",
      shortValue: "路由接管 · 无泄露",
      reason: "",
      detail: "固定出口在线且由路由器统一接管 DNS 解析，无国内泄露",
      actionable: null,
    };
  }
  return {
    key: "dns_leak",
    index: 2,
    label: "DNS 无国内泄露",
    status: "warn",
    shortValue: "出口未就绪",
    reason: "固定出口当前未就绪，暂无法确认 DNS 是否全程经由安全出口解析。",
    detail: "等待固定出口恢复就绪",
    actionable: null,
  };
}

function evaluateIpv6Item(pairing, profile) {
  if (!pairing || !pairing.routerOrigin || !profile) {
    return {
      key: "ipv6_leak",
      index: 3,
      label: "IPv6 零泄露",
      status: "error",
      shortValue: "无法核验",
      reason: "未获取到路由器 IPv6 防护状态，请确认路由器在线且已配对。",
      detail: "等待路由器出口画像",
      actionable: null,
    };
  }
  if (profile.ipv6Leak === true || profile.ipv6FailClosed === false) {
    return {
      key: "ipv6_leak",
      index: 3,
      label: "IPv6 零泄露",
      status: "error",
      shortValue: "检测到逃逸风险",
      reason: "路由器提示 IPv6 Fail-Closed 未生效，可能暴露本机真实 IPv6 地址，请在路由器开启 IPv6 防泄露。",
      detail: "IPv6 防泄露未就绪",
      actionable: null,
    };
  }
  if (profile.ipv6Leak === false || profile.ipv6FailClosed === true) {
    return {
      key: "ipv6_leak",
      index: 3,
      label: "IPv6 零泄露",
      status: "ok",
      shortValue: "Fail-Closed · 零泄露",
      reason: "",
      detail: "路由器已开启 IPv6 Fail-Closed 拦截，无 IPv6 逃逸",
      actionable: null,
    };
  }
  if (profile.ready && profile.online && !profile.drifted) {
    return {
      key: "ipv6_leak",
      index: 3,
      label: "IPv6 零泄露",
      status: "ok",
      shortValue: "Fail-Closed · 零泄露",
      reason: "",
      detail: "出口就绪且处于路由器 IPv6 Fail-Closed 保护下，未发生 IPv6 逃逸",
      actionable: null,
    };
  }
  return {
    key: "ipv6_leak",
    index: 3,
    label: "IPv6 零泄露",
    status: "warn",
    shortValue: "出口未就绪",
    reason: "固定出口未就绪，请先恢复出口连接以确认 IPv6 Fail-Closed 防护。",
    detail: "等待固定出口恢复就绪",
    actionable: null,
  };
}

function evaluateTimezoneItem(profile, browserTimeZone) {
  const localTz = String(browserTimeZone || "").trim();
  const exitTz = String((profile && profile.ianaTimezone) || "").trim();

  if (!exitTz) {
    return {
      key: "timezone",
      index: 4,
      label: "时区与出口一致性",
      status: "warn",
      shortValue: localTz || "未知时区",
      reason: "路由器尚未下发出口归属地时区，暂时无法自动比对。",
      detail: `当前浏览器时区：${localTz || "未知"}`,
      actionable: null,
    };
  }
  if (!localTz) {
    return {
      key: "timezone",
      index: 4,
      label: "时区与出口一致性",
      status: "warn",
      shortValue: `目标 ${exitTz}`,
      reason: "未能读取当前浏览器时区，请刷新后重新体检。",
      detail: `路由器出口时区：${exitTz}`,
      actionable: null,
    };
  }
  if (areTimezonesEquivalent(localTz, exitTz)) {
    return {
      key: "timezone",
      index: 4,
      label: "时区与出口一致性",
      status: "ok",
      shortValue: `${localTz} 一致`,
      reason: "",
      detail: `浏览器时区（${localTz}）与出口归属地时区（${exitTz}）完全一致`,
      actionable: null,
    };
  }
  return {
    key: "timezone",
    index: 4,
    label: "时区与出口一致性",
    status: "error",
    shortValue: `${localTz} ≠ ${exitTz}`,
    reason: "浏览器时区与出口归属地不一致，可能走了另一台路由器或未启用安全舱时区。",
    detail: `浏览器时区：${localTz} · 出口时区：${exitTz}`,
    actionable: null,
  };
}

function evaluateLanguageItem(browserLanguage, browserLocale) {
  const res = compareLanguageAndLocale(browserLanguage, browserLocale);
  return {
    key: "language_locale",
    index: 5,
    label: "语言与 Locale 一致性",
    status: res.status,
    shortValue: res.shortValue,
    reason: res.reason,
    detail: res.detail,
    actionable: null,
  };
}

function evaluateWebRTCItem(webrtcPolicyState, webrtcProbeResult) {
  const policy = webrtcPolicyState && typeof webrtcPolicyState === "object" ? webrtcPolicyState : null;
  const probe = webrtcProbeResult && typeof webrtcProbeResult === "object" ? webrtcProbeResult : null;

  if (policy && policy.protected) {
    return {
      key: "webrtc",
      index: 6,
      label: "WebRTC 防泄露",
      status: "ok",
      shortValue: "No Leak · 已锁死",
      reason: "",
      detail: "chrome.privacy.network.webRTCIPHandlingPolicy = disable_non_proxied_udp（No Leak）",
      actionable: null,
    };
  }

  if (policy && policy.permissionGranted && policy.controllable === false) {
    return {
      key: "webrtc",
      index: 6,
      label: "WebRTC 防泄露",
      status: "warn",
      shortValue: "已被其他策略接管",
      reason: "当前浏览器 WebRTC 策略由其他插件或系统策略接管，无法自动修改为 disable_non_proxied_udp。",
      detail: `当前策略：${policy.policyValue || "未知"}（${policy.levelOfControl || "not_controllable"}）`,
      actionable: null,
    };
  }

  if (probe && probe.leaked) {
    return {
      key: "webrtc",
      index: 6,
      label: "WebRTC 防泄露",
      status: "error",
      shortValue: "检测到本地 IP 暴露",
      reason: "WebRTC 未锁定为 disable_non_proxied_udp 且已探测到本地候选 IP，请点击「一键修复」。",
      detail: `当前策略：${(policy && policy.policyValue) || "未限制"}`,
      actionable: "fix_webrtc",
    };
  }

  if (policy && policy.permissionGranted) {
    return {
      key: "webrtc",
      index: 6,
      label: "WebRTC 防泄露",
      status: "warn",
      shortValue: "未锁定 UDP 策略",
      reason: `当前 WebRTC 策略为 ${policy.policyValue || "default"}，建议点击「一键修复」设为 disable_non_proxied_udp 实现 No Leak。`,
      detail: `当前策略：${policy.policyValue || "default"}`,
      actionable: "fix_webrtc",
    };
  }

  return {
    key: "webrtc",
    index: 6,
    label: "WebRTC 防泄露",
    status: "warn",
    shortValue: "待开启防护",
    reason: "尚未授予隐私设置权限以锁死 WebRTC UDP 泄露，点击「一键修复」即可设为 No Leak。",
    detail: "未授予可选 privacy 权限",
    actionable: "fix_webrtc",
  };
}

// Evaluates all 6 environment purity items and produces a concise traffic-light summary.
export function evaluateEnvSelfCheck({
  pairing = null,
  rawProfile = null,
  extStatus = null,
  inspectResult = null,
  browserTimeZone = getLocalBrowserTimeZone(),
  browserLanguage = getLocalBrowserLanguage(),
  browserLocale = getLocalBrowserLocale(),
  webrtcPolicyState = null,
  webrtcProbeResult = null,
  checkedAt = Date.now(),
} = {}) {
  const profile = normalizeSelfCheckProfile(rawProfile, extStatus);
  const items = [
    evaluateExitIpItem(pairing, profile),
    evaluateDnsItem(pairing, profile, inspectResult),
    evaluateIpv6Item(pairing, profile),
    evaluateTimezoneItem(profile, browserTimeZone),
    evaluateLanguageItem(browserLanguage, browserLocale),
    evaluateWebRTCItem(webrtcPolicyState, webrtcProbeResult),
  ];

  let passCount = 0;
  let warnCount = 0;
  let errorCount = 0;
  for (const item of items) {
    if (item.status === "ok") passCount += 1;
    else if (item.status === "warn") warnCount += 1;
    else errorCount += 1;
  }

  const total = items.length;
  let overallTone = "ok";
  let headline = `${passCount}/${total} 绿灯`;
  if (errorCount > 0) {
    overallTone = "error";
    headline = `${passCount}/${total} · ${errorCount} 项异常`;
  } else if (warnCount > 0) {
    overallTone = "warn";
    headline = `${passCount}/${total} · ${warnCount} 项待优化`;
  }

  return {
    profile,
    items,
    summary: {
      passCount,
      warnCount,
      errorCount,
      total,
      overallTone,
      headline,
      checkedAt,
    },
  };
}
