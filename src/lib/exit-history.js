// Exit IP history tracking, consistency detection, and auto-capsule preferences.
// Pure helpers are exported for unit tests; chrome.storage.local wrappers fail safely.

import { AUTO_CAPSULE_PREF_KEY, EXIT_HISTORY_KEY } from "./storage-keys.js";

export { AUTO_CAPSULE_PREF_KEY, EXIT_HISTORY_KEY };
export const EXIT_HISTORY_MAX = 500;
export const RECENT_CHANGE_WINDOW_MS = 5 * 60 * 1000;

export function normalizeHostKey(host) {
  return String(host || "").trim().toLowerCase().replace(/\.$/, "");
}

export function extractExitSnapshot(inspectResult, now = Date.now()) {
  if (!inspectResult || inspectResult.ok !== true) return null;
  const slot = inspectResult.slot || null;
  return {
    exit_ip: String((slot && slot.exit_ip) || "").trim(),
    exit_country: String((slot && slot.exit_country) || "").trim().toUpperCase(),
    slot_id: String((slot && slot.id) || "").trim(),
    slot_label: String((slot && slot.label) || "").trim(),
    decision: String(inspectResult.decision || "").trim(),
    updated_at: now,
  };
}

// evaluateExitConsistency compares a previous stored record against the current inspect result.
// Returns { status, curr_exit_ip, prev_exit_ip, prev_country, prev_slot_label, pin_tripped, prev_updated_at }.
export function evaluateExitConsistency(prevRecord, inspectResult, now = Date.now()) {
  if (!inspectResult || inspectResult.ok !== true) {
    return { status: "unknown", curr_exit_ip: "", prev_exit_ip: "" };
  }
  const slot = inspectResult.slot || null;
  const decision = String(inspectResult.decision || "").trim();
  const currIP = String((slot && slot.exit_ip) || "").trim();
  const pinTripped = String((slot && slot.pin_tripped) || "").trim();

  if (pinTripped) {
    return {
      status: "pin_tripped",
      pin_tripped: pinTripped,
      curr_exit_ip: currIP,
      prev_exit_ip: String((prevRecord && prevRecord.exit_ip) || "").trim(),
      prev_country: String((prevRecord && prevRecord.exit_country) || "").trim().toUpperCase(),
      prev_slot_label: String((prevRecord && prevRecord.slot_label) || "").trim(),
      prev_updated_at: Number((prevRecord && prevRecord.updated_at) || 0),
    };
  }
  if (decision === "direct") {
    return { status: "direct", curr_exit_ip: "", prev_exit_ip: "" };
  }
  if (decision === "blocked" || decision === "no_slot") {
    return { status: decision, curr_exit_ip: "", prev_exit_ip: "" };
  }

  const prevIP = String((prevRecord && prevRecord.exit_ip) || "").trim();
  const prevSlotId = String((prevRecord && prevRecord.slot_id) || "").trim();
  const currSlotId = String((slot && slot.id) || "").trim();

  if (!prevRecord || (!prevIP && !prevSlotId)) {
    return { status: "first_seen", curr_exit_ip: currIP, prev_exit_ip: "" };
  }

  if (prevIP && currIP) {
    if (prevIP !== currIP) {
      return {
        status: "changed",
        curr_exit_ip: currIP,
        prev_exit_ip: prevIP,
        prev_country: String(prevRecord.exit_country || "").trim().toUpperCase(),
        prev_slot_label: String(prevRecord.slot_label || "").trim(),
        prev_updated_at: Number(prevRecord.updated_at || 0),
      };
    }
    // Preserve a recently detected change across immediate background -> popup reads.
    const recentPrev = String(prevRecord.prev_exit_ip || "").trim();
    const changedAt = Number(prevRecord.changed_at || 0);
    if (recentPrev && recentPrev !== currIP && changedAt > 0 && now - changedAt < RECENT_CHANGE_WINDOW_MS) {
      return {
        status: "changed",
        curr_exit_ip: currIP,
        prev_exit_ip: recentPrev,
        prev_country: String(prevRecord.prev_country || "").trim().toUpperCase(),
        prev_slot_label: String(prevRecord.prev_slot_label || "").trim(),
        prev_updated_at: changedAt,
      };
    }
    return {
      status: "consistent",
      curr_exit_ip: currIP,
      prev_exit_ip: prevIP,
      prev_country: String(prevRecord.exit_country || "").trim().toUpperCase(),
      prev_slot_label: String(prevRecord.slot_label || "").trim(),
      prev_updated_at: Number(prevRecord.updated_at || 0),
    };
  }

  // Fallback when probe has not yet resolved an exit IP: compare slot ID.
  if (prevSlotId && currSlotId && prevSlotId === currSlotId) {
    return {
      status: "consistent",
      curr_exit_ip: currIP,
      prev_exit_ip: prevIP,
      prev_country: String(prevRecord.exit_country || "").trim().toUpperCase(),
      prev_slot_label: String(prevRecord.slot_label || "").trim(),
      prev_updated_at: Number(prevRecord.updated_at || 0),
    };
  }
  return { status: "first_seen", curr_exit_ip: currIP, prev_exit_ip: prevIP };
}

export function pruneExitHistory(map, maxEntries = EXIT_HISTORY_MAX) {
  if (!map || typeof map !== "object") return {};
  const entries = Object.entries(map).filter(([k, v]) => k && v && typeof v === "object");
  if (entries.length <= maxEntries) {
    return Object.fromEntries(entries);
  }
  entries.sort((a, b) => (Number(b[1].updated_at) || 0) - (Number(a[1].updated_at) || 0));
  return Object.fromEntries(entries.slice(0, maxEntries));
}

export function applyHistoryUpdate(historyMap, host, inspectResult, now = Date.now(), maxEntries = EXIT_HISTORY_MAX) {
  const key = normalizeHostKey(host);
  const base = historyMap && typeof historyMap === "object" ? { ...historyMap } : {};
  if (!key) {
    return { consistency: { status: "unknown", curr_exit_ip: "", prev_exit_ip: "" }, nextMap: base, mutated: false };
  }
  const prev = base[key] || null;
  const consistency = evaluateExitConsistency(prev, inspectResult, now);
  const snap = extractExitSnapshot(inspectResult, now);

  if (!snap || (snap.decision !== "slot" && snap.decision !== "transit_direct")) {
    return { consistency, nextMap: base, mutated: false };
  }
  if (!snap.exit_ip && !snap.slot_id) {
    return { consistency, nextMap: base, mutated: false };
  }

  const nextRecord = { ...snap };
  if (consistency.status === "changed" && consistency.prev_exit_ip && consistency.prev_exit_ip !== snap.exit_ip) {
    nextRecord.prev_exit_ip = consistency.prev_exit_ip;
    nextRecord.prev_country = consistency.prev_country || "";
    nextRecord.prev_slot_label = consistency.prev_slot_label || "";
    nextRecord.changed_at =
      prev && prev.exit_ip === snap.exit_ip && Number(prev.changed_at) > 0 ? Number(prev.changed_at) : now;
  }

  base[key] = nextRecord;
  return { consistency, nextMap: pruneExitHistory(base, maxEntries), mutated: true };
}

export async function recordAndEvaluateExit(host, inspectResult) {
  const key = normalizeHostKey(host);
  if (!key || !inspectResult || inspectResult.ok !== true) {
    return { status: "unknown", curr_exit_ip: "", prev_exit_ip: "" };
  }
  try {
    const got = await chrome.storage.local.get(EXIT_HISTORY_KEY);
    const currentMap = (got && got[EXIT_HISTORY_KEY]) || {};
    const { consistency, nextMap, mutated } = applyHistoryUpdate(currentMap, key, inspectResult, Date.now());
    if (mutated) {
      await chrome.storage.local.set({ [EXIT_HISTORY_KEY]: nextMap });
    }
    return consistency;
  } catch {
    return evaluateExitConsistency(null, inspectResult, Date.now());
  }
}

export async function loadAutoCapsulePref() {
  try {
    const got = await chrome.storage.local.get(AUTO_CAPSULE_PREF_KEY);
    const raw = got && got[AUTO_CAPSULE_PREF_KEY];
    if (raw && typeof raw.enabled === "boolean") return { enabled: raw.enabled };
  } catch {
    /* default on */
  }
  return { enabled: true };
}

export async function saveAutoCapsulePref(enabled) {
  const pref = { enabled: !!enabled, updated_at: Date.now() };
  await chrome.storage.local.set({ [AUTO_CAPSULE_PREF_KEY]: pref });
  return pref;
}

export function formatExitGeo(slot) {
  if (!slot || typeof slot !== "object") return "";
  const cc = String(slot.exit_country || "").trim().toUpperCase();
  const region = String(slot.exit_region || "").trim();
  const city = String(slot.exit_city || "").trim();
  const parts = [];
  if (cc) parts.push(cc);
  if (city) {
    parts.push(city);
  } else if (region) {
    parts.push(region);
  }
  if (city && region && region.toLowerCase() !== city.toLowerCase() && parts.length < 3) {
    // Keep concise: CC · City (Region only if city missing, or full in title)
  }
  return parts.join(" · ");
}

export function formatExitGeoFull(slot) {
  if (!slot || typeof slot !== "object") return "";
  const cc = String(slot.exit_country || "").trim().toUpperCase();
  const region = String(slot.exit_region || "").trim();
  const city = String(slot.exit_city || "").trim();
  const parts = [];
  if (cc) parts.push(cc);
  if (region && region.toLowerCase() !== cc.toLowerCase()) parts.push(region);
  if (city && city.toLowerCase() !== region.toLowerCase()) parts.push(city);
  return parts.join(" · ");
}

export function formatIpTypeLabel(slot) {
  if (!slot || typeof slot !== "object") return "";
  const label = String(slot.ip_type_label || "").trim();
  if (label) return label;
  const t = String(slot.ip_type || "").trim().toLowerCase();
  if (t === "isp" || t === "residential") return "固定宽带";
  if (t === "hosting" || t === "datacenter") return "数据中心节点";
  return "";
}

export function formatIpTypeAndIsp(slot) {
  if (!slot || typeof slot !== "object") return "";
  const typeLabel = formatIpTypeLabel(slot);
  const isp = String(slot.exit_isp || "").trim();
  return [typeLabel, isp].filter(Boolean).join(" · ");
}

export function consistencyBadgeMeta(consistency) {
  const st = (consistency && consistency.status) || "unknown";
  switch (st) {
    case "pin_tripped":
      return {
        tone: "danger",
        shortText: "固定 IP 已熔断",
        detailText: consistency.pin_tripped
          ? `固定出口防漂移已熔断（当前检测到 ${consistency.pin_tripped}）`
          : "固定出口防漂移已熔断",
      };
    case "changed":
      return {
        tone: "warn",
        shortText: "出口 IP 已变化",
        detailText:
          consistency.prev_exit_ip && consistency.curr_exit_ip
            ? `出口 IP 变更：${consistency.prev_exit_ip} → ${consistency.curr_exit_ip}`
            : "当前站点出口 IP 与上次记录不同",
      };
    case "consistent":
      return {
        tone: "ok",
        shortText: "与上次一致",
        detailText: "与上次访问该站点的出口 IP 一致",
      };
    case "first_seen":
      return {
        tone: "muted",
        shortText: "首次记录",
        detailText: "已记录该站点的当前出口 IP，后续访问将自动比对一致性",
      };
    case "direct":
      return {
        tone: "ok",
        shortText: "本地直连",
        detailText: "当前站点走本地网络直连",
      };
    default:
      return {
        tone: "muted",
        shortText: "",
        detailText: "",
      };
  }
}
