// Router capability handshake normalization and graceful legacy fallback (P1-2).
// Pure helpers kept free of browser globals so Node unit tests can exercise every branch.

import { HANDSHAKE_CACHE_KEY } from "./storage-keys.js";

export const CAP_SSE_V1 = "sse.v1";
export const CAP_GUARDIAN_STATS_V1 = "guardian.stats.v1";
export const CAP_AI_DLP_V1 = "ai_dlp.v1";
export const PLUGIN_NATIVE_AI_DLP = "native-ai-dlp";
export { HANDSHAKE_CACHE_KEY };

function normalizeCapabilities(raw) {
  const seen = new Set();
  const out = [];
  const add = (val) => {
    const s = String(val || "").trim();
    if (!s) return;
    const low = s.toLowerCase();
    if (seen.has(low)) return;
    seen.add(low);
    out.push(s);
  };
  if (Array.isArray(raw)) {
    for (const item of raw) add(item);
  } else if (raw && typeof raw === "object") {
    for (const [k, v] of Object.entries(raw)) {
      if (v === true || (typeof v === "number" && v > 0) || (typeof v === "string" && v && v !== "false")) {
        add(k);
      }
    }
  }
  return out;
}

function normalizeInstalledPlugins(raw) {
  const seen = new Set();
  const out = [];
  const push = (item) => {
    const id = String(item && item.id ? item.id : "").trim();
    if (!id) return;
    const low = id.toLowerCase();
    if (seen.has(low)) return;
    seen.add(low);
    out.push({
      id,
      version: String(item.version || "").trim(),
      enabled: Boolean(item.enabled),
      running: Boolean(item.running),
      status: String(item.status || "").trim().toLowerCase(),
    });
  };
  if (Array.isArray(raw)) {
    for (const el of raw) {
      if (typeof el === "string") {
        push({ id: el, enabled: true, running: true, status: "running" });
      } else if (el && typeof el === "object") {
        const id = el.id || el.plugin_id || el.name;
        const status = String(el.status || el.state || "").trim().toLowerCase();
        const hasEnabled = typeof el.enabled === "boolean";
        const hasRunning = typeof el.running === "boolean" || typeof el.active === "boolean";
        const running = typeof el.running === "boolean"
          ? el.running
          : typeof el.active === "boolean"
            ? el.active
            : (status === "running" || status === "active" || (!status && !hasEnabled));
        const enabled = hasEnabled
          ? el.enabled || running
          : (running || status === "enabled" || (!hasRunning && status !== "disabled" && status !== "stopped"));
        push({ id, version: el.version, enabled, running, status });
      }
    }
  } else if (raw && typeof raw === "object") {
    for (const [id, el] of Object.entries(raw)) {
      if (typeof el === "boolean") {
        push({ id, enabled: el, running: el, status: el ? "running" : "disabled" });
      } else if (el && typeof el === "object") {
        const status = String(el.status || el.state || "").trim().toLowerCase();
        const running = Boolean(el.running || el.active || status === "running" || status === "active");
        const enabled = Boolean(el.enabled || running || status === "enabled");
        push({ id, version: el.version, enabled, running, status });
      }
    }
  }
  return out;
}

export function hasCapability(handshake, capName) {
  const want = String(capName || "").trim().toLowerCase();
  if (!want || !handshake || !Array.isArray(handshake.apiCapabilities)) return false;
  return handshake.apiCapabilities.some((c) => String(c || "").trim().toLowerCase() === want);
}

export function isPluginActive(handshake, pluginId) {
  const want = String(pluginId || "").trim().toLowerCase();
  if (!want || !handshake || !Array.isArray(handshake.installedPlugins)) return false;
  return handshake.installedPlugins.some((p) => {
    if (String(p.id || "").trim().toLowerCase() !== want) return false;
    return Boolean(p.running || p.enabled || p.status === "running" || p.status === "active" || p.status === "enabled");
  });
}

export function buildLegacyFallbackHandshake({ reachable = true } = {}) {
  return {
    supported: false,
    legacyFallback: true,
    reachable: Boolean(reachable),
    product: "cairn",
    firmwareVersion: "",
    apiCapabilities: [],
    license: { tier: "", status: "", active: false },
    installedPlugins: [],
    aiDlpActive: false,
    features: {
      sseEvents: false,
      guardianStats: false,
      aiDlp: false,
    },
    checkedAt: Date.now(),
  };
}

export function normalizeHandshakePayload(raw) {
  if (!raw || typeof raw !== "object") {
    return buildLegacyFallbackHandshake({ reachable: false });
  }
  const inner = (raw.data && typeof raw.data === "object") ? raw.data : raw;
  const apiCapabilities = normalizeCapabilities(
    inner.api_capabilities ?? raw.api_capabilities ?? inner.capabilities ?? raw.capabilities,
  );
  const installedPlugins = normalizeInstalledPlugins(
    inner.installed_plugins ?? raw.installed_plugins ?? inner.plugins ?? raw.plugins,
  );
  const licRaw = (inner.license && typeof inner.license === "object")
    ? inner.license
    : (raw.license && typeof raw.license === "object" ? raw.license : null);
  const tier = String((licRaw && (licRaw.tier || licRaw.plan || licRaw.edition)) || inner.license_tier || raw.license_tier || "").trim();
  const status = String((licRaw && (licRaw.status || licRaw.state)) || "").trim();
  const active = licRaw && typeof licRaw.active === "boolean"
    ? licRaw.active
    : Boolean(tier || status === "active" || status === "valid" || status === "trial");

  const snap = {
    supported: true,
    legacyFallback: false,
    reachable: true,
    product: String(inner.product || raw.product || "cairn").trim(),
    firmwareVersion: String(inner.firmware_version || raw.firmware_version || inner.version || raw.version || "").trim(),
    apiCapabilities,
    license: { tier, status, active },
    installedPlugins,
    aiDlpActive: false,
    features: {
      sseEvents: false,
      guardianStats: false,
      aiDlp: false,
    },
    checkedAt: Date.now(),
  };
  snap.aiDlpActive = isPluginActive(snap, PLUGIN_NATIVE_AI_DLP) || hasCapability(snap, CAP_AI_DLP_V1) || hasCapability(snap, "dlp.v1");
  snap.features = {
    sseEvents: hasCapability(snap, CAP_SSE_V1),
    guardianStats: hasCapability(snap, CAP_GUARDIAN_STATS_V1) || hasCapability(snap, "guardian.stats"),
    aiDlp: snap.aiDlpActive,
  };
  return snap;
}
