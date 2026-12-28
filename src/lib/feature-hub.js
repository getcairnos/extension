// Pure-White Feature Toggle for Cairn Browser Assistant (v4.3.0).
// Manages the on-demand toggle for the built-in web-monitor module persisted in chrome.storage.local.

import { FEATURE_HUB_STORAGE_KEY } from "./storage-keys.js";

export { FEATURE_HUB_STORAGE_KEY };

export const FEATURE_MODULES = Object.freeze([
  Object.freeze({
    id: "web-monitor",
    name: "网页定时监控",
    desc: "AI 生成提取规则，联动路由器 24×7 定时巡检网页数据与变动提醒",
    defaultEnabled: true,
    routerPluginId: "native-web-monitor",
  }),
]);

const MODULE_MAP = new Map(FEATURE_MODULES.map((m) => [m.id, m]));

export function listFeatureModules() {
  return FEATURE_MODULES.map((m) => ({ ...m }));
}

export function getFeatureModule(id) {
  return MODULE_MAP.get(String(id || "").trim()) || null;
}

export function defaultFeatureState() {
  const out = {};
  for (const mod of FEATURE_MODULES) {
    out[mod.id] = Boolean(mod.defaultEnabled);
  }
  return out;
}

export function normalizeFeatureState(raw) {
  const base = defaultFeatureState();
  if (!raw || typeof raw !== "object") return base;
  for (const mod of FEATURE_MODULES) {
    if (typeof raw[mod.id] === "boolean") {
      base[mod.id] = raw[mod.id];
    }
  }
  return base;
}

export async function loadFeatureState(storage = typeof chrome !== "undefined" && chrome.storage ? chrome.storage.local : null) {
  if (!storage || typeof storage.get !== "function") {
    return defaultFeatureState();
  }
  const got = await storage.get(FEATURE_HUB_STORAGE_KEY);
  return normalizeFeatureState(got && got[FEATURE_HUB_STORAGE_KEY]);
}

export async function saveFeatureState(nextState, storage = typeof chrome !== "undefined" && chrome.storage ? chrome.storage.local : null) {
  const norm = normalizeFeatureState(nextState);
  if (storage && typeof storage.set === "function") {
    await storage.set({ [FEATURE_HUB_STORAGE_KEY]: norm });
  }
  return norm;
}

export async function setFeatureEnabled(id, enabled, storage = typeof chrome !== "undefined" && chrome.storage ? chrome.storage.local : null) {
  const key = String(id || "").trim();
  if (!MODULE_MAP.has(key)) {
    return { ok: false, error: `未知能力模块：${key}` };
  }
  const cur = await loadFeatureState(storage);
  cur[key] = Boolean(enabled);
  const saved = await saveFeatureState(cur, storage);
  return { ok: true, id: key, enabled: saved[key], state: saved };
}

export async function isFeatureEnabled(id, storage = typeof chrome !== "undefined" && chrome.storage ? chrome.storage.local : null) {
  const key = String(id || "").trim();
  if (!MODULE_MAP.has(key)) return false;
  const state = await loadFeatureState(storage);
  return Boolean(state[key]);
}

// evaluateMonitorBaseStatus inspects the router handshake payload for native-web-monitor.
export function evaluateMonitorBaseStatus(handshake, pluginId = "native-web-monitor") {
  const pid = String(pluginId || "native-web-monitor").trim();
  if (!handshake || typeof handshake !== "object") {
    return {
      state: "unknown",
      pluginId: pid,
      installed: false,
      running: false,
      version: "",
      label: "未检测到路由器 24×7 监控底座状态",
      actionLabel: "前往应用市场查看",
      canAutoAction: false,
    };
  }
  const isLegacy = Boolean(handshake.legacy || handshake.legacyFallback);
  const plugins = Array.isArray(handshake.installedPlugins)
    ? handshake.installedPlugins
    : Array.isArray(handshake.installed_plugins)
      ? handshake.installed_plugins
      : null;
  if (isLegacy || !plugins) {
    return {
      state: "unknown",
      pluginId: pid,
      installed: false,
      running: false,
      version: "",
      label: "当前路由器固件暂不支持自动检测监控底座",
      actionLabel: "前往应用市场查看",
      canAutoAction: false,
    };
  }
  const hit = plugins.find((p) => p && String(p.id || "").trim() === pid);
  if (!hit) {
    return {
      state: "not_installed",
      pluginId: pid,
      installed: false,
      running: false,
      version: "",
      label: "路由器尚未安装 24×7 监控底座",
      actionLabel: "一键为路由器启用 24×7 监控底座",
      canAutoAction: true,
    };
  }
  const version = String(hit.version || "").trim();
  if (!hit.running) {
    return {
      state: "stopped",
      pluginId: pid,
      installed: true,
      running: false,
      version,
      label: "路由器 24×7 监控底座已安装但未启动",
      actionLabel: "一键启动监控底座",
      canAutoAction: true,
    };
  }
  return {
    state: "running",
    pluginId: pid,
    installed: true,
    running: true,
    version,
    label: version ? `24×7 底座已就绪 (v${version})` : "24×7 底座已就绪",
    actionLabel: "",
    canAutoAction: false,
  };
}
