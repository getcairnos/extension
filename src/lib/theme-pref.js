// Shared theme preference helpers for Cairn Browser Assistant.
// Supports "auto" (follow OS prefers-color-scheme), "light" (Classic), and "dark" (Obsidian),
// plus change-deduplicated cross-client ui_theme sync from router status payloads (ADR-087).

import { LAST_SYNCED_ROUTER_THEME_KEY, THEME_PREF_KEY } from "./storage-keys.js";

export { LAST_SYNCED_ROUTER_THEME_KEY, THEME_PREF_KEY };
export const THEME_MODES = Object.freeze(["auto", "light", "dark"]);

export function normalizeThemePref(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "light" || s === "dark") return s;
  return "auto";
}

export function applyThemeAttr(mode, root = typeof document !== "undefined" ? document.documentElement : null) {
  const next = normalizeThemePref(mode);
  if (!root || typeof root.setAttribute !== "function") return next;
  if (next === "light" || next === "dark") {
    root.setAttribute("data-theme", next);
  } else if (typeof root.removeAttribute === "function") {
    root.removeAttribute("data-theme");
  }
  return next;
}

export async function loadThemePref(storage) {
  const store = storage || (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local);
  if (store && typeof store.get === "function") {
    try {
      const res = await store.get(THEME_PREF_KEY);
      if (res && Object.prototype.hasOwnProperty.call(res, THEME_PREF_KEY)) {
        return normalizeThemePref(res[THEME_PREF_KEY]);
      }
    } catch {
      /* ignore storage errors */
    }
  }
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      return normalizeThemePref(window.localStorage.getItem(THEME_PREF_KEY));
    }
  } catch {
    /* ignore */
  }
  return "auto";
}

export async function saveThemePref(mode, storage) {
  const next = normalizeThemePref(mode);
  applyThemeAttr(next);
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem(THEME_PREF_KEY, next);
    }
  } catch {
    /* ignore */
  }
  const store = storage || (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local);
  if (store && typeof store.set === "function") {
    try {
      await store.set({ [THEME_PREF_KEY]: next });
    } catch {
      /* ignore */
    }
  }
  return next;
}

async function readLastSyncedRouterTheme(storage) {
  const store = storage || (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local);
  if (store && typeof store.get === "function") {
    try {
      const res = await store.get(LAST_SYNCED_ROUTER_THEME_KEY);
      if (res && Object.prototype.hasOwnProperty.call(res, LAST_SYNCED_ROUTER_THEME_KEY)) {
        const val = String(res[LAST_SYNCED_ROUTER_THEME_KEY] || "").trim().toLowerCase();
        if (val === "auto" || val === "light" || val === "dark") return val;
      }
    } catch {
      /* ignore */
    }
  }
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      const val = String(window.localStorage.getItem(LAST_SYNCED_ROUTER_THEME_KEY) || "").trim().toLowerCase();
      if (val === "auto" || val === "light" || val === "dark") return val;
    }
  } catch {
    /* ignore */
  }
  return "";
}

async function writeLastSyncedRouterTheme(mode, storage) {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem(LAST_SYNCED_ROUTER_THEME_KEY, mode);
    }
  } catch {
    /* ignore */
  }
  const store = storage || (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local);
  if (store && typeof store.set === "function") {
    try {
      await store.set({ [LAST_SYNCED_ROUTER_THEME_KEY]: mode });
    } catch {
      /* ignore */
    }
  }
}

// Syncs router cross-client theme preference ONLY when:
//   1. statusPayload.ui_theme_explicit === true with a valid ui_theme ("auto" | "light" | "dark" | "system"), AND
//   2. normalized routerTheme !== lastSyncedRouterTheme (cairn_last_synced_router_theme_v1).
// Prevents 30s status/notification polls from overwriting a user's local manual theme override
// unless the router's own theme actually changes.
export async function syncThemeFromRouterStatus(statusPayload, storage) {
  if (!statusPayload || typeof statusPayload !== "object") {
    return { applied: false, mode: null };
  }
  if (statusPayload.ui_theme_explicit !== true) {
    return { applied: false, mode: null };
  }
  const raw = String(statusPayload.ui_theme || "").trim().toLowerCase();
  const normalized = raw === "system" ? "auto" : raw;
  if (normalized !== "auto" && normalized !== "light" && normalized !== "dark") {
    return { applied: false, mode: null };
  }

  const lastSynced = await readLastSyncedRouterTheme(storage);
  if (lastSynced === normalized) {
    return { applied: false, mode: normalized, unchanged: true };
  }

  await writeLastSyncedRouterTheme(normalized, storage);
  const current = await loadThemePref(storage);
  if (current === normalized) {
    applyThemeAttr(normalized);
    return { applied: false, mode: normalized };
  }
  await saveThemePref(normalized, storage);
  return { applied: true, mode: normalized };
}
