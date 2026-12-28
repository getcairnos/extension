// Shared theme preference helpers for Cairn Browser Assistant.
// Supports "auto" (follow OS prefers-color-scheme), "light" (Classic), and "dark" (Obsidian).

import { THEME_PREF_KEY } from "./storage-keys.js";

export { THEME_PREF_KEY };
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
