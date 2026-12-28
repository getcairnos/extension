// Notification mute preferences stored in chrome.storage.local.
// Modes:
//   - "normal"     : full badge + alert banner
//   - "badge_only" : subtle badge only, suppress noisy alert text
//   - "mute_1h"    : silent for 1 hour (auto-reverts to "normal" once muteUntil passes)

import { NOTIF_PREF_KEY } from "./storage-keys.js";

export { NOTIF_PREF_KEY };
export const MUTE_1H_MS = 60 * 60 * 1000;

export const VALID_MUTE_MODES = new Set(["normal", "badge_only", "mute_1h"]);

export function effectiveMuteState(pref, now = Date.now()) {
  const mode = pref && VALID_MUTE_MODES.has(pref.mode) ? pref.mode : "normal";
  if (mode === "mute_1h") {
    const until = Number(pref && pref.muteUntil) || 0;
    if (until > now) {
      return {
        mode: "mute_1h",
        muted: true,
        badgeOnly: false,
        muteUntil: until,
        remainingMin: Math.max(1, Math.ceil((until - now) / 60000)),
      };
    }
    return { mode: "normal", muted: false, badgeOnly: false, muteUntil: 0, remainingMin: 0 };
  }
  return {
    mode,
    muted: false,
    badgeOnly: mode === "badge_only",
    muteUntil: 0,
    remainingMin: 0,
  };
}

export function makeNotifPref(mode, now = Date.now()) {
  const clean = VALID_MUTE_MODES.has(mode) ? mode : "normal";
  if (clean === "mute_1h") {
    return { mode: "mute_1h", muteUntil: now + MUTE_1H_MS };
  }
  return { mode: clean, muteUntil: 0 };
}

export function shouldShowNotifBadge(notifPayload, pref, now = Date.now()) {
  if (!notifPayload || Number(notifPayload.activeCount) <= 0) return false;
  const st = effectiveMuteState(pref, now);
  if (st.muted) return false;
  return notifPayload.dispatchHint === "notify" || st.badgeOnly;
}

export async function loadNotifPrefs() {
  if (typeof chrome === "undefined" || !chrome.storage || !chrome.storage.local) {
    return { mode: "normal", muteUntil: 0 };
  }
  const got = await chrome.storage.local.get(NOTIF_PREF_KEY);
  const raw = got[NOTIF_PREF_KEY];
  const st = effectiveMuteState(raw);
  return { mode: st.mode, muteUntil: st.muteUntil };
}

export async function saveNotifPrefs(mode) {
  const next = makeNotifPref(mode);
  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    await chrome.storage.local.set({ [NOTIF_PREF_KEY]: next });
  }
  return next;
}
