// "常驻模式已开 · 最近一次任务" line for the popup and the side panel, so the computer's owner can
// see what resident mode is doing. Stays in step with storage changes while the page is open.

import {
  describeResidentStatus,
  loadResidentLast,
  loadResidentSettings,
  RESIDENT_LAST_KEY,
  RESIDENT_SETTINGS_KEY,
} from "./resident-state.js";

// mountResidentLine fills `wrap` / `textEl`. With showWhenOff the line stays visible while resident
// mode is off (the popup uses it as the way into the settings page).
export function mountResidentLine({ wrap, textEl, settingsBtn, showWhenOff = false }) {
  if (!wrap || !textEl) return;
  const render = async () => {
    const [settings, last] = await Promise.all([
      loadResidentSettings(chrome.storage.local),
      loadResidentLast(chrome.storage.local),
    ]);
    const line = describeResidentStatus(settings, last);
    textEl.textContent = line ? line.text : "常驻模式未开";
    textEl.title = textEl.textContent;
    wrap.dataset.status = line ? line.status || "idle" : "off";
    wrap.hidden = !line && !showWhenOff;
  };
  if (settingsBtn) {
    settingsBtn.addEventListener("click", () => {
      chrome.runtime.openOptionsPage();
    });
  }
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && (changes[RESIDENT_SETTINGS_KEY] || changes[RESIDENT_LAST_KEY])) render().catch(() => {});
  });
  render().catch(() => {});
}
