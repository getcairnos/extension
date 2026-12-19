// Popup card for the browser open API (#202): the switch and allow-list in one line, then the access
// log (newest first). Records hold time, caller, action, site and outcome only.

import {
  describeAccessEntry,
  loadAccessLog,
  loadOpenApiSettings,
  OPEN_API_LOG_KEY,
  OPEN_API_SETTINGS_KEY,
} from "./open-api.js";
import { loadResidentSettings, RESIDENT_SETTINGS_KEY } from "./resident-state.js";

export function mountOpenApiLog({ summaryEl, listEl, settingsBtn }) {
  if (!summaryEl || !listEl) return;
  const render = async () => {
    const [resident, settings, log] = await Promise.all([
      loadResidentSettings(chrome.storage.local),
      loadOpenApiSettings(chrome.storage.local),
      loadAccessLog(chrome.storage.local),
    ]);
    if (!resident.enabled) summaryEl.textContent = "常驻模式未开，外部程序无法读取这台电脑的浏览器。";
    else if (!settings.sites.length) summaryEl.textContent = "常驻模式已开，但开放接口还没有允许任何网站。";
    else summaryEl.textContent = `常驻模式已开，开放接口允许 ${settings.sites.length} 个网站：${settings.sites.map((s) => s.site).join("、")}`;
    summaryEl.title = summaryEl.textContent;
    listEl.replaceChildren();
    if (!log.length) {
      const li = document.createElement("li");
      li.textContent = "还没有访问记录。";
      listEl.append(li);
      return;
    }
    for (const e of log) {
      const li = document.createElement("li");
      li.textContent = describeAccessEntry(e);
      li.title = li.textContent;
      if (e.status === "ok") li.className = "ok";
      listEl.append(li);
    }
  };
  if (settingsBtn) settingsBtn.addEventListener("click", () => chrome.runtime.openOptionsPage());
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && (changes[OPEN_API_LOG_KEY] || changes[OPEN_API_SETTINGS_KEY] || changes[RESIDENT_SETTINGS_KEY])) render().catch(() => {});
  });
  render().catch(() => {});
}
