// Resident-mode settings, last-task record and the status line shown in the popup / side panel.
// Storage access takes the storage area as a parameter so the logic can be tested in Node.

import {
  getResidentSite,
  getResidentTemplate,
  normalizeAuthorizedIds,
  normalizeInspectSites,
  RESIDENT_STATUS_LABELS,
} from "./resident-templates.js";

// Status names of resident.inspect_site that templates do not have (#415).
const INSPECT_STATUS_LABELS = { refused: "已拒绝", bad_request: "参数不合规" };

export const RESIDENT_SETTINGS_KEY = "resident:v1";
export const RESIDENT_LAST_KEY = "resident:last";
// Tabs a run has opened, kept in storage.session so a restarted service worker can close them.
export const RESIDENT_TABS_KEY = "resident:tabs";

export function normalizeResidentSettings(raw) {
  const r = raw && typeof raw === "object" ? raw : {};
  // inspect_sites: origins allowed for resident.inspect_site (#415), under the same switch.
  return { enabled: r.enabled === true, authorized: normalizeAuthorizedIds(r.authorized), inspect_sites: normalizeInspectSites(r.inspect_sites) };
}

export async function loadResidentSettings(area) {
  const got = await area.get(RESIDENT_SETTINGS_KEY);
  return normalizeResidentSettings(got[RESIDENT_SETTINGS_KEY]);
}

export async function saveResidentSettings(area, next) {
  const s = normalizeResidentSettings(next);
  await area.set({ [RESIDENT_SETTINGS_KEY]: s });
  return s;
}

export async function loadResidentLast(area) {
  const got = await area.get(RESIDENT_LAST_KEY);
  const r = got[RESIDENT_LAST_KEY];
  return r && typeof r === "object" ? r : null;
}

// Only the template (or inspected site), status and time are kept on this computer; figures and
// page text go to the router.
export async function saveResidentLast(area, { templateId = "", origin = "", status, at }) {
  const rec = { template_id: String(templateId || ""), status: String(status || ""), at: String(at || "") };
  if (origin) rec.origin = String(origin);
  await area.set({ [RESIDENT_LAST_KEY]: rec });
}

function formatStamp(iso) {
  const d = new Date(String(iso || ""));
  if (Number.isNaN(d.getTime())) return "";
  const p = (n) => String(n).padStart(2, "0");
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

// describeResidentStatus returns the one-line status for the popup / side panel, or null when
// resident mode is off.
export function describeResidentStatus(settings, last) {
  const s = normalizeResidentSettings(settings);
  if (!s.enabled) return null;
  const head = `常驻模式已开 · 已授权 ${s.authorized.length} 项${s.inspect_sites.length ? ` · 交互查看 ${s.inspect_sites.length} 个站点` : ""}`;
  if (!last || (!last.template_id && !last.origin)) return { text: `${head} · 最近一次任务：暂无`, status: "" };
  let name;
  if (last.origin) {
    const site = getResidentSite(last.origin);
    name = `交互查看 · ${site ? site.name : last.origin}`;
  } else {
    const tpl = getResidentTemplate(last.template_id);
    name = tpl ? tpl.name : last.template_id;
  }
  const label = RESIDENT_STATUS_LABELS[last.status] || INSPECT_STATUS_LABELS[last.status] || last.status || "未知";
  const when = formatStamp(last.at);
  return { text: `${head} · 最近一次任务：${name} · ${label}${when ? ` · ${when}` : ""}`, status: last.status };
}

export async function trackResidentTab(sessionArea, tabId) {
  const got = await sessionArea.get(RESIDENT_TABS_KEY);
  const list = Array.isArray(got[RESIDENT_TABS_KEY]) ? got[RESIDENT_TABS_KEY] : [];
  if (!list.includes(tabId)) list.push(tabId);
  await sessionArea.set({ [RESIDENT_TABS_KEY]: list });
}

export async function untrackResidentTab(sessionArea, tabId) {
  const got = await sessionArea.get(RESIDENT_TABS_KEY);
  const list = (Array.isArray(got[RESIDENT_TABS_KEY]) ? got[RESIDENT_TABS_KEY] : []).filter((id) => id !== tabId);
  await sessionArea.set({ [RESIDENT_TABS_KEY]: list });
}

// closeLeftoverResidentTabs closes tabs a previous service-worker instance opened but could not
// close (the worker was stopped mid-run).
export async function closeLeftoverResidentTabs(sessionArea, removeTab) {
  const got = await sessionArea.get(RESIDENT_TABS_KEY);
  const list = Array.isArray(got[RESIDENT_TABS_KEY]) ? got[RESIDENT_TABS_KEY] : [];
  for (const id of list) {
    await Promise.resolve()
      .then(() => removeTab(id))
      .catch(() => {});
  }
  if (list.length) await sessionArea.set({ [RESIDENT_TABS_KEY]: [] });
  return list.length;
}
