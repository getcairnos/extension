// OEM White-Label Dynamic Branding Contract (GET /api/branding, anonymous read).
// Falls back to the default CairnOS preset when unpaired or when fields are omitted.
// Supports cross-router cache isolation, 5-minute negative caching for legacy routers,
// explicit empty-string field clearing, and strict XSS / DOM Clobbering defense (zero innerHTML).

import { BRANDING_CACHE_KEY, BRANDING_PROBE_MISS_KEY } from "./storage-keys.js";

export { BRANDING_CACHE_KEY, BRANDING_PROBE_MISS_KEY };

export const BRANDING_MISS_TTL_MS = 5 * 60 * 1000;

export const DEFAULT_BRANDING = Object.freeze({
  brand_name: "成蹊",
  brand_name_en: "CairnOS",
  os_badge: "OS",
  logo_svg: "",
  slogan: "稳定、高效的团队 AI 办公网络底座",
  lan_domain: "router.cairnos.net",
  support_wechat: "",
  support_qr_data_url: "",
  support_url: "https://cairnos.net/",
  about_text: "专为 AI 办公与团队协作打造的智能路由系统",
  accent_color: "",
});

const MAX_LOGO_SVG_BYTES = 32 * 1024;
const MAX_QR_DATA_URL_BYTES = 512 * 1024;
const DATA_IMAGE_RE = /^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/i;
const HEX_COLOR_RE = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/;
const SVG_PAINT_HEX_RE = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;
const SVG_PAINT_RGB_RE =
  /^rgba?\(\s*(?:\d{1,3}%?\s*,\s*){2}\d{1,3}%?(?:\s*,\s*(?:0|1|0?\.\d+|\d{1,3}%))?\s*\)$/i;
const SVG_PAINT_KEYWORDS = new Set(["none", "currentcolor", "transparent"]);
const SAFE_SVG_ID_RE = /^[a-zA-Z0-9_-]{1,48}$/;
const SVG_URL_LOCAL_REF_RE = /^url\(\s*#([a-zA-Z0-9_-]{1,48})\s*\)$/i;
const LAN_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;

// Conservative static SVG sanitizer rejecting script/event/external-link/escape/entity/foreignObject vectors.
const FORBIDDEN_SVG_PATTERNS = [
  /<\s*(?:script|foreignobject|iframe|object|embed|audio|video|image|use|animate|animatetransform|animatemotion|set|handler|style|link|meta)\b/i,
  /\bon[a-z0-9_-]+\s*=/i,
  /\b(?:javascript|vbscript|data)\s*:/i,
  /\b(?:xlink:)?href\s*=/i,
  /@import\b/i,
  /expression\s*\(/i,
  /<!(?:entity|doctype)/i,
  /&#[x0-9a-f]+;?/i,
  /\\/,
];

const SAFE_SVG_TAGS = new Set([
  "svg",
  "g",
  "path",
  "circle",
  "ellipse",
  "rect",
  "line",
  "polyline",
  "polygon",
  "defs",
  "lineargradient",
  "radialgradient",
  "stop",
  "title",
  "desc",
]);

// Strictly geometry/presentation attributes (explicitly excludes class, xmlns, style, href, on*).
const SAFE_SVG_ATTRS = new Set([
  "viewbox",
  "width",
  "height",
  "fill",
  "fill-rule",
  "fill-opacity",
  "stroke",
  "stroke-width",
  "stroke-linecap",
  "stroke-linejoin",
  "stroke-opacity",
  "opacity",
  "d",
  "cx",
  "cy",
  "r",
  "rx",
  "ry",
  "x",
  "y",
  "x1",
  "y1",
  "x2",
  "y2",
  "points",
  "transform",
  "id",
  "offset",
  "stop-color",
  "stop-opacity",
  "aria-hidden",
  "role",
  "gradientunits",
]);

const PAINT_ATTRS = new Set(["fill", "stroke", "stop-color"]);

export function sanitizePlainText(raw, maxLen = 160) {
  const s = String(raw == null ? "" : raw)
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return [...s].slice(0, maxLen).join("");
}

export function prefixSafeSvgId(rawId) {
  const id = String(rawId || "").trim();
  if (!SAFE_SVG_ID_RE.test(id)) return "";
  return id.startsWith("oem-svg-") ? id : `oem-svg-${id}`;
}

// Strict paint allowlist for SVG fill/stroke/stop-color:
// Allows ONLY #RGB/#RGBA/#RRGGBB/#RRGGBBAA, rgb()/rgba(), none/currentColor/transparent,
// or local fragment reference url(#<safe-id>) automatically rewritten to url(#oem-svg-<id>).
export function sanitizeSvgPaintValue(rawVal) {
  if (typeof rawVal !== "string") return "";
  const trimmed = rawVal.trim();
  if (!trimmed || trimmed.length > 96) return "";
  if (/[\\<>'"`;]|&#/i.test(trimmed)) return "";
  const lower = trimmed.toLowerCase();
  if (SVG_PAINT_KEYWORDS.has(lower)) return trimmed;
  if (SVG_PAINT_HEX_RE.test(trimmed)) return trimmed;
  if (SVG_PAINT_RGB_RE.test(trimmed)) return trimmed;
  const refMatch = trimmed.match(SVG_URL_LOCAL_REF_RE);
  if (refMatch) {
    const prefixed = prefixSafeSvgId(refMatch[1]);
    return prefixed ? `url(#${prefixed})` : "";
  }
  return "";
}

export function sanitizeLogoSvg(rawSvg) {
  if (typeof rawSvg !== "string") return "";
  const trimmed = rawSvg.trim();
  if (!trimmed || trimmed.length > MAX_LOGO_SVG_BYTES) return "";
  if (!/^<svg\b[\s\S]*<\/svg>$/i.test(trimmed)) return "";
  for (const re of FORBIDDEN_SVG_PATTERNS) {
    if (re.test(trimmed)) return "";
  }
  // Ensure every opening/closing tag belongs to the safe static geometry allowlist.
  for (const match of trimmed.matchAll(/<\s*\/?\s*([a-zA-Z][a-zA-Z0-9:-]*)/g)) {
    const tag = match[1].toLowerCase();
    if (!SAFE_SVG_TAGS.has(tag)) return "";
  }
  // Reject ANY url(...) outside strict local fragment url(#safeId).
  for (const match of trimmed.matchAll(/url\s*\(([^)]*)\)/gi)) {
    const inner = String(match[1] || "").trim();
    if (!/^#[a-zA-Z0-9_-]{1,48}$/.test(inner)) return "";
  }
  // Validate every fill/stroke/stop-color attribute value against the strict paint allowlist.
  for (const match of trimmed.matchAll(/\b(fill|stroke|stop-color)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)) {
    const val = match[2] !== undefined ? match[2] : match[3];
    if (!sanitizeSvgPaintValue(val)) return "";
  }
  // Rewrite id="..." and url(#...) to safe oem-svg- namespace to prevent DOM Clobbering (e.g. id="pairForm").
  let out = trimmed;
  let invalidId = false;
  out = out.replace(/\bid\s*=\s*(?:"([^"]*)"|'([^']*)')/gi, (_full, dVal, sVal) => {
    const rawId = dVal !== undefined ? dVal : sVal;
    const prefixed = prefixSafeSvgId(rawId);
    if (!prefixed) {
      invalidId = true;
      return "";
    }
    return `id="${prefixed}"`;
  });
  if (invalidId) return "";
  out = out.replace(/url\(\s*#([a-zA-Z0-9_-]{1,48})\s*\)/gi, (_full, rawId) => {
    const prefixed = prefixSafeSvgId(rawId);
    return prefixed ? `url(#${prefixed})` : "none";
  });
  return out;
}

export function sanitizeDataImageUrl(rawUrl) {
  if (typeof rawUrl !== "string") return "";
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > MAX_QR_DATA_URL_BYTES) return "";
  return DATA_IMAGE_RE.test(trimmed) ? trimmed : "";
}

export function sanitizeHttpUrl(rawUrl) {
  if (typeof rawUrl !== "string") return "";
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 512) return "";
  try {
    const u = new URL(trimmed);
    if (u.protocol !== "https:" && u.protocol !== "http:") return "";
    if (u.username || u.password) return "";
    return u.href;
  } catch {
    return "";
  }
}

export function normalizeOriginKey(rawOrigin) {
  const safe = sanitizeHttpUrl(rawOrigin);
  if (!safe) return "";
  try {
    return new URL(safe).origin;
  } catch {
    return "";
  }
}

export function sanitizeHexColor(rawColor) {
  if (typeof rawColor !== "string") return "";
  const trimmed = rawColor.trim();
  return HEX_COLOR_RE.test(trimmed) ? trimmed : "";
}

export function sanitizeLanDomain(rawDomain) {
  if (typeof rawDomain !== "string") return "";
  const cleaned = rawDomain
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/[/?#].*$/, "")
    .replace(/\.+$/, "");
  if (!cleaned || cleaned.length > 128) return "";
  return LAN_DOMAIN_RE.test(cleaned) ? cleaned : "";
}

function hasProvidedField(src, key) {
  return Boolean(src && Object.prototype.hasOwnProperty.call(src, key) && src[key] !== undefined && src[key] !== null);
}

// Normalizes OEM branding payload while respecting explicit empty strings ("") so OEM partners
// can clear optional fields (brand_name_en, os_badge, slogan, support_url, about_text) cleanly.
export function normalizeBranding(raw) {
  const src =
    raw && typeof raw === "object"
      ? raw.branding && typeof raw.branding === "object"
        ? raw.branding
        : raw
      : {};

  const brandName = sanitizePlainText(src.brand_name, 48) || DEFAULT_BRANDING.brand_name;
  const brandNameEn = hasProvidedField(src, "brand_name_en")
    ? sanitizePlainText(src.brand_name_en, 48)
    : DEFAULT_BRANDING.brand_name_en;
  const osBadge = hasProvidedField(src, "os_badge")
    ? sanitizePlainText(src.os_badge, 16)
    : DEFAULT_BRANDING.os_badge;
  const logoSvg = sanitizeLogoSvg(src.logo_svg);
  const slogan = hasProvidedField(src, "slogan")
    ? sanitizePlainText(src.slogan, 120)
    : DEFAULT_BRANDING.slogan;
  const lanDomain = sanitizeLanDomain(src.lan_domain) || DEFAULT_BRANDING.lan_domain;
  const supportWechat = sanitizePlainText(src.support_wechat, 64);
  const supportQrDataUrl = sanitizeDataImageUrl(src.support_qr_data_url);
  const supportUrl = hasProvidedField(src, "support_url")
    ? sanitizeHttpUrl(src.support_url)
    : DEFAULT_BRANDING.support_url;
  const aboutText = hasProvidedField(src, "about_text")
    ? sanitizePlainText(src.about_text, 240)
    : DEFAULT_BRANDING.about_text;
  const accentColor = sanitizeHexColor(src.accent_color);

  return {
    brand_name: brandName,
    brand_name_en: brandNameEn,
    os_badge: osBadge,
    logo_svg: logoSvg,
    slogan,
    lan_domain: lanDomain,
    support_wechat: supportWechat,
    support_qr_data_url: supportQrDataUrl,
    support_url: supportUrl,
    about_text: aboutText,
    accent_color: accentColor,
  };
}

function defaultStorage() {
  return typeof chrome !== "undefined" && chrome.storage && chrome.storage.local
    ? chrome.storage.local
    : null;
}

function defaultSessionStorage() {
  return typeof chrome !== "undefined" && chrome.storage && chrome.storage.session
    ? chrome.storage.session
    : null;
}

function unpackCachedBrandingRecord(raw) {
  if (!raw || typeof raw !== "object") return null;
  if (raw.branding && typeof raw.branding === "object") {
    return {
      routerOrigin: normalizeOriginKey(raw.router_origin || raw.routerOrigin || ""),
      branding: normalizeBranding(raw.branding),
      updatedAt: Number(raw.updated_at || 0),
    };
  }
  return {
    routerOrigin: normalizeOriginKey(raw.router_origin || raw.routerOrigin || ""),
    branding: normalizeBranding(raw),
    updatedAt: Number(raw.updated_at || 0),
  };
}

export async function loadCachedBranding(
  storage = defaultStorage(),
  { expectedOrigin = "" } = {},
) {
  if (!storage || typeof storage.get !== "function") {
    return { ...DEFAULT_BRANDING };
  }
  const wantOrigin = normalizeOriginKey(expectedOrigin);
  try {
    const got = await storage.get(BRANDING_CACHE_KEY);
    const rec = unpackCachedBrandingRecord(got && got[BRANDING_CACHE_KEY]);
    if (!rec) return { ...DEFAULT_BRANDING };
    if (wantOrigin && rec.routerOrigin && rec.routerOrigin !== wantOrigin) {
      return { ...DEFAULT_BRANDING };
    }
    return rec.branding;
  } catch {
    return { ...DEFAULT_BRANDING };
  }
}

export async function saveCachedBranding(
  branding,
  storage = defaultStorage(),
  { routerOrigin = "" } = {},
) {
  const normalized = normalizeBranding(branding);
  const originKey = normalizeOriginKey(routerOrigin);
  if (storage && typeof storage.set === "function") {
    try {
      await storage.set({
        [BRANDING_CACHE_KEY]: {
          router_origin: originKey,
          branding: normalized,
          updated_at: Date.now(),
        },
      });
    } catch {
      /* best-effort cache */
    }
  }
  return normalized;
}

export async function clearCachedBranding(
  storage = defaultStorage(),
  sessionStorage = defaultSessionStorage(),
) {
  if (storage && typeof storage.remove === "function") {
    try {
      await storage.remove(BRANDING_CACHE_KEY);
    } catch {
      /* ignore */
    }
  }
  if (sessionStorage && typeof sessionStorage.remove === "function") {
    try {
      await sessionStorage.remove(BRANDING_PROBE_MISS_KEY);
    } catch {
      /* ignore */
    }
  }
}

async function isProbeMissCached(originKey, sessionStorage, now) {
  if (!originKey || !sessionStorage || typeof sessionStorage.get !== "function") return false;
  try {
    const got = await sessionStorage.get(BRANDING_PROBE_MISS_KEY);
    const map = got && got[BRANDING_PROBE_MISS_KEY];
    const exp = Number(map && map[originKey]);
    return Number.isFinite(exp) && exp > now;
  } catch {
    return false;
  }
}

async function recordProbeMiss(originKey, sessionStorage, now, ttlMs = BRANDING_MISS_TTL_MS) {
  if (!originKey || !sessionStorage || typeof sessionStorage.set !== "function") return;
  try {
    const got = typeof sessionStorage.get === "function"
      ? await sessionStorage.get(BRANDING_PROBE_MISS_KEY).catch(() => ({}))
      : {};
    const prev = got && got[BRANDING_PROBE_MISS_KEY] && typeof got[BRANDING_PROBE_MISS_KEY] === "object"
      ? got[BRANDING_PROBE_MISS_KEY]
      : {};
    const next = {};
    for (const [k, v] of Object.entries(prev)) {
      if (Number(v) > now) next[k] = Number(v);
    }
    next[originKey] = now + ttlMs;
    await sessionStorage.set({ [BRANDING_PROBE_MISS_KEY]: next });
  } catch {
    /* ignore */
  }
}

async function clearProbeMiss(originKey, sessionStorage) {
  if (!originKey || !sessionStorage || typeof sessionStorage.get !== "function" || typeof sessionStorage.set !== "function") return;
  try {
    const got = await sessionStorage.get(BRANDING_PROBE_MISS_KEY);
    const prev = got && got[BRANDING_PROBE_MISS_KEY];
    if (prev && typeof prev === "object" && originKey in prev) {
      const next = { ...prev };
      delete next[originKey];
      await sessionStorage.set({ [BRANDING_PROBE_MISS_KEY]: next });
    }
  } catch {
    /* ignore */
  }
}

// Fetches anonymous GET /api/branding with strict origin isolation:
// - Unpaired / empty origin -> returns DEFAULT_BRANDING (never leaks prior router's cache)
// - 404/405/501 (router has no OEM branding) -> clears stale cache, records 5m negative cache, returns DEFAULT_BRANDING
// - Transient network error -> falls back to cached branding ONLY if cached.router_origin === originKey
export async function fetchRouterBranding(
  routerOrigin,
  {
    fetchImpl = typeof fetch === "function" ? fetch : null,
    storage = defaultStorage(),
    sessionStorage = defaultSessionStorage(),
    timeoutMs = 3500,
    force = false,
    now = Date.now(),
  } = {},
) {
  const originKey = normalizeOriginKey(routerOrigin);
  if (!originKey) {
    return { ...DEFAULT_BRANDING };
  }

  // Load any existing cache strictly matching THIS routerOrigin.
  let sameOriginCached = null;
  if (storage && typeof storage.get === "function") {
    try {
      const got = await storage.get(BRANDING_CACHE_KEY);
      const rec = unpackCachedBrandingRecord(got && got[BRANDING_CACHE_KEY]);
      if (rec && rec.routerOrigin === originKey) {
        sameOriginCached = rec.branding;
      }
    } catch {
      sameOriginCached = null;
    }
  }

  if (!force && (await isProbeMissCached(originKey, sessionStorage, now))) {
    return sameOriginCached || { ...DEFAULT_BRANDING };
  }

  if (typeof fetchImpl !== "function") {
    return sameOriginCached || { ...DEFAULT_BRANDING };
  }

  const ctrl = typeof AbortController === "function" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
  try {
    const resp = await fetchImpl(`${originKey}/api/branding`, {
      method: "GET",
      headers: { Accept: "application/json" },
      credentials: "omit",
      cache: "no-store",
      signal: ctrl ? ctrl.signal : undefined,
    });
    if (!resp || !resp.ok) {
      const status = Number((resp && resp.status) || 0);
      if (status === 404 || status === 405 || status === 501) {
        await recordProbeMiss(originKey, sessionStorage, now);
        if (storage && typeof storage.remove === "function") {
          await storage.remove(BRANDING_CACHE_KEY).catch(() => {});
        }
        return { ...DEFAULT_BRANDING };
      }
      return sameOriginCached || { ...DEFAULT_BRANDING };
    }
    const data = await resp.json();
    const normalized = normalizeBranding(data);
    await saveCachedBranding(normalized, storage, { routerOrigin: originKey });
    await clearProbeMiss(originKey, sessionStorage);
    return normalized;
  } catch {
    return sameOriginCached || { ...DEFAULT_BRANDING };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// Safely converts sanitized SVG markup into real SVG DOM nodes using DOMParser + strict allowlist.
// Zero innerHTML usage anywhere; prefixes all IDs with oem-svg- to prevent DOM Clobbering.
export function buildSafeSvgElement(svgText, doc) {
  const clean = sanitizeLogoSvg(svgText);
  if (!clean || !doc || typeof DOMParser !== "function") return null;
  try {
    const parsed = new DOMParser().parseFromString(clean, "image/svg+xml");
    if (!parsed || parsed.querySelector("parsererror")) return null;
    const srcRoot = parsed.documentElement;
    if (!srcRoot || srcRoot.tagName.toLowerCase() !== "svg") return null;

    const SVG_NS = "http://www.w3.org/2000/svg";
    const cloneSafeNode = (node) => {
      if (!node || node.nodeType !== 1) return null;
      const tag = node.tagName.toLowerCase();
      if (!SAFE_SVG_TAGS.has(tag)) return null;
      const el = doc.createElementNS(SVG_NS, node.tagName);
      for (const attr of Array.from(node.attributes || [])) {
        const name = attr.name.toLowerCase();
        const val = String(attr.value || "");
        if (!SAFE_SVG_ATTRS.has(name)) continue;
        if (/javascript:|vbscript:|data:|expression\s*\(|\\|&#/i.test(val)) continue;
        if (name === "id") {
          const safeId = prefixSafeSvgId(val);
          if (safeId) el.setAttribute("id", safeId);
          continue;
        }
        if (PAINT_ATTRS.has(name)) {
          const safePaint = sanitizeSvgPaintValue(val);
          if (safePaint) el.setAttribute(name, safePaint);
          continue;
        }
        el.setAttribute(attr.name, val);
      }
      for (const child of Array.from(node.childNodes || [])) {
        if (child.nodeType === 1) {
          const safeChild = cloneSafeNode(child);
          if (safeChild) el.appendChild(safeChild);
        } else if (child.nodeType === 3 && (tag === "title" || tag === "desc")) {
          el.appendChild(doc.createTextNode(child.textContent || ""));
        }
      }
      return el;
    };

    const out = cloneSafeNode(srcRoot);
    if (!out) return null;
    out.classList.add("brand-logo", "brand-logo-custom");
    out.setAttribute("aria-hidden", "true");
    return out;
  } catch {
    return null;
  }
}

export function mountSafeBrandLogo(container, svgText, doc = typeof document !== "undefined" ? document : null) {
  if (!container || !doc) return false;
  const existingCustom = container.querySelector(".brand-logo-custom");
  if (existingCustom) existingCustom.remove();

  const defaultLogos = Array.from(container.querySelectorAll(".brand-logo-light, .brand-logo-dark"));
  const safeSvg = buildSafeSvgElement(svgText, doc);
  if (!safeSvg) {
    for (const img of defaultLogos) img.hidden = false;
    return false;
  }
  const refImg = defaultLogos[0];
  if (refImg) {
    const w = refImg.getAttribute("width");
    const h = refImg.getAttribute("height");
    if (w) safeSvg.setAttribute("width", w);
    if (h) safeSvg.setAttribute("height", h);
  }
  for (const img of defaultLogos) img.hidden = true;
  container.appendChild(safeSvg);
  return true;
}

// Applies normalized OEM branding to the current document (Popup / Sidepanel / Options / Guard / Diagnose).
export function applyBrandingToDocument(branding, doc = typeof document !== "undefined" ? document : null) {
  const b = normalizeBranding(branding);
  if (!doc) return b;

  const root = doc.documentElement;
  if (root && root.style) {
    if (b.accent_color) {
      root.style.setProperty("--primary", b.accent_color);
      root.style.setProperty("--primary-hover", b.accent_color);
      root.style.setProperty("--brand-accent", b.accent_color);
    } else {
      root.style.removeProperty("--primary");
      root.style.removeProperty("--primary-hover");
      root.style.removeProperty("--brand-accent");
    }
  }

  for (const slot of Array.from(doc.querySelectorAll(".brand-logo-pic, [data-brand-logo-slot]"))) {
    mountSafeBrandLogo(slot, b.logo_svg, doc);
  }

  for (const el of Array.from(doc.querySelectorAll("[data-brand-name]"))) {
    el.textContent = b.brand_name;
  }
  for (const el of Array.from(doc.querySelectorAll("[data-brand-name-en]"))) {
    el.textContent = b.brand_name_en;
  }
  for (const el of Array.from(doc.querySelectorAll("[data-brand-full]"))) {
    el.textContent = b.brand_name_en ? `${b.brand_name} ${b.brand_name_en}` : b.brand_name;
  }
  for (const el of Array.from(doc.querySelectorAll("[data-brand-os-badge]"))) {
    el.textContent = b.os_badge;
    el.hidden = !b.os_badge;
  }
  for (const el of Array.from(doc.querySelectorAll("[data-brand-slogan]"))) {
    el.textContent = b.slogan;
    el.hidden = !b.slogan;
  }
  for (const el of Array.from(doc.querySelectorAll("[data-brand-about]"))) {
    el.textContent = b.about_text;
    el.hidden = !b.about_text;
  }
  for (const el of Array.from(doc.querySelectorAll("[data-brand-lan-domain]"))) {
    el.textContent = b.lan_domain;
  }
  for (const el of Array.from(doc.querySelectorAll("[data-brand-lan-placeholder]"))) {
    const mode = el.getAttribute("data-brand-lan-placeholder") || "";
    if (mode === "auto") {
      el.setAttribute("placeholder", `例如 ${b.lan_domain} 或 192.168.123.1（留空自动探测）`);
    } else {
      el.setAttribute("placeholder", `例如 ${b.lan_domain} 或 192.168.123.1`);
    }
  }
  for (const el of Array.from(doc.querySelectorAll("[data-brand-support-wechat]"))) {
    el.textContent = b.support_wechat || "未配置";
    const row = el.closest("[data-brand-support-wechat-row]");
    if (row) row.hidden = !b.support_wechat;
  }
  for (const el of Array.from(doc.querySelectorAll("[data-brand-support-qr]"))) {
    const row = el.closest("[data-brand-support-qr-row]");
    if (b.support_qr_data_url) {
      el.setAttribute("src", b.support_qr_data_url);
      el.hidden = false;
      if (row) row.hidden = false;
    } else {
      el.removeAttribute("src");
      el.hidden = true;
      if (row) row.hidden = true;
    }
  }
  for (const el of Array.from(doc.querySelectorAll("[data-brand-support-url]"))) {
    const row = el.closest("[data-brand-support-url-row]");
    if (b.support_url) {
      el.setAttribute("href", b.support_url);
      if (el.getAttribute("data-brand-support-url-text") !== "static") {
        el.textContent = b.support_url;
      }
      el.hidden = false;
      if (row) row.hidden = false;
    } else {
      el.removeAttribute("href");
      el.hidden = true;
      if (row) row.hidden = true;
    }
  }

  return b;
}
