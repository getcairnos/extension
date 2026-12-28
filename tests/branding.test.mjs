// Unit & XSS / DOM-Clobbering security tests for OEM White-Label Dynamic Branding (GET /api/branding).
// Run: node --test tests/branding.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import {
  BRANDING_CACHE_KEY,
  BRANDING_MISS_TTL_MS,
  BRANDING_PROBE_MISS_KEY,
  clearCachedBranding,
  DEFAULT_BRANDING,
  fetchRouterBranding,
  loadCachedBranding,
  normalizeBranding,
  prefixSafeSvgId,
  sanitizeDataImageUrl,
  sanitizeHexColor,
  sanitizeHttpUrl,
  sanitizeLanDomain,
  sanitizeLogoSvg,
  sanitizeSvgPaintValue,
  saveCachedBranding,
} from "../src/lib/branding.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

function makeMemoryStorage() {
  const data = {};
  return {
    data,
    async get(key) {
      if (typeof key === "string") return key in data ? { [key]: data[key] } : {};
      return { ...data };
    },
    async set(obj) {
      Object.assign(data, obj);
    },
    async remove(key) {
      if (Array.isArray(key)) {
        for (const k of key) delete data[k];
      } else {
        delete data[key];
      }
    },
  };
}

test("normalizeBranding falls back to CairnOS default preset when fields are omitted, and respects explicit empty-string clears", () => {
  const def = normalizeBranding(null);
  assert.deepEqual(def, DEFAULT_BRANDING);
  assert.equal(def.brand_name, "成蹊");
  assert.equal(def.brand_name_en, "CairnOS");
  assert.equal(def.os_badge, "OS");
  assert.equal(def.lan_domain, "cairn.lan");
  assert.equal(def.support_url, "https://cairnos.net/");

  // Omitted fields keep defaults
  const partial = normalizeBranding({ brand_name: "星河网络", accent_color: "#0ea5e9" });
  assert.equal(partial.brand_name, "星河网络");
  assert.equal(partial.brand_name_en, "CairnOS");
  assert.equal(partial.os_badge, "OS");
  assert.equal(partial.support_url, "https://cairnos.net/");
  assert.equal(partial.accent_color, "#0ea5e9");

  // Explicit empty strings MUST clear optional fields instead of forcing defaults back
  const cleared = normalizeBranding({
    brand_name: "纯白厂商",
    brand_name_en: "",
    os_badge: "",
    slogan: "",
    support_url: "",
    about_text: "",
  });
  assert.equal(cleared.brand_name, "纯白厂商");
  assert.equal(cleared.brand_name_en, "");
  assert.equal(cleared.os_badge, "");
  assert.equal(cleared.slogan, "");
  assert.equal(cleared.support_url, "");
  assert.equal(cleared.about_text, "");
});

test("sanitizeLogoSvg & sanitizeSvgPaintValue enforce strict paint allowlist, prefix IDs against DOM Clobbering, and block XSS escape vectors", () => {
  const safeSvg =
    '<svg viewBox="0 0 24 24" width="24" height="24">' +
    '<defs><linearGradient id="grad1"><stop offset="0%" stop-color="#2563eb"/><stop offset="100%" stop-color="rgba(16, 185, 129, 0.9)"/></linearGradient></defs>' +
    '<rect id="pairForm" x="2" y="2" width="20" height="20" rx="4" fill="url(#grad1)"/>' +
    '<path d="M6 12 L18 12" stroke="currentColor"/>' +
    "</svg>";
  const cleaned = sanitizeLogoSvg(safeSvg);
  assert.ok(cleaned.length > 0, "valid static geometry SVG with gradient must pass");
  // DOM Clobbering defense: id="pairForm" and id="grad1" MUST be prefixed with oem-svg-
  assert.doesNotMatch(cleaned, /\bid="pairForm"/);
  assert.match(cleaned, /\bid="oem-svg-pairForm"/);
  assert.match(cleaned, /\bid="oem-svg-grad1"/);
  assert.match(cleaned, /fill="url\(#oem-svg-grad1\)"/);
  assert.equal(prefixSafeSvgId("pairForm"), "oem-svg-pairForm");
  assert.equal(prefixSafeSvgId("oem-svg-already"), "oem-svg-already");

  // Strict paint allowlist unit checks
  assert.equal(sanitizeSvgPaintValue("#fff"), "#fff");
  assert.equal(sanitizeSvgPaintValue("#2563eb80"), "#2563eb80");
  assert.equal(sanitizeSvgPaintValue("rgb(37, 99, 235)"), "rgb(37, 99, 235)");
  assert.equal(sanitizeSvgPaintValue("rgba(37, 99, 235, 0.5)"), "rgba(37, 99, 235, 0.5)");
  assert.equal(sanitizeSvgPaintValue("none"), "none");
  assert.equal(sanitizeSvgPaintValue("currentColor"), "currentColor");
  assert.equal(sanitizeSvgPaintValue("url(#g1)"), "url(#oem-svg-g1)");
  assert.equal(sanitizeSvgPaintValue("url(\\68 ttps://evil.example/x.svg#a)"), "");
  assert.equal(sanitizeSvgPaintValue("url(/evil.svg#x)"), "");
  assert.equal(sanitizeSvgPaintValue("url(java&#x0a;script:alert(1))"), "");
  assert.equal(sanitizeSvgPaintValue("url(https://evil.example/x.svg#a)"), "");

  // Comprehensive XSS & bypass attack vectors MUST all be rejected
  const maliciousVectors = [
    '<svg><script>alert(1)</script></svg>',
    '<svg onload="alert(1)"><circle cx="12" cy="12" r="10"/></svg>',
    '<svg><path d="M0 0" onclick="fetch(1)"/></svg>',
    '<svg><foreignObject><div>xss</div></foreignObject></svg>',
    '<svg><a href="javascript:alert(1)"><rect width="10" height="10"/></a></svg>',
    '<svg><use xlink:href="https://evil.example/a.svg#x"/></svg>',
    '<svg><image href="https://evil.example/pixel.png"/></svg>',
    '<svg><style>@import url(https://evil.example/a.css);</style></svg>',
    '<svg><animate attributeName="href" values="javascript:alert(1)"/></svg>',
    '<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg>&xxe;</svg>',
    '<svg><rect fill="url(https://evil.example/x)"/></svg>',
    '<svg><rect fill="url(\\68 ttps://evil.example/x.svg#a)"/></svg>',
    '<svg><rect fill="url(/evil.svg#x)"/></svg>',
    '<svg><rect fill="url(java&#x0a;script:alert(1))"/></svg>',
    '<svg><rect stroke="expression(alert(1))"/></svg>',
    "<div>not an svg</div>",
  ];
  for (const vec of maliciousVectors) {
    assert.equal(sanitizeLogoSvg(vec), "", `malicious SVG vector MUST be rejected: ${vec}`);
  }
});

test("sanitizeDataImageUrl, sanitizeHttpUrl, sanitizeHexColor, and sanitizeLanDomain enforce strict allowlists", () => {
  assert.equal(
    sanitizeDataImageUrl("data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="),
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==",
  );
  assert.equal(sanitizeDataImageUrl("data:image/jpeg;base64,/9j/4AAQ"), "data:image/jpeg;base64,/9j/4AAQ");
  assert.equal(sanitizeDataImageUrl("data:image/webp;base64,UklGRg=="), "data:image/webp;base64,UklGRg==");
  assert.equal(sanitizeDataImageUrl("data:image/svg+xml;base64,PHN2Zz4="), "");
  assert.equal(sanitizeDataImageUrl("data:text/html;base64,PHNjcmlwdD4="), "");
  assert.equal(sanitizeDataImageUrl("javascript:alert(1)"), "");

  assert.equal(sanitizeHttpUrl("https://support.example.org/help"), "https://support.example.org/help");
  assert.equal(sanitizeHttpUrl("http://192.168.123.1/about"), "http://192.168.123.1/about");
  assert.equal(sanitizeHttpUrl("javascript:alert(1)"), "");
  assert.equal(sanitizeHttpUrl("data:text/html,<script>alert(1)</script>"), "");
  assert.equal(sanitizeHttpUrl("file:///etc/passwd"), "");
  assert.equal(sanitizeHttpUrl("https://user:pass@support.example.org/"), "");

  assert.equal(sanitizeHexColor("#2563eb"), "#2563eb");
  assert.equal(sanitizeHexColor("#0fA"), "#0fA");
  assert.equal(sanitizeHexColor("red"), "");
  assert.equal(sanitizeHexColor("#2563eb; background: url(https://evil.example)"), "");
  assert.equal(sanitizeHexColor("rgb(1,2,3)"), "");

  assert.equal(sanitizeLanDomain("http://oem-gw.lan/"), "oem-gw.lan");
  assert.equal(sanitizeLanDomain("corp.local"), "corp.local");
  assert.equal(sanitizeLanDomain("bad domain!"), "");
});

test("cross-router cache isolation prevents Brand A from bleeding onto Router B, handles 404 negative cache, and clears on unpair", async () => {
  const localStore = makeMemoryStorage();
  const sessionStore = makeMemoryStorage();
  const seen = [];

  const fetchBrandA = async (url, init) => {
    seen.push({ url, credentials: init.credentials });
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          brand_name: "星途网络",
          brand_name_en: "StarWay OS",
          os_badge: "PRO",
          logo_svg: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#10b981"/></svg>',
          slogan: "企业级稳定办公网络底座",
          lan_domain: "starway.lan",
          support_wechat: "starway_help",
          support_qr_data_url: "data:image/png;base64,AAAA",
          support_url: "https://starway.example.org/support",
          about_text: "星途企业办公路由系统",
          accent_color: "#10b981",
        };
      },
    };
  };

  // 1. Router A returns OEM branding -> cached under router_origin = http://192.168.123.1
  const brandA = await fetchRouterBranding("http://192.168.123.1", {
    fetchImpl: fetchBrandA,
    storage: localStore,
    sessionStorage: sessionStore,
    now: 10_000,
  });
  assert.equal(seen[0].url, "http://192.168.123.1/api/branding");
  assert.equal(seen[0].credentials, "omit");
  assert.equal(brandA.brand_name, "星途网络");
  assert.equal(localStore.data[BRANDING_CACHE_KEY].router_origin, "http://192.168.123.1");

  // 2. Loading cached branding for Router A returns Brand A; for Router B returns DEFAULT_BRANDING (zero cross-router bleed!)
  assert.equal((await loadCachedBranding(localStore, { expectedOrigin: "http://192.168.123.1" })).brand_name, "星途网络");
  assert.equal((await loadCachedBranding(localStore, { expectedOrigin: "http://192.168.50.1" })).brand_name, "成蹊");

  // 3. Transient network error on Router A still returns Router A's same-origin cache
  const offlineA = await fetchRouterBranding("http://192.168.123.1", {
    fetchImpl: async () => {
      throw new Error("network down");
    },
    storage: localStore,
    sessionStorage: sessionStore,
    now: 11_000,
  });
  assert.equal(offlineA.brand_name, "星途网络");

  // 4. Switching to Router B that returns 404 MUST return DEFAULT_BRANDING, clear stale cache, and record 5m negative cache
  let routerBCalls = 0;
  const routerB404 = await fetchRouterBranding("http://192.168.50.1", {
    fetchImpl: async () => {
      routerBCalls += 1;
      return { ok: false, status: 404 };
    },
    storage: localStore,
    sessionStorage: sessionStore,
    now: 20_000,
  });
  assert.deepEqual(routerB404, DEFAULT_BRANDING);
  assert.equal(routerBCalls, 1);
  assert.equal(localStore.data[BRANDING_CACHE_KEY], undefined);
  assert.ok(sessionStore.data[BRANDING_PROBE_MISS_KEY]["http://192.168.50.1"] > 20_000);

  // Within negative-cache TTL -> skips redundant fetch!
  await fetchRouterBranding("http://192.168.50.1", {
    fetchImpl: async () => {
      routerBCalls += 1;
      return { ok: false, status: 404 };
    },
    storage: localStore,
    sessionStorage: sessionStore,
    now: 20_000 + 60_000,
  });
  assert.equal(routerBCalls, 1, "negative cache must prevent repeated 404 probes within 5 minutes");

  // After TTL expires -> probes again
  await fetchRouterBranding("http://192.168.50.1", {
    fetchImpl: async () => {
      routerBCalls += 1;
      return { ok: false, status: 404 };
    },
    storage: localStore,
    sessionStorage: sessionStore,
    now: 20_000 + BRANDING_MISS_TTL_MS + 1,
  });
  assert.equal(routerBCalls, 2);

  // 5. clearCachedBranding removes both local and session caches; unpaired fetch returns DEFAULT_BRANDING
  await saveCachedBranding({ brand_name: "临时厂商" }, localStore, { routerOrigin: "http://192.168.123.1" });
  await clearCachedBranding(localStore, sessionStore);
  assert.equal(localStore.data[BRANDING_CACHE_KEY], undefined);
  assert.equal(sessionStore.data[BRANDING_PROBE_MISS_KEY], undefined);
  assert.deepEqual(await fetchRouterBranding("", { fetchImpl: fetchBrandA, storage: localStore }), DEFAULT_BRANDING);
});

test("static wiring guards: zero innerHTML, background-only /api/branding sync, forgetPairing clears cache, no class/xmlns passthrough", () => {
  const brandingSrc = readFileSync(join(ROOT, "src/lib/branding.js"), "utf8");
  assert.doesNotMatch(brandingSrc, /\.innerHTML\b/, "branding.js must NEVER use innerHTML");
  assert.doesNotMatch(brandingSrc, /\.outerHTML\b/, "branding.js must NEVER use outerHTML");
  assert.doesNotMatch(brandingSrc, /\.insertAdjacentHTML\b/, "branding.js must NEVER use insertAdjacentHTML");

  const routerApiSrc = readFileSync(join(ROOT, "src/lib/router-api.js"), "utf8");
  assert.match(routerApiSrc, /remove\(\[CONFIG_KEY,\s*BRANDING_CACHE_KEY\]\)/, "forgetPairing must clear BRANDING_CACHE_KEY");

  const bgSrc = readFileSync(join(ROOT, "src/background.js"), "utf8");
  assert.match(bgSrc, /async function syncRouterBranding/);
  assert.match(bgSrc, /msg\.type === "branding-sync"/);
  assert.match(bgSrc, /clearCachedBranding/);

  for (const rel of [
    "src/popup/popup.js",
    "src/sidepanel/sidepanel.js",
    "src/options/options.js",
    "src/guard/guard.js",
    "src/guard/diagnose.js",
  ]) {
    const src = readFileSync(join(ROOT, rel), "utf8");
    assert.match(src, /from\s+["']\.\.\/lib\/branding\.js["']/, `${rel} must import branding.js`);
    assert.match(src, /applyBrandingToDocument/, `${rel} must call applyBrandingToDocument`);
    assert.doesNotMatch(src, /\bfetchRouterBranding\b/, `${rel} foreground page must delegate /api/branding sync to background to prevent CORS console errors`);
  }

  const optionsHtml = readFileSync(join(ROOT, "src/options/options.html"), "utf8");
  assert.match(optionsHtml, /id="aboutBrandingSection"/);
  assert.match(optionsHtml, /data-brand-support-wechat/);
  assert.match(optionsHtml, /data-brand-support-qr/);
  assert.match(optionsHtml, /data-brand-support-url/);
  assert.match(optionsHtml, /data-brand-about/);

  const popupHtml = readFileSync(join(ROOT, "src/popup/popup.html"), "utf8");
  assert.doesNotMatch(popupHtml, /font-size\s*:\s*11px/i, "popup.html must not inline 11px font-size");
});
