// Unit & static guard tests for adaptive Light / Dark theme (auto + manual override).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  applyThemeAttr,
  LAST_SYNCED_ROUTER_THEME_KEY,
  loadThemePref,
  normalizeThemePref,
  saveThemePref,
  syncThemeFromRouterStatus,
  THEME_MODES,
  THEME_PREF_KEY,
} from "../src/lib/theme-pref.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

test("normalizeThemePref accepts auto/light/dark and falls back to auto", () => {
  assert.deepEqual(THEME_MODES, ["auto", "light", "dark"]);
  assert.equal(normalizeThemePref("light"), "light");
  assert.equal(normalizeThemePref("DARK"), "dark");
  assert.equal(normalizeThemePref("auto"), "auto");
  assert.equal(normalizeThemePref(""), "auto");
  assert.equal(normalizeThemePref("sepia"), "auto");
  assert.equal(normalizeThemePref(null), "auto");
});

test("applyThemeAttr sets data-theme for light/dark and removes it for auto", () => {
  const attrs = new Map();
  const fakeRoot = {
    setAttribute(k, v) {
      attrs.set(k, v);
    },
    removeAttribute(k) {
      attrs.delete(k);
    },
  };
  assert.equal(applyThemeAttr("light", fakeRoot), "light");
  assert.equal(attrs.get("data-theme"), "light");

  assert.equal(applyThemeAttr("dark", fakeRoot), "dark");
  assert.equal(attrs.get("data-theme"), "dark");

  assert.equal(applyThemeAttr("auto", fakeRoot), "auto");
  assert.equal(attrs.has("data-theme"), false);
});

test("loadThemePref and saveThemePref persist cleanly to storage", async () => {
  const mem = new Map();
  const store = {
    async get(key) {
      return mem.has(key) ? { [key]: mem.get(key) } : {};
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) mem.set(k, v);
    },
  };
  assert.equal(await loadThemePref(store), "auto");
  assert.equal(await saveThemePref("light", store), "light");
  assert.equal(mem.get(THEME_PREF_KEY), "light");
  assert.equal(await loadThemePref(store), "light");

  assert.equal(await saveThemePref("dark", store), "dark");
  assert.equal(await loadThemePref(store), "dark");

  assert.equal(await saveThemePref("invalid", store), "auto");
  assert.equal(await loadThemePref(store), "auto");
});

test("syncThemeFromRouterStatus deduplicates repeated router polls so user manual theme override is preserved", async () => {
  const mem = new Map();
  const store = {
    async get(key) {
      return mem.has(key) ? { [key]: mem.get(key) } : {};
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) mem.set(k, v);
    },
  };
  // 1. Explicit false is ignored
  const ignored = await syncThemeFromRouterStatus({ ui_theme: "dark", ui_theme_explicit: false }, store);
  assert.equal(ignored.applied, false);
  assert.equal(mem.has(THEME_PREF_KEY), false);

  // 2. First explicit router theme ("dark") syncs and records cairn_last_synced_router_theme_v1
  const appliedDark = await syncThemeFromRouterStatus({ ui_theme: "dark", ui_theme_explicit: true }, store);
  assert.equal(appliedDark.applied, true);
  assert.equal(appliedDark.mode, "dark");
  assert.equal(mem.get(THEME_PREF_KEY), "dark");
  assert.equal(mem.get(LAST_SYNCED_ROUTER_THEME_KEY), "dark");

  // 3. User manually overrides local theme to "light"
  await saveThemePref("light", store);
  assert.equal(mem.get(THEME_PREF_KEY), "light");

  // 4. Repeated 30s router poll still reporting "dark" MUST NOT overwrite user's manual "light" choice!
  const repeatedPoll = await syncThemeFromRouterStatus({ ui_theme: "dark", ui_theme_explicit: true }, store);
  assert.equal(repeatedPoll.applied, false);
  assert.equal(repeatedPoll.unchanged, true);
  assert.equal(mem.get(THEME_PREF_KEY), "light");

  // 5. Router genuinely changes to "system" (-> "auto") -> extension follows and updates baseline
  const appliedSys = await syncThemeFromRouterStatus({ ui_theme: "system", ui_theme_explicit: true }, store);
  assert.equal(appliedSys.applied, true);
  assert.equal(appliedSys.mode, "auto");
  assert.equal(mem.get(THEME_PREF_KEY), "auto");
  assert.equal(mem.get(LAST_SYNCED_ROUTER_THEME_KEY), "auto");

  // 6. Router genuinely changes back to "light" -> extension follows
  const appliedLight = await syncThemeFromRouterStatus({ ui_theme: "light", ui_theme_explicit: true }, store);
  assert.equal(appliedLight.applied, true);
  assert.equal(appliedLight.mode, "light");
  assert.equal(mem.get(THEME_PREF_KEY), "light");
  assert.equal(mem.get(LAST_SYNCED_ROUTER_THEME_KEY), "light");
});

test("all extension HTML surfaces load theme-init.js synchronously in <head> before stylesheets", () => {
  const pages = [
    "src/popup/popup.html",
    "src/options/options.html",
    "src/guard/guard.html",
    "src/guard/diagnose.html",
  ];
  for (const rel of pages) {
    const html = readFileSync(join(ROOT, rel), "utf8");
    const initIdx = html.indexOf('<script src="../lib/theme-init.js"></script>');
    const tokensIdx = html.indexOf('href="../styles/cairn-tokens.css"');
    assert.ok(initIdx > 0, `${rel} must load ../lib/theme-init.js synchronously`);
    assert.ok(tokensIdx > initIdx, `${rel} must load theme-init.js before cairn-tokens.css to prevent FOUC`);
    assert.match(html, /brand-logo-light/, `${rel} must include light brand logo variant`);
    assert.match(html, /brand-logo-dark/, `${rel} must include dark brand logo variant`);
  }
});

test("cairn-tokens.css supports auto OS follow plus explicit light/dark overrides", () => {
  const css = readFileSync(join(ROOT, "src/styles/cairn-tokens.css"), "utf8");
  assert.match(css, /:root\s*\{[\s\S]*--bg:\s*#f1f5f9/);
  assert.match(css, /@media\s*\(prefers-color-scheme:\s*dark\)\s*\{\s*html:not\(\[data-theme="light"\]\)/);
  assert.match(css, /html\[data-theme="dark"\]\s*\{[\s\S]*--bg:\s*#070708/);
  assert.match(css, /html\[data-theme="light"\]\s*\{/);
});

test("extension page stylesheets contain zero hardcoded hex/rgb colors", () => {
  const sheets = [
    "src/popup/popup.css",
    "src/options/options.css",
    "src/guard/guard.css",
  ];
  for (const rel of sheets) {
    const css = readFileSync(join(ROOT, rel), "utf8");
    assert.doesNotMatch(css, /#[0-9a-fA-F]{3,8}\b/, `${rel} must use CSS variables instead of hex colors`);
    assert.doesNotMatch(css, /\brgba?\(/, `${rel} must use CSS variables instead of rgb/rgba colors`);
  }
});

test("options.html exposes 3-option theme control (auto/light/dark)", () => {
  const html = readFileSync(join(ROOT, "src/options/options.html"), "utf8");
  assert.match(html, /外观主题/);
  assert.match(html, /data-theme-opt="auto"[^>]*>跟随系统</);
  assert.match(html, /data-theme-opt="light"[^>]*>浅色</);
  assert.match(html, /data-theme-opt="dark"[^>]*>深色</);
});

test("Shadow DOM capsule & route card adapt to both prefers-color-scheme and explicit data-theme", () => {
  const cap = readFileSync(join(ROOT, "src/lib/capsule-overlay.js"), "utf8");
  assert.match(cap, /@media\s*\(prefers-color-scheme:\s*dark\)/);
  assert.match(cap, /:host\(:not\(\[data-theme="light"\]\)\)/);
  assert.match(cap, /:host\(\[data-theme="dark"\]\)/);

  const ctx = readFileSync(join(ROOT, "src/lib/context-menu.js"), "utf8");
  assert.match(ctx, /hostEl\.setAttribute\("data-theme",\s*themePref\)/);
  assert.match(ctx, /@media\s*\(prefers-color-scheme:\s*light\)/);
});
