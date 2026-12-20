import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const SRC_DIR = join(ROOT, "src");

// Canonical router WebUI top-level tab whitelist.
const ALLOWED_ROUTER_TABS = new Set([
  "overview",
  "slots",
  "aiservice",
  "remote",
  "settings",
  "plugins",
  "devices",
  "logs",
  "wifi",
  "network",
]);

// Canonical router WebUI sub-tab whitelist per parent tab.
const ALLOWED_ROUTER_SUB_TABS = {
  settings: new Set(["policy", "system", "network", "dns", "privacy", "security", "backup", "notifications", "advanced"]),
  remote: new Set(["pairing", "mesh", "devices", "wol"]),
  aiservice: new Set(["service", "clients", "mcp", "models"]),
};

function collectJsFiles(dir, out = []) {
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      collectJsFiles(full, out);
    } else if (st.isFile() && /\.[cm]?js$/i.test(name)) {
      out.push({ rel: relative(ROOT, full).replaceAll("\\", "/"), full });
    }
  }
  return out;
}

test("all static target_tab / target_sub_tab literals use valid router tabs", () => {
  const files = collectJsFiles(SRC_DIR);
  assert.ok(files.length > 0, "expected source files under src/");

  const tabLiteralRe = /target_tab\s*:\s*["']([^"']+)["']/g;
  const tabAndSubRe = /target_tab\s*:\s*["']([^"']+)["'][\s\S]{0,120}?target_sub_tab\s*:\s*["']([^"']+)["']/g;

  for (const f of files) {
    const text = readFileSync(f.full, "utf8");

    for (const m of text.matchAll(tabLiteralRe)) {
      const tab = m[1];
      assert.ok(
        ALLOWED_ROUTER_TABS.has(tab),
        `${f.rel}: invalid target_tab "${tab}" (not in router whitelist)`,
      );
      assert.notEqual(tab, "proxies", `${f.rel}: legacy dead target_tab "proxies" is forbidden`);
    }

    for (const m of text.matchAll(tabAndSubRe)) {
      const [, tab, sub] = m;
      assert.ok(
        !(tab === "settings" && sub === "ai"),
        `${f.rel}: legacy dead target_tab/target_sub_tab "settings/ai" is forbidden; use "aiservice"`,
      );
      if (ALLOWED_ROUTER_SUB_TABS[tab]) {
        assert.ok(
          ALLOWED_ROUTER_SUB_TABS[tab].has(sub),
          `${f.rel}: invalid target_sub_tab "${sub}" under target_tab "${tab}"`,
        );
      }
    }

    assert.ok(
      !text.includes("#proxiesCard"),
      `${f.rel}: dead selector "#proxiesCard" must not appear`,
    );
  }
});

test("guard.js and sidepanel.js jump to canonical router routes", () => {
  const guardSrc = readFileSync(join(SRC_DIR, "guard", "guard.js"), "utf8");
  assert.match(guardSrc, /target_tab\s*:\s*"slots"/, "guard.js must jump to slots tab when no residential slot exists");
  assert.match(guardSrc, /target_selector\s*:\s*"#slotTableView"/, "guard.js must use real #slotTableView selector");

  const spSrc = readFileSync(join(SRC_DIR, "sidepanel", "sidepanel.js"), "utf8");
  assert.match(
    spSrc,
    /openRouterAiSettingsBtn[\s\S]{0,160}openRouterLoc\(\{\s*target_tab:\s*"aiservice"\s*\}\)/,
    "sidepanel.js openRouterAiSettingsBtn must jump to aiservice tab",
  );
  assert.match(
    spSrc,
    /spOpenApproveBtn[\s\S]{0,160}\/#remote\/pairing/,
    "sidepanel.js spOpenApproveBtn must jump to /#remote/pairing",
  );
});
