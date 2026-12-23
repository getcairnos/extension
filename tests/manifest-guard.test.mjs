// Guard tests for the extension's install-time surface and naming (Issue #202 PR-A, Issue #193).
// Run: node --test clients/browser-assistant/tests/manifest-guard.test.mjs
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const FIXED_ID = "njekkogjoepclckgldbhpmfijgnaabab";
const DISPLAY_NAME = "AI浏览器助手";

const manifest = JSON.parse(readFileSync(join(ROOT, "manifest.json"), "utf8"));

function extensionId(key) {
  const hex = createHash("sha256").update(Buffer.from(key, "base64")).digest("hex").slice(0, 32);
  return [...hex].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
}

// Every shipped file (tests excluded: they are not loaded by the browser).
function shippedFiles(dir = ROOT) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const rel = relative(ROOT, full).replaceAll("\\", "/");
    if (rel === "tests" || rel === "scripts" || rel === "dist" || rel === "node_modules" || rel === "latest.json") continue;
    if (statSync(full).isDirectory()) out.push(...shippedFiles(full));
    else if (/\.(js|mjs|json|html|css)$/.test(name)) out.push({ rel, text: readFileSync(full, "utf8") });
  }
  return out;
}

test("public key is unchanged, so the extension ID stays fixed", () => {
  assert.equal(typeof manifest.key, "string");
  assert.equal(extensionId(manifest.key), FIXED_ID);
});

test("display names follow the product naming spec", () => {
  assert.equal(manifest.name, DISPLAY_NAME);
  assert.equal(manifest.short_name, DISPLAY_NAME);
  assert.equal(manifest.action.default_title, DISPLAY_NAME);
});

test("install requests no site access and only the minimal API permissions", () => {
  assert.match(manifest.version, /^\d+\.\d+\.\d+$/, "manifest version must follow MAJOR.MINOR.PATCH");
  const verParts = manifest.version.split(".").map(Number);
  const minParts = [3, 2, 1];
  const cmp = verParts[0] - minParts[0] || verParts[1] - minParts[1] || verParts[2] - minParts[2];
  assert.ok(cmp >= 0, `manifest version ${manifest.version} must be >= 3.2.1`);
  assert.deepEqual([...manifest.permissions].sort(), ["activeTab", "alarms", "contextMenus", "declarativeNetRequest", "notifications", "privacy", "scripting", "sidePanel", "storage", "tabs"]);
  assert.equal(manifest.host_permissions, undefined, "router access is granted at pairing time only");
  for (const p of manifest.optional_host_permissions || []) {
    assert.match(p, /^https?:\/\/\*\/\*$/, `unexpected optional host permission ${p}`);
  }
  assert.deepEqual(manifest.side_panel, { default_path: "src/popup/popup.html" });
  assert.equal(manifest.action.default_popup, undefined, "clicking icon opens full-height side panel");
  // Only on-demand "management" (AI Vault third-party extension guard) remains optional.
  assert.deepEqual([...(manifest.optional_permissions || [])].sort(), ["management"]);
  // Only vault-blocked.html may be declared in web_accessible_resources (for DNR main_frame redirect).
  assert.deepEqual(manifest.web_accessible_resources, [
    { resources: ["src/guard/vault-blocked.html"], matches: ["http://*/*", "https://*/*"] },
  ]);
  // Anything below would inject into or expose the extension to web pages at install time.
  for (const field of ["content_scripts", "externally_connectable", "declarative_net_request"]) {
    assert.equal(manifest[field], undefined, `manifest must not declare ${field}`);
  }
});

test("shipped files only reference documentation, private-network, the 4 L3 web AI hosts or resident template hosts", () => {
  // RFC 2606 / RFC 6761 reserved names, RFC 1122 loopback (127.0.0.1), and RFC 1918 private ranges only.
  const allowed = new RegExp(
    "^(localhost|127\\.0\\.0\\.1|\\*|(?:[\\w-]+\\.)*(?:example|test|invalid|local)|(?:[\\w-]+\\.)*example\\.(?:com|org|net)" +
      "|192\\.168\\.\\d+\\.\\d+|10\\.\\d+\\.\\d+\\.\\d+|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d+\\.\\d+)$",
  );
  // Strictly the 4 official L3 zero-key web AI platforms, isolated inside src/lib/web-ai-assist.js.
  const allowedWebAiHosts = new Set([
    "chatgpt.com",
    "chat.openai.com",
    "claude.ai",
    "gemini.google.com",
    "chat.deepseek.com",
  ]);
  // Resident read-only templates (Issue #403): the official consoles they open, only in their own file.
  const residentHosts = new Set([
    "platform.deepseek.com",
    "platform.claude.com",
    "one.google.com",
    "aistudio.google.com",
    "accounts.google.com",
  ]);
  // Built-in pure-white web monitor templates (v4.3.1): strictly isolated inside src/lib/monitor-builtin-templates.js.
  const builtinMonitorHosts = new Set([
    "openai.com",
    "www.anthropic.com",
    "blog.google",
    "github.com",
    "status.openai.com",
  ]);
  // Optional neutral third-party audit links (v4.5.0): strictly 2 zero-ad technical hosts isolated in src/lib/env-selfcheck.js.
  const thirdPartyAuditHosts = new Set([
    "browserleaks.com",
    "pixelscan.net",
  ]);
  for (const { rel, text } of shippedFiles()) {
    if (rel === "manifest.json") continue; // its only URLs are the wildcard optional patterns checked above
    for (const m of text.matchAll(/\b(?:https?|wss?):\/\/([^/\s"'`:)]+)/g)) {
      if (rel === "src/lib/web-ai-assist.js" && allowedWebAiHosts.has(m[1])) continue;
      if (rel === "src/lib/resident-templates.js" && residentHosts.has(m[1])) continue;
      if (rel === "src/lib/monitor-builtin-templates.js" && builtinMonitorHosts.has(m[1])) continue;
      if (rel === "src/lib/env-selfcheck.js" && thirdPartyAuditHosts.has(m[1])) continue;
      assert.match(m[1], allowed, `${rel} references host ${m[1]}`);
    }
  }
});

test("removed features leave no code behind", () => {
  const banned = [
    /AI 路由助手/, /成蹊网关/, new RegExp("cheng" + "xi", "i"), /大管家/, /ai-butler/i, /\/api\/assistant\//,
    /plugin-builder|plugin-packer|content-web-ai|selectors\.json/, /chrome\.webRequest\b/,
    /plugin-distiller|content-filter|capability-engine|page-cleaner|efficiency-ledger|team-recipes/,
    /selection_ai|补刀笔|蒸馏|划词|页面净化/,
  ];
  for (const { rel, text } of shippedFiles()) {
    for (const re of banned) assert.doesNotMatch(text, re, `${rel} matches ${re}`);
  }
});
