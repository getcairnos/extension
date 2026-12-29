// Guard tests for the extension's install-time surface, permissions, and pure-white compliance gate.
// Run: node --test tests/manifest-guard.test.mjs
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

// Every shipped file (plus README.md / tests when requested; scripts/dist/node_modules excluded).
function collectFiles(dir = ROOT, { includeDocs = false, includeTests = false } = {}) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const rel = relative(ROOT, full).replaceAll("\\", "/");
    if (rel === "scripts" || rel === "dist" || rel === "node_modules" || rel === "latest.json" || rel === ".git") {
      continue;
    }
    if (!includeTests && rel === "tests") continue;
    if (statSync(full).isDirectory()) {
      out.push(...collectFiles(full, { includeDocs, includeTests }));
    } else if (
      /\.(js|mjs|json|html|css|svg|txt)$/.test(name) ||
      (includeDocs && /\.md$/i.test(name))
    ) {
      out.push({ rel, text: readFileSync(full, "utf8") });
    }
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

test("toolbar action.default_icon omits 128 and all PNG icon assets match exact declared dimensions", () => {
  assert.deepEqual(Object.keys(manifest.action.default_icon).sort((a, b) => Number(a) - Number(b)), ["16", "32", "48"]);
  assert.equal(
    manifest.action.default_icon["128"],
    undefined,
    "action.default_icon must NOT include 128 so high-DPI toolbars always use transparent 92%-bleed toolbar icons",
  );
  assert.deepEqual(Object.keys(manifest.icons).sort((a, b) => Number(a) - Number(b)), ["16", "32", "48", "128"]);

  const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  for (const [sizeKey, relPath] of Object.entries(manifest.icons)) {
    const expected = Number(sizeKey);
    const buf = readFileSync(join(ROOT, relPath));
    assert.ok(buf.length >= 24, `${relPath} is too small to be a valid PNG`);
    assert.ok(buf.subarray(0, 8).equals(PNG_SIG), `${relPath} must have a valid PNG signature`);
    assert.equal(buf.subarray(12, 16).toString("ascii"), "IHDR", `${relPath} must start with IHDR chunk`);
    const width = buf.readUInt32BE(16);
    const height = buf.readUInt32BE(20);
    assert.equal(width, expected, `${relPath} width must be ${expected}px (got ${width})`);
    assert.equal(height, expected, `${relPath} height must be ${expected}px (got ${height})`);
    if (expected <= 48) {
      assert.equal(manifest.action.default_icon[sizeKey], relPath, `action.default_icon[${sizeKey}] must match icons[${sizeKey}]`);
    }
  }
});

test("install requests no site access and keeps privacy/management as optional permissions", () => {
  assert.match(manifest.version, /^\d+\.\d+\.\d+$/, "manifest version must follow MAJOR.MINOR.PATCH");
  const verParts = manifest.version.split(".").map(Number);
  const minParts = [3, 2, 1];
  const cmp = verParts[0] - minParts[0] || verParts[1] - minParts[1] || verParts[2] - minParts[2];
  assert.ok(cmp >= 0, `manifest version ${manifest.version} must be >= 3.2.1`);
  assert.deepEqual(
    [...manifest.permissions].sort(),
    ["activeTab", "alarms", "contextMenus", "notifications", "scripting", "sidePanel", "storage", "tabs"],
  );
  assert.deepEqual([...(manifest.optional_permissions || [])].sort(), ["management", "privacy"]);
  assert.equal(manifest.host_permissions, undefined, "router access is granted at pairing time only");
  for (const p of manifest.optional_host_permissions || []) {
    assert.match(p, /^https?:\/\/\*\/\*$/, `unexpected optional host permission ${p}`);
  }
  assert.deepEqual(manifest.side_panel, { default_path: "src/popup/popup.html" });
  assert.equal(manifest.action.default_popup, undefined, "clicking icon opens full-height side panel");
  assert.equal(manifest.web_accessible_resources, undefined, "manifest must not expose web_accessible_resources");
  for (const field of ["content_scripts", "externally_connectable", "declarative_net_request"]) {
    assert.equal(manifest[field], undefined, `manifest must not declare ${field}`);
  }
});

test("shipped files only reference private-network, RFC2606 example, or CairnOS official hosts (zero foreign AI/monitor/audit whitelists)", () => {
  const allowed = new RegExp(
    "^(localhost|127\\.0\\.0\\.1|\\*|(?:[\\w-]+\\.)*(?:example|test|invalid|local|lan)|(?:[\\w-]+\\.)*example\\.(?:com|org|net)" +
      "|(?:[\\w-]+\\.)*cairnos\\.net|192\\.168\\.\\d+\\.\\d+|10\\.\\d+\\.\\d+\\.\\d+|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d+\\.\\d+)$",
  );

  for (const { rel, text } of collectFiles()) {
    if (rel === "manifest.json") continue;
    for (const m of text.matchAll(/\b(?:https?|wss?):\/\/([^/\s"'`:)]+(?:\/[^\s"'`)]*)?)/g)) {
      const fullUrl = m[0];
      if ((rel === "src/lib/branding.js" || rel.endsWith(".svg")) && fullUrl === "http://www.w3.org/2000/svg") continue;
      const host = m[1].split("/")[0].toLowerCase();
      assert.match(host, allowed, `${rel} references non-whitelisted host ${host}`);
    }
  }
});

test("pure-white gate blocks bare foreign domains, foreign service names, gray terms, internal test IPs, and local paths across shipped files, README, and tests", () => {
  const bareForeignDomains = [
    ["open", "ai.com"],
    ["chat", "gpt.com"],
    ["cla", "ude.ai"],
    ["cla", "ude.com"],
    ["anthro", "pic.com"],
    ["gem", "ini.google.com"],
    ["aistudio", ".google.com"],
    ["one", ".google.com"],
    ["accounts", ".google.com"],
    ["blog", ".google"],
    ["gro", "k.com"],
    ["perple", "xity.ai"],
    ["cur", "sor.com"],
    ["po", "e.com"],
    ["midjour", "ney.com"],
    ["copilot", ".microsoft.com"],
    ["dis", "cord.com"],
    ["pay", "pal.com"],
    ["twit", "ter.com"],
    ["x", ".com"],
    ["str", "ipe.com"],
    ["insta", "gram.com"],
    ["face", "book.com"],
    ["tik", "tok.com"],
    ["you", "tube.com"],
    ["tele", "gram.org"],
    ["browser", "leaks.com"],
    ["pixel", "scan.net"],
    ["git", "hub.com"],
  ].map(([a, b]) => `${a}${b}`);

  const bareForeignRe = new RegExp(
    `(?<![A-Za-z0-9-])(?:${bareForeignDomains.map((d) => d.replaceAll(".", "\\.")).join("|")})(?![A-Za-z0-9-])`,
    "i",
  );

  const grayTermsRe = new RegExp(
    "(?:\\b(?:" +
      "cl" + "ash|" +
      "v2" + "ray|" +
      "shadow" + "socks|" +
      "swit" + "chy|" +
      "om" + "ega|" +
      "air" + "port|" +
      "anti-" + "ban|" +
      "cla" + "ude|" +
      "chat" + "gpt|" +
      "you" + "tube|" +
      "AI_UNSUPPORTED_" + "COUNTRIES" +
      ")\\b|" +
      "住" + "宅|" +
      "机房\\s*" + "IP|" +
      "共享" + "中转|" +
      "落地\\s*" + "IP|" +
      "国内\\s*" + "DNS|" +
      "零" + "代理|" +
      "海外\\s*" + "AI|" +
      "出" + "海|" +
      "防" + "风控|" +
      "裸" + "连|" +
      "防" + "封|" +
      "封" + "号|" +
      "翻" + "墙|" +
      "梯" + "子|" +
      "海外" + "加速|" +
      "跨" + "境)",
    "i",
  );

  const internalLeakRules = [
    { name: "internal test/prod IP", re: new RegExp("\\b192\\.168\\.(?:101\\.(?:203|1)|102\\.1|103\\.1)\\b") },
    { name: "local Windows path", re: new RegExp("[A-Za-z]:\\\\(?:" + "AI" + "Router|Users\\\\)", "i") },
    { name: "legacy test bucket", re: new RegExp("\\bcairn-" + "test\\b", "i") },
    { name: "internal repo name", re: new RegExp("\\bsk" + "5gate\\b", "i") },
    { name: "internal Go path", re: /internal\/webui\//i },
  ];

  // Scan ALL shipped files, README, and test files (except this self-guard file itself).
  for (const { rel, text } of collectFiles(ROOT, { includeDocs: true, includeTests: true })) {
    if (rel === "tests/manifest-guard.test.mjs") continue;
    // Allow official github.com/getcairnos/extension in release-scripts.test.mjs only
    const textForDomainCheck =
      rel === "tests/release-scripts.test.mjs"
        ? text.replaceAll("https://github.com/getcairnos/extension", "")
        : text;
    assert.doesNotMatch(textForDomainCheck, bareForeignRe, `${rel} contains forbidden bare foreign domain`);
    assert.doesNotMatch(text, grayTermsRe, `${rel} contains forbidden gray term or foreign service name`);
    for (const rule of internalLeakRules) {
      assert.doesNotMatch(text, rule.re, `${rel} matches forbidden ${rule.name}`);
    }
  }
});

test("removed features leave no code behind", () => {
  const banned = [
    /AI 路由助手/,
    /成蹊网关/,
    new RegExp("cheng" + "xi", "i"),
    /大管家/,
    /ai-butler/i,
    /\/api\/assistant\//,
    /plugin-builder|plugin-packer|content-web-ai|selectors\.json/,
    /chrome\.webRequest\b/,
    /plugin-distiller|content-filter|capability-engine|page-cleaner|efficiency-ledger|team-recipes/,
    /selection_ai|补刀笔|蒸馏|划词|页面净化/,
  ];
  for (const { rel, text } of collectFiles()) {
    for (const re of banned) assert.doesNotMatch(text, re, `${rel} matches ${re}`);
  }
});
