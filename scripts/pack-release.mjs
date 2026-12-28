#!/usr/bin/env node
// Pure-white dual-channel reproducible release packager for CairnOS Browser Assistant.
// Zero external dependencies; writes POSIX forward-slash ZIP archives deterministically.
//
// Usage:
//   node scripts/pack-release.mjs [--channel domestic|international] [--out <dir>] [--notes <text>] [--cws]

import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateRawSync } from "node:zlib";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const REPO_SLUG = "getcairnos/extension";
const DOMESTIC_COS_BASE = "https://cairnos-1251061640.cos.ap-guangzhou.myqcloud.com/extension";
const INTERNATIONAL_R2_BASE = "https://dl.cairnos.net/extension";
const VALID_CHANNELS = new Set(["domestic", "international"]);

const FORBIDDEN_MANIFEST_PERMISSIONS = new Set([
  "declarativeNetRequest",
  "declarativeNetRequestWithHostAccess",
  "declarativeNetRequestFeedback",
]);

const EXCLUDED_TOP = new Set([
  "tests",
  "scripts",
  "dist",
  "node_modules",
  ".git",
  "package.json",
  "package-lock.json",
  "latest.json",
  "README.md",
]);

const EXCLUDED_NAMES = new Set([".DS_Store", "Thumbs.db", "desktop.ini"]);

// Patterns assembled dynamically so this packager stays self-clean under pure-white CI scans.
const BARE_FOREIGN_DOMAINS = [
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

const BARE_FOREIGN_DOMAIN_RE = new RegExp(
  `(?<![A-Za-z0-9-])(?:${BARE_FOREIGN_DOMAINS.map((d) => d.replaceAll(".", "\\.")).join("|")})(?![A-Za-z0-9-])`,
  "i",
);

const FORBIDDEN_PATTERNS = [
  { name: "local Windows dev path", re: new RegExp("[A-Za-z]:\\\\(?:" + "AI" + "Router|Users\\\\)", "i") },
  { name: "local macOS/Linux user path", re: /\/(?:Users|home)\/[a-zA-Z0-9._-]+\// },
  { name: "internal repo name", re: new RegExp("\\bsk" + "5gate\\b", "i") },
  { name: "legacy test bucket", re: new RegExp("\\bcairn-" + "test\\b", "i") },
  { name: "internal test/prod IP", re: new RegExp("\\b192\\.168\\.(?:101\\.(?:203|1)|102\\.1|103\\.1)\\b") },
  { name: "legacy pinyin brand", re: new RegExp("\\bcheng" + "xi\\b", "i") },
  { name: "legacy display name", re: new RegExp("AI 路由" + "助手|成蹊" + "网关|大" + "管家|ai-" + "butler", "i") },
  { name: "third-party copyrighted name", re: new RegExp("\\bOpen-" + "Box\\b", "i") },
  { name: "foreign bare domain", re: BARE_FOREIGN_DOMAIN_RE },
  {
    name: "foreign service or proxy gray terminology",
    re: new RegExp(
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
    ),
  },
  {
    name: "leaked token or private key",
    re: new RegExp(
      "(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:ant|proj)-[A-Za-z0-9_-]{16,}|BEGIN (?:RSA |EC |OPENSSH )?PRI" +
        "VATE KEY)",
    ),
  },
];

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function collectRuntimeFiles(dir = ROOT, out = [], baseDir = dir) {
  const entries = readdirSync(dir).sort();
  for (const name of entries) {
    if (EXCLUDED_NAMES.has(name) || name.startsWith(".")) continue;
    const full = join(dir, name);
    const rel = relative(baseDir, full).replaceAll("\\", "/");
    const top = rel.split("/")[0];
    if (EXCLUDED_TOP.has(top)) continue;
    if (/\.test\.[cm]?js$/i.test(name) || /\.map$/i.test(name)) continue;
    const st = statSync(full);
    if (st.isDirectory()) {
      collectRuntimeFiles(full, out, baseDir);
    } else if (st.isFile()) {
      out.push({ rel, full, data: readFileSync(full) });
    }
  }
  return out;
}

export function validateManifestPermissions(manifest) {
  if (!manifest || typeof manifest !== "object") {
    throw new Error("Invalid manifest.json object");
  }
  if ("declarative_net_request" in manifest && manifest.declarative_net_request !== undefined) {
    throw new Error('Manifest validation failed: forbidden field "declarative_net_request" is present');
  }
  const allPerms = [
    ...(Array.isArray(manifest.permissions) ? manifest.permissions : []),
    ...(Array.isArray(manifest.optional_permissions) ? manifest.optional_permissions : []),
  ];
  for (const p of allPerms) {
    if (FORBIDDEN_MANIFEST_PERMISSIONS.has(String(p))) {
      throw new Error(`Manifest validation failed: forbidden removed permission "${p}" is present`);
    }
  }
}

export function buildCwsManifestJson(rawManifestText) {
  const parsed = JSON.parse(rawManifestText);
  validateManifestPermissions(parsed);
  const { key: _removedKey, ...cwsManifest } = parsed;
  if ("key" in cwsManifest) {
    throw new Error('Failed to strip "key" field from CWS manifest.json');
  }
  return `${JSON.stringify(cwsManifest, null, 2)}\n`;
}

export function buildLatestManifest({ version, zipName, sha256, sizeBytes, notes = "", channel = "domestic" }) {
  if (!VALID_CHANNELS.has(channel)) {
    throw new Error(`Invalid channel "${channel}" (expected domestic or international)`);
  }
  const domesticDownloadUrl = `${DOMESTIC_COS_BASE}/v${version}/${zipName}`;
  const domesticReleaseUrl = `${DOMESTIC_COS_BASE}/latest.json`;
  const r2DownloadUrl = `${INTERNATIONAL_R2_BASE}/v${version}/${zipName}`;
  const ghDownloadUrl = `https://github.com/${REPO_SLUG}/releases/download/v${version}/${zipName}`;
  const ghReleaseUrl = `https://github.com/${REPO_SLUG}/releases/tag/v${version}`;

  return {
    version,
    min_core_version: "1.0.0",
    channel,
    download_url: channel === "domestic" ? domesticDownloadUrl : ghDownloadUrl,
    sha256,
    size_bytes: sizeBytes,
    updated_at: new Date().toISOString(),
    release_url: channel === "domestic" ? domesticReleaseUrl : ghReleaseUrl,
    channels: {
      domestic: {
        download_url: domesticDownloadUrl,
        release_url: domesticReleaseUrl,
      },
      international: {
        download_url: r2DownloadUrl,
        github_release_url: ghDownloadUrl,
        release_url: ghReleaseUrl,
      },
    },
    notes,
  };
}

function runPureWhiteComplianceCheck(files) {
  const violations = [];
  for (const f of files) {
    if (!/\.(?:js|mjs|json|html|css|svg|txt)$/i.test(f.rel)) continue;
    const text = f.data.toString("utf8");
    for (const rule of FORBIDDEN_PATTERNS) {
      const m = text.match(rule.re);
      if (m) {
        violations.push(`${f.rel}: matched forbidden ${rule.name} ("${m[0]}")`);
      }
    }
  }
  if (violations.length > 0) {
    throw new Error(`Pure-white compliance check failed:\n  - ${violations.join("\n  - ")}`);
  }
}

// Deterministic ZIP writer (fixed DOS timestamp 2026-01-01 00:00:00, POSIX forward slashes).
function buildZip(files) {
  const dosTime = 0x0000;
  const dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const f of files) {
    const nameBuf = Buffer.from(f.rel, "utf8");
    const raw = f.data;
    const comp = deflateRawSync(raw, { level: 9 });
    const useDeflate = comp.length < raw.length;
    const payload = useDeflate ? comp : raw;
    const method = useDeflate ? 8 : 0;
    const crc = crc32(raw);

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(dosTime, 10);
    local.writeUInt16LE(dosDate, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(payload.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    nameBuf.copy(local, 30);

    localParts.push(local, payload);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(0x0314, 4); // version made by: Unix + 2.0
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt16LE(dosTime, 12);
    central.writeUInt16LE(dosDate, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(payload.length, 20);
    central.writeUInt32LE(raw.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE((0o100644 << 16) >>> 0, 38);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);

    centralParts.push(central);
    offset += local.length + payload.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

export function parseArgs(argv) {
  const opts = {
    outDir: join(ROOT, "dist"),
    notes: "Pure-white dual-channel release with dynamic router protected-list sync, OEM branding inheritance, and optional privacy/management permissions.",
    cws: false,
    channel: "domestic",
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--out" && argv[i + 1]) {
      opts.outDir = resolve(argv[++i]);
    } else if (a.startsWith("--out=")) {
      opts.outDir = resolve(a.slice("--out=".length));
    } else if (a === "--notes" && argv[i + 1]) {
      opts.notes = argv[++i];
    } else if (a.startsWith("--notes=")) {
      opts.notes = a.slice("--notes=".length);
    } else if (a === "--channel" && argv[i + 1]) {
      opts.channel = String(argv[++i]).trim().toLowerCase();
    } else if (a.startsWith("--channel=")) {
      opts.channel = a.slice("--channel=".length).trim().toLowerCase();
    } else if (a === "--cws") {
      opts.cws = true;
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  if (!VALID_CHANNELS.has(opts.channel)) {
    throw new Error(`Invalid --channel "${opts.channel}" (expected domestic or international)`);
  }
  return opts;
}

export function packRelease({
  rootDir = ROOT,
  outDir = join(ROOT, "dist"),
  notes = "",
  cws = false,
  channel = "domestic",
} = {}) {
  if (!VALID_CHANNELS.has(channel)) {
    throw new Error(`Invalid channel "${channel}" (expected domestic or international)`);
  }
  const manifestRaw = readFileSync(join(rootDir, "manifest.json"), "utf8");
  const manifest = JSON.parse(manifestRaw);
  const pkg = JSON.parse(readFileSync(join(rootDir, "package.json"), "utf8"));
  const version = String(manifest.version || "").trim();
  if (!/^\d+\.\d+\.\d+$/.test(version)) {
    throw new Error(`Invalid manifest version "${version}"`);
  }
  if (pkg.version !== version) {
    throw new Error(`Version mismatch: manifest.json=${version}, package.json=${pkg.version}`);
  }
  validateManifestPermissions(manifest);

  let files = collectRuntimeFiles(rootDir);
  if (files.length === 0) {
    throw new Error("No runtime files found to package");
  }

  let stageDir = "";
  try {
    if (cws) {
      // Stage into a temporary build directory so repository manifest.json is NEVER mutated.
      stageDir = mkdtempSync(join(tmpdir(), "cairn-ext-cws-"));
      const cwsManifestText = buildCwsManifestJson(manifestRaw);
      for (const f of files) {
        const dest = join(stageDir, f.rel);
        mkdirSync(dirname(dest), { recursive: true });
        if (f.rel === "manifest.json") {
          writeFileSync(dest, cwsManifestText, "utf8");
        } else {
          writeFileSync(dest, f.data);
        }
      }
      files = collectRuntimeFiles(stageDir, [], stageDir);
      const stagedManifestEntry = files.find((f) => f.rel === "manifest.json");
      if (!stagedManifestEntry) {
        throw new Error("Staged CWS package missing manifest.json");
      }
      const stagedParsed = JSON.parse(stagedManifestEntry.data.toString("utf8"));
      if ("key" in stagedParsed) {
        throw new Error('CWS manifest.json still contains forbidden "key" field');
      }
      validateManifestPermissions(stagedParsed);
    }

    runPureWhiteComplianceCheck(files);

    const zipName = cws
      ? `cairn-browser-assistant-v${version}-cws.zip`
      : `cairn-browser-assistant-v${version}.zip`;
    const zipBuf = buildZip(files);
    const sha256 = createHash("sha256").update(zipBuf).digest("hex");
    const sizeBytes = zipBuf.length;

    mkdirSync(outDir, { recursive: true });
    const zipPath = join(outDir, zipName);
    writeFileSync(zipPath, zipBuf);

    if (cws) {
      const sumsPath = join(outDir, "SHA256SUMS-cws.txt");
      writeFileSync(sumsPath, `${sha256}  ${zipName}\n`, "utf8");
      return { version, channel, cws: true, fileCount: files.length, zipName, zipPath, sha256, sizeBytes, sumsPath };
    }

    const sumsPath = join(outDir, "SHA256SUMS.txt");
    writeFileSync(sumsPath, `${sha256}  ${zipName}\n`, "utf8");

    const latest = buildLatestManifest({ version, zipName, sha256, sizeBytes, notes, channel });
    const latestPath = join(outDir, "latest.json");
    writeFileSync(latestPath, `${JSON.stringify(latest, null, 2)}\n`, "utf8");
    return { version, channel, cws: false, fileCount: files.length, zipName, zipPath, sha256, sizeBytes, sumsPath, latestPath, latest };
  } finally {
    if (stageDir) {
      rmSync(stageDir, { recursive: true, force: true });
    }
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const res = packRelease({
    rootDir: ROOT,
    outDir: opts.outDir,
    notes: opts.notes,
    cws: opts.cws,
    channel: opts.channel,
  });

  const tag = res.cws ? `pack-release:cws:${res.channel}` : `pack-release:${res.channel}`;
  console.log(`[${tag}] OK v${res.version} (${res.fileCount} files, ${res.sizeBytes} bytes)`);
  console.log(`[${tag}] zip   : ${res.zipPath}`);
  console.log(`[${tag}] sha256: ${res.sha256}`);
  if (res.latestPath) {
    console.log(`[${tag}] latest: ${res.latestPath}`);
  }
}

const isDirectRun =
  process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isDirectRun) {
  main();
}
