#!/usr/bin/env node
// Pure-white reproducible release packager for Cairn Browser Assistant.
// Zero external dependencies; writes POSIX forward-slash ZIP archives deterministically.
//
// Usage:
//   node clients/browser-assistant/scripts/pack-release.mjs [--out <dir>] [--notes <text>]

import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateRawSync } from "node:zlib";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const REPO_SLUG = "getcairnos/extension";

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

const FORBIDDEN_PATTERNS = [
  { name: "local Windows dev path", re: /[A-Z]:\\(?:AIRouter|Users\\)/i },
  { name: "local macOS/Linux user path", re: /\/(?:Users|home)\/[a-zA-Z0-9._-]+\// },
  { name: "internal repo name", re: new RegExp("\\bsk" + "5gate\\b", "i") },
  { name: "legacy pinyin brand", re: new RegExp("\\bcheng" + "xi\\b", "i") },
  { name: "legacy display name", re: new RegExp("AI 路由" + "助手|成蹊" + "网关|大" + "管家|ai-" + "butler", "i") },
  { name: "third-party copyrighted name", re: new RegExp("\\bOpen-" + "Box\\b", "i") },
  { name: "leaked token or private key", re: /(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:ant|proj)-[A-Za-z0-9_-]{16,}|BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY)/ },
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

function collectRuntimeFiles(dir = ROOT, out = []) {
  const entries = readdirSync(dir).sort();
  for (const name of entries) {
    if (EXCLUDED_NAMES.has(name) || name.startsWith(".")) continue;
    const full = join(dir, name);
    const rel = relative(ROOT, full).replaceAll("\\", "/");
    const top = rel.split("/")[0];
    if (EXCLUDED_TOP.has(top)) continue;
    if (/\.test\.[cm]?js$/i.test(name) || /\.map$/i.test(name)) continue;
    const st = statSync(full);
    if (st.isDirectory()) {
      collectRuntimeFiles(full, out);
    } else if (st.isFile()) {
      out.push({ rel, full, data: readFileSync(full) });
    }
  }
  return out;
}

function runPureWhiteComplianceCheck(files) {
  const violations = [];
  for (const f of files) {
    if (!/\.(?:js|mjs|json|html|css|svg|txt)$/i.test(f.rel)) continue;
    const text = f.data.toString("utf8");
    for (const rule of FORBIDDEN_PATTERNS) {
      if (rule.re.test(text)) {
        violations.push(`${f.rel}: matched forbidden ${rule.name}`);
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

function parseArgs(argv) {
  const opts = {
    outDir: join(ROOT, "dist"),
    notes: "Adaptive Light/Dark theme (auto-follow OS + manual override) & pure-white release packaging.",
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
    }
  }
  return opts;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const manifest = JSON.parse(readFileSync(join(ROOT, "manifest.json"), "utf8"));
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  const version = String(manifest.version || "").trim();
  if (!/^\d+\.\d+\.\d+$/.test(version)) {
    throw new Error(`Invalid manifest version "${version}"`);
  }
  if (pkg.version !== version) {
    throw new Error(`Version mismatch: manifest.json=${version}, package.json=${pkg.version}`);
  }

  const files = collectRuntimeFiles(ROOT);
  if (files.length === 0) {
    throw new Error("No runtime files found to package");
  }
  runPureWhiteComplianceCheck(files);

  const zipName = `cairn-browser-assistant-v${version}.zip`;
  const zipBuf = buildZip(files);
  const sha256 = createHash("sha256").update(zipBuf).digest("hex");
  const sizeBytes = zipBuf.length;

  mkdirSync(opts.outDir, { recursive: true });
  const zipPath = join(opts.outDir, zipName);
  writeFileSync(zipPath, zipBuf);

  const sumsPath = join(opts.outDir, "SHA256SUMS.txt");
  writeFileSync(sumsPath, `${sha256}  ${zipName}\n`, "utf8");

  const latest = {
    version,
    min_core_version: "1.0.0",
    download_url: `https://github.com/${REPO_SLUG}/releases/download/v${version}/${zipName}`,
    sha256,
    size_bytes: sizeBytes,
    updated_at: new Date().toISOString(),
    release_url: `https://github.com/${REPO_SLUG}/releases/tag/v${version}`,
    notes: opts.notes,
  };
  const latestPath = join(opts.outDir, "latest.json");
  writeFileSync(latestPath, `${JSON.stringify(latest, null, 2)}\n`, "utf8");

  console.log(`[pack-release] OK v${version} (${files.length} files, ${sizeBytes} bytes)`);
  console.log(`[pack-release] zip   : ${zipPath}`);
  console.log(`[pack-release] sha256: ${sha256}`);
  console.log(`[pack-release] latest: ${latestPath}`);
}

main();
