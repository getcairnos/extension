#!/usr/bin/env node
/**
 * CairnOS Browser Assistant Single-Edition Pure-White CI Gate (ADR-088, Zero External Dependencies)
 *
 * Checks:
 *   1. Version consistency: manifest.json == package.json == latest.json
 *   2. Strict single-edition release metadata integrity in latest.json (official 3-source mirrors: cos/r2/github, zero legacy channel/channels)
 *   3. Strict pure-white compliance scan across ALL repository text files including tests (0 violations, self-clean)
 *
 * Usage:
 *   node scripts/ci-check.mjs [--require-latest]
 */

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const COS_HOST = "cairnos-1251061640.cos.ap-guangzhou.myqcloud.com";
const R2_HOST = "dl.cairnos.net";
const GITHUB_HOST = "github.com";

const IGNORED_DIRS = new Set([".git", "node_modules", "dist"]);
const TEXT_EXTENSIONS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".json",
  ".html",
  ".css",
  ".svg",
  ".md",
  ".txt",
  ".yml",
  ".yaml",
]);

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
].map(([a, b]) => `${a}${b}`);

const BARE_FOREIGN_DOMAIN_RE = new RegExp(
  `(?<![A-Za-z0-9-])(?:${BARE_FOREIGN_DOMAINS.map((d) => d.replaceAll(".", "\\.")).join("|")})(?![A-Za-z0-9-])`,
  "i",
);

const SRC_GITHUB_HOST_RE = new RegExp("(?<![A-Za-z0-9-])git" + "hub\\.com(?![A-Za-z0-9-])", "i");

const FORBIDDEN_RULES = [
  {
    name: "non_public_visibility_yaml",
    re: new RegExp("\\bvis" + "ibility\\s*:\\s*(?:inter" + "nal|sa" + "les)\\b", "i"),
  },
  {
    name: "non_public_visibility_json",
    re: new RegExp('"vis' + 'ibility"\\s*:\\s*"(?:inter' + 'nal|sa' + 'les)"', "i"),
  },
  {
    name: "internal_windows_path",
    re: new RegExp("[A-Za-z]:\\\\(?:" + "AI" + "Router|Users\\\\)", "i"),
  },
  {
    name: "internal_unix_home_path",
    re: new RegExp("/(?:Users|home)/[a-zA-Z0-9._-]+/"),
  },
  {
    name: "internal_repo_reference",
    re: new RegExp("\\b(?:" + "sk" + "5gate|cairn-" + "hub)\\b", "i"),
  },
  {
    name: "legacy_test_bucket",
    re: new RegExp("\\bcairn-" + "test\\b", "i"),
  },
  {
    name: "banned_brand_pinyin",
    re: new RegExp("\\b" + "cheng" + "xi\\b", "i"),
  },
  {
    name: "internal_device_ip",
    re: new RegExp("\\b192\\.168\\.(?:101\\.(?:203|1)|102\\.1|103\\.1)\\b"),
  },
  {
    name: "internal_kb_marker",
    re: new RegExp("内部客服" + "排查|内部客服" + "标准引导|销售" + "话术"),
  },
  {
    name: "third_party_copyrighted_name",
    re: new RegExp("\\bOpen-" + "Box\\b", "i"),
  },
  {
    name: "bare_foreign_domain",
    re: BARE_FOREIGN_DOMAIN_RE,
  },
  {
    name: "src_github_template_host",
    re: SRC_GITHUB_HOST_RE,
    srcOnly: true,
  },
  {
    name: "proxy_and_gray_terms",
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
    name: "leaked_github_token_or_private_key",
    re: new RegExp(
      "(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|BEGIN (?:RSA |EC |OPENSSH )?PRI" +
        "VATE KEY)",
    ),
  },
  {
    name: "leaked_api_key",
    re: new RegExp("sk-(?:ant|proj)-[A-Za-z0-9_-]{16,}", "g"),
    allowTestPlaceholder: true,
  },
];

const SYNTHETIC_TEST_PLACEHOLDER_RE = /(?:A{8,}|ABCDEFGHIJ|0{8,}|x{6,}|example|dummy|test)/i;

function parseArgs(argv) {
  let requireLatest = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--require-latest") {
      requireLatest = true;
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  return { requireLatest };
}

function readJson(relPath) {
  const full = join(ROOT, relPath);
  const raw = readFileSync(full, "utf8").replace(/^\uFEFF/, "");
  return JSON.parse(raw);
}

function validateSafeHttpsUrl(rawVal, fieldName, allowedHosts, expectedPrefixByHost, expectedSuffix, errors) {
  const rawStr = String(rawVal || "");
  if (!rawStr || rawStr.trim() !== rawStr) {
    errors.push(`latest.json: ${fieldName} must be non-empty without surrounding whitespace`);
    return;
  }
  if (rawStr.includes("..") || rawStr.includes("\\") || rawStr.includes("?") || rawStr.includes("#")) {
    errors.push(`latest.json: ${fieldName} must not contain path traversal, backslash, query, or fragment ("${rawStr}")`);
    return;
  }
  if (new RegExp("cairn-" + "test", "i").test(rawStr)) {
    errors.push(`latest.json: ${fieldName} must not reference legacy test bucket ("${rawStr}")`);
    return;
  }
  let parsed;
  try {
    parsed = new URL(rawStr);
  } catch {
    errors.push(`latest.json: ${fieldName} is not a valid URL ("${rawStr}")`);
    return;
  }
  if (parsed.protocol !== "https:" || parsed.port !== "" || !allowedHosts.includes(parsed.hostname)) {
    errors.push(`latest.json: ${fieldName} host "${parsed.hostname}" is not allowed (expected ${allowedHosts.join(" | ")})`);
    return;
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    errors.push(`latest.json: ${fieldName} must not contain userinfo, query, or fragment ("${rawStr}")`);
    return;
  }
  if (parsed.pathname.includes("//")) {
    errors.push(`latest.json: ${fieldName} path must be normalized ("${rawStr}")`);
    return;
  }
  const expectedPrefix = expectedPrefixByHost[parsed.hostname];
  if (expectedPrefix && !parsed.pathname.startsWith(expectedPrefix)) {
    errors.push(`latest.json: ${fieldName} path must start with "${expectedPrefix}" (got "${parsed.pathname}")`);
    return;
  }
  if (expectedSuffix && expectedPrefix) {
    const leaf = parsed.pathname.slice(expectedPrefix.length);
    if (!leaf || leaf.includes("/") || !/^[A-Za-z0-9._-]+$/.test(leaf) || !leaf.endsWith(expectedSuffix)) {
      errors.push(`latest.json: ${fieldName} asset filename must be a safe ${expectedSuffix} file (got "${leaf}")`);
    }
  } else if (expectedPrefix && !expectedSuffix && parsed.pathname !== expectedPrefix) {
    errors.push(`latest.json: ${fieldName} path must equal "${expectedPrefix}" (got "${parsed.pathname}")`);
  }
}

function checkVersionConsistency(errors, requireLatest) {
  let manifest;
  let pkg;
  let latest = null;
  const hasLatest = existsSync(join(ROOT, "latest.json"));

  try {
    manifest = readJson("manifest.json");
  } catch (err) {
    errors.push(`manifest.json: failed to read/parse JSON (${err.message})`);
    return null;
  }

  try {
    pkg = readJson("package.json");
  } catch (err) {
    errors.push(`package.json: failed to read/parse JSON (${err.message})`);
    return null;
  }

  if (hasLatest || requireLatest) {
    try {
      latest = readJson("latest.json");
    } catch (err) {
      errors.push(`latest.json: failed to read/parse JSON (${err.message})`);
      return null;
    }
  }

  const semverRe = /^\d+\.\d+\.\d+$/;
  const mVer = String(manifest.version || "").trim();
  const pVer = String(pkg.version || "").trim();

  if (!semverRe.test(mVer)) {
    errors.push(`manifest.json: invalid version "${mVer}" (expected X.Y.Z)`);
  }
  if (!semverRe.test(pVer)) {
    errors.push(`package.json: invalid version "${pVer}" (expected X.Y.Z)`);
  }
  if (mVer !== pVer) {
    errors.push(`Version mismatch: manifest.json (${mVer}) !== package.json (${pVer})`);
  }

  if (latest) {
    const lVer = String(latest.version || "").trim();
    if (!semverRe.test(lVer)) {
      errors.push(`latest.json: invalid version "${lVer}" (expected X.Y.Z)`);
    }
    if (mVer !== lVer) {
      errors.push(`Version mismatch: manifest.json (${mVer}) !== latest.json (${lVer})`);
    }
    const minCore = String(latest.min_core_version || "").trim();
    if (!semverRe.test(minCore)) {
      errors.push(`latest.json: invalid min_core_version "${minCore}" (expected X.Y.Z)`);
    }

    // ADR-088: Single-edition release only — forbid legacy channel/channels split fields.
    if ("channel" in latest) {
      errors.push('latest.json: forbidden legacy field "channel" (ADR-088 single-edition only)');
    }
    if ("channels" in latest) {
      errors.push('latest.json: forbidden legacy field "channels" (use top-level "mirrors" instead)');
    }
    if (/\bdual[-_\s]?channel\b/i.test(String(latest.notes || ""))) {
      errors.push('latest.json: notes must not contain legacy "dual-channel" wording');
    }

    const downloadPrefixes = {
      [COS_HOST]: `/extension/v${mVer}/`,
      [R2_HOST]: `/extension/v${mVer}/`,
      [GITHUB_HOST]: `/getcairnos/extension/releases/download/v${mVer}/`,
    };
    const releasePrefixes = {
      [COS_HOST]: "/extension/latest.json",
      [R2_HOST]: "/extension/latest.json",
      [GITHUB_HOST]: `/getcairnos/extension/releases/tag/v${mVer}`,
    };

    validateSafeHttpsUrl(
      latest.download_url,
      "download_url",
      [COS_HOST, R2_HOST, GITHUB_HOST],
      downloadPrefixes,
      ".zip",
      errors,
    );
    validateSafeHttpsUrl(
      latest.release_url,
      "release_url",
      [GITHUB_HOST, COS_HOST, R2_HOST],
      releasePrefixes,
      "",
      errors,
    );

    // ADR-088: Official 3-source mirrors (cos + r2 + github) pointing to the exact same ZIP asset.
    if (!latest.mirrors || typeof latest.mirrors !== "object" || Array.isArray(latest.mirrors)) {
      errors.push("latest.json: missing required mirrors object (must declare cos, r2, and github)");
    } else {
      validateSafeHttpsUrl(
        latest.mirrors.cos,
        "mirrors.cos",
        [COS_HOST],
        downloadPrefixes,
        ".zip",
        errors,
      );
      validateSafeHttpsUrl(
        latest.mirrors.r2,
        "mirrors.r2",
        [R2_HOST],
        downloadPrefixes,
        ".zip",
        errors,
      );
      validateSafeHttpsUrl(
        latest.mirrors.github,
        "mirrors.github",
        [GITHUB_HOST],
        downloadPrefixes,
        ".zip",
        errors,
      );

      const mirrorLeaves = ["cos", "r2", "github"]
        .map((k) => {
          try {
            const p = new URL(String(latest.mirrors[k] || "")).pathname;
            return p.slice(p.lastIndexOf("/") + 1);
          } catch {
            return "";
          }
        })
        .filter(Boolean);
      if (mirrorLeaves.length === 3 && new Set(mirrorLeaves).size !== 1) {
        errors.push(`latest.json: mirrors (cos/r2/github) must point to the exact same ZIP filename (got ${mirrorLeaves.join(", ")})`);
      }
    }

    const sha = String(latest.sha256 || "").trim();
    if (!/^[0-9a-f]{64}$/.test(sha)) {
      errors.push(`latest.json: sha256 must be 64 lowercase hex chars (got "${sha}")`);
    }

    if (!Number.isInteger(latest.size_bytes) || latest.size_bytes <= 0) {
      errors.push(`latest.json: size_bytes must be a positive integer (got ${latest.size_bytes})`);
    }
  }

  return { version: mVer, checkedLatest: Boolean(latest) };
}

function collectTextFiles(dir = ROOT, out = []) {
  const entries = readdirSync(dir).sort();
  for (const name of entries) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      if (IGNORED_DIRS.has(name)) continue;
      collectTextFiles(full, out);
    } else if (st.isFile()) {
      const ext = extname(name).toLowerCase();
      if (!TEXT_EXTENSIONS.has(ext)) continue;
      out.push({
        rel: relative(ROOT, full).replaceAll("\\", "/"),
        full,
      });
    }
  }
  return out;
}

function runPureWhiteScan(errors) {
  const files = collectTextFiles(ROOT);
  for (const f of files) {
    const text = readFileSync(f.full, "utf8");
    const isTestFile = f.rel.startsWith("tests/");
    const isSrcFile = f.rel.startsWith("src/") || f.rel === "manifest.json";
    for (const rule of FORBIDDEN_RULES) {
      if (rule.srcOnly && !isSrcFile) continue;
      if (rule.re.global) {
        for (const m of text.matchAll(rule.re)) {
          if (isTestFile && rule.allowTestPlaceholder && SYNTHETIC_TEST_PLACEHOLDER_RE.test(m[0])) {
            continue;
          }
          errors.push(`Pure-white compliance violation in ${f.rel}: rule "${rule.name}" matched "${m[0]}"`);
        }
      } else {
        const m = text.match(rule.re);
        if (m) {
          errors.push(`Pure-white compliance violation in ${f.rel}: rule "${rule.name}" matched "${m[0]}"`);
        }
      }
    }
  }
  return files.length;
}

function main() {
  const { requireLatest } = parseArgs(process.argv.slice(2));
  const errors = [];
  const res = checkVersionConsistency(errors, requireLatest);
  const scannedCount = runPureWhiteScan(errors);

  if (errors.length > 0) {
    console.error(`[ci-check] FAIL (${errors.length} issue(s)):`);
    for (const e of errors) {
      console.error(`  - ${e}`);
    }
    process.exit(1);
  }

  const verSummary = res && res.checkedLatest
    ? `version=${res.version} (manifest.json == package.json == latest.json), mirrors=cos+r2+github`
    : `version=${res ? res.version : "unknown"} (manifest.json == package.json)`;
  console.log(
    `[ci-check] PASS: ${verSummary}, pure-white scan=${scannedCount} file(s), 0 violations.`,
  );
}

main();
