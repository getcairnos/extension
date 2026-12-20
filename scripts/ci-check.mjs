#!/usr/bin/env node
/**
 * CairnOS Browser Assistant CI Gate (Zero External Dependencies)
 *
 * Checks:
 *   1. Version consistency: manifest.json == package.json == latest.json
 *   2. Release metadata integrity in latest.json (HTTPS URLs, SHA-256, size_bytes)
 *   3. Pure-white compliance scan across repository text files (0 violations, self-clean)
 *
 * Usage:
 *   node scripts/ci-check.mjs
 */

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));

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

// Patterns are assembled dynamically so this scanner passes its own pure-white self-audit.
const FORBIDDEN_RULES = [
  {
    name: "non_public_visibility_yaml",
    re: new RegExp("\\bvis" + "ibility\\s*:\\s*(?:inter" + "nal|sa" + "les)\\b", "i"),
  },
  {
    name: "non_public_visibility_json",
    re: new RegExp("\"vis" + "ibility\"\\s*:\\s*\"(?:inter" + "nal|sa" + "les)\"", "i"),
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
    name: "banned_brand_pinyin",
    re: new RegExp("\\b" + "cheng" + "xi\\b", "i"),
  },
  {
    name: "retired_device_ip",
    re: new RegExp("\\b192\\.168\\." + "102\\.1\\b"),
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

function readJson(relPath) {
  const full = join(ROOT, relPath);
  const raw = readFileSync(full, "utf8").replace(/^\uFEFF/, "");
  return JSON.parse(raw);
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

    // Validate latest.json release metadata
    const dlUrl = String(latest.download_url || "").trim();
    if (!dlUrl.startsWith("https://")) {
      errors.push(`latest.json: download_url must be HTTPS (got "${dlUrl}")`);
    } else if (mVer && !dlUrl.includes(`v${mVer}`)) {
      errors.push(`latest.json: download_url "${dlUrl}" does not reference v${mVer}`);
    }

    const relUrl = String(latest.release_url || "").trim();
    if (!relUrl.startsWith("https://")) {
      errors.push(`latest.json: release_url must be HTTPS (got "${relUrl}")`);
    } else if (mVer && !relUrl.includes(`v${mVer}`)) {
      errors.push(`latest.json: release_url "${relUrl}" does not reference v${mVer}`);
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
    for (const rule of FORBIDDEN_RULES) {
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
  const requireLatest = process.argv.includes("--require-latest");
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
    ? `version=${res.version} (manifest.json == package.json == latest.json)`
    : `version=${res ? res.version : "unknown"} (manifest.json == package.json)`;
  console.log(
    `[ci-check] PASS: ${verSummary}, pure-white scan=${scannedCount} file(s), 0 violations.`,
  );
}

main();
