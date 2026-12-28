#!/usr/bin/env node
// Guard & auto-bump script for browser extension manifest.json version.
// Zero external dependencies; works on Windows, Linux, and macOS.
//
// Usage:
//   node scripts/check-or-bump-version.mjs [--check | --auto-bump] [--base <ref>] [--cwd <dir>] [--json]

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const EXT_PREFIX = "";
export const MANIFEST_REL = "manifest.json";
export const PACKAGE_REL = "package.json";
const LEGACY_MONOREPO_PREFIX = "clients/browser-assistant/";

const RUNTIME_ROOT_DIRS = new Set(["src", "icons", "rules", "_locales"]);

export function isRuntimeFile(repoRelPath, extPrefix = EXT_PREFIX) {
  const norm = String(repoRelPath || "").replaceAll("\\", "/").replace(/^\.\//, "");
  let sub = norm;
  if (extPrefix) {
    if (!norm.startsWith(extPrefix)) return false;
    sub = norm.slice(extPrefix.length);
  } else if (norm.startsWith(LEGACY_MONOREPO_PREFIX)) {
    sub = norm.slice(LEGACY_MONOREPO_PREFIX.length);
  }
  if (!sub) return false;
  if (
    sub.startsWith("tests/") ||
    sub.startsWith("scripts/") ||
    sub.startsWith("dist/") ||
    sub.startsWith("node_modules/") ||
    sub.startsWith(".git/") ||
    sub.startsWith(".github/")
  ) {
    return false;
  }
  if (sub === "package.json" || sub === "package-lock.json" || sub === "latest.json") {
    return false;
  }
  if (/\.md$/i.test(sub) || /\.test\.[cm]?js$/i.test(sub)) {
    return false;
  }
  if (sub === "manifest.json") {
    return true;
  }
  const top = sub.split("/")[0];
  return RUNTIME_ROOT_DIRS.has(top);
}

export function parseVersion(versionStr) {
  const s = String(versionStr || "").trim();
  if (!/^\d+(?:\.\d+){0,3}$/.test(s)) {
    throw new Error(`Invalid extension version "${versionStr}" (expected 1-4 dot-separated integers)`);
  }
  return s.split(".").map((part) => Number.parseInt(part, 10));
}

export function compareVersions(a, b) {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const va = pa[i] ?? 0;
    const vb = pb[i] ?? 0;
    if (va !== vb) return va > vb ? 1 : -1;
  }
  return 0;
}

export function bumpPatchVersion(versionStr) {
  const parts = parseVersion(versionStr);
  while (parts.length < 3) parts.push(0);
  return `${parts[0]}.${parts[1]}.${parts[2] + 1}`;
}

export function replaceJsonVersion(rawText, newVersion) {
  const parsedBefore = JSON.parse(rawText);
  if (typeof parsedBefore.version !== "string") {
    throw new Error("Target JSON does not contain a string version field");
  }
  const replaced = rawText.replace(
    /("version"\s*:\s*")([^"]*)(")/,
    `$1${newVersion}$3`,
  );
  const parsedAfter = JSON.parse(replaced);
  if (parsedAfter.version !== newVersion) {
    throw new Error(`Failed to update version field to ${newVersion}`);
  }
  return replaced;
}

function runGit(cwd, args, { allowFail = false } = {}) {
  try {
    return execFileSync("git", args, {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    if (allowFail) return null;
    const stderr = err && err.stderr ? String(err.stderr).trim() : "";
    throw new Error(`git ${args.join(" ")} failed${stderr ? `: ${stderr}` : ""}`);
  }
}

export function resolveRepoRoot(startDir) {
  const out = runGit(startDir, ["rev-parse", "--show-toplevel"]);
  return out.trim();
}

export function resolveBaseRef(repoRoot, explicitBase) {
  if (explicitBase) {
    const ok = runGit(repoRoot, ["rev-parse", "--verify", "--quiet", `${explicitBase}^{commit}`], { allowFail: true });
    if (ok === null) {
      throw new Error(`Specified base ref "${explicitBase}" does not resolve to a commit`);
    }
    return explicitBase;
  }
  const candidates = [];
  if (process.env.GITHUB_BASE_REF) {
    candidates.push(`origin/${process.env.GITHUB_BASE_REF}`);
    candidates.push(process.env.GITHUB_BASE_REF);
  }
  candidates.push("origin/main", "github/main", "main", "HEAD~1");
  for (const ref of candidates) {
    const ok = runGit(repoRoot, ["rev-parse", "--verify", "--quiet", `${ref}^{commit}`], { allowFail: true });
    if (ok !== null) return ref;
  }
  return null;
}

function resolveExtensionLayout(repoRoot, compareCommit) {
  const rootHasWorktree = existsSync(join(repoRoot, MANIFEST_REL));
  const rootBaseRaw = runGit(repoRoot, ["show", `${compareCommit}:${MANIFEST_REL}`], { allowFail: true });
  if (rootHasWorktree || rootBaseRaw !== null) {
    return {
      extPrefix: EXT_PREFIX,
      manifestRel: MANIFEST_REL,
      packageRel: PACKAGE_REL,
      pathspec: null,
      baseManifestRaw: rootBaseRaw,
    };
  }
  const legacyManifestRel = `${LEGACY_MONOREPO_PREFIX}manifest.json`;
  const legacyPackageRel = `${LEGACY_MONOREPO_PREFIX}package.json`;
  const legacyBaseRaw = runGit(repoRoot, ["show", `${compareCommit}:${legacyManifestRel}`], { allowFail: true });
  if (existsSync(join(repoRoot, legacyManifestRel)) || legacyBaseRaw !== null) {
    return {
      extPrefix: LEGACY_MONOREPO_PREFIX,
      manifestRel: legacyManifestRel,
      packageRel: legacyPackageRel,
      pathspec: LEGACY_MONOREPO_PREFIX.slice(0, -1),
      baseManifestRaw: legacyBaseRaw,
    };
  }
  return {
    extPrefix: EXT_PREFIX,
    manifestRel: MANIFEST_REL,
    packageRel: PACKAGE_REL,
    pathspec: null,
    baseManifestRaw: null,
  };
}

export function evaluateExtensionVersion({ repoRoot, baseRef, autoBump = false }) {
  const resolvedBase = resolveBaseRef(repoRoot, baseRef);
  if (!resolvedBase) {
    return {
      ok: true,
      status: "skipped",
      reason: "no_base_ref",
      baseRef: null,
      changedRuntimeFiles: [],
    };
  }

  const mergeBaseRaw = runGit(repoRoot, ["merge-base", resolvedBase, "HEAD"], { allowFail: true });
  const compareCommit = mergeBaseRaw
    ? mergeBaseRaw.trim()
    : runGit(repoRoot, ["rev-parse", `${resolvedBase}^{commit}`]).trim();

  const layout = resolveExtensionLayout(repoRoot, compareCommit);
  const baseManifestRaw = layout.baseManifestRaw;
  if (baseManifestRaw === null) {
    return {
      ok: true,
      status: "skipped",
      reason: "manifest_missing_at_base",
      baseRef: resolvedBase,
      compareCommit,
      changedRuntimeFiles: [],
    };
  }

  const baseManifest = JSON.parse(baseManifestRaw);
  const baseVersion = baseManifest.version;
  parseVersion(baseVersion);

  const manifestAbs = join(repoRoot, layout.manifestRel);
  if (!existsSync(manifestAbs)) {
    return {
      ok: false,
      status: "error",
      reason: "manifest_missing_in_worktree",
      baseRef: resolvedBase,
      compareCommit,
      baseVersion,
      changedRuntimeFiles: [],
    };
  }

  const currentManifestRaw = readFileSync(manifestAbs, "utf8");
  const currentManifest = JSON.parse(currentManifestRaw);
  const currentVersion = currentManifest.version;
  parseVersion(currentVersion);

  const diffArgs = layout.pathspec
    ? ["diff", "--name-only", compareCommit, "--", layout.pathspec]
    : ["diff", "--name-only", compareCommit];
  const untrackedArgs = layout.pathspec
    ? ["ls-files", "--others", "--exclude-standard", "--", layout.pathspec]
    : ["ls-files", "--others", "--exclude-standard"];

  const diffOut = runGit(repoRoot, diffArgs);
  const untrackedOut = runGit(repoRoot, untrackedArgs);

  const allChanged = new Set(
    [...diffOut.split(/\r?\n/), ...untrackedOut.split(/\r?\n/)]
      .map((s) => s.trim())
      .filter(Boolean),
  );
  const changedRuntimeFiles = [...allChanged]
    .filter((p) => isRuntimeFile(p, layout.extPrefix))
    .sort();

  if (changedRuntimeFiles.length === 0) {
    return {
      ok: true,
      status: "skipped",
      reason: "no_runtime_changes",
      baseRef: resolvedBase,
      compareCommit,
      baseVersion,
      currentVersion,
      changedRuntimeFiles: [],
    };
  }

  if (compareVersions(currentVersion, baseVersion) > 0) {
    return {
      ok: true,
      status: "ok",
      reason: "version_already_bumped",
      baseRef: resolvedBase,
      compareCommit,
      baseVersion,
      currentVersion,
      changedRuntimeFiles,
    };
  }

  if (!autoBump) {
    return {
      ok: false,
      status: "needs_bump",
      reason: "runtime_changed_without_version_bump",
      baseRef: resolvedBase,
      compareCommit,
      baseVersion,
      currentVersion,
      suggestedVersion: bumpPatchVersion(baseVersion),
      changedRuntimeFiles,
    };
  }

  const highest = compareVersions(currentVersion, baseVersion) >= 0 ? currentVersion : baseVersion;
  const newVersion = bumpPatchVersion(highest);
  const updatedFiles = [];

  const nextManifestRaw = replaceJsonVersion(currentManifestRaw, newVersion);
  writeFileSync(manifestAbs, nextManifestRaw, "utf8");
  updatedFiles.push(layout.manifestRel);

  const packageAbs = join(repoRoot, layout.packageRel);
  if (existsSync(packageAbs)) {
    const pkgRaw = readFileSync(packageAbs, "utf8");
    const pkgParsed = JSON.parse(pkgRaw);
    if (typeof pkgParsed.version === "string") {
      const nextPkgRaw = replaceJsonVersion(pkgRaw, newVersion);
      writeFileSync(packageAbs, nextPkgRaw, "utf8");
      updatedFiles.push(layout.packageRel);
    }
  }

  return {
    ok: true,
    status: "bumped",
    reason: "auto_bumped_patch",
    baseRef: resolvedBase,
    compareCommit,
    baseVersion,
    previousVersion: currentVersion,
    newVersion,
    updatedFiles,
    changedRuntimeFiles,
  };
}

function parseCliArgs(argv) {
  const opts = {
    autoBump: false,
    baseRef: "",
    cwd: "",
    json: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--check") {
      opts.autoBump = false;
    } else if (arg === "--auto-bump") {
      opts.autoBump = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--base") {
      opts.baseRef = argv[++i] || "";
      if (!opts.baseRef) throw new Error("--base requires a git ref argument");
    } else if (arg.startsWith("--base=")) {
      opts.baseRef = arg.slice("--base=".length);
    } else if (arg === "--cwd") {
      opts.cwd = argv[++i] || "";
      if (!opts.cwd) throw new Error("--cwd requires a directory argument");
    } else if (arg.startsWith("--cwd=")) {
      opts.cwd = arg.slice("--cwd=".length);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.help) {
    console.log(
      "Usage: node scripts/check-or-bump-version.mjs [--check | --auto-bump] [--base <ref>] [--cwd <dir>] [--json]",
    );
    process.exit(0);
  }

  const startDir = opts.cwd ? resolve(opts.cwd) : process.cwd();
  const repoRoot = resolveRepoRoot(startDir);
  const res = evaluateExtensionVersion({
    repoRoot,
    baseRef: opts.baseRef || undefined,
    autoBump: opts.autoBump,
  });

  if (opts.json) {
    console.log(JSON.stringify(res));
    process.exit(res.ok ? 0 : 1);
  }

  if (res.status === "skipped") {
    console.log(`[ext-version] OK (skipped: ${res.reason})`);
    process.exit(0);
  }
  if (res.status === "ok") {
    console.log(
      `[ext-version] OK: manifest.json version bumped (${res.baseVersion} -> ${res.currentVersion}) for ${res.changedRuntimeFiles.length} runtime file(s).`,
    );
    process.exit(0);
  }
  if (res.status === "bumped") {
    console.log(
      `[ext-version] Auto-bumped extension version: ${res.previousVersion} -> ${res.newVersion} (updated: ${res.updatedFiles.join(", ")}).`,
    );
    process.exit(0);
  }

  console.error(
    `[ext-version] FAIL: extension runtime files changed relative to ${res.baseRef}, but manifest.json version was not bumped (base=${res.baseVersion}, current=${res.currentVersion}).`,
  );
  console.error("Changed runtime files:");
  for (const f of res.changedRuntimeFiles) {
    console.error(`  - ${f}`);
  }
  console.error(
    `Fix: run "node scripts/check-or-bump-version.mjs --auto-bump" (bumps to ${res.suggestedVersion}) or bump manifest.json manually.`,
  );
  process.exit(1);
}

const isDirectRun =
  process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isDirectRun) {
  try {
    main();
  } catch (err) {
    console.error(`[ext-version] ERROR: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}
