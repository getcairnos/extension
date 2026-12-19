// Unit and git-based E2E tests for check-or-bump-version.mjs.
// Run: node --test clients/browser-assistant/tests/version-guard.test.mjs
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import {
  bumpPatchVersion,
  compareVersions,
  evaluateExtensionVersion,
  isRuntimeFile,
  replaceJsonVersion,
} from "../scripts/check-or-bump-version.mjs";

const SCRIPT_PATH = fileURLToPath(new URL("../scripts/check-or-bump-version.mjs", import.meta.url));

function git(cwd, args) {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function createTempExtRepo({ version = "3.2.1", includePkgVersion = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "ext-ver-guard-"));
  git(dir, ["init", "-b", "main"]);
  git(dir, ["config", "user.email", "test@example.com"]);
  git(dir, ["config", "user.name", "Test Bot"]);

  const extDir = join(dir, "clients", "browser-assistant");
  mkdirSync(join(extDir, "src"), { recursive: true });
  mkdirSync(join(extDir, "tests"), { recursive: true });
  mkdirSync(join(extDir, "scripts"), { recursive: true });

  writeFileSync(
    join(extDir, "manifest.json"),
    JSON.stringify({ manifest_version: 3, name: "Test Ext", version }, null, 2) + "\n",
    "utf8",
  );
  const pkg = { name: "browser-assistant", private: true, type: "module" };
  if (includePkgVersion) pkg.version = version;
  writeFileSync(join(extDir, "package.json"), JSON.stringify(pkg, null, 2) + "\n", "utf8");
  writeFileSync(join(extDir, "README.md"), "# Test\n", "utf8");
  writeFileSync(join(extDir, "src", "background.js"), "console.log('v1');\n", "utf8");
  writeFileSync(join(extDir, "tests", "dummy.test.mjs"), "// test\n", "utf8");

  git(dir, ["add", "."]);
  git(dir, ["commit", "-m", "initial commit"]);
  git(dir, ["checkout", "-b", "feat/test-change"]);
  return dir;
}

test("isRuntimeFile includes runtime assets and excludes tests, scripts, docs, and package metadata", () => {
  assert.equal(isRuntimeFile("clients/browser-assistant/manifest.json"), true);
  assert.equal(isRuntimeFile("clients/browser-assistant/src/background.js"), true);
  assert.equal(isRuntimeFile("clients/browser-assistant/icons/icon16.png"), true);
  assert.equal(isRuntimeFile("clients/browser-assistant/rules/default.json"), true);
  assert.equal(isRuntimeFile("clients\\browser-assistant\\src\\popup\\popup.js"), true);

  assert.equal(isRuntimeFile("clients/browser-assistant/tests/logic.test.mjs"), false);
  assert.equal(isRuntimeFile("clients/browser-assistant/scripts/check-or-bump-version.mjs"), false);
  assert.equal(isRuntimeFile("clients/browser-assistant/README.md"), false);
  assert.equal(isRuntimeFile("clients/browser-assistant/package.json"), false);
  assert.equal(isRuntimeFile("internal/webui/server.go"), false);
});

test("compareVersions and bumpPatchVersion handle Chrome version strings accurately", () => {
  assert.equal(compareVersions("3.2.1", "3.2.0"), 1);
  assert.equal(compareVersions("3.2.10", "3.2.2"), 1);
  assert.equal(compareVersions("3.2.1", "3.2.1"), 0);
  assert.equal(compareVersions("3.2.0", "3.2.1"), -1);
  assert.equal(compareVersions("3.3.0", "3.2.9"), 1);
  assert.equal(bumpPatchVersion("3.2.1"), "3.2.2");
  assert.equal(bumpPatchVersion("3.2.9"), "3.2.10");
  assert.equal(bumpPatchVersion("3.2"), "3.2.1");
  assert.throws(() => compareVersions("3.2.1-beta", "3.2.0"));
});

test("replaceJsonVersion preserves formatting while updating only the version field", () => {
  const input = '{\n  "manifest_version": 3,\n  "version": "3.2.1",\n  "name": "Demo"\n}\n';
  const out = replaceJsonVersion(input, "3.2.2");
  assert.equal(out, '{\n  "manifest_version": 3,\n  "version": "3.2.2",\n  "name": "Demo"\n}\n');
});

test("check fails when runtime file changes without version bump, auto-bump fixes it, and re-running does not double-bump", () => {
  const dir = createTempExtRepo({ version: "3.2.1", includePkgVersion: true });
  try {
    // 1. Modify runtime file without bumping version
    writeFileSync(join(dir, "clients", "browser-assistant", "src", "background.js"), "console.log('v2');\n", "utf8");
    git(dir, ["add", "clients/browser-assistant/src/background.js"]);
    git(dir, ["commit", "-m", "feat(ext): update background"]);

    // --check must fail (needs_bump)
    const checkFail = evaluateExtensionVersion({ repoRoot: dir, baseRef: "main", autoBump: false });
    assert.equal(checkFail.ok, false);
    assert.equal(checkFail.status, "needs_bump");
    assert.equal(checkFail.suggestedVersion, "3.2.2");
    assert.deepEqual(checkFail.changedRuntimeFiles, ["clients/browser-assistant/src/background.js"]);

    // CLI --check must exit non-zero
    assert.throws(
      () => execFileSync(process.execPath, [SCRIPT_PATH, "--check", "--base", "main", "--cwd", dir], { stdio: "pipe" }),
      (err) => err && err.status === 1,
    );

    // 2. Run --auto-bump -> should bump 3.2.1 -> 3.2.2 in manifest.json and package.json
    const bumpOut = execFileSync(
      process.execPath,
      [SCRIPT_PATH, "--auto-bump", "--base", "main", "--cwd", dir, "--json"],
      { encoding: "utf8" },
    );
    const bumpJson = JSON.parse(bumpOut);
    assert.equal(bumpJson.ok, true);
    assert.equal(bumpJson.status, "bumped");
    assert.equal(bumpJson.newVersion, "3.2.2");
    assert.deepEqual(bumpJson.updatedFiles, [
      "clients/browser-assistant/manifest.json",
      "clients/browser-assistant/package.json",
    ]);

    const manifestAfter = JSON.parse(readFileSync(join(dir, "clients", "browser-assistant", "manifest.json"), "utf8"));
    const pkgAfter = JSON.parse(readFileSync(join(dir, "clients", "browser-assistant", "package.json"), "utf8"));
    assert.equal(manifestAfter.version, "3.2.2");
    assert.equal(pkgAfter.version, "3.2.2");

    // 3. Subsequent --check passes
    const checkPass = evaluateExtensionVersion({ repoRoot: dir, baseRef: "main", autoBump: false });
    assert.equal(checkPass.ok, true);
    assert.equal(checkPass.status, "ok");
    assert.equal(checkPass.currentVersion, "3.2.2");

    // 4. Subsequent --auto-bump must NOT double-bump (remains 3.2.2)
    const secondBump = evaluateExtensionVersion({ repoRoot: dir, baseRef: "main", autoBump: true });
    assert.equal(secondBump.ok, true);
    assert.equal(secondBump.status, "ok");
    assert.equal(secondBump.reason, "version_already_bumped");
    const manifestSecond = JSON.parse(readFileSync(join(dir, "clients", "browser-assistant", "manifest.json"), "utf8"));
    assert.equal(manifestSecond.version, "3.2.2");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("doc-only or test-only changes do not require a version bump", () => {
  const dir = createTempExtRepo({ version: "3.2.1" });
  try {
    writeFileSync(join(dir, "clients", "browser-assistant", "README.md"), "# Updated doc\n", "utf8");
    writeFileSync(join(dir, "clients", "browser-assistant", "tests", "dummy.test.mjs"), "// updated test\n", "utf8");
    git(dir, ["add", "."]);
    git(dir, ["commit", "-m", "docs(ext): update readme and tests"]);

    const checkRes = evaluateExtensionVersion({ repoRoot: dir, baseRef: "main", autoBump: false });
    assert.equal(checkRes.ok, true);
    assert.equal(checkRes.status, "skipped");
    assert.equal(checkRes.reason, "no_runtime_changes");

    const bumpRes = evaluateExtensionVersion({ repoRoot: dir, baseRef: "main", autoBump: true });
    assert.equal(bumpRes.ok, true);
    assert.equal(bumpRes.status, "skipped");
    const manifest = JSON.parse(readFileSync(join(dir, "clients", "browser-assistant", "manifest.json"), "utf8"));
    assert.equal(manifest.version, "3.2.1");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
