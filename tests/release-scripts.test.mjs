// Unit and E2E tests for standalone root check-or-bump-version.mjs & pack-release.mjs --cws.
// Run: node --test tests/release-scripts.test.mjs
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { inflateRawSync } from "node:zlib";

import {
  EXT_PREFIX,
  MANIFEST_REL,
  PACKAGE_REL,
  evaluateExtensionVersion,
  isRuntimeFile,
} from "../scripts/check-or-bump-version.mjs";
import {
  buildCwsManifestJson,
  packRelease,
  validateManifestPermissions,
} from "../scripts/pack-release.mjs";

const ROOT_DIR = fileURLToPath(new URL("..", import.meta.url));
const CHECK_SCRIPT = fileURLToPath(new URL("../scripts/check-or-bump-version.mjs", import.meta.url));
const PACK_SCRIPT = fileURLToPath(new URL("../scripts/pack-release.mjs", import.meta.url));

function git(cwd, args) {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function readZipEntries(zipBuf) {
  const entries = new Map();
  let offset = 0;
  while (offset + 30 <= zipBuf.length) {
    const sig = zipBuf.readUInt32LE(offset);
    if (sig !== 0x04034b50) break;
    const method = zipBuf.readUInt16LE(offset + 8);
    const compSize = zipBuf.readUInt32LE(offset + 18);
    const nameLen = zipBuf.readUInt16LE(offset + 26);
    const extraLen = zipBuf.readUInt16LE(offset + 28);
    const nameStart = offset + 30;
    const name = zipBuf.subarray(nameStart, nameStart + nameLen).toString("utf8");
    const dataStart = nameStart + nameLen + extraLen;
    const payload = zipBuf.subarray(dataStart, dataStart + compSize);
    const raw = method === 8 ? inflateRawSync(payload) : Buffer.from(payload);
    entries.set(name, raw);
    offset = dataStart + compSize;
  }
  return entries;
}

function createStandaloneRepo({ version = "4.5.5" } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "ext-root-ver-"));
  git(dir, ["init", "-b", "main"]);
  git(dir, ["config", "user.email", "test@example.com"]);
  git(dir, ["config", "user.name", "Test Bot"]);

  mkdirSync(join(dir, "src"), { recursive: true });
  mkdirSync(join(dir, "icons"), { recursive: true });
  mkdirSync(join(dir, "tests"), { recursive: true });
  mkdirSync(join(dir, "scripts"), { recursive: true });

  writeFileSync(
    join(dir, "manifest.json"),
    JSON.stringify({ manifest_version: 3, name: "Standalone Ext", version, permissions: ["storage"] }, null, 2) + "\n",
    "utf8",
  );
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({ name: "browser-assistant", version, private: true, type: "module" }, null, 2) + "\n",
    "utf8",
  );
  writeFileSync(join(dir, "README.md"), "# Standalone\n", "utf8");
  writeFileSync(join(dir, "src", "background.js"), "console.log('v1');\n", "utf8");
  writeFileSync(join(dir, "tests", "dummy.test.mjs"), "// test\n", "utf8");

  git(dir, ["add", "."]);
  git(dir, ["commit", "-m", "initial commit"]);
  git(dir, ["checkout", "-b", "feat/root-change"]);
  return dir;
}

test("check-or-bump-version defaults to standalone repo root manifest.json and package.json", () => {
  assert.equal(EXT_PREFIX, "");
  assert.equal(MANIFEST_REL, "manifest.json");
  assert.equal(PACKAGE_REL, "package.json");

  assert.equal(isRuntimeFile("manifest.json"), true);
  assert.equal(isRuntimeFile("src/background.js"), true);
  assert.equal(isRuntimeFile("icons/icon16.png"), true);
  assert.equal(isRuntimeFile("tests/release-scripts.test.mjs"), false);
  assert.equal(isRuntimeFile("scripts/pack-release.mjs"), false);
  assert.equal(isRuntimeFile("package.json"), false);
  assert.equal(isRuntimeFile("latest.json"), false);
  assert.equal(isRuntimeFile("README.md"), false);
});

test("standalone root repo detects unbumped runtime changes instead of silently skipping", () => {
  const dir = createStandaloneRepo({ version: "4.5.5" });
  try {
    writeFileSync(join(dir, "src", "background.js"), "console.log('v2');\n", "utf8");

    const checkFail = evaluateExtensionVersion({ repoRoot: dir, baseRef: "main", autoBump: false });
    assert.equal(checkFail.ok, false);
    assert.equal(checkFail.status, "needs_bump");
    assert.equal(checkFail.reason, "runtime_changed_without_version_bump");
    assert.equal(checkFail.suggestedVersion, "4.5.6");
    assert.deepEqual(checkFail.changedRuntimeFiles, ["src/background.js"]);

    const bumpOut = execFileSync(
      process.execPath,
      [CHECK_SCRIPT, "--auto-bump", "--base", "main", "--cwd", dir, "--json"],
      { encoding: "utf8" },
    );
    const bumpJson = JSON.parse(bumpOut);
    assert.equal(bumpJson.ok, true);
    assert.equal(bumpJson.status, "bumped");
    assert.equal(bumpJson.newVersion, "4.5.6");
    assert.deepEqual(bumpJson.updatedFiles, ["manifest.json", "package.json"]);

    const manifestAfter = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
    const pkgAfter = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
    assert.equal(manifestAfter.version, "4.5.6");
    assert.equal(pkgAfter.version, "4.5.6");

    const checkPass = evaluateExtensionVersion({ repoRoot: dir, baseRef: "main", autoBump: false });
    assert.equal(checkPass.ok, true);
    assert.equal(checkPass.status, "ok");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("validateManifestPermissions rejects removed declarativeNetRequest permissions", () => {
  assert.throws(
    () => validateManifestPermissions({ permissions: ["storage", "declarativeNetRequest"] }),
    /declarativeNetRequest/,
  );
  assert.throws(
    () => validateManifestPermissions({ optional_permissions: ["declarativeNetRequestWithHostAccess"] }),
    /declarativeNetRequestWithHostAccess/,
  );
  assert.throws(
    () => validateManifestPermissions({ permissions: ["storage", "declarativeNetRequestFeedback"] }),
    /declarativeNetRequestFeedback/,
  );
  assert.throws(
    () => validateManifestPermissions({ permissions: ["storage"], declarative_net_request: { rule_resources: [] } }),
    /declarative_net_request/,
  );
  assert.doesNotThrow(() =>
    validateManifestPermissions({ permissions: ["storage", "tabs", "sidePanel"] }),
  );
});

test("buildCwsManifestJson strips key while preserving all other fields", () => {
  const raw = JSON.stringify({
    manifest_version: 3,
    name: "Demo",
    version: "4.5.5",
    key: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",
    permissions: ["storage", "tabs"],
  });
  const out = JSON.parse(buildCwsManifestJson(raw));
  assert.equal("key" in out, false);
  assert.equal(out.version, "4.5.5");
  assert.deepEqual(out.permissions, ["storage", "tabs"]);
});

test("pack-release --cws strips manifest key in temp stage, emits *-cws.zip, and leaves repo manifest untouched", () => {
  const outDir = mkdtempSync(join(tmpdir(), "ext-cws-out-"));
  const repoManifestBefore = readFileSync(join(ROOT_DIR, "manifest.json"), "utf8");
  const repoManifestParsed = JSON.parse(repoManifestBefore);
  assert.equal(typeof repoManifestParsed.key, "string", "source manifest.json must keep its fixed key");

  try {
    const cliOut = execFileSync(
      process.execPath,
      [PACK_SCRIPT, "--cws", "--out", outDir],
      { cwd: ROOT_DIR, encoding: "utf8" },
    );
    assert.match(cliOut, /\[pack-release:cws(?::domestic|:international)?\] OK/);

    const expectedZipName = `cairn-browser-assistant-v${repoManifestParsed.version}-cws.zip`;
    const zipBuf = readFileSync(join(outDir, expectedZipName));
    const entries = readZipEntries(zipBuf);
    assert.equal(entries.has("manifest.json"), true, "CWS zip must contain manifest.json");
    assert.equal(entries.has("src/background.js"), true, "CWS zip must contain src/background.js");

    const cwsManifest = JSON.parse(entries.get("manifest.json").toString("utf8"));
    assert.equal("key" in cwsManifest, false, "CWS zip manifest.json MUST NOT contain key");
    assert.equal(cwsManifest.version, repoManifestParsed.version);
    assert.equal(
      (cwsManifest.permissions || []).includes("declarativeNetRequest"),
      false,
      "CWS zip permissions MUST NOT contain declarativeNetRequest",
    );

    const repoManifestAfter = readFileSync(join(ROOT_DIR, "manifest.json"), "utf8");
    assert.equal(repoManifestAfter, repoManifestBefore, "repo manifest.json must remain byte-for-byte unchanged");

    // Also verify packRelease helper throws if a manifest contains declarativeNetRequest
    const badDir = mkdtempSync(join(tmpdir(), "ext-cws-bad-"));
    try {
      mkdirSync(join(badDir, "src"), { recursive: true });
      writeFileSync(
        join(badDir, "manifest.json"),
        JSON.stringify({ manifest_version: 3, name: "Bad", version: "1.0.0", permissions: ["declarativeNetRequest"] }),
        "utf8",
      );
      writeFileSync(join(badDir, "package.json"), JSON.stringify({ name: "bad", version: "1.0.0" }), "utf8");
      writeFileSync(join(badDir, "src", "background.js"), "// bad\n", "utf8");
      assert.throws(() => packRelease({ rootDir: badDir, outDir, cws: true }), /declarativeNetRequest/);
    } finally {
      rmSync(badDir, { recursive: true, force: true });
    }
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});

test("pack-release supports --channel domestic (COS mirror) and --channel international (GitHub + R2)", () => {
  const domOut = mkdtempSync(join(tmpdir(), "ext-dom-out-"));
  const intlOut = mkdtempSync(join(tmpdir(), "ext-intl-out-"));
  try {
    const domRes = packRelease({ rootDir: ROOT_DIR, outDir: domOut, channel: "domestic", notes: "domestic test" });
    assert.equal(domRes.channel, "domestic");
    assert.match(domRes.latest.download_url, /^https:\/\/cairnos-1251061640\.cos\.ap-guangzhou\.myqcloud\.com\/extension\/v\d+\.\d+\.\d+\//);
    assert.doesNotMatch(JSON.stringify(domRes.latest), new RegExp("cairn-" + "test", "i"));

    const intlRes = packRelease({ rootDir: ROOT_DIR, outDir: intlOut, channel: "international", notes: "intl test" });
    assert.equal(intlRes.channel, "international");
    assert.match(intlRes.latest.download_url, /^https:\/\/github\.com\/getcairnos\/extension\/releases\/download\/v\d+\.\d+\.\d+\//);
    assert.match(intlRes.latest.channels.international.download_url, /^https:\/\/dl\.cairnos\.net\/extension\/v\d+\.\d+\.\d+\//);
    assert.equal(domRes.sha256, intlRes.sha256, "deterministic pure-white ZIP hash must match across channels");
  } finally {
    rmSync(domOut, { recursive: true, force: true });
    rmSync(intlOut, { recursive: true, force: true });
  }
});
