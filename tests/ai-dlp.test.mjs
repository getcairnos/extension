// Unit tests for P1-2 router capability handshake & P1-4 local-only AI DLP engine.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  buildLegacyFallbackHandshake,
  hasCapability,
  isPluginActive,
  normalizeHandshakePayload,
} from "../src/lib/client-handshake.js";
import {
  createDlpStreamRestorer,
  DLP_MODES,
  DlpSessionVault,
  evaluateDlpBeforeSend,
  mergeDlpPolicies,
  passesLuhnCheck,
  restoreDlpText,
  sanitizeDlpAlertPayload,
} from "../src/lib/ai-dlp.js";
import {
  fetchAiDlpPolicy,
  fetchClientHandshake,
  reportAiDlpAlert,
} from "../src/lib/router-api.js";

function withMockFetch(handler, fn) {
  const orig = globalThis.fetch;
  globalThis.fetch = handler;
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      globalThis.fetch = orig;
    });
}

test("normalizeHandshakePayload parses capabilities, license, and native-ai-dlp status", () => {
  const snap = normalizeHandshakePayload({
    ok: true,
    product: "cairn",
    firmware_version: "2.4.0",
    api_capabilities: ["sse.v1", "guardian.stats.v1", "ai_dlp.v1"],
    license: { tier: "pro", status: "active", active: true },
    installed_plugins: [
      { id: "native-ai-dlp", version: "1.0.0", enabled: true, running: true },
      { id: "native-web-monitor", version: "1.2.0", enabled: false, running: false },
    ],
  });

  assert.equal(snap.supported, true);
  assert.equal(snap.legacyFallback, false);
  assert.equal(snap.license.tier, "pro");
  assert.equal(hasCapability(snap, "sse.v1"), true);
  assert.equal(isPluginActive(snap, "native-ai-dlp"), true);
  assert.equal(isPluginActive(snap, "native-web-monitor"), false);
  assert.equal(snap.aiDlpActive, true);
  assert.equal(snap.features.aiDlp, true);
  assert.equal(snap.features.sseEvents, true);
  assert.equal(snap.features.guardianStats, true);
});

test("fetchClientHandshake gracefully falls back on legacy router 404 without throwing", async () => {
  let seenPath = "";
  await withMockFetch(
    async (url) => {
      seenPath = new URL(url).pathname;
      return new Response(JSON.stringify({ ok: false, error: "not found" }), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      });
    },
    async () => {
      const hs = await fetchClientHandshake({ routerOrigin: "http://192.168.101.1", token: "ext-tok" });
      assert.equal(seenPath, "/api/client/handshake");
      assert.equal(hs.supported, false);
      assert.equal(hs.legacyFallback, true);
      assert.equal(hs.aiDlpActive, false);
      assert.equal(hs.features.sseEvents, false);
    },
  );
});

test("fetchAiDlpPolicy returns null on 404 so local policy fallback takes over", async () => {
  const paths = [];
  await withMockFetch(
    async (url) => {
      paths.push(new URL(url).pathname);
      return new Response(JSON.stringify({ ok: false, error: "not found" }), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      });
    },
    async () => {
      const remote = await fetchAiDlpPolicy({ routerOrigin: "http://192.168.101.1", token: "ext-tok" });
      assert.equal(remote, null);
      assert.deepEqual(paths, ["/api/plugins/native-ai-dlp/ui/api/policy", "/api/plugins/ai-dlp/policy"]);
      const merged = mergeDlpPolicies(remote, { mode: "warn_only", customTerms: ["ProjectApollo"] });
      assert.equal(merged.source, "local");
      assert.equal(merged.mode, DLP_MODES.WARN_ONLY);
      assert.deepEqual(merged.customTerms, ["ProjectApollo"]);
    },
  );
});

test("DLP detects API keys, PEM private keys, Luhn bank cards, phones, and custom terms", () => {
  assert.equal(passesLuhnCheck("4532015112830366"), true);
  assert.equal(passesLuhnCheck("4532015112830367"), false);

  const pemHeader = "-----BEGIN " + "RSA PRIVATE KEY-----";
  const pemFooter = "-----END " + "RSA PRIVATE KEY-----";
  const sample = [
    "Key: sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456",
    "Card: 4532-0151-1283-0366 (non-card: 4532-0151-1283-0367)",
    "Phone: 13800138000",
    "Client: AcmeSecretProject",
    `${pemHeader}\nMIIEowIBAAKCAQEAtesthash\n${pemFooter}`,
  ].join("\n");

  const vault = new DlpSessionVault();
  const res = evaluateDlpBeforeSend(
    sample,
    { mode: DLP_MODES.AUTO_MASK, customTerms: ["AcmeSecretProject"] },
    vault,
  );

  assert.equal(res.action, "mask");
  assert.equal(res.blocked, false);
  assert.equal(res.hits.length, 5);
  assert.ok(res.sanitizedText.includes("{{SECRET_1}}"));
  assert.ok(res.sanitizedText.includes("{{CLIENT_1}}"));
  assert.ok(res.sanitizedText.includes("4532-0151-1283-0367"), "invalid Luhn number should not be masked");
  assert.equal(res.sanitizedText.includes("sk-proj-"), false);
  assert.equal(res.sanitizedText.includes("13800138000"), false);
  assert.equal(res.sanitizedText.includes("AcmeSecretProject"), false);
  assert.equal(res.sanitizedText.includes(pemHeader), false);
  assert.equal(restoreDlpText(res.sanitizedText, vault), sample);
});

test("bank card regex does not swallow trailing space and keeps deterministic mapping", () => {
  const vault = new DlpSessionVault();
  const input = "卡号 4532-0151-1283-0366 ，再次确认 4532-0151-1283-0366";
  const res = evaluateDlpBeforeSend(input, { mode: DLP_MODES.AUTO_MASK }, vault);
  assert.equal(res.sanitizedText, "卡号 {{SECRET_1}} ，再次确认 {{SECRET_1}}");
  assert.equal(vault.size(), 1);
  assert.equal(restoreDlpText(res.sanitizedText, vault), input);
});

test("DLP three modes: warn_only allows with warning, auto_mask is deterministic, strict_block blocks", () => {
  const secret = "sk-ant-api03-example1234567890abcdefABCDEF123456";
  const text = `请帮我检查这个密钥 ${secret} 和同一个密钥 ${secret}`;

  const warnRes = evaluateDlpBeforeSend(text, { mode: DLP_MODES.WARN_ONLY });
  assert.equal(warnRes.action, "warn");
  assert.equal(warnRes.blocked, false);
  assert.equal(warnRes.sanitizedText, text);
  assert.ok(warnRes.banner && warnRes.banner.level === "warn");

  const vault = new DlpSessionVault();
  const maskRes = evaluateDlpBeforeSend(text, { mode: DLP_MODES.AUTO_MASK }, vault);
  assert.equal(maskRes.action, "mask");
  assert.equal(maskRes.blocked, false);
  assert.equal(maskRes.sanitizedText, "请帮我检查这个密钥 {{SECRET_1}} 和同一个密钥 {{SECRET_1}}");
  assert.equal(vault.size(), 1, "identical secret reuses deterministic placeholder");

  const blockRes = evaluateDlpBeforeSend(
    text,
    { mode: DLP_MODES.STRICT_BLOCK },
    null,
    { siteHost: "chat.example.test" },
  );
  assert.equal(blockRes.action, "block");
  assert.equal(blockRes.blocked, true);
  assert.equal(blockRes.sanitizedText, "");
  assert.ok(blockRes.alertSummary);
  assert.equal(blockRes.alertSummary.event_type, "dlp_blocked");
  assert.equal(blockRes.alertSummary.matched_count, 2);
  assert.deepEqual(blockRes.alertSummary.matched_categories, ["api_key"]);
});

test("streaming cross-chunk restorer accurately restores split placeholders down to 1-char chunks", () => {
  const vault = new DlpSessionVault();
  const keyPlaceholder = vault.getOrCreatePlaceholder("sk-live-secret-token-9988776655", "SECRET");
  const clientPlaceholder = vault.getOrCreatePlaceholder("星辰科技核心方案", "CLIENT");

  const fullStream = `结论：请勿泄露 ${keyPlaceholder}，客户 ${clientPlaceholder} 的配置 {ok: true} 与未知 {{SECRET_99}} 保持原样，末尾孤立 {`;

  // 1. Arbitrary awkward chunk splits right across braces and digits.
  const awkwardChunks = [
    "结论：请勿泄露 {",
    "{SEC",
    "RET_",
    "1}",
    "}，客户 {{CL",
    "IENT_1}} 的配置 {ok: true} 与未知 {{SEC",
    "RET_99}} 保持原样，末尾孤立 {",
  ];
  const r1 = createDlpStreamRestorer(vault);
  let out1 = "";
  for (const ch of awkwardChunks) out1 += r1.push(ch);
  out1 += r1.flush();

  const expected = fullStream
    .replace(keyPlaceholder, "sk-live-secret-token-9988776655")
    .replace(clientPlaceholder, "星辰科技核心方案");
  assert.equal(out1, expected);

  // 2. Single-character streaming stress test.
  const r2 = createDlpStreamRestorer(vault);
  let out2 = "";
  for (const ch of [...fullStream]) out2 += r2.push(ch);
  out2 += r2.flush();
  assert.equal(out2, expected);
});

test("zero-raw-text alert guard strips any sensitive content before reporting to router", async () => {
  const rawSecret = "sk-proj-testTOPSECRETKEY9999888877776666";
  const rawPrompt = `不要泄露我的私钥和客户 ${rawSecret}`;

  const clean = sanitizeDlpAlertPayload({
    event_type: "dlp_blocked",
    mode: "strict_block",
    site_host: "https://chat.example.test/c/123?token=leak_me",
    matched_categories: ["api_key", "invalid_cat"],
    matched_count: 1,
    rule_ids: ["builtin:api_key", "bad;injection"],
    raw_text: rawPrompt,
    prompt: rawPrompt,
    message: rawSecret,
    snippet: rawSecret,
    secret: rawSecret,
  });

  const serialized = JSON.stringify(clean);
  assert.equal(clean.site_host, "chat.example.test");
  assert.deepEqual(clean.matched_categories, ["api_key"]);
  assert.deepEqual(clean.rule_ids, ["builtin:api_key"]);
  assert.equal(serialized.includes(rawSecret), false);
  assert.equal(serialized.includes("不要泄露"), false);
  assert.equal(serialized.includes("leak_me"), false);

  let postedBody = "";
  await withMockFetch(
    async (_url, init) => {
      postedBody = String((init && init.body) || "");
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
    async () => {
      await reportAiDlpAlert(
        {
          event_type: "dlp_blocked",
          mode: "strict_block",
          site_host: "chat.example.test",
          matched_categories: ["api_key"],
          matched_count: 1,
          rule_ids: ["builtin:api_key"],
          raw_text: rawPrompt,
        },
        { routerOrigin: "http://192.168.101.1", token: "ext-tok" },
      );
    },
  );
  assert.equal(postedBody.includes(rawSecret), false);
  assert.equal(postedBody.includes("不要泄露"), false);
  assert.equal(buildLegacyFallbackHandshake().legacyFallback, true);
});
