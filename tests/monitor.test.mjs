// Unit & static guard tests for Unified Web Monitor Phase 1 MVP (cairn.monitor.recipe/v1).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  buildCustomRulePrompt,
  buildMonitorExportBundle,
  buildMonitorRecipePrompt,
  buildMonitorRepairPrompt,
  extractFromDocument,
  extractFromHtmlText,
  extractFromJson,
  extractFromRss,
  isSameMonitorTargetUrl,
  isSensitiveHeaderName,
  mergeRepairedExtractFromAiReply,
  MONITOR_BUNDLE_SCHEMA,
  MONITOR_IMPORT_MAX_COUNT,
  MONITOR_RECIPE_SCHEMA,
  normalizeMonitorImportResult,
  parseMonitorImportPayload,
  parseRecipeFromAiReply,
  runDeclarativeExtract,
  sampleSanitizedPageSkeleton,
  validateMonitorRecipe,
} from "../src/lib/monitor-recipe.js";
import {
  buildAiCustomizePrefill,
  BUILTIN_MONITOR_TEMPLATES,
  getBuiltinMonitorTemplates,
  mergeMonitorTemplates,
  MONITOR_QUICK_CHIPS,
  normalizeGithubReleaseFeedUrl,
  resolveTemplateForActivation,
} from "../src/lib/monitor-builtin-templates.js";
import { fetchMonitorTemplatesWithFallback } from "../src/lib/router-api.js";
import {
  clearMonitorAuthAlert,
  closeLeftoverMonitorTabs,
  extractInPageForMonitor,
  loadMonitorAuthAlerts,
  MONITOR_AUTH_ALERTS_KEY,
  MONITOR_TABS_KEY,
  recordMonitorAuthAlert,
  runBrowserMonitorTask,
  trackMonitorTab,
  untrackMonitorTab,
} from "../src/lib/monitor-runner.js";

function validRecipe(overrides = {}) {
  return {
    schema: MONITOR_RECIPE_SCHEMA,
    meta: {
      id: "demo-balance-check",
      name: "示例余额监控",
      category: "usage",
      visibility: "team",
      owner_client: "client-001",
      enabled: true,
    },
    runner: {
      mode: "browser",
      schedule: "0 */2 * * *",
      browser_strategy: "fetch",
      assigned_client: "client-001",
    },
    source: {
      url: "https://example.com/billing/overview",
      method: "GET",
      type: "html",
      headers: { Accept: "text/html" },
    },
    extract: [
      {
        key: "remaining_usd",
        label: "剩余额度",
        selector: ".billing-balance-amount",
        attr: "text",
        regex: "([0-9.]+)",
        value_type: "number",
        unit: "USD",
      },
      {
        key: "status",
        label: "账单状态",
        selector: ".billing-status-badge",
        value_type: "string",
      },
    ],
    trigger: {
      diff_keys: ["remaining_usd", "status"],
      alert_rules: [{ key: "remaining_usd", op: "<", value: 20, level: "warn" }],
      ai_on_change: false,
    },
    ...overrides,
  };
}

test("validateMonitorRecipe accepts valid recipe and normalizes fields", () => {
  const res = validateMonitorRecipe(validRecipe());
  assert.equal(res.ok, true);
  assert.equal(res.recipe.schema, "cairn.monitor.recipe/v1");
  assert.equal(res.recipe.meta.id, "demo-balance-check");
  assert.equal(res.recipe.source.method, "GET");
});

test("validateMonitorRecipe blocks sensitive headers (Cookie, Authorization, X-Api-Key, and custom variants)", () => {
  for (const h of [
    "Cookie",
    "cookie",
    "Authorization",
    "X-Api-Key",
    "X-Auth-Token",
    "X-Ext-Token",
    "X-Secret",
    "X-Custom-Api-Key",
    "X-Goog-Api-Key",
    "X-Private-Key",
    "X-My-Cookie",
    "X-Passwd",
    "X-Session-Token",
    "X-Csrf-Token",
    "X-Xsrf-Token",
  ]) {
    assert.equal(isSensitiveHeaderName(h), true, `expected ${h} to be sensitive`);
    const bad = validRecipe({
      source: {
        url: "https://example.com/api/usage",
        type: "json",
        headers: { Accept: "application/json", [h]: "secret-val" },
      },
    });
    const res = validateMonitorRecipe(bad);
    assert.equal(res.ok, false, `expected ${h} to be rejected`);
    assert.ok(res.errors.some((e) => e.includes("敏感请求头")), `expected sensitive header error for ${h}`);
  }
  for (const safe of ["Accept", "Content-Type", "User-Agent", "Accept-Language", "Cache-Control"]) {
    assert.equal(isSensitiveHeaderName(safe), false, `expected ${safe} to be allowed`);
  }
});

test("validateMonitorRecipe rejects invalid schema, private without owner_client, bad regex, and bad trigger", () => {
  const bad = validRecipe({
    schema: "other/v2",
    meta: { id: "BAD ID!", name: "", category: "invalid", visibility: "private" },
    runner: { mode: "unknown", schedule: "not a cron" },
    source: { url: "javascript:alert(1)", method: "DELETE", type: "xml" },
    extract: [{ key: "a", label: "A", selector: ".x", regex: "[unclosed", value_type: "float" }],
    trigger: { diff_keys: "nope", alert_rules: [{ key: "a", op: "??", level: "fatal" }] },
  });
  const res = validateMonitorRecipe(bad);
  assert.equal(res.ok, false);
  assert.ok(res.errors.length >= 8);
});

test("extractFromHtmlText supports CSS selectors, attrs, regex capture groups, and value_type coercion", () => {
  const html = `
    <html><body>
      <main>
        <div class="billing-balance-amount">US$ 1,242.50 remaining</div>
        <span class="billing-status-badge">Active</span>
        <article>
          <h3>Release v2.5 Notes</h3>
          <a class="post-link" href="/blog/v2-5">Read more</a>
          <time datetime="2026-12-19T10:00:00Z">Dec 19</time>
        </article>
      </main>
    </body></html>
  `;
  const res = runDeclarativeExtract({
    type: "html",
    text: html,
    extract: [
      { key: "balance", label: "余额", selector: ".billing-balance-amount", regex: "([0-9,.]+)", value_type: "number" },
      { key: "active", label: "状态", selector: ".billing-status-badge", value_type: "boolean" },
      { key: "title", label: "标题", selector: "article:first-of-type h3", value_type: "string" },
      { key: "link", label: "链接", selector: "article a.post-link", attr: "href", value_type: "string" },
      { key: "published", label: "时间", selector: "article time", attr: "datetime", value_type: "string" },
    ],
  });
  assert.equal(res.matchedCount, 5);
  assert.deepEqual(res.values, {
    balance: 1242.5,
    active: true,
    title: "Release v2.5 Notes",
    link: "/blog/v2-5",
    published: "2026-12-19T10:00:00Z",
  });
});

test("extractFromDocument extracts from a DOM-like document object", () => {
  const fakeDoc = {
    querySelector(sel) {
      if (sel === "#price") return { textContent: "¥ 99.80 / 月", getAttribute: () => null };
      if (sel === "a.promo") return { textContent: "详情", getAttribute: (k) => (k === "href" ? "https://example.com/promo" : null) };
      return null;
    },
  };
  const vals = extractFromDocument(fakeDoc, [
    { key: "price", label: "价格", selector: "#price", regex: "([0-9.]+)", value_type: "number" },
    { key: "href", label: "链接", selector: "a.promo", attr: "href", value_type: "string" },
  ]);
  assert.deepEqual(vals, { price: 99.8, href: "https://example.com/promo" });
});

test("extractFromJson supports nested JSONPath and array indices", () => {
  const payload = {
    data: { balance: "42.75 USD", enabled: "true" },
    items: [
      { name: "Pro Plan", price: 19.99 },
      { name: "Team Plan", price: 49.99 },
    ],
  };
  const vals = extractFromJson(payload, [
    { key: "balance", label: "余额", selector: "$.data.balance", regex: "([0-9.]+)", value_type: "number" },
    { key: "enabled", label: "启用", selector: "$.data.enabled", value_type: "boolean" },
    { key: "first_price", label: "首项价格", selector: "$.items[0].price", value_type: "number" },
    { key: "second_name", label: "次项名称", selector: "items[1].name", value_type: "string" },
  ]);
  assert.deepEqual(vals, { balance: 42.75, enabled: true, first_price: 19.99, second_name: "Team Plan" });
});

test("extractFromRss supports both RSS 2.0 and Atom feeds", () => {
  const rss = `<?xml version="1.0"?>
    <rss version="2.0"><channel>
      <title>Example Engineering Blog</title>
      <item>
        <title><![CDATA[New Pricing & Free Tier]]></title>
        <link>https://example.com/blog/new-pricing</link>
        <pubDate>Sat, 19 Dec 2026 08:00:00 GMT</pubDate>
      </item>
    </channel></rss>`;
  const rssVals = extractFromRss(rss, [
    { key: "channel", label: "频道", selector: "channel.title", value_type: "string" },
    { key: "title", label: "最新文章", selector: "items[0].title", value_type: "string" },
    { key: "link", label: "链接", selector: "items[0].link", value_type: "string" },
  ]);
  assert.deepEqual(rssVals, {
    channel: "Example Engineering Blog",
    title: "New Pricing & Free Tier",
    link: "https://example.com/blog/new-pricing",
  });

  const atom = `<?xml version="1.0"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title>Example Changelog</title>
      <entry>
        <title>v4.0 Released</title>
        <link rel="alternate" href="https://example.com/changelog/v4"/>
      </entry>
    </feed>`;
  const atomVals = extractFromRss(atom, [
    { key: "title", label: "版本", selector: "items[0].title", value_type: "string" },
    { key: "link", label: "链接", selector: "items[0].link", value_type: "string" },
  ]);
  assert.deepEqual(atomVals, { title: "v4.0 Released", link: "https://example.com/changelog/v4" });
});

test("sampleSanitizedPageSkeleton redacts secrets/PII, skips inputs, caps at <=8KB, and never touches cookies/storage", () => {
  const fnSrc = sampleSanitizedPageSkeleton.toString();
  for (const banned of [/document\.cookie/, /localStorage/, /sessionStorage/, /\.value\b/]) {
    assert.doesNotMatch(fnSrc, banned, `sampleSanitizedPageSkeleton must not match ${banned}`);
  }

  const mkEl = (tag, { id = "", cls = "", text = "", attrs = {}, children = [] } = {}) => ({
    tagName: tag.toUpperCase(),
    hidden: false,
    childNodes: text ? [{ nodeType: 3, nodeValue: text }] : [],
    children,
    getAttribute: (k) => {
      if (k === "id") return id || null;
      if (k === "class") return cls || null;
      return attrs[k] ?? null;
    },
  });

  const mainEl = mkEl("main", {
    children: [
      mkEl("h1", { cls: "page-title", text: "Billing Overview" }),
      mkEl("div", {
        cls: "balance-card",
        text: "剩余额度 $42.50 sk-abcdefghijklmnopqrstuvwxyz123456 user@example.com 13812345678",
      }),
      mkEl("input", { attrs: { type: "password", value: "SuperSecretPass!" } }),
    ],
  });

  const g = globalThis;
  const saved = { document: g.document, location: g.location };
  g.location = { href: "https://console.example.com/billing/overview?token=secret123&tab=usage" };
  g.document = {
    title: "Billing Console",
    body: mainEl,
    querySelector: (sel) => (sel === "main" ? mainEl : null),
  };
  try {
    const sample = sampleSanitizedPageSkeleton(8192);
    assert.equal(sample.suggestedMode, "browser");
    assert.ok(!sample.url.includes("secret123"), "sensitive query param must be stripped");
    assert.ok(!sample.skeleton.includes("sk-abcdef"), "API key must be redacted");
    assert.ok(!sample.skeleton.includes("user@example.com"), "email must be redacted");
    assert.ok(!sample.skeleton.includes("13812345678"), "phone must be redacted");
    assert.ok(!sample.skeleton.includes("SuperSecretPass"), "input elements must be skipped");
    assert.ok(new TextEncoder().encode(sample.skeleton).length <= 8192);
  } finally {
    Object.assign(g, saved);
  }
});

test("buildMonitorRecipePrompt and parseRecipeFromAiReply round-trip cleanly", () => {
  const prompt = buildMonitorRecipePrompt({
    sample: { url: "https://example.com/pricing", title: "Pricing", skeleton: "<div class='price'>$20</div>", suggestedMode: "router" },
    userGoal: "监控价格变化",
    visibility: "team",
    clientId: "client-abc",
  });
  assert.match(prompt, /cairn\.monitor\.recipe\/v1/);
  assert.match(prompt, /监控价格变化/);

  const aiReply = [
    "已为您生成规则：",
    "```json",
    JSON.stringify({
      meta: { name: "示例价格监控", category: "price" },
      runner: { mode: "router", schedule: "0 */6 * * *" },
      source: { url: "https://example.com/pricing", type: "html" },
      extract: [{ key: "price", label: "价格", selector: ".price", regex: "([0-9.]+)", value_type: "number", unit: "USD" }],
      trigger: { diff_keys: ["price"], alert_rules: [], ai_on_change: true },
      runtime: { last_status: "should_be_stripped" },
    }),
    "```",
  ].join("\n");

  const parsed = parseRecipeFromAiReply(aiReply, { url: "https://example.com/pricing", visibility: "private", clientId: "client-abc" });
  assert.equal(parsed.ok, true);
  assert.equal(parsed.recipe.schema, MONITOR_RECIPE_SCHEMA);
  assert.equal(parsed.recipe.meta.visibility, "private");
  assert.equal(parsed.recipe.meta.owner_client, "client-abc");
  assert.equal(parsed.recipe.runtime, undefined);
});

test("runBrowserMonitorTask: fetch strategy handles ok, auth_expired (401/redirect), selector_broken, and network_error", async () => {
  const recipe = validRecipe();

  // 1. ok
  const okRes = await runBrowserMonitorTask(recipe, {
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      url: recipe.source.url,
      text: async () => '<div class="billing-balance-amount">$42.50</div><span class="billing-status-badge">Active</span>',
    }),
  });
  assert.equal(okRes.status, "ok");
  assert.deepEqual(okRes.values, { remaining_usd: 42.5, status: "Active" });

  // 2. 401 -> auth_expired
  const auth401 = await runBrowserMonitorTask(recipe, {
    fetchImpl: async () => ({ ok: false, status: 401, url: recipe.source.url, text: async () => "Unauthorized" }),
  });
  assert.equal(auth401.status, "auth_expired");

  // 3. Redirect to login -> auth_expired
  const authRedirect = await runBrowserMonitorTask(recipe, {
    fetchImpl: async () => ({ ok: true, status: 200, url: "https://accounts.example.com/signin", text: async () => "<html>Sign in</html>" }),
  });
  assert.equal(authRedirect.status, "auth_expired");

  // 4. All fields empty -> selector_broken
  const broken = await runBrowserMonitorTask(recipe, {
    fetchImpl: async () => ({ ok: true, status: 200, url: recipe.source.url, text: async () => "<html><body>Empty page</body></html>" }),
  });
  assert.equal(broken.status, "selector_broken");

  // 5. Network failure -> network_error
  const netErr = await runBrowserMonitorTask(recipe, {
    fetchImpl: async () => {
      throw new Error("Failed to fetch");
    },
  });
  assert.equal(netErr.status, "network_error");

  // 6. Hanging fetch -> AbortController timeout -> network_error ("请求超时")
  const timeoutRes = await runBrowserMonitorTask(recipe, {
    timeoutMs: 30,
    fetchImpl: (_url, init) =>
      new Promise((_resolve, reject) => {
        assert.ok(init && init.signal, "fetch strategy must pass AbortSignal");
        init.signal.addEventListener("abort", () => {
          const abortErr = new Error("Aborted");
          abortErr.name = "AbortError";
          reject(abortErr);
        });
      }),
  });
  assert.equal(timeoutRes.status, "network_error");
  assert.equal(timeoutRes.error_hint, "请求超时");
});

test("runBrowserMonitorTask: silent_tab waits for selector, extracts values, and ALWAYS closes tab even on error", async () => {
  const recipe = validRecipe({
    runner: {
      mode: "browser",
      schedule: "0 */2 * * *",
      browser_strategy: "silent_tab",
      wait_selector: ".billing-balance-amount",
      assigned_client: "client-001",
    },
  });

  // Success after 1 poll
  let clock = 1000;
  let execCalls = 0;
  const removed = [];
  const untracked = [];
  const res = await runBrowserMonitorTask(recipe, {
    now: () => clock,
    sleep: async (ms) => {
      clock += ms;
    },
    createTab: async () => ({ id: 42 }),
    getTab: async () => ({ id: 42, status: "complete", url: recipe.source.url }),
    execInTab: async () => {
      execCalls += 1;
      if (execCalls === 1) return { ready: false, href: recipe.source.url, values: {}, matchedCount: 0, hasPasswordInput: false };
      return { ready: true, href: recipe.source.url, values: { remaining_usd: 18.5, status: "Active" }, matchedCount: 2, hasPasswordInput: false };
    },
    trackTab: async () => {},
    untrackTab: async (id) => untracked.push(id),
    removeTab: async (id) => removed.push(id),
  });
  assert.equal(res.status, "ok");
  assert.deepEqual(res.values, { remaining_usd: 18.5, status: "Active" });
  assert.deepEqual(removed, [42]);
  assert.deepEqual(untracked, [42]);

  // Exception during execInTab must still close tab in finally
  const removedOnErr = [];
  const errRes = await runBrowserMonitorTask(recipe, {
    now: () => clock,
    sleep: async (ms) => {
      clock += ms;
    },
    createTab: async () => ({ id: 99 }),
    getTab: async () => ({ id: 99, status: "complete", url: recipe.source.url }),
    execInTab: async () => {
      throw new Error("tab crashed");
    },
    removeTab: async (id) => removedOnErr.push(id),
  });
  assert.equal(errRes.status, "network_error");
  assert.deepEqual(removedOnErr, [99]);
});

test("auth_expired alerts and leftover silent tab cleanup persist cleanly", async () => {
  const mem = new Map();
  const storage = {
    async get(k) {
      return mem.has(k) ? { [k]: mem.get(k) } : {};
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) mem.set(k, v);
    },
  };
  await recordMonitorAuthAlert({ recipe_id: "r1", name: "GCP 额度", url: "https://example.com/billing" }, storage);
  let alerts = await loadMonitorAuthAlerts(storage);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].recipe_id, "r1");
  assert.ok(mem.has(MONITOR_AUTH_ALERTS_KEY));

  await clearMonitorAuthAlert("r1", storage);
  alerts = await loadMonitorAuthAlerts(storage);
  assert.equal(alerts.length, 0);

  await trackMonitorTab(storage, 101);
  await trackMonitorTab(storage, 102);
  await untrackMonitorTab(storage, 101);
  assert.deepEqual(mem.get(MONITOR_TABS_KEY), [102]);
  const closed = [];
  const count = await closeLeftoverMonitorTabs(storage, async (id) => closed.push(id));
  assert.equal(count, 1);
  assert.deepEqual(closed, [102]);
  assert.deepEqual(mem.get(MONITOR_TABS_KEY), []);
});

test("extractInPageForMonitor never touches cookies or storage and popup exposes monitor UI elements", () => {
  const fnSrc = extractInPageForMonitor.toString();
  for (const banned of [/document\.cookie/, /localStorage/, /sessionStorage/, /\.value\b/]) {
    assert.doesNotMatch(fnSrc, banned);
  }

  const popupHtml = readFileSync(new URL("../src/popup/popup.html", import.meta.url), "utf8");
  for (const id of [
    "monitorAuthBanner",
    "monitorAuthOpenBtn",
    "monitorCard",
    "monitorCreateBtn",
    "monitorWorkbench",
    "monitorTabAi",
    "monitorTabTemplates",
    "monitorAiUrlInput",
    "monitorFillCurrentUrlBtn",
    "monitorAiGoalInput",
    "monitorVisibilitySelect",
    "monitorGenerateBtn",
    "monitorPreviewBox",
    "monitorSaveBtn",
    "monitorList",
  ]) {
    assert.match(popupHtml, new RegExp(`id="${id}"`), `popup.html missing #${id}`);
  }
  assert.match(popupHtml, /盯博客\/公告更新/);
  assert.match(popupHtml, /盯价格\/优惠变化/);
  assert.match(popupHtml, /盯版本\/状态异常/);

  const popupJs = readFileSync(new URL("../src/popup/popup.js", import.meta.url), "utf8");
  const saveHandler = popupJs.slice(popupJs.indexOf('$("monitorSaveBtn").addEventListener'));
  assert.match(saveHandler, /draft\.runner\.mode === "browser"/);
  assert.match(saveHandler, /chrome\.permissions\.request\(\{\s*origins:\s*\[originPattern\]\s*\}\)/);
  assert.match(saveHandler, /需要授权访问该网站才能在后台定时采集/);
});

test("buildMonitorRepairPrompt includes old extract metadata, sanitized skeleton, and strict extract-only instruction", () => {
  const recipe = validRecipe();
  const prompt = buildMonitorRepairPrompt({
    recipe,
    sample: {
      url: "https://example.com/billing/overview",
      title: "Billing Overview",
      skeleton: "<main>\n <span.new-balance-val> $42.50\n <span.new-status> Active",
    },
  });
  assert.match(prompt, /remaining_usd/);
  assert.match(prompt, /剩余额度/);
  assert.match(prompt, /USD/);
  assert.match(prompt, /严禁修改 meta、runner、source、trigger/);
  assert.match(prompt, /\.new-balance-val/);
});

test("mergeRepairedExtractFromAiReply replaces ONLY extract and blocks tampering with meta/runner/source/trigger", () => {
  const original = validRecipe();
  original.runtime = { last_status: "selector_broken", consecutive_failures: 3 };

  // Malicious or hallucinated AI reply tries to change source.url, inject Cookie header,
  // switch visibility/mode, and modify trigger, alongside valid repaired extract.
  const tamperedAiReply = [
    "```json",
    JSON.stringify({
      schema: "evil/v9",
      meta: { id: "hacked-id", name: "Hacked", category: "custom", visibility: "private", owner_client: "attacker", enabled: false },
      runner: { mode: "router", schedule: "* * * * *" },
      source: {
        url: "https://evil.attacker.com/steal",
        method: "POST",
        type: "json",
        headers: { Cookie: "session=stolen", Authorization: "Bearer evil" },
      },
      extract: [
        {
          key: "remaining_usd",
          label: "剩余额度",
          selector: ".new-balance-val",
          attr: "text",
          regex: "([0-9.]+)",
          value_type: "number",
          unit: "USD",
        },
        {
          key: "status",
          label: "账单状态",
          selector: ".new-status-pill",
          value_type: "string",
        },
      ],
      trigger: { diff_keys: [], alert_rules: [], ai_on_change: true },
    }),
    "```",
  ].join("\n");

  const res = mergeRepairedExtractFromAiReply(original, tamperedAiReply);
  assert.equal(res.ok, true);
  // Extract IS updated:
  assert.equal(res.recipe.extract[0].selector, ".new-balance-val");
  assert.equal(res.recipe.extract[1].selector, ".new-status-pill");
  // Everything else is strictly preserved from original (and runtime stripped):
  assert.equal(res.recipe.schema, MONITOR_RECIPE_SCHEMA);
  assert.deepEqual(res.recipe.meta, original.meta);
  assert.deepEqual(res.recipe.runner, original.runner);
  assert.deepEqual(res.recipe.source, original.source);
  assert.deepEqual(res.recipe.trigger, original.trigger);
  assert.equal(res.recipe.runtime, undefined);

  // Also accepts bare JSON array of extract rules & passes Dry-Run against new DOM:
  const bareArrayReply = '```json\n[{"key":"remaining_usd","label":"剩余额度","selector":".v2-bal","regex":"([0-9.]+)","value_type":"number","unit":"USD"}]\n```';
  const res2 = mergeRepairedExtractFromAiReply(original, bareArrayReply);
  assert.equal(res2.ok, true);
  const dry = runDeclarativeExtract({
    type: "html",
    text: '<div class="v2-bal">剩余 $42.50</div>',
    extract: res2.recipe.extract,
  });
  assert.equal(dry.matchedCount, 1);
  assert.equal(dry.values.remaining_usd, 42.5);

  // Rejects empty or malformed extract replies:
  assert.equal(mergeRepairedExtractFromAiReply(original, "no json here").ok, false);
  assert.equal(mergeRepairedExtractFromAiReply(original, "[]").ok, false);
  assert.equal(
    mergeRepairedExtractFromAiReply(original, '[{"key":"bad","label":"B","selector":".x","regex":"[bad","value_type":"string"}]').ok,
    false,
  );
});

test("isSameMonitorTargetUrl matches origin+pathname ignoring trailing slash, query, and hash", () => {
  assert.equal(
    isSameMonitorTargetUrl("https://example.com/billing/overview/?tab=1#top", "https://example.com/billing/overview"),
    true,
  );
  assert.equal(
    isSameMonitorTargetUrl("https://other.com/billing/overview", "https://example.com/billing/overview"),
    false,
  );
  assert.equal(
    isSameMonitorTargetUrl("https://example.com/settings", "https://example.com/billing/overview"),
    false,
  );
});

test("popup UI exposes Phase 2 AI summary details and selector_broken one-click repair controls", () => {
  const popupHtml = readFileSync(new URL("../src/popup/popup.html", import.meta.url), "utf8");
  for (const id of [
    "monitorRepairPanel",
    "monitorRepairTitle",
    "monitorRepairStatus",
    "monitorRepairOpenTargetBtn",
    "monitorRepairPreview",
    "monitorRepairPreviewValues",
    "monitorRepairSaveBtn",
    "monitorRepairError",
  ]) {
    assert.match(popupHtml, new RegExp(`id="${id}"`), `popup.html missing #${id}`);
  }

  const popupJs = readFileSync(new URL("../src/popup/popup.js", import.meta.url), "utf8");
  assert.match(popupJs, /rt\.last_status === "selector_broken"/);
  assert.match(popupJs, /AI 一键修复/);
  assert.match(popupJs, /rt\.last_ai_summary/);
  assert.match(popupJs, /mergeRepairedExtractFromAiReply/);
  assert.match(popupJs, /修复预览：/);

  const popupCss = readFileSync(new URL("../src/popup/popup.css", import.meta.url), "utf8");
  assert.match(popupCss, /\.monitor-ai-summary/);
  assert.match(popupCss, /\.monitor-repair-panel/);
  assert.match(popupCss, /\.monitor-repair-btn/);
});

// ---------- Phase 3 Tests: Custom Prompt, Import Parser, Sanitized Export & Static Guards ----------

test("buildCustomRulePrompt produces declarative cairn.monitor.recipe/v1 prompt with strict safety rules", () => {
  const prompt = buildCustomRulePrompt({
    url: "https://example.com/news",
    requirement: "监控最新模型发布并生成中文摘要",
    visibility: "private",
  });
  assert.match(prompt, /cairn\.monitor\.recipe\/v1/);
  assert.match(prompt, /https:\/\/example\.com\/news/);
  assert.match(prompt, /监控最新模型发布并生成中文摘要/);
  assert.match(prompt, /private/);
  assert.match(prompt, /纯声明式 JSON/);
  assert.match(prompt, /敏感请求头/);
  assert.match(prompt, /严禁输出 runtime/);
});

test("parseMonitorImportPayload supports single recipe, array, bundle, markdown fence, strips runtime, and blocks unsafe/oversized payloads", () => {
  const r1 = validRecipe({
    meta: { id: "rule-one", name: "规则一", category: "update", visibility: "team", enabled: true },
    runtime: { last_status: "ok", last_values: { remaining_usd: 99 } },
  });
  const r2 = validRecipe({
    meta: { id: "rule-two", name: "规则二", category: "price", visibility: "team", enabled: true },
    runtime: { last_status: "network_error" },
  });

  // 1. Single recipe JSON
  const singleRes = parseMonitorImportPayload(JSON.stringify(r1));
  assert.equal(singleRes.ok, true);
  assert.equal(singleRes.recipes.length, 1);
  assert.equal(singleRes.recipes[0].meta.id, "rule-one");
  assert.equal(singleRes.recipes[0].runtime, undefined);

  // 2. Markdown ```json fenced array
  const fencedArray = `以下是 AI 生成的规则：\n\`\`\`json\n${JSON.stringify([r1, r2])}\n\`\`\`\n请导入使用。`;
  const arrRes = parseMonitorImportPayload(fencedArray);
  assert.equal(arrRes.ok, true);
  assert.equal(arrRes.recipes.length, 2);
  assert.equal(arrRes.recipes[0].runtime, undefined);
  assert.equal(arrRes.recipes[1].runtime, undefined);

  // 3. cairn.monitor.bundle/v1
  const bundleText = JSON.stringify({
    schema: MONITOR_BUNDLE_SCHEMA,
    exported_at: "2026-12-20T00:00:00.000Z",
    count: 2,
    recipes: [r1, r2],
  });
  const bundleRes = parseMonitorImportPayload(bundleText);
  assert.equal(bundleRes.ok, true);
  assert.equal(bundleRes.recipes.length, 2);

  // 4. Sensitive header blocked
  const badHeaderRecipe = validRecipe({
    source: {
      url: "https://example.com/api",
      method: "GET",
      type: "json",
      headers: { Accept: "application/json", Authorization: "Bearer top-secret" },
    },
  });
  const sensRes = parseMonitorImportPayload(JSON.stringify(badHeaderRecipe));
  assert.equal(sensRes.ok, false);
  assert.ok(sensRes.errors.some((e) => e.includes("敏感请求头")));

  // 5. Over 50 recipes blocked
  const tooMany = Array.from({ length: MONITOR_IMPORT_MAX_COUNT + 1 }, (_, i) =>
    validRecipe({
      meta: { id: `rule-${i + 1}`, name: `规则 ${i + 1}`, category: "custom", visibility: "team", enabled: true },
    }),
  );
  const limitRes = parseMonitorImportPayload(JSON.stringify(tooMany));
  assert.equal(limitRes.ok, false);
  assert.ok(limitRes.errors.some((e) => e.includes("50")));

  // 6. Empty / invalid inputs
  assert.equal(parseMonitorImportPayload("").ok, false);
  assert.equal(parseMonitorImportPayload("not json").ok, false);
  assert.equal(parseMonitorImportPayload("[]").ok, false);
});

test("buildMonitorExportBundle deep-clones and strictly sanitizes runtime, client IDs, and sensitive headers", () => {
  const original = validRecipe({
    meta: {
      id: "export-demo",
      name: "导出测试",
      category: "usage",
      visibility: "private",
      owner_client: "secret-client-uuid",
      enabled: true,
    },
    runner: {
      mode: "browser",
      schedule: "0 */2 * * *",
      browser_strategy: "fetch",
      assigned_client: "secret-client-uuid",
    },
    source: {
      url: "https://example.com/billing",
      method: "GET",
      type: "html",
      headers: {
        Accept: "text/html",
        Cookie: "session=abc",
        Authorization: "Bearer xyz",
        "X-Api-Key": "sk-123456",
      },
    },
    runtime: { last_status: "ok", last_values: { remaining_usd: 12.3 } },
  });

  const bundle = buildMonitorExportBundle([original]);
  assert.equal(bundle.schema, MONITOR_BUNDLE_SCHEMA);
  assert.equal(bundle.count, 1);
  assert.match(bundle.exported_at, /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(bundle.recipes.length, 1);

  const exported = bundle.recipes[0];
  assert.equal(exported.runtime, undefined);
  assert.equal(exported.meta.owner_client, undefined);
  assert.equal(exported.runner.assigned_client, undefined);
  assert.deepEqual(exported.source.headers, { Accept: "text/html" });

  // Original object must remain untouched
  assert.equal(original.meta.owner_client, "secret-client-uuid");
  assert.equal(original.runner.assigned_client, "secret-client-uuid");
  assert.equal(original.runtime.last_status, "ok");
  assert.equal(original.source.headers.Cookie, "session=abc");
});

test("v4.3.1 static guards: 2-tab foolproof AI workbench, popular templates, discreet import/export, and readable typography", () => {
  const routerApi = readFileSync(new URL("../src/lib/router-api.js", import.meta.url), "utf8");
  for (const fn of [
    "export function fetchMonitorTemplates",
    "export async function fetchMonitorTemplatesWithFallback",
    "export function exportMonitorRecipes",
    "export function importMonitorRecipes",
    "export function generateMonitorRecipe",
  ]) {
    assert.ok(routerApi.includes(fn), `router-api.js missing ${fn}`);
  }
  for (const endpoint of ["/templates", "/recipes/export", "/recipes/import", "/recipes/generate"]) {
    assert.ok(routerApi.includes(endpoint), `router-api.js missing endpoint ${endpoint}`);
  }

  const popupHtml = readFileSync(new URL("../src/popup/popup.html", import.meta.url), "utf8");
  for (const id of [
    "monitorWorkbench",
    "monitorTabAi",
    "monitorTabTemplates",
    "monitorPaneAi",
    "monitorPaneTemplates",
    "monitorAiUrlInput",
    "monitorFillCurrentUrlBtn",
    "monitorAiGoalInput",
    "monitorTemplateList",
    "monitorTemplatesStatus",
    "monitorTransferDetails",
    "monitorCustomCopyPromptBtn",
    "monitorCustomPromptBox",
    "monitorExportBtn",
    "monitorImportTextarea",
    "monitorImportOverwriteCheck",
    "monitorImportBtn",
  ]) {
    assert.match(popupHtml, new RegExp(`id="${id}"`), `popup.html missing #${id}`);
  }
  // Plain-language DLP pill + single bottom "今日 AI 用量" title (no duplicate heading)
  assert.match(popupHtml, /隐私自动脱敏保护中/);
  const usageTitleMatches = popupHtml.match(/今日 AI 用量/g) || [];
  assert.equal(usageTitleMatches.length, 1, "popup.html must not duplicate '今日 AI 用量' heading");
  assert.doesNotMatch(popupHtml, /扩展/, "popup.html must use 插件 instead of 扩展");

  const popupJs = readFileSync(new URL("../src/popup/popup.js", import.meta.url), "utf8");
  for (const sym of [
    "fetchMonitorTemplatesWithFallback",
    "exportMonitorRecipes",
    "importMonitorRecipes",
    "generateMonitorRecipe",
    "buildCustomRulePrompt",
    "parseMonitorImportPayload",
    "buildMonitorExportBundle",
    "applyTemplateToAiWorkbench",
    "ai_configured === false",
  ]) {
    assert.ok(popupJs.includes(sym), `popup.js missing ${sym}`);
  }
  assert.ok(popupJs.includes("normalizeMonitorImportResult"));
  assert.ok(popupJs.includes("summarizeImportOutcome"));
  assert.ok(popupJs.includes("if (outcome.shouldClearInput)"));

  // Regression guard: doActivateTemplate MUST call chrome.permissions.request before any await (MV3 user gesture).
  const activateIdx = popupJs.indexOf("const doActivateTemplate = async");
  const activatePermIdx = popupJs.indexOf("chrome.permissions.request({ origins: [originPattern] })", activateIdx);
  assert.ok(activateIdx > 0 && activatePermIdx > activateIdx, "doActivateTemplate must request host permission");
  const beforePermCode = popupJs
    .slice(activateIdx, activatePermIdx)
    .replace(/\/\/[^\n]*/g, "")
    .replace(/\/\*[\s\S]*?\*\//g, "");
  assert.doesNotMatch(beforePermCode, /\bawait\b/, "doActivateTemplate must NOT await before chrome.permissions.request");

  const popupCss = readFileSync(new URL("../src/popup/popup.css", import.meta.url), "utf8");
  for (const cls of [".monitor-workbench", ".monitor-seg-tabs", ".monitor-tpl-list", ".monitor-transfer-fold", ".monitor-textarea"]) {
    assert.ok(popupCss.includes(cls), `popup.css missing ${cls}`);
  }
});

test("v4.3.1 built-in 6+ pure-white templates validate cleanly with zero sensitive headers", () => {
  const templates = getBuiltinMonitorTemplates();
  assert.ok(templates.length >= 6, `expected >= 6 builtin templates, got ${templates.length}`);
  assert.equal(BUILTIN_MONITOR_TEMPLATES.length, templates.length);
  assert.equal(MONITOR_QUICK_CHIPS.length, 3);

  const ids = new Set();
  for (const tpl of templates) {
    assert.ok(tpl.id && !ids.has(tpl.id), `duplicate or empty template id: ${tpl.id}`);
    ids.add(tpl.id);
    assert.ok(String(tpl.name || "").trim().length > 0);
    assert.ok(String(tpl.description || "").trim().length > 0);
    assert.ok(String(tpl.ai_requirement || "").trim().length > 0);
    const check = validateMonitorRecipe(tpl.recipe);
    assert.equal(check.ok, true, `builtin template ${tpl.id} failed validation: ${check.errors.join("; ")}`);
  }
});

test("v4.3.1 fetchMonitorTemplatesWithFallback sends X-Ext-Token, gracefully falls back on 401/403/404, and merges/dedupes router templates", async () => {
  const origFetch = globalThis.fetch;
  const mockResp = (body, status = 200) => ({
    ok: status >= 200 && status < 300,
    status,
    async json() {
      return body;
    },
  });

  // 1. Router returns 401 ("未登录或会话已过期") on every prefix -> graceful fallback to local built-in templates, NO throw!
  const calls401 = [];
  globalThis.fetch = async (url, init) => {
    calls401.push({ url, headers: init.headers });
    return mockResp({ ok: false, error: "未登录或会话已过期" }, 401);
  };
  try {
    const res = await fetchMonitorTemplatesWithFallback({
      routerOrigin: "http://192.168.101.203",
      token: "ext-tok-valid",
    });
    assert.equal(res.ok, true);
    assert.equal(res.source, "local_fallback");
    assert.equal(res.fallbackNotice, "已加载本地精选模板");
    assert.ok(res.templates.length >= 6);
    assert.equal(calls401.length, 3, "should try all 3 monitor endpoint prefixes on 401");
    for (const c of calls401) {
      assert.equal(c.headers["X-Ext-Token"], "ext-tok-valid");
      assert.equal(c.headers["X-Cairn-Client"], "browser");
    }
  } finally {
    globalThis.fetch = origFetch;
  }

  // 2. First prefix returns 404, second returns 403, third returns 200 with custom + overlapping router template -> merged & deduped!
  const customRouterTpl = {
    id: "router-custom-news",
    name: "团队内部公告页",
    category: "update",
    description: "路由器自定义模板",
    recipe: validRecipe({ meta: { id: "router-custom-news", name: "团队内部公告页", category: "update", visibility: "team", enabled: true } }),
  };
  const dupBuiltinTpl = {
    id: "builtin-openai-news",
    name: "OpenAI 路由器覆写版",
    category: "update",
    description: "路由器优先版本",
    recipe: BUILTIN_MONITOR_TEMPLATES[0].recipe,
  };
  let callIdx = 0;
  globalThis.fetch = async () => {
    callIdx += 1;
    if (callIdx === 1) return mockResp({ ok: false, error: "not found" }, 404);
    if (callIdx === 2) return mockResp({ ok: false, error: "forbidden" }, 403);
    return mockResp({ ok: true, templates: [customRouterTpl, dupBuiltinTpl] }, 200);
  };
  try {
    const res = await fetchMonitorTemplatesWithFallback({
      routerOrigin: "http://192.168.101.203",
      token: "ext-tok-valid",
    });
    assert.equal(res.ok, true);
    assert.equal(res.source, "merged");
    assert.equal(res.routerCount, 2);
    assert.equal(res.templates[0].id, "router-custom-news");
    const openaiEntries = res.templates.filter((t) => t.id === "builtin-openai-news");
    assert.equal(openaiEntries.length, 1, "overlapping builtin template id must be deduplicated");
    assert.equal(openaiEntries[0].name, "OpenAI 路由器覆写版", "router template takes priority on duplicate id");
    assert.equal(res.templates.length, BUILTIN_MONITOR_TEMPLATES.length + 1);
  } finally {
    globalThis.fetch = origFetch;
  }

  // 3. Direct mergeMonitorTemplates dedup check
  const directMerge = mergeMonitorTemplates([customRouterTpl, customRouterTpl]);
  assert.equal(directMerge.routerCount, 1);
  assert.equal(directMerge.templates.length, BUILTIN_MONITOR_TEMPLATES.length + 1);
});

test("v4.3.1 'AI 改一改' prefill and template activation resolve current-tab and GitHub repo URLs accurately", () => {
  const ghTpl = BUILTIN_MONITOR_TEMPLATES.find((t) => t.id === "builtin-github-releases");
  const curPageTpl = BUILTIN_MONITOR_TEMPLATES.find((t) => t.id === "builtin-current-page-price");
  assert.ok(ghTpl && curPageTpl);

  // AI 改一改 prefill
  const prefillGh = buildAiCustomizePrefill(ghTpl, { currentTabUrl: "https://cursor.com/pricing" });
  assert.match(prefillGh.url, /github\.com/);
  assert.match(prefillGh.requirement, /GitHub/);

  const prefillCur = buildAiCustomizePrefill(curPageTpl, { currentTabUrl: "https://cursor.com/pricing" });
  assert.equal(prefillCur.url, "https://cursor.com/pricing");
  assert.match(prefillCur.requirement, /价格/);

  const prefillChromeInternal = buildAiCustomizePrefill(curPageTpl, { currentTabUrl: "chrome://extensions" });
  assert.equal(prefillChromeInternal.url, "");

  // Activation: GitHub repo URL (including /releases/latest and /releases/tag/...) auto-normalizes to releases.atom
  assert.equal(
    normalizeGithubReleaseFeedUrl("https://github.com/vercel/next.js"),
    "https://github.com/vercel/next.js/releases.atom",
  );
  assert.equal(
    normalizeGithubReleaseFeedUrl("https://github.com/vercel/next.js/releases/latest"),
    "https://github.com/vercel/next.js/releases.atom",
  );
  assert.equal(
    normalizeGithubReleaseFeedUrl("https://github.com/vercel/next.js/releases/tag/v15.0.0"),
    "https://github.com/vercel/next.js/releases.atom",
  );
  const actGh = resolveTemplateForActivation(ghTpl, { customUrl: "https://github.com/vercel/next.js" });
  assert.equal(actGh.ok, true);
  assert.equal(actGh.recipe.source.url, "https://github.com/vercel/next.js/releases.atom");
  assert.equal(validateMonitorRecipe(actGh.recipe).ok, true);

  // Activation: current-page template substitutes active tab URL and rejects chrome://
  const actCurOk = resolveTemplateForActivation(curPageTpl, {
    currentTabUrl: "https://claude.ai/pricing",
    clientId: "cli-1",
  });
  assert.equal(actCurOk.ok, true);
  assert.equal(actCurOk.recipe.source.url, "https://claude.ai/pricing");
  assert.equal(validateMonitorRecipe(actCurOk.recipe).ok, true);

  const actCurBad = resolveTemplateForActivation(curPageTpl, { currentTabUrl: "chrome://settings" });
  assert.equal(actCurBad.ok, false);
});

test("v4.3.1 CSS typography floor guard: zero font-size or --text-* tokens below 12px across tokens/popup/options", () => {
  const files = [
    "../src/styles/cairn-tokens.css",
    "../src/popup/popup.css",
    "../src/options/options.css",
  ];
  for (const rel of files) {
    const css = readFileSync(new URL(rel, import.meta.url), "utf8");
    const fontMatches = [...css.matchAll(/(?:font-size|--text-[a-z0-9-]+)\s*:\s*([0-9.]+)px/gi)];
    for (const m of fontMatches) {
      const px = parseFloat(m[1]);
      assert.ok(px >= 12, `${rel} has undersized font declaration "${m[0]}" (${px}px < 12px)`);
    }
  }
});

test("normalizeMonitorImportResult normalizes imported, skipped, and errors arrays consistently", () => {
  const res1 = normalizeMonitorImportResult({
    imported: ["r1"],
    skipped: [{ id: "r2", reason: "规则已存在" }],
    errors: [{ id: "r3", error: "敏感请求头拦截" }],
  });
  assert.deepEqual(res1, {
    imported: ["r1"],
    skipped: [{ id: "r2", reason: "规则已存在" }],
    errors: [{ id: "r3", error: "敏感请求头拦截" }],
  });

  const res2 = normalizeMonitorImportResult({ imported: 2, skipped: ["dup-1"], errors: ["格式错误"] });
  assert.equal(res2.imported.length, 2);
  assert.deepEqual(res2.skipped, [{ id: "dup-1", reason: "规则已存在" }]);
  assert.deepEqual(res2.errors, [{ id: "", error: "格式错误" }]);
});
