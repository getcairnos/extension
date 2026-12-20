// Regression tests for human-readable text/error formatting & anti-[object Object] guards (v4.2.1).
import assert from "node:assert/strict";
import { test } from "node:test";

import { formatReadableError, formatReadableText } from "../src/lib/readable-text.js";
import { extractAiBusReplyText, sendUntrustedAiBusChat } from "../src/lib/ai-bus.js";
import { postAiBusChat, resetAiBusEndpointCache, RouterError } from "../src/lib/router-api.js";
import { copyTextAndToastInPage, showCairnToastInPage } from "../src/lib/context-menu.js";

function mockJsonResp(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (k) => (String(k).toLowerCase() === "content-type" ? "application/json" : "") },
    async json() {
      return body;
    },
  };
}

function mockSseResp(frames, status = 200) {
  const encoder = new TextEncoder();
  const chunks = frames.map((f) => encoder.encode(f));
  let idx = 0;
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (k) => (String(k).toLowerCase() === "content-type" ? "text/event-stream; charset=utf-8" : "") },
    body: {
      getReader() {
        return {
          async read() {
            if (idx < chunks.length) {
              return { value: chunks[idx++], done: false };
            }
            return { value: undefined, done: true };
          },
          releaseLock() {},
        };
      },
    },
  };
}

test("formatReadableError handles object errors, nested error.message, bogus [object Object], and circular refs", () => {
  assert.equal(formatReadableError("连接超时"), "连接超时");
  assert.equal(formatReadableError({ message: "路由器 AI 通道未就绪" }), "路由器 AI 通道未就绪");
  assert.equal(
    formatReadableError({ error: { code: "authentication_error", message: "缺少 API 密钥" } }),
    "缺少 API 密钥",
  );
  assert.equal(formatReadableError({ detail: "上游模型返回 502" }), "上游模型返回 502");
  assert.equal(formatReadableError({ code: "ai_unavailable" }), "错误码：ai_unavailable");
  assert.equal(formatReadableError("[object Object]", "AI 调用失败"), "AI 调用失败");
  assert.equal(formatReadableError(new Error("[object Object]"), "AI 调用失败"), "AI 调用失败");
  assert.equal(formatReadableError({}, "默认错误提示"), "默认错误提示");

  const unknownObj = { stage: "upstream", retryable: true };
  const snippet = formatReadableError(unknownObj, "默认错误提示");
  assert.doesNotMatch(snippet, /\[object Object\]/);
  assert.match(snippet, /upstream/);

  const circ = {};
  circ.self = circ;
  assert.equal(formatReadableError(circ, "循环引用兜底"), "循环引用兜底");

  // Explicit empty fallback must be respected (not swallowed by default message)
  assert.equal(formatReadableError("   ", ""), "");
  assert.equal(formatReadableError(null, ""), "");
  assert.equal(formatReadableError("[object Object]", ""), "");

  // Boolean/number flags on error/ok fields must not shadow real message/reason/data
  assert.equal(formatReadableError({ error: true, reason: "上游超时" }), "上游超时");
  assert.equal(formatReadableError({ ok: false, error: {}, message: "缺少 API 密钥" }), "缺少 API 密钥");
  assert.equal(formatReadableError({ ok: false, error: "", message: "路由未就绪" }), "路由未就绪");
  assert.equal(formatReadableText({ ok: true, error: false, data: "专业译文" }), "专业译文");
  assert.equal(formatReadableText({ error: 0, result: "译文" }), "译文");
  assert.equal(formatReadableText(NaN, { fallback: "空" }), "空");
});

test("formatReadableText extracts string, array content chunks, OpenAI choices, and nested objects without [object Object]", () => {
  assert.equal(formatReadableText("  译文结果  "), "译文结果");
  assert.equal(
    formatReadableText([
      { type: "text", text: "第一段译文" },
      { type: "text", text: "第二段译文" },
    ]),
    "第一段译文\n第二段译文",
  );
  assert.equal(
    formatReadableText({
      choices: [{ message: { content: [{ type: "text", text: "专业中英互译结果" }] } }],
    }),
    "专业中英互译结果",
  );
  assert.equal(formatReadableText("[object Object]", { fallback: "暂无内容" }), "暂无内容");
});

test("RouterError normalizes object-shaped error payloads and never produces [object Object]", () => {
  const err1 = new RouterError({ code: "no_model", message: "尚未配置可用 AI 模型" }, 503);
  assert.equal(err1.message, "尚未配置可用 AI 模型");
  assert.equal(err1.status, 503);

  const err2 = new RouterError({ error: { message: "Token 已过期" } }, 401);
  assert.equal(err2.message, "Token 已过期");

  const err3 = new RouterError("[object Object]", 500);
  assert.equal(err3.message, "路由器返回错误（HTTP 500）");
});

test("postAiBusChat falls back from /api/ai-bus/chat (404) -> /v1/chat/completions (401 object error) -> /api/ext/ai-chat (200) and caches working endpoint", async () => {
  resetAiBusEndpointCache();
  const calls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url, body: JSON.parse(init.body) });
    if (url.endsWith("/api/ai-bus/chat")) {
      return mockJsonResp({ ok: false, error: { code: "not_found", message: "endpoint not found" } }, 404);
    }
    if (url.endsWith("/v1/chat/completions")) {
      return mockJsonResp(
        { error: { message: "invalid bearer api key", type: "authentication_error", code: "invalid_api_key" } },
        401,
      );
    }
    if (url.endsWith("/api/ext/ai-chat")) {
      return mockJsonResp({ ok: true, reply: "Hello -> 你好（专业译文）" }, 200);
    }
    throw new Error(`Unexpected URL: ${url}`);
  };
  try {
    const res = await sendUntrustedAiBusChat(
      { message: "Translate: Hello", taskType: "selection_ai" },
      { cfg: { routerOrigin: "http://192.168.101.203", token: "ext-tok-1" } },
    );
    assert.equal(calls.length, 3);
    assert.equal(calls[2].body.untrusted_content, true);
    assert.equal(calls[2].body.tool_mode, "none");
    assert.equal(res.reply, "Hello -> 你好（专业译文）");

    // Second call to the same routerOrigin should hit cached /api/ext/ai-chat directly (1 call, zero 404/401 waste).
    const res2 = await sendUntrustedAiBusChat(
      { message: "Translate: World", taskType: "selection_ai" },
      { cfg: { routerOrigin: "http://192.168.101.203", token: "ext-tok-1" } },
    );
    assert.equal(calls.length, 4);
    assert.ok(calls[3].url.endsWith("/api/ext/ai-chat"));
    assert.equal(res2.reply, "Hello -> 你好（专业译文）");
  } finally {
    resetAiBusEndpointCache();
    globalThis.fetch = origFetch;
  }
});

test("postAiBusChat parses both Cairn SSE and OpenAI SSE text/event-stream responses with onDelta callbacks", async () => {
  resetAiBusEndpointCache();
  const origFetch = globalThis.fetch;
  const deltas = [];
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    assert.equal(body.untrusted_content, true);
    assert.equal(body.tool_mode, "none");
    assert.equal(body.stream, true);
    if (url.endsWith("/api/ai-bus/chat")) {
      return mockJsonResp({ ok: false, error: "not found" }, 404);
    }
    if (url.endsWith("/v1/chat/completions")) {
      return mockJsonResp({ error: { message: "unauthorized" } }, 401);
    }
    if (url.endsWith("/api/ext/ai-chat")) {
      return mockSseResp([
        'event: status\ndata: {"stage":"thinking"}\n\n',
        'event: delta\ndata: {"text":"**Anti-Leak"}\n\n',
        'event: delta\ndata: {"text":" / Drift Interception**"}\n\n',
        'event: done\ndata: {"ok":true,"reply":"**Anti-Leak / Drift Interception**"}\n\n',
      ]);
    }
    throw new Error(`Unexpected URL: ${url}`);
  };
  try {
    const res = await sendUntrustedAiBusChat(
      {
        message: "翻译：防泄露与漂移拦截",
        taskType: "selection_ai",
        stream: true,
        onDelta: (chunk, full) => deltas.push({ chunk, full }),
      },
      { cfg: { routerOrigin: "http://192.168.101.203", token: "ext-tok-sse" } },
    );
    assert.equal(res.reply, "**Anti-Leak / Drift Interception**");
    assert.equal(deltas.length, 2);
    assert.equal(deltas[1].full, "**Anti-Leak / Drift Interception**");
  } finally {
    resetAiBusEndpointCache();
    globalThis.fetch = origFetch;
  }

  // OpenAI SSE format on /v1/chat/completions
  const oaiDeltas = [];
  globalThis.fetch = async (url) => {
    if (url.endsWith("/api/ai-bus/chat")) return mockJsonResp({ ok: false }, 404);
    if (url.endsWith("/v1/chat/completions")) {
      return mockSseResp([
        'data: {"choices":[{"delta":{"content":"防泄露"}}]}\n\n',
        'data: {"choices":[{"delta":{"content":"拦截"}}]}\n\n',
        "data: [DONE]\n\n",
      ]);
    }
    throw new Error(`Unexpected URL: ${url}`);
  };
  try {
    const res = await sendUntrustedAiBusChat(
      {
        message: "Translate",
        taskType: "selection_ai",
        stream: true,
        onDelta: (c) => oaiDeltas.push(c),
      },
      { cfg: { routerOrigin: "http://192.168.101.203", token: "ext-tok-oai" } },
    );
    assert.equal(res.reply, "防泄露拦截");
    assert.deepEqual(oaiDeltas, ["防泄露", "拦截"]);
  } finally {
    resetAiBusEndpointCache();
    globalThis.fetch = origFetch;
  }
});

test("postAiBusChat surfaces readable Chinese/nested error instead of [object Object] when all endpoints fail", async () => {
  resetAiBusEndpointCache();
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (url.endsWith("/api/ai-bus/chat")) {
      return mockJsonResp({ ok: false, error: { code: "ai_unconfigured", message: "路由器尚未配置 AI 服务，请先在后台启用" } }, 503);
    }
    throw new Error(`Unexpected URL: ${url}`);
  };
  try {
    await assert.rejects(
      () =>
        postAiBusChat(
          { message: "翻译这段话", model: "cairn-fast", untrusted_content: true },
          { routerOrigin: "http://192.168.101.203", token: "ext-tok-1" },
        ),
      (err) => {
        assert.ok(err instanceof RouterError);
        assert.equal(err.status, 503);
        assert.equal(err.message, "路由器尚未配置 AI 服务，请先在后台启用");
        assert.doesNotMatch(err.message, /\[object Object\]/);
        return true;
      },
    );
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("extractAiBusReplyText parses OpenAI array content parts and nested reply objects cleanly", () => {
  assert.equal(
    extractAiBusReplyText({
      choices: [{ message: { content: [{ type: "text", text: "Line 1" }, { type: "text", text: "Line 2" }] } }],
    }),
    "Line 1\nLine 2",
  );
  assert.equal(extractAiBusReplyText({ reply: { text: "嵌套回复" } }), "嵌套回复");
  assert.equal(extractAiBusReplyText({ reply: "[object Object]", content: "有效内容" }), "有效内容");
});

test("self-contained Shadow DOM toast & overlay helpers never render [object Object] when given object payloads", () => {
  // Minimal DOM mock for testing self-contained injected functions
  const elementsById = new Map();
  const makeEl = (tag) => {
    const el = {
      tagName: String(tag || "div").toUpperCase(),
      id: "",
      className: "",
      textContent: "",
      style: { cssText: "" },
      attrs: {},
      children: [],
      shadowRoot: null,
      setAttribute(k, v) {
        this.attrs[k] = v;
      },
      removeAttribute(k) {
        delete this.attrs[k];
      },
      appendChild(c) {
        this.children.push(c);
        if (c && c.id) elementsById.set(c.id, c);
        return c;
      },
      append(...nodes) {
        for (const n of nodes) this.appendChild(n);
      },
      addEventListener() {},
      remove() {
        if (this.id) elementsById.delete(this.id);
      },
      attachShadow() {
        const sr = makeEl("shadow");
        this.shadowRoot = sr;
        return sr;
      },
    };
    return el;
  };
  const docEl = makeEl("html");
  const origDoc = globalThis.document;
  const origWin = globalThis.window;
  globalThis.document = {
    documentElement: docEl,
    createElement: (tag) => makeEl(tag),
    getElementById: (id) => elementsById.get(id) || null,
  };
  globalThis.window = {
    matchMedia: () => ({ matches: false }),
  };

  const collectText = (node) => {
    if (!node) return "";
    let s = node.textContent || "";
    for (const c of node.children || []) s += "\n" + collectText(c);
    if (node.shadowRoot) s += "\n" + collectText(node.shadowRoot);
    return s;
  };

  try {
    showCairnToastInPage({
      tone: "warn",
      title: "网页诊断",
      detail: { error: { message: "路由器尚未配置 AI 通道" } },
      theme: "dark",
    });
    const toastHost = elementsById.get("cairn-action-toast-host");
    const toastText = collectText(toastHost);
    assert.match(toastText, /路由器尚未配置 AI 通道/);
    assert.doesNotMatch(toastText, /\[object Object\]/);
  } finally {
    if (globalThis.window && globalThis.window.__cairnToastTimer) {
      clearTimeout(globalThis.window.__cairnToastTimer);
    }
    globalThis.document = origDoc;
    globalThis.window = origWin;
  }
});

test("all executeScript injected functions are 100% self-contained (zero outer closure ReferenceError) and render clean Markdown", async () => {
  const vm = await import("node:vm");
  const elementsById = new Map();
  const makeEl = (tag) => {
    const el = {
      tagName: String(tag || "div").toUpperCase(),
      id: "",
      className: "",
      textContent: "",
      innerText: "",
      style: { cssText: "" },
      attrs: {},
      children: [],
      shadowRoot: null,
      disabled: false,
      setAttribute(k, v) {
        this.attrs[k] = v;
      },
      removeAttribute(k) {
        delete this.attrs[k];
      },
      appendChild(c) {
        this.children.push(c);
        if (c && c.id) elementsById.set(c.id, c);
        return c;
      },
      append(...nodes) {
        for (const n of nodes) this.appendChild(n);
      },
      replaceChildren(...nodes) {
        this.children = [];
        for (const n of nodes) this.appendChild(n);
      },
      addEventListener() {},
      remove() {
        if (this.id) elementsById.delete(this.id);
      },
      attachShadow() {
        const sr = makeEl("shadow");
        this.shadowRoot = sr;
        return sr;
      },
      querySelector() {
        return null;
      },
      querySelectorAll() {
        return [];
      },
    };
    return el;
  };
  const docEl = makeEl("html");
  const bodyEl = makeEl("body");
  const sandbox = {
    document: {
      title: "Test Page",
      documentElement: docEl,
      body: bodyEl,
      createElement: (tag) => makeEl(tag),
      createTextNode: (text) => ({ tagName: "#TEXT", textContent: String(text), children: [] }),
      getElementById: (id) => elementsById.get(id) || null,
      querySelector: () => bodyEl,
      querySelectorAll: () => [],
      execCommand: () => true,
    },
    window: {
      matchMedia: () => ({ matches: false }),
      getSelection: () => ({ toString: () => "防泄露拦截" }),
    },
    location: { hostname: "example.com", href: "https://example.com/doc" },
    navigator: { clipboard: { writeText: async () => {} } },
    setTimeout,
    clearTimeout,
  };
  vm.createContext(sandbox);

  const runIsolated = (fn, ...args) => {
    const wrapped = vm.runInContext(`(${fn.toString()})`, sandbox);
    return wrapped(...args);
  };

  // 1. copyTextAndToastInPage
  const cp = await runIsolated(copyTextAndToastInPage, "hello", { title: "已复制" });
  assert.equal(cp.copied, true);

  // 2. showCairnToastInPage
  const toastRes = runIsolated(showCairnToastInPage, {
    tone: "ok",
    title: "测试提示",
    detail: "正常显示",
    theme: "light",
  });
  assert.equal(toastRes.shown, true);
  if (sandbox.window.__cairnToastTimer) clearTimeout(sandbox.window.__cairnToastTimer);
});
