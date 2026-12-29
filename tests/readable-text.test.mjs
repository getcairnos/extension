// Regression tests for human-readable text/error formatting & anti-[object Object] guards (v4.2.1).
import assert from "node:assert/strict";
import { test } from "node:test";

import { copyTextAndToastInPage, showCairnToastInPage } from "../src/lib/context-menu.js";
import { formatReadableError, formatReadableText } from "../src/lib/readable-text.js";
import { RouterError } from "../src/lib/router-api.js";

test("formatReadableError handles object errors, nested error.message, bogus [object Object], and circular refs", () => {
  assert.equal(formatReadableError("连接超时"), "连接超时");
  assert.equal(formatReadableError({ message: "路由器通道未就绪" }), "路由器通道未就绪");
  assert.equal(
    formatReadableError({ error: { code: "authentication_error", message: "缺少 API 密钥" } }),
    "缺少 API 密钥",
  );
  assert.equal(formatReadableError({ detail: "上游返回 502" }), "上游返回 502");
  assert.equal(formatReadableError({ code: "service_unavailable" }), "错误码：service_unavailable");
  assert.equal(formatReadableError("[object Object]", "调用失败"), "调用失败");
  assert.equal(formatReadableError(new Error("[object Object]"), "调用失败"), "调用失败");
  assert.equal(formatReadableError({}, "默认错误提示"), "默认错误提示");

  const unknownObj = { stage: "upstream", retryable: true };
  const snippet = formatReadableError(unknownObj, "默认错误提示");
  assert.doesNotMatch(snippet, /\[object Object\]/);
  assert.match(snippet, /upstream/);

  const circ = {};
  circ.self = circ;
  assert.equal(formatReadableError(circ, "循环引用兜底"), "循环引用兜底");

  assert.equal(formatReadableError("   ", ""), "");
  assert.equal(formatReadableError(null, ""), "");
  assert.equal(formatReadableError("[object Object]", ""), "");

  assert.equal(formatReadableError({ error: true, reason: "上游超时" }), "上游超时");
  assert.equal(formatReadableError({ ok: false, error: {}, message: "缺少凭证" }), "缺少凭证");
  assert.equal(formatReadableError({ ok: false, error: "", message: "路由未就绪" }), "路由未就绪");
  assert.equal(formatReadableText({ ok: true, error: false, data: "结果文本" }), "结果文本");
  assert.equal(formatReadableText({ error: 0, result: "结果" }), "结果");
  assert.equal(formatReadableText(NaN, { fallback: "空" }), "空");
});

test("formatReadableText extracts string, array content chunks, and nested objects without [object Object]", () => {
  assert.equal(formatReadableText("  文本结果  "), "文本结果");
  assert.equal(
    formatReadableText([
      { type: "text", text: "第一段" },
      { type: "text", text: "第二段" },
    ]),
    "第一段\n第二段",
  );
  assert.equal(
    formatReadableText({
      choices: [{ message: { content: [{ type: "text", text: "嵌套内容" }] } }],
    }),
    "嵌套内容",
  );
  assert.equal(formatReadableText("[object Object]", { fallback: "暂无内容" }), "暂无内容");
});

test("RouterError normalizes object-shaped error payloads and never produces [object Object]", () => {
  const err1 = new RouterError({ code: "no_slot", message: "尚未配置可用出口" }, 503);
  assert.equal(err1.message, "尚未配置可用出口");
  assert.equal(err1.status, 503);

  const err2 = new RouterError({ error: { message: "Token 已过期" } }, 401);
  assert.equal(err2.message, "Token 已过期");

  const err3 = new RouterError("[object Object]", 500);
  assert.equal(err3.message, "路由器返回错误（HTTP 500）");
});

test("self-contained Shadow DOM toast & overlay helpers never render [object Object] when given object payloads", () => {
  const elementsById = new Map();
  const makeEl = (tag) => ({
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
  });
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
      detail: { error: { message: "路由器暂未响应" } },
      theme: "dark",
    });
    const toastHost = elementsById.get("cairn-action-toast-host");
    const toastText = collectText(toastHost);
    assert.match(toastText, /路由器暂未响应/);
    assert.doesNotMatch(toastText, /\[object Object\]/);
  } finally {
    if (globalThis.window && globalThis.window.__cairnToastTimer) {
      clearTimeout(globalThis.window.__cairnToastTimer);
    }
    globalThis.document = origDoc;
    globalThis.window = origWin;
  }
});

test("all executeScript injected functions are 100% self-contained (zero outer closure ReferenceError)", async () => {
  const vm = await import("node:vm");
  const elementsById = new Map();
  const makeEl = (tag) => ({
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
  });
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

  const cp = await runIsolated(copyTextAndToastInPage, "hello", { title: "已复制" });
  assert.equal(cp.copied, true);

  const toastRes = runIsolated(showCairnToastInPage, {
    tone: "ok",
    title: "测试提示",
    detail: "正常显示",
    theme: "light",
  });
  assert.equal(toastRes.shown, true);
  if (sandbox.window.__cairnToastTimer) clearTimeout(sandbox.window.__cairnToastTimer);
});
