import test from "node:test";
import assert from "node:assert/strict";
import { renderInline, renderMarkdown } from "../src/lib/markdown.js";

test("renderMarkdown renders headings, bold, italic, inline code, and lists", () => {
  const md = [
    "### 网络诊断结果",
    "",
    "当前 **ChatGPT** 出口为 `US-01`，延迟 *145ms*。",
    "",
    "- DNS 解析正常",
    "- 本机无 VPN 冲突",
    "",
    "1. 保持固定出口",
    "2. 优化前置中转",
  ].join("\n");

  const html = renderMarkdown(md);
  assert.match(html, /<h3 class="md-h3">网络诊断结果<\/h3>/);
  assert.match(html, /<strong>ChatGPT<\/strong>/);
  assert.match(html, /<code class="md-inline-code">US-01<\/code>/);
  assert.match(html, /<em>145ms<\/em>/);
  assert.match(html, /<ul class="md-list"><li>DNS 解析正常<\/li><li>本机无 VPN 冲突<\/li><\/ul>/);
  assert.match(html, /<ol class="md-list"><li>保持固定出口<\/li><li>优化前置中转<\/li><\/ol>/);
});

test("renderMarkdown renders GFM tables inside .md-table-wrap", () => {
  const md = [
    "| 检查项 | 状态 | 说明 |",
    "| --- | --- | --- |",
    "| 出口 IP | 正常 | `192.168.101.240` |",
    "| DNS | 正常 | 无泄漏 |",
  ].join("\n");

  const html = renderMarkdown(md);
  assert.match(html, /<div class="md-table-wrap"><table class="md-table">/);
  assert.match(html, /<thead><tr><th>检查项<\/th><th>状态<\/th><th>说明<\/th><\/tr><\/thead>/);
  assert.match(html, /<td><code class="md-inline-code">192\.168\.101\.240<\/code><\/td>/);
  assert.doesNotMatch(html, /\|---\|/);
});

test("renderMarkdown renders fenced code blocks (closed and unclosed during streaming)", () => {
  const closed = renderMarkdown("```bash\nipconfig /flushdns\n```");
  assert.equal(closed, '<pre class="md-code"><code>ipconfig /flushdns</code></pre>');

  const unclosed = renderMarkdown("```json\n{\"ok\": true}");
  assert.equal(unclosed, '<pre class="md-code"><code>{&quot;ok&quot;: true}</code></pre>');
});

test("renderMarkdown renders blockquotes, hr, and safe http(s) links only", () => {
  const md = [
    "> 固定出口不可随意切换",
    "",
    "---",
    "",
    "参考 [官方文档](https://example.com/docs) 与 [危险链接](javascript:alert(1))",
  ].join("\n");

  const html = renderMarkdown(md);
  assert.match(html, /<blockquote class="md-quote">固定出口不可随意切换<\/blockquote>/);
  assert.match(html, /<hr class="md-hr">/);
  assert.match(
    html,
    /<a class="md-link" href="https:\/\/example\.com\/docs" target="_blank" rel="noopener noreferrer">官方文档<\/a>/,
  );
  assert.doesNotMatch(html, /javascript:/i);
  assert.match(html, /与 危险链接/);
});

test("renderMarkdown escapes XSS payloads in text, code, and tables", () => {
  const md = '<script>alert(1)</script> `<img src=x onerror=alert(1)>` **<svg onload=alert(1)>**';
  const html = renderMarkdown(md);
  assert.doesNotMatch(html, /<script>/i);
  assert.doesNotMatch(html, /<img/i);
  assert.doesNotMatch(html, /<svg/i);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(html, /<code class="md-inline-code">&lt;img src=x onerror=alert\(1\)&gt;<\/code>/);
});

test("renderInline does not parse markdown markers inside inline code", () => {
  const html = renderInline("运行 `**not_bold**` 后查看 **粗体**");
  assert.equal(html, '运行 <code class="md-inline-code">**not_bold**</code> 后查看 <strong>粗体</strong>');
});
