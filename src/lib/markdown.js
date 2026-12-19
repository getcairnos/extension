// Lightweight, zero-dependency, XSS-safe Markdown renderer for Cairn Side Panel (360px).
// Supports headings (h1-h4), bold, italic, inline code, fenced code blocks, ordered/unordered lists,
// horizontal rules, blockquotes, safe http(s) links, and GFM tables. Safe for partial streaming text.

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sanitizeHref(rawUrl) {
  const trimmed = String(rawUrl || "").trim();
  if (!/^https?:\/\/[^\s<>"']+$/i.test(trimmed)) return "";
  return escapeHtml(trimmed);
}

function formatTextSegment(raw) {
  let out = escapeHtml(raw);

  // Links: [label](url) — only allow http(s) URLs.
  out = out.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, label, url) => {
    const safeUrl = sanitizeHref(url);
    if (!safeUrl) return label;
    return `<a class="md-link" href="${safeUrl}" target="_blank" rel="noopener noreferrer">${label}</a>`;
  });

  // Bold: **text** or __text__
  out = out.replace(/\*\*([^*\n]+?)\*\*/g, "<strong>$1</strong>");
  out = out.replace(/__([^_\n]+?)__/g, "<strong>$1</strong>");

  // Italic: *text* (avoid matching list bullets or empty/space-padded stars)
  out = out.replace(/(^|[^\w*])\*([^\s*\n](?:[^*\n]*?[^\s*\n])?)\*(?!\*)/g, "$1<em>$2</em>");

  return out;
}

export function renderInline(raw) {
  const src = String(raw || "");
  if (!src) return "";

  // Protect inline code spans first so Markdown syntax inside `...` is never parsed.
  let out = "";
  let idx = 0;
  while (idx < src.length) {
    const start = src.indexOf("`", idx);
    if (start === -1) {
      out += formatTextSegment(src.slice(idx));
      break;
    }
    const end = src.indexOf("`", start + 1);
    if (end === -1) {
      out += formatTextSegment(src.slice(idx));
      break;
    }
    if (start > idx) {
      out += formatTextSegment(src.slice(idx, start));
    }
    const codeText = src.slice(start + 1, end);
    out += `<code class="md-inline-code">${escapeHtml(codeText)}</code>`;
    idx = end + 1;
  }
  return out;
}

const RE_FENCE = /^\s*```([\w-]*)\s*$/;
const RE_HR = /^\s*(?:---+|\*\*\*+|___+)\s*$/;
const RE_HEADING = /^\s*(#{1,6})\s+(.+?)\s*#*$/;
const RE_QUOTE = /^\s*>\s?(.*)$/;
const RE_UL = /^\s*[-*•]\s+(.+)$/;
const RE_OL = /^\s*\d+\.\s+(.+)$/;
const RE_TABLE_SEP = /^\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+\|?\s*$/;

function isTableRow(line) {
  return typeof line === "string" && line.includes("|") && !RE_FENCE.test(line) && !RE_HR.test(line);
}

function splitTableCells(line) {
  let trimmed = String(line || "").trim();
  if (trimmed.startsWith("|")) trimmed = trimmed.slice(1);
  if (trimmed.endsWith("|")) trimmed = trimmed.slice(0, -1);
  return trimmed.split("|").map((c) => c.trim());
}

function isBlockStarter(lines, idx) {
  const line = lines[idx];
  if (line === undefined) return true;
  if (line.trim() === "") return true;
  if (RE_FENCE.test(line) || RE_HR.test(line) || RE_HEADING.test(line) || RE_QUOTE.test(line)) return true;
  if (RE_UL.test(line) || RE_OL.test(line)) return true;
  if (isTableRow(line) && idx + 1 < lines.length && RE_TABLE_SEP.test(lines[idx + 1])) return true;
  return false;
}

export function renderMarkdown(source) {
  const text = String(source || "").replace(/\r\n?/g, "\n");
  if (!text.trim()) return "";

  const lines = text.split("\n");
  const blocks = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Skip blank lines
    if (line.trim() === "") {
      i += 1;
      continue;
    }

    // Fenced code block (handles unclosed fences during streaming)
    const fenceMatch = line.match(RE_FENCE);
    if (fenceMatch) {
      const codeLines = [];
      i += 1;
      while (i < lines.length && !RE_FENCE.test(lines[i])) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length && RE_FENCE.test(lines[i])) {
        i += 1;
      }
      blocks.push(`<pre class="md-code"><code>${escapeHtml(codeLines.join("\n"))}</code></pre>`);
      continue;
    }

    // Horizontal rule
    if (RE_HR.test(line)) {
      blocks.push('<hr class="md-hr">');
      i += 1;
      continue;
    }

    // Headings (h1-h4; h5/h6 clamped to h4 for compact sidepanel hierarchy)
    const headingMatch = line.match(RE_HEADING);
    if (headingMatch) {
      const level = Math.min(4, headingMatch[1].length);
      blocks.push(`<h${level} class="md-h${level}">${renderInline(headingMatch[2])}</h${level}>`);
      i += 1;
      continue;
    }

    // Blockquote
    if (RE_QUOTE.test(line)) {
      const quoteLines = [];
      while (i < lines.length && RE_QUOTE.test(lines[i])) {
        const m = lines[i].match(RE_QUOTE);
        quoteLines.push(m ? m[1] : "");
        i += 1;
      }
      blocks.push(`<blockquote class="md-quote">${quoteLines.map(renderInline).join("<br>")}</blockquote>`);
      continue;
    }

    // GFM Table
    if (isTableRow(line) && i + 1 < lines.length && RE_TABLE_SEP.test(lines[i + 1])) {
      const headers = splitTableCells(line);
      i += 2; // skip header + separator
      const rows = [];
      while (i < lines.length && lines[i].trim() !== "" && isTableRow(lines[i]) && !RE_HEADING.test(lines[i])) {
        rows.push(splitTableCells(lines[i]));
        i += 1;
      }
      const thead = `<thead><tr>${headers.map((h) => `<th>${renderInline(h)}</th>`).join("")}</tr></thead>`;
      const tbody = rows.length
        ? `<tbody>${rows
            .map((cells) => {
              const padded = headers.map((_, colIdx) => cells[colIdx] ?? "");
              return `<tr>${padded.map((c) => `<td>${renderInline(c)}</td>`).join("")}</tr>`;
            })
            .join("")}</tbody>`
        : "";
      blocks.push(`<div class="md-table-wrap"><table class="md-table">${thead}${tbody}</table></div>`);
      continue;
    }

    // Unordered list
    if (RE_UL.test(line)) {
      const items = [];
      while (i < lines.length && RE_UL.test(lines[i])) {
        const m = lines[i].match(RE_UL);
        items.push(`<li>${renderInline(m[1])}</li>`);
        i += 1;
      }
      blocks.push(`<ul class="md-list">${items.join("")}</ul>`);
      continue;
    }

    // Ordered list
    if (RE_OL.test(line)) {
      const items = [];
      while (i < lines.length && RE_OL.test(lines[i])) {
        const m = lines[i].match(RE_OL);
        items.push(`<li>${renderInline(m[1])}</li>`);
        i += 1;
      }
      blocks.push(`<ol class="md-list">${items.join("")}</ol>`);
      continue;
    }

    // Paragraph
    const paraLines = [line];
    i += 1;
    while (i < lines.length && !isBlockStarter(lines, i)) {
      paraLines.push(lines[i]);
      i += 1;
    }
    blocks.push(`<p class="md-p">${paraLines.map(renderInline).join("<br>")}</p>`);
  }

  return blocks.join("");
}
