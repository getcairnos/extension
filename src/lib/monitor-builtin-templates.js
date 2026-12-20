// Pure-white built-in web monitoring templates & foolproof AI workbench helpers (v4.3.1).
// 100% compliant, neutral, zero credentials/sensitive headers, every recipe validates against cairn.monitor.recipe/v1.

import { MONITOR_RECIPE_SCHEMA } from "./monitor-recipe.js";

export const MONITOR_QUICK_CHIPS = Object.freeze([
  {
    id: "blog_update",
    label: "盯博客/公告更新",
    goal: "盯住这个网页的最新博客或官方公告，有新文章或重要发布时提醒我",
  },
  {
    id: "price_change",
    label: "盯价格/优惠变化",
    goal: "盯住这个网页的价格、套餐优惠或免费额度，有降价或变动时提醒我",
  },
  {
    id: "version_status",
    label: "盯版本/状态异常",
    goal: "盯住这个网页的最新版本号或服务运行状态，有新版本发布或状态异常时提醒我",
  },
]);

export const BUILTIN_MONITOR_TEMPLATES = Object.freeze([
  {
    id: "builtin-openai-news",
    name: "OpenAI 官方更新与公告",
    category: "update",
    description: "盯住 OpenAI 最新产品与模型发布公告",
    ai_requirement: "盯住 OpenAI 官方更新与公告，有新模型或重要产品发布时第一时间提醒我",
    source_origin: "builtin",
    needs_url: false,
    use_current_tab: false,
    recipe: {
      schema: MONITOR_RECIPE_SCHEMA,
      meta: {
        id: "builtin-openai-news",
        name: "OpenAI 官方更新与公告",
        category: "update",
        visibility: "team",
        enabled: true,
      },
      runner: {
        mode: "router",
        schedule: "0 */4 * * *",
      },
      source: {
        url: "https://openai.com/news/rss.xml",
        method: "GET",
        type: "rss",
      },
      extract: [
        { key: "latest_title", label: "最新动态", selector: "items[0].title", value_type: "string" },
        { key: "latest_link", label: "文章链接", selector: "items[0].link", value_type: "string" },
        { key: "published_at", label: "发布时间", selector: "items[0].pubDate", value_type: "string" },
      ],
      trigger: {
        diff_keys: ["latest_title", "latest_link"],
        alert_rules: [],
        ai_on_change: true,
        ai_prompt: "用简明中文总结 OpenAI 最新公告的核心变化。",
      },
    },
  },
  {
    id: "builtin-anthropic-news",
    name: "Anthropic / Claude 官方动态",
    category: "update",
    description: "盯住 Claude 新模型发布与能力更新",
    ai_requirement: "盯住 Anthropic / Claude 官方动态，有新模型或重要能力更新时提醒我",
    source_origin: "builtin",
    needs_url: false,
    use_current_tab: false,
    recipe: {
      schema: MONITOR_RECIPE_SCHEMA,
      meta: {
        id: "builtin-anthropic-news",
        name: "Anthropic / Claude 官方动态",
        category: "update",
        visibility: "team",
        enabled: true,
      },
      runner: {
        mode: "router",
        schedule: "0 */4 * * *",
      },
      source: {
        url: "https://www.anthropic.com/news",
        method: "GET",
        type: "html",
      },
      extract: [
        { key: "latest_title", label: "最新动态", selector: "main h2, main h3, article h2, article h3", value_type: "string" },
        { key: "latest_link", label: "详情链接", selector: "main a[href*='/news/'], article a[href*='/news/']", attr: "href", value_type: "string" },
      ],
      trigger: {
        diff_keys: ["latest_title", "latest_link"],
        alert_rules: [],
        ai_on_change: true,
        ai_prompt: "用简明中文总结 Anthropic / Claude 最新发布的重点。",
      },
    },
  },
  {
    id: "builtin-google-gemini-blog",
    name: "Google AI / Gemini 博客更新",
    category: "update",
    description: "盯住 Gemini 与 Google AI 生态最新博文",
    ai_requirement: "盯住 Google AI / Gemini 官方博客，有新模型或生态更新时提醒我",
    source_origin: "builtin",
    needs_url: false,
    use_current_tab: false,
    recipe: {
      schema: MONITOR_RECIPE_SCHEMA,
      meta: {
        id: "builtin-google-gemini-blog",
        name: "Google AI / Gemini 博客更新",
        category: "update",
        visibility: "team",
        enabled: true,
      },
      runner: {
        mode: "router",
        schedule: "0 */4 * * *",
      },
      source: {
        url: "https://blog.google/technology/ai/rss/",
        method: "GET",
        type: "rss",
      },
      extract: [
        { key: "latest_title", label: "最新博文", selector: "items[0].title", value_type: "string" },
        { key: "latest_link", label: "文章链接", selector: "items[0].link", value_type: "string" },
        { key: "published_at", label: "发布时间", selector: "items[0].pubDate", value_type: "string" },
      ],
      trigger: {
        diff_keys: ["latest_title", "latest_link"],
        alert_rules: [],
        ai_on_change: true,
        ai_prompt: "用简明中文概括 Google AI / Gemini 博客最新文章要点。",
      },
    },
  },
  {
    id: "builtin-github-releases",
    name: "GitHub Releases 新版本发布",
    category: "update",
    description: "盯住指定开源仓库最新 Release，支持一键改仓库地址",
    ai_requirement: "盯住这个 GitHub 仓库的 Releases 新版本发布，有新版本号发布时提醒我",
    source_origin: "builtin",
    needs_url: true,
    use_current_tab: false,
    url_placeholder: "输入仓库 releases.atom 或仓库链接，如 https://github.com/owner/repo/releases.atom",
    recipe: {
      schema: MONITOR_RECIPE_SCHEMA,
      meta: {
        id: "builtin-github-releases",
        name: "GitHub Releases 新版本发布",
        category: "update",
        visibility: "team",
        enabled: true,
      },
      runner: {
        mode: "router",
        schedule: "0 */2 * * *",
      },
      source: {
        url: "https://github.com/open-webui/open-webui/releases.atom",
        method: "GET",
        type: "rss",
      },
      extract: [
        { key: "version_title", label: "最新版本", selector: "items[0].title", value_type: "string" },
        { key: "release_link", label: "发布链接", selector: "items[0].link", value_type: "string" },
        { key: "updated_at", label: "更新时间", selector: "items[0].updated", value_type: "string" },
      ],
      trigger: {
        diff_keys: ["version_title", "release_link"],
        alert_rules: [],
        ai_on_change: true,
        ai_prompt: "用简明中文提炼该开源项目本次新版本的主要更新。",
      },
    },
  },
  {
    id: "builtin-ai-service-status",
    name: "AI 服务运行状态页",
    category: "custom",
    description: "盯住官方 Status 页服务异常与恢复公告",
    ai_requirement: "盯住 AI 服务官方运行状态页，出现故障、降级或恢复公告时立即提醒我",
    source_origin: "builtin",
    needs_url: false,
    use_current_tab: false,
    recipe: {
      schema: MONITOR_RECIPE_SCHEMA,
      meta: {
        id: "builtin-ai-service-status",
        name: "AI 服务运行状态页",
        category: "custom",
        visibility: "team",
        enabled: true,
      },
      runner: {
        mode: "router",
        schedule: "*/15 * * * *",
      },
      source: {
        url: "https://status.openai.com/api/v2/status.json",
        method: "GET",
        type: "json",
      },
      extract: [
        { key: "indicator", label: "状态级别", selector: "$.status.indicator", value_type: "string" },
        { key: "description", label: "状态说明", selector: "$.status.description", value_type: "string" },
      ],
      trigger: {
        diff_keys: ["indicator", "description"],
        alert_rules: [{ key: "indicator", op: "!=", value: "none", level: "warn" }],
        ai_on_change: false,
      },
    },
  },
  {
    id: "builtin-current-page-price",
    name: "当前网页价格 / 优惠 / 额度变动",
    category: "price",
    description: "自动套用当前打开的网页，适合盯订阅价、免费额度或活动变化",
    ai_requirement: "盯住当前网页的价格、订阅套餐优惠或免费额度，有降价或变动时提醒我",
    source_origin: "builtin",
    needs_url: false,
    use_current_tab: true,
    recipe: {
      schema: MONITOR_RECIPE_SCHEMA,
      meta: {
        id: "builtin-current-page-price",
        name: "当前网页价格 / 优惠 / 额度变动",
        category: "price",
        visibility: "team",
        enabled: true,
      },
      runner: {
        mode: "browser",
        schedule: "0 */3 * * *",
        browser_strategy: "fetch",
      },
      source: {
        url: "https://example.com/pricing",
        method: "GET",
        type: "html",
      },
      extract: [
        { key: "page_heading", label: "页面标题", selector: "h1, main h2, title", value_type: "string" },
        { key: "price_text", label: "价格/额度信息", selector: "[class*='price'], [class*='plan'], [class*='quota'], [class*='credit'], main p", value_type: "string" },
      ],
      trigger: {
        diff_keys: ["page_heading", "price_text"],
        alert_rules: [],
        ai_on_change: true,
        ai_prompt: "对比前后价格、优惠或额度信息，用一句话告知核心变化。",
      },
    },
  },
]);

function cloneJson(obj) {
  return JSON.parse(JSON.stringify(obj));
}

export function isHttpMonitorUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || "").trim());
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

export function normalizeGithubReleaseFeedUrl(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) return "";
  try {
    const u = new URL(s);
    if (u.hostname.toLowerCase() === "github.com") {
      const parts = u.pathname.split("/").filter(Boolean);
      if (parts.length >= 2) {
        const owner = parts[0];
        const repo = parts[1].replace(/\.git$/i, "");
        if (parts.length === 2 || (parts[2] === "releases" && !parts[parts.length - 1].endsWith(".atom"))) {
          return `https://github.com/${owner}/${repo}/releases.atom`;
        }
      }
    }
    return s;
  } catch {
    return s;
  }
}

export function getBuiltinMonitorTemplates() {
  return BUILTIN_MONITOR_TEMPLATES.map((tpl) => cloneJson(tpl));
}

function templateCanonicalKey(tpl) {
  if (!tpl || typeof tpl !== "object") return "";
  const id = String(tpl.id || (tpl.recipe && tpl.recipe.meta && tpl.recipe.meta.id) || "").trim().toLowerCase();
  if (id) return id;
  const url = String((tpl.recipe && tpl.recipe.source && tpl.recipe.source.url) || "").trim().toLowerCase();
  const name = String(tpl.name || (tpl.recipe && tpl.recipe.meta && tpl.recipe.meta.name) || "").trim().toLowerCase();
  return `${name}|${url}`;
}

/**
 * Merges router-provided templates (higher priority) with local built-in pure-white templates,
 * deduplicating by canonical ID so the template library is NEVER empty.
 */
export function mergeMonitorTemplates(routerTemplates = [], builtinTemplates = BUILTIN_MONITOR_TEMPLATES) {
  const merged = [];
  const seen = new Set();
  let routerCount = 0;
  let localCount = 0;

  for (const raw of Array.isArray(routerTemplates) ? routerTemplates : []) {
    if (!raw || typeof raw !== "object") continue;
    const key = templateCanonicalKey(raw);
    if (!key || seen.has(key)) continue;
    seen.add(key);
    merged.push({ ...cloneJson(raw), source_origin: raw.source_origin || "router" });
    routerCount += 1;
  }

  for (const raw of Array.isArray(builtinTemplates) ? builtinTemplates : []) {
    if (!raw || typeof raw !== "object") continue;
    const key = templateCanonicalKey(raw);
    if (!key || seen.has(key)) continue;
    seen.add(key);
    merged.push({ ...cloneJson(raw), source_origin: "builtin" });
    localCount += 1;
  }

  return {
    templates: merged,
    source: routerCount > 0 ? "merged" : "local_fallback",
    routerCount,
    localCount,
  };
}

function slugifyHost(rawUrl) {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase().replace(/^www\./, "");
    return host.replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 32) || "page";
  } catch {
    return "page";
  }
}

/**
 * Prepares a concrete recipe clone from a template for one-click activation.
 */
export function resolveTemplateForActivation(tpl, { currentTabUrl = "", customUrl = "", clientId = "" } = {}) {
  const base = tpl && tpl.recipe && typeof tpl.recipe === "object" ? tpl.recipe : tpl;
  if (!base || typeof base !== "object") {
    return { ok: false, error: "模板格式异常" };
  }
  const clone = cloneJson(base);
  clone.meta = { ...(clone.meta || {}) };
  clone.source = { ...(clone.source || {}) };
  clone.runner = { ...(clone.runner || {}) };

  let targetUrl = String(customUrl || "").trim();
  if (tpl && tpl.id === "builtin-github-releases" && targetUrl) {
    targetUrl = normalizeGithubReleaseFeedUrl(targetUrl);
  }
  if (!targetUrl && tpl && tpl.use_current_tab) {
    if (!isHttpMonitorUrl(currentTabUrl)) {
      return { ok: false, error: "请先打开一个普通 HTTP/HTTPS 网页，或点「AI 改一改」手动粘贴网址" };
    }
    targetUrl = String(currentTabUrl).trim();
  }
  if (targetUrl) {
    if (!isHttpMonitorUrl(targetUrl)) {
      return { ok: false, error: "请输入合法的 http(s) 网址" };
    }
    clone.source.url = targetUrl;
    if (tpl && tpl.use_current_tab) {
      const slug = slugifyHost(targetUrl);
      clone.meta.id = `price-${slug}`.slice(0, 64);
      clone.meta.name = `${new URL(targetUrl).hostname.replace(/^www\./, "")} 价格/额度变动`;
    } else if (tpl && tpl.id === "builtin-github-releases") {
      try {
        const parts = new URL(targetUrl).pathname.split("/").filter(Boolean);
        if (parts.length >= 2) {
          const slug = `${parts[0]}-${parts[1]}`.toLowerCase().replace(/[^a-z0-9-]+/g, "-").slice(0, 44);
          clone.meta.id = `gh-rel-${slug}`.slice(0, 64);
          clone.meta.name = `GitHub Releases · ${parts[0]}/${parts[1]}`;
        }
      } catch {
        /* keep default */
      }
    }
  }
  if (clone.meta.visibility === "private" && clientId && !clone.meta.owner_client) {
    clone.meta.owner_client = String(clientId).trim();
  }
  if (clone.runner.mode === "browser" && clientId && !clone.runner.assigned_client) {
    clone.runner.assigned_client = String(clientId).trim();
  }
  return { ok: true, recipe: clone };
}

/**
 * Builds prefill payload when user clicks "AI 改一改" on a template card.
 */
export function buildAiCustomizePrefill(tpl, { currentTabUrl = "" } = {}) {
  const recipe = tpl && tpl.recipe && typeof tpl.recipe === "object" ? tpl.recipe : tpl || {};
  const recipeUrl = String((recipe.source && recipe.source.url) || "").trim();
  let url = recipeUrl;
  if (tpl && tpl.use_current_tab) {
    url = isHttpMonitorUrl(currentTabUrl) ? String(currentTabUrl).trim() : "";
  }
  const requirement = String(
    (tpl && (tpl.ai_requirement || tpl.description)) ||
      (recipe.meta && recipe.meta.name) ||
      "盯住这个网页的关键变化并提醒我",
  ).trim();
  const title = String((tpl && tpl.name) || (recipe.meta && recipe.meta.name) || "模板").trim();
  return { url, requirement, title };
}
