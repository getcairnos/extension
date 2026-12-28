// Pure-white built-in web monitoring templates & foolproof AI workbench helpers (v4.6.0).
// 100% compliant, neutral, zero foreign site hardcoding, zero credentials/sensitive headers.
// Every recipe validates against cairn.monitor.recipe/v1; extended templates can be served dynamically by the router.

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
        {
          key: "price_text",
          label: "价格/额度信息",
          selector: "[class*='price'], [class*='plan'], [class*='quota'], [class*='credit'], main p",
          value_type: "string",
        },
      ],
      trigger: {
        diff_keys: ["page_heading", "price_text"],
        alert_rules: [],
        ai_on_change: true,
        ai_prompt: "对比前后价格、优惠或额度信息，用一句话告知核心变化。",
      },
    },
  },
  {
    id: "builtin-current-page-update",
    name: "当前网页公告 / 文档 / 版本更新",
    category: "update",
    description: "自动套用当前打开的网页，适合盯产品公告、变更日志或文档更新",
    ai_requirement: "盯住当前网页的最新公告、文档条目或版本号，有更新时提醒我",
    source_origin: "builtin",
    needs_url: false,
    use_current_tab: true,
    recipe: {
      schema: MONITOR_RECIPE_SCHEMA,
      meta: {
        id: "builtin-current-page-update",
        name: "当前网页公告 / 文档 / 版本更新",
        category: "update",
        visibility: "team",
        enabled: true,
      },
      runner: {
        mode: "browser",
        schedule: "0 */4 * * *",
        browser_strategy: "fetch",
      },
      source: {
        url: "https://example.com/news",
        method: "GET",
        type: "html",
      },
      extract: [
        { key: "latest_title", label: "最新标题", selector: "main h1, main h2, article h2, title", value_type: "string" },
        { key: "latest_summary", label: "摘要内容", selector: "main p, article p", value_type: "string" },
      ],
      trigger: {
        diff_keys: ["latest_title", "latest_summary"],
        alert_rules: [],
        ai_on_change: true,
        ai_prompt: "用简明中文总结当前网页最新公告或版本更新要点。",
      },
    },
  },
  {
    id: "builtin-deepseek-status",
    name: "DeepSeek 服务运行状态页",
    category: "custom",
    description: "盯住 DeepSeek 官方服务状态异常与恢复公告",
    ai_requirement: "盯住 DeepSeek 官方运行状态页，出现服务降级、故障或恢复公告时立即提醒我",
    source_origin: "builtin",
    needs_url: false,
    use_current_tab: false,
    recipe: {
      schema: MONITOR_RECIPE_SCHEMA,
      meta: {
        id: "builtin-deepseek-status",
        name: "DeepSeek 服务运行状态页",
        category: "custom",
        visibility: "team",
        enabled: true,
      },
      runner: {
        mode: "router",
        schedule: "*/15 * * * *",
      },
      source: {
        url: "https://status.deepseek.com/api/v2/status.json",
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
 * deduplicating by canonical ID so the template library is NEVER empty and supports dynamic router extensions.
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
      const isUpdate = tpl.category === "update" || tpl.id === "builtin-current-page-update";
      clone.meta.id = `${isUpdate ? "update" : "price"}-${slug}`.slice(0, 64);
      clone.meta.name = `${new URL(targetUrl).hostname.replace(/^www\./, "")} ${isUpdate ? "公告/版本更新" : "价格/额度变动"}`;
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
