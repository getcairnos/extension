// In-page helpers for resident.inspect_site (#415 PR-b).
//
// Classic script (no import / export): the background injects it with
// chrome.scripting.executeScript({files}) into the extension's isolated world, then calls
// globalThis.__cairnResidentPage.act / readRegion. Tests import the same file in Node with a
// small fake DOM, so every rule here is covered by unit tests.
//
// It locates exactly one element, judges whether it is a view-only control (default deny, with a
// reason code), clicks it or picks an option, and reads text. It never types, never submits a
// form, never reads input values, cookies or storage.
(() => {
  const g = globalThis;
  if (g.__cairnResidentPage && g.__cairnResidentPage.version === 1) return;

  const norm = (s) => String(s == null ? "" : s).replace(/\s+/g, " ").trim();
  const tagOf = (el) => String((el && el.tagName) || "").toUpperCase();
  const attr = (el, k) => (el && typeof el.getAttribute === "function" ? el.getAttribute(k) : null);
  const textOf = (el) => norm(el && (el.innerText != null ? el.innerText : el.textContent));

  function visible(el) {
    if (!el || typeof el.getClientRects !== "function" || el.getClientRects().length === 0) return false;
    if (typeof g.getComputedStyle === "function") {
      try {
        const cs = g.getComputedStyle(el);
        if (cs && (cs.visibility === "hidden" || cs.display === "none")) return false;
      } catch {
        // detached or foreign element: trust the client rects
      }
    }
    return true;
  }

  function* ancestors(el, max = 40) {
    let cur = el;
    for (let i = 0; cur && i < max; i++) {
      yield cur;
      cur = cur.parentElement;
    }
  }

  function walk(root) {
    const out = [];
    const stack = root ? [root] : [];
    while (stack.length && out.length < 20000) {
      const el = stack.pop();
      out.push(el);
      const kids = el.children ? [...el.children] : [];
      for (let i = kids.length - 1; i >= 0; i--) stack.push(kids[i]);
    }
    return out;
  }

  const within = (outer, inner) => {
    for (const a of ancestors(inner && inner.parentElement)) if (a === outer) return true;
    return false;
  };

  function roleOf(el) {
    const explicit = norm(attr(el, "role")).toLowerCase().split(" ")[0];
    if (explicit) return explicit;
    const t = tagOf(el);
    if (t === "BUTTON") return "button";
    if (t === "A") return attr(el, "href") !== null ? "link" : "";
    if (t === "OPTION") return "option";
    if (t === "SELECT") return "combobox";
    if (t === "TEXTAREA") return "textbox";
    if (/^H[1-6]$/.test(t)) return "heading";
    if (t === "INPUT") {
      const ty = String(attr(el, "type") || "text").toLowerCase();
      if (ty === "checkbox") return "checkbox";
      if (ty === "radio") return "radio";
      if (ty === "button" || ty === "submit" || ty === "reset" || ty === "image") return "button";
      return "textbox";
    }
    return "";
  }

  function nameOf(el) {
    const label = norm(attr(el, "aria-label"));
    if (label) return label;
    const ids = norm(attr(el, "aria-labelledby"));
    if (ids && g.document && typeof g.document.getElementById === "function") {
      const parts = ids.split(" ").map((id) => g.document.getElementById(id)).filter(Boolean).map(textOf);
      if (parts.join("")) return norm(parts.join(" "));
    }
    return textOf(el) || norm(attr(el, "title"));
  }

  const INTERACTIVE_ROLES = new Set(["button", "link", "tab", "option", "menuitem", "menuitemradio", "menuitemcheckbox", "radio", "checkbox", "switch", "combobox", "treeitem"]);

  function interactive(el) {
    if (INTERACTIVE_ROLES.has(roleOf(el))) return true;
    if (tagOf(el) === "SUMMARY") return true;
    if (attr(el, "aria-expanded") !== null || attr(el, "aria-haspopup") !== null) return true;
    const ti = attr(el, "tabindex");
    return ti !== null && ti !== "-1";
  }

  // Options of a closed native <select> have no boxes; they count as visible with their select.
  const shown = (el) => visible(el) || (tagOf(el) === "OPTION" && [...ancestors(el, 4)].some((a) => tagOf(a) === "SELECT" && visible(a)));

  function scopeOf(heading) {
    const body = g.document && g.document.body;
    if (!heading) return { root: body };
    const want = norm(heading);
    const hs = walk(body).filter((el) => roleOf(el) === "heading" && visible(el) && textOf(el) === want);
    if (!hs.length) return { error: "not_found", reason: "heading_not_found" };
    if (hs.length > 1) return { error: "ambiguous", reason: "heading_ambiguous" };
    for (const a of ancestors(hs[0].parentElement)) {
      const t = tagOf(a);
      const r = roleOf(a);
      if (t === "SECTION" || t === "ARTICLE" || r === "region" || r === "tabpanel" || r === "dialog") return { root: a };
    }
    return { root: hs[0].parentElement || body };
  }

  // locate finds exactly one visible element. target: {role, name, match, text, selector, near_heading}.
  function locate(target) {
    const t = target || {};
    const sc = scopeOf(t.near_heading);
    if (sc.error) return sc;
    if (!sc.root) return { error: "not_found", reason: "no_page" };
    let cands;
    if (t.selector) {
      try {
        cands = [...sc.root.querySelectorAll(t.selector)];
      } catch {
        return { error: "not_found", reason: "bad_selector" };
      }
    } else {
      cands = walk(sc.root).filter(interactive);
    }
    cands = cands.filter(shown);
    if (t.role) cands = cands.filter((el) => roleOf(el) === t.role);
    if (t.name) {
      const want = norm(t.name);
      cands = cands.filter((el) => (t.match === "prefix" ? nameOf(el).startsWith(want) : nameOf(el) === want));
    }
    if (t.text) {
      const want = norm(t.text);
      cands = cands.filter((el) => textOf(el) === want);
    }
    // A wrapper and the control inside it are one hit: keep the innermost.
    cands = cands.filter((el) => !cands.some((o) => o !== el && within(el, o)));
    if (!cands.length) return { error: "not_found", reason: "no_match" };
    if (cands.length > 1) return { error: "ambiguous", reason: "many_matches" };
    return { el: cands[0] };
  }

  function startsWithPrefix(path, prefixes) {
    return (prefixes || []).some((p) => path === p || path.startsWith(p.endsWith("/") ? p : `${p}/`) || path.startsWith(`${p}?`));
  }

  const WRITE_HREF = /(?:^|[/_.-])(?:delete|remove|create|new|edit|update|top_?up|recharge|pay|payment|checkout|invoice|logout|log_?out|sign_?out|invite|upgrade|subscribe|api[-_]?keys?|keys|token|secret)(?:$|[/_.-])/i;
  const DATEISH = /date|picker|calendar|range|filter|日期|时间|范围|筛选|维度/i;
  const POPUPISH = /dropdown|popover|popup|picker|select|listbox|menu|floating|overlay/i;
  const PAGERISH = /pagination|pager|paging|分页/i;
  const PAGE_TEXT = /^(?:\d{1,4}|上一页|下一页|prev(?:ious)?|next|[<>‹›«»])$/i;

  const hasAncestor = (el, pred, max = 8) => [...ancestors(el, max)].some(pred);
  const contextText = (el) => `${attr(el, "role") || ""} ${attr(el, "class") || ""} ${attr(el, "aria-label") || ""} ${attr(el, "data-testid") || ""}`;

  // judge decides whether a control may be used. Attribute and semantic checks come first, then
  // the deny words; anything not positively recognized as a view control is refused.
  function judge(el, op, cfg) {
    const refuse = (reason) => ({ ok: false, reason });
    const t = tagOf(el);
    const r = roleOf(el);
    for (const a of ancestors(el, 6)) {
      if (attr(a, "aria-disabled") === "true" || attr(a, "disabled") !== null) return refuse("disabled");
    }
    const ce = attr(el, "contenteditable");
    if (t === "TEXTAREA" || (ce !== null && ce !== "false") || r === "textbox" || r === "searchbox") return refuse("editable");
    const form = [...ancestors(el.parentElement, 30)].find((a) => tagOf(a) === "FORM");
    if (t === "INPUT") {
      const ty = String(attr(el, "type") || "text").toLowerCase();
      if (ty === "submit" || ty === "reset" || ty === "image") return refuse("submit");
      if (ty === "checkbox") return refuse("switch");
      if (ty !== "radio" && ty !== "button") return refuse("editable");
    }
    if (t === "BUTTON") {
      const ty = String(attr(el, "type") || "").toLowerCase();
      if (ty === "submit" || ty === "reset" || (ty === "" && form)) return refuse("submit");
    }
    if (r === "switch" || r === "checkbox" || r === "menuitemcheckbox") return refuse("switch");

    const deny = new RegExp(cfg.denySource, "i");
    const words = [textOf(el), norm(attr(el, "aria-label")), norm(attr(el, "title")), norm(attr(el, "data-testid"))].join(" ");
    if (deny.test(words)) return refuse("danger_text");

    const link = [...ancestors(el, 6)].find((a) => tagOf(a) === "A" && attr(a, "href") !== null);
    if (link) {
      if (attr(link, "download") !== null) return refuse("download");
      const target = String(attr(link, "target") || "").toLowerCase();
      if (target && target !== "_self") return refuse("new_window");
      let u;
      try {
        u = new URL(attr(link, "href"), g.location.href);
      } catch {
        return refuse("write_href");
      }
      if (u.protocol !== "https:" && u.protocol !== "http:") return refuse("write_href");
      if (u.origin !== g.location.origin) return refuse("cross_origin");
      if (WRITE_HREF.test(u.pathname)) return refuse("write_href");
      if (startsWithPrefix(u.pathname, cfg.forbiddenPrefixes) || startsWithPrefix(u.pathname, cfg.loginPathPrefixes)) return refuse("forbidden_path");
      if (!startsWithPrefix(u.pathname, cfg.readPrefixes)) return refuse("forbidden_path");
      if (op === "select") return refuse("not_option");
      return { ok: true, kind: "navigate" };
    }

    const viewLike = r === "tab" || r === "option" || r === "menuitemradio" || attr(el, "aria-expanded") !== null;
    if (form && !viewLike) return refuse("in_form");

    if (r === "tab" || r === "option" || r === "menuitemradio" || t === "OPTION") return { ok: true, kind: "option" };
    if (r === "radio") {
      return hasAncestor(el.parentElement, (a) => ["radiogroup", "tablist"].includes(roleOf(a))) ? { ok: true, kind: "option" } : refuse("not_view_control");
    }
    const inPopup = hasAncestor(el.parentElement, (a) => ["listbox", "menu", "dialog"].includes(roleOf(a)) || POPUPISH.test(attr(a, "class") || ""), 6);
    if (op === "select") return inPopup ? { ok: true, kind: "option" } : refuse("not_option");

    if (attr(el, "aria-expanded") !== null) return { ok: true, kind: "expand" };
    const hp = String(attr(el, "aria-haspopup") || "").toLowerCase();
    if (/^(?:true|listbox|menu|grid|tree)$/.test(hp)) return { ok: true, kind: "expand" };
    if (t === "SUMMARY") return { ok: true, kind: "expand" };
    if (hasAncestor(el, (a) => (tagOf(a) === "NAV" || roleOf(a) === "navigation") && PAGERISH.test(contextText(a)), 6) || hasAncestor(el, (a) => PAGERISH.test(attr(a, "class") || ""), 4)) {
      if (PAGE_TEXT.test(textOf(el)) || PAGE_TEXT.test(norm(attr(el, "aria-label")))) return { ok: true, kind: "page" };
    }
    const dateish = DATEISH.test(textOf(el)) || [...ancestors(el, 5)].some((a) => DATEISH.test(contextText(a)));
    if (dateish) return { ok: true, kind: hp === "dialog" ? "date" : "filter" };
    if (inPopup && (r === "button" || r === "menuitem" || r === "")) return { ok: true, kind: "option" };
    return refuse("not_view_control");
  }

  function describe(el) {
    const r = roleOf(el) || tagOf(el).toLowerCase();
    return `${r}“${nameOf(el).slice(0, 40)}”`;
  }

  function markClick() {
    const now = g.performance && typeof g.performance.now === "function" ? g.performance.now() : 0;
    const st = g.__cairnResidentSettle || (g.__cairnResidentSettle = { clickAt: now, lastMutation: now, mo: null });
    st.clickAt = now;
    st.lastMutation = now;
  }

  function fire(el) {
    for (const type of ["pointerdown", "mousedown", "pointerup", "mouseup", "click"]) {
      const Ev = type.startsWith("pointer") && typeof g.PointerEvent === "function" ? g.PointerEvent : g.MouseEvent;
      el.dispatchEvent(new Ev(type, { bubbles: true, cancelable: true, view: g.window, button: 0 }));
    }
  }

  // act runs one click / select action. Returns {result, reason, kind, href, label}.
  function act(action, cfg) {
    const href = () => (g.location ? g.location.href : "");
    const found = locate(action && action.target);
    if (found.error) return { result: found.error, reason: found.reason, href: href() };
    let el = found.el;
    for (const a of ancestors(el, 6)) {
      if (interactive(a) || tagOf(a) === "OPTION") {
        el = a;
        break;
      }
    }
    const label = describe(el);
    const v = judge(el, action.op, cfg || {});
    if (!v.ok) return { result: "refused", reason: v.reason, href: href(), label };
    markClick();
    if (tagOf(el) === "OPTION") {
      const sel = [...ancestors(el.parentElement, 4)].find((a) => tagOf(a) === "SELECT");
      if (!sel) return { result: "refused", reason: "not_option", href: href(), label };
      // Changing a native select inside a form could feed a submit: refused.
      if ([...ancestors(sel.parentElement, 30)].some((x) => tagOf(x) === "FORM")) return { result: "refused", reason: "in_form", href: href(), label };
      sel.value = attr(el, "value") !== null ? attr(el, "value") : textOf(el);
      const Ev = typeof g.Event === "function" ? g.Event : g.MouseEvent;
      sel.dispatchEvent(new Ev("change", { bubbles: true }));
    } else {
      fire(el);
    }
    return { result: "ok", kind: v.kind, href: href(), label };
  }

  // readRegion returns the visible text of the whole page, of the section under a heading, or of
  // one selector match. Blocks marked sensitive (card fields, data-sensitive) are blanked out;
  // input values are never part of innerText.
  function readRegion(region, maxChars) {
    const href = g.location ? g.location.href : "";
    const rg = region || {};
    let root = g.document && g.document.body;
    if (rg.heading) {
      const sc = scopeOf(rg.heading);
      if (sc.error) return { result: sc.error, reason: sc.reason, href };
      root = sc.root;
    } else if (rg.selector) {
      let els;
      try {
        els = [...g.document.querySelectorAll(rg.selector)].filter(visible);
      } catch {
        return { result: "not_found", reason: "bad_selector", href };
      }
      if (!els.length) return { result: "not_found", reason: "no_match", href };
      if (els.length > 1) return { result: "ambiguous", reason: "many_matches", href };
      root = els[0];
    }
    if (!root) return { result: "not_found", reason: "no_page", href };
    let text = String(root.innerText != null ? root.innerText : root.textContent || "");
    let hidden = 0;
    const nodes = walk(root);
    for (const el of nodes) {
      const ac = String(attr(el, "autocomplete") || "").toLowerCase();
      if (attr(el, "data-sensitive") === null && !ac.includes("cc-")) continue;
      const t = String(el.innerText != null ? el.innerText : el.textContent || "").trim();
      if (t && text.includes(t)) {
        text = text.split(t).join("[已隐藏]");
        hidden += 1;
      }
    }
    const headings = nodes
      .filter((el) => roleOf(el) === "heading" && visible(el))
      .map((el) => textOf(el).slice(0, 80))
      .filter(Boolean)
      .slice(0, 20);
    const limit = Math.max(1, Math.min(4000, Number(maxChars) || 4000));
    return {
      result: "ok",
      href,
      title: g.document ? String(g.document.title || "") : "",
      headings,
      text: text.slice(0, limit),
      truncated: text.length > limit,
      hidden,
    };
  }

  g.__cairnResidentPage = Object.freeze({ version: 1, locate, judge, act, readRegion, roleOf, nameOf });
})();
