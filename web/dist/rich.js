// Zone A1: Pure-DOM Rich Markdown, Syntax Highlighting, and Interactive JSON Viewer

function el(tag, props, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "className") n.className = v;
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2).toLowerCase(), v);
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    if (Array.isArray(c)) c.forEach((x) => x != null && n.appendChild(typeof x === "string" ? document.createTextNode(x) : x));
    else n.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return n;
}

const TOK_CLASS = { key: "dg-tok-key", str: "dg-tok-str", num: "dg-tok-num", kw: "dg-tok-kw", bool: "dg-tok-bool", com: "dg-tok-com", punc: "dg-tok-punc" };
const tok = (cls, text) => el("span", { className: TOK_CLASS[cls] || TOK_CLASS.punc }, text);

const LANG_PATTERNS = {
  json: /("(?:\\.|[^"\\])*"(?=\s*:))|("(?:\\.|[^"\\])*")|(\b(?:true|false|null)\b)|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|([{}[\]:,])/g,
  bash: /(#[^\n]*)|("(?:\\.|[^"\\])*"|'[^']*')|(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)|(--?[A-Za-z0-9][A-Za-z0-9-]*)|(\b(?:if|then|else|elif|fi|for|in|do|done|while|case|esac|export|local|set|unset|return|exit|echo|cd|exec|true|false)\b)/g,
  go: /(\/\/[^\n]*|\/\*[\s\S]*?\*\/)|("(?:\\.|[^"\\])*"|`[^`]*`)|(\b(?:package|import|func|return|if|else|for|range|type|struct|interface|map|chan|go|defer|var|const|switch|case|default|select|break|continue)\b)|(\b(?:true|false|nil|iota)\b)|(\b\d+(?:\.\d+)?\b)/g,
  yaml: /(#[^\n]*)|(^[\t ]*[A-Za-z0-9_.-]+(?=\s*:))|("(?:\\.|[^"\\])*"|'[^']*')|(\b(?:true|false|null|yes|no)\b)|(\b-?\d+(?:\.\d+)?\b)/gm,
};

function normLang(lang) {
  const l = String(lang || "").trim().toLowerCase();
  if (l === "sh" || l === "shell" || l === "zsh") return "bash";
  if (l === "golang") return "go";
  if (l === "yml") return "yaml";
  return l;
}

export function highlightCode(code = "", language = "") {
  const frag = document.createDocumentFragment();
  const src = String(code);
  const lang = normLang(language);
  const pat = LANG_PATTERNS[lang];
  if (!pat) {
    frag.appendChild(document.createTextNode(src));
    return frag;
  }
  const re = new RegExp(pat.source, pat.flags);
  let last = 0;
  for (const m of src.matchAll(re)) {
    if (m.index > last) frag.appendChild(document.createTextNode(src.slice(last, m.index)));
    let cls = "punc";
    if (lang === "json") cls = m[1] ? "key" : m[2] ? "str" : m[3] ? "bool" : m[4] ? "num" : "punc";
    else if (lang === "bash") cls = m[1] ? "com" : m[2] ? "str" : m[3] ? "key" : m[4] ? "num" : "kw";
    else if (lang === "go") cls = m[1] ? "com" : m[2] ? "str" : m[3] ? "kw" : m[4] ? "bool" : "num";
    else if (lang === "yaml") cls = m[1] ? "com" : m[2] ? "key" : m[3] ? "str" : m[4] ? "bool" : "num";
    frag.appendChild(tok(cls, m[0]));
    last = m.index + m[0].length;
  }
  if (last < src.length) frag.appendChild(document.createTextNode(src.slice(last)));
  return frag;
}

function slugify(text, seen) {
  const base = String(text || "").toLowerCase().replace(/[^a-z0-9\s-]/g, "").trim().replace(/\s+/g, "-") || "section";
  const count = (seen.get(base) || 0) + 1;
  seen.set(base, count);
  return count === 1 ? base : `${base}-${count}`;
}

function scrollAnchor(root, id) {
  const target = (root && root.querySelector(`[id="${id.replace(/"/g, "")}"]`)) || document.getElementById(id);
  if (target && typeof target.scrollIntoView === "function") {
    target.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

function isUnsafeScheme(href) {
  const low = String(href || "").replace(/[\s\u0000-\u001f]+/g, "").toLowerCase();
  return low.startsWith("javascript:") || low.startsWith("data:") || low.startsWith("vbscript:");
}

function renderLink(label, rawHref, { root, onNavigate, onLink }) {
  const href = String(rawHref || "").trim();
  if (!href || isUnsafeScheme(href)) return document.createTextNode(label);
  if (href.startsWith("#") && !href.startsWith("#/")) {
    const id = href.slice(1);
    return el("a", {
      href,
      className: "dg-md-link",
      onClick: (ev) => { ev.preventDefault(); scrollAnchor(root, id); },
    }, label);
  }
  if (href.startsWith("dg://")) {
    const route = `#/${href.slice(5).replace(/^\/+/, "")}`;
    return el("a", {
      href: route,
      className: "dg-md-link",
      onClick: (ev) => { ev.preventDefault(); if (onNavigate) onNavigate(route); else location.hash = route; },
    }, label);
  }
  if (/^https?:\/\//i.test(href)) {
    return el("a", { href, className: "dg-md-link", target: "_blank", rel: "noopener noreferrer" }, label);
  }
  if (href.startsWith("#/") || href.startsWith("/") || /\.md(?:[#?].*)?$/i.test(href)) {
    return el("a", {
      href: href.startsWith("#/") ? href : `#/${href.replace(/^\.?\//, "")}`,
      className: "dg-md-link",
      onClick: (ev) => {
        ev.preventDefault();
        if (onLink && /\.md(?:[#?].*)?$/i.test(href)) { onLink(href); return; }
        const route = href.startsWith("#/") ? href : `#/${href.replace(/^\.?\//, "")}`;
        if (onNavigate) onNavigate(route); else location.hash = route;
      },
    }, label);
  }
  return document.createTextNode(label);
}

const INLINE_RE = /(`[^`]+`|\*\*[^*]+\*\*|__[^_]+__|\[[^\]]+\]\([^)]+\)|\*[^*\s][^*]*\*|_[^_\s][^_]*_)/g;

function appendInline(parent, text, ctx) {
  const s = String(text || "");
  let last = 0;
  for (const m of s.matchAll(INLINE_RE)) {
    if (m.index > last) parent.appendChild(document.createTextNode(s.slice(last, m.index)));
    const t = m[0];
    if (t.startsWith("`")) parent.appendChild(el("code", {}, t.slice(1, -1)));
    else if (t.startsWith("**") || t.startsWith("__")) {
      const st = el("strong"); appendInline(st, t.slice(2, -2), ctx); parent.appendChild(st);
    } else if (t.startsWith("[")) {
      const idx = t.indexOf("](");
      parent.appendChild(renderLink(t.slice(1, idx), t.slice(idx + 2, -1), ctx));
    } else {
      const em = el("em"); appendInline(em, t.slice(1, -1), ctx); parent.appendChild(em);
    }
    last = m.index + t.length;
  }
  if (last < s.length) parent.appendChild(document.createTextNode(s.slice(last)));
}

function splitTableRow(line) {
  return line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
}

function isTableSep(line) {
  const t = line.trim();
  return t.includes("-") && /^\|?(\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?$/.test(t);
}

function tableAlign(cell) {
  const l = cell.startsWith(":"), r = cell.endsWith(":");
  return l && r ? "dg-align-center" : r ? "dg-align-right" : "";
}

function unquoteYaml(raw) {
  const s = String(raw || "").trim();
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    return s.slice(1, -1).replace(/\\(["\\ntr])/g, (_, ch) => (ch === "n" ? "\n" : ch === "t" ? "\t" : ch === "r" ? "\r" : ch));
  }
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  return s;
}

function parseFrontmatter(lines) {
  if (lines.length < 3 || lines[0].trim() !== "---") return null;
  let endIdx = -1;
  for (let j = 1; j < lines.length; j++) {
    if (lines[j].trim() === "---") { endIdx = j; break; }
  }
  if (endIdx === -1) return null;

  const entries = [];
  for (let i = 1; i < endIdx; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (/^\s/.test(raw)) return null;
    const kv = raw.match(/^([A-Za-z0-9_.-]+)\s*:\s*(.*)$/);
    if (!kv) return null;
    const key = kv[1];
    const rawVal = kv[2].trim();

    const blockMatch = rawVal.match(/^([>|])([+-])?$/);
    if (blockMatch) {
      const mode = blockMatch[1];
      const chomp = blockMatch[2] || "";
      const blockLines = [];
      while (i + 1 < endIdx && (lines[i + 1].trim() === "" || /^[ \t]+/.test(lines[i + 1]))) {
        i++;
        blockLines.push(lines[i]);
      }
      let minIndent = Infinity;
      for (const bl of blockLines) {
        if (bl.trim() === "") continue;
        const m = bl.match(/^([ \t]*)/);
        if (m && m[1].length < minIndent) minIndent = m[1].length;
      }
      if (!Number.isFinite(minIndent)) minIndent = 0;
      const stripped = blockLines.map((bl) => (bl.trim() === "" ? "" : bl.slice(minIndent)));
      if (chomp !== "+") {
        while (stripped.length > 0 && stripped[stripped.length - 1] === "") stripped.pop();
      }
      let value = "";
      if (mode === "|") {
        value = stripped.join("\n");
      } else {
        const paras = [];
        let cur = [];
        for (const sl of stripped) {
          if (sl === "") {
            if (cur.length > 0) { paras.push(cur.join(" ")); cur = []; }
            else if (paras.length > 0) paras.push("");
          } else {
            cur.push(sl);
          }
        }
        if (cur.length > 0) paras.push(cur.join(" "));
        value = paras.join("\n\n");
      }
      entries.push({ key, value });
      continue;
    }

    if (rawVal === "") {
      const items = [];
      let j = i + 1;
      while (j < endIdx) {
        const nextTrim = lines[j].trim();
        if (!nextTrim || nextTrim.startsWith("#")) { j++; continue; }
        const lm = lines[j].match(/^\s*-\s+(.*)$/);
        if (!lm) break;
        items.push(unquoteYaml(lm[1]));
        i = j;
        j++;
      }
      entries.push({ key, value: items.length > 0 ? items : "" });
      continue;
    }

    if (rawVal.startsWith("[") && rawVal.endsWith("]")) {
      const inner = rawVal.slice(1, -1).trim();
      const items = inner ? inner.split(",").map((x) => unquoteYaml(x)).filter(Boolean) : [];
      entries.push({ key, value: items });
      continue;
    }

    entries.push({ key, value: unquoteYaml(rawVal) });
  }

  if (entries.length === 0) return null;
  return { entries, bodyStart: endIdx + 1 };
}

function renderFrontmatter(entries) {
  const dl = el("dl", { className: "dg-md-fm" });
  for (const { key, value } of entries) {
    dl.appendChild(el("dt", { className: "dg-md-fm-key" }, key));
    if (Array.isArray(value)) {
      dl.appendChild(el("dd", { className: "dg-md-fm-val dg-md-fm-list" },
        value.map((item) => el("span", { className: "dg-md-fm-item" }, item))));
    } else {
      dl.appendChild(el("dd", { className: "dg-md-fm-val" }, value));
    }
  }
  return dl;
}

export function renderMarkdown({ source = "", onNavigate, onLink } = {}, codeWellFn) {
  const root = el("div", { className: "dg-md" });
  const ctx = { root, onNavigate, onLink };
  const seen = new Map();
  let lines = String(source).replace(/\r\n/g, "\n").split("\n");
  const fm = parseFrontmatter(lines);
  if (fm) {
    root.appendChild(renderFrontmatter(fm.entries));
    lines = lines.slice(fm.bodyStart);
  }
  let listStack = [];
  const flushLists = () => { listStack = []; };

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trim = raw.trim();

    if (trim.startsWith("```")) {
      flushLists();
      const lang = trim.slice(3).trim();
      const buf = [];
      for (i++; i < lines.length && !lines[i].trim().startsWith("```"); i++) buf.push(lines[i]);
      const code = buf.join("\n");
      if (codeWellFn) root.appendChild(codeWellFn({ code, language: lang }));
      else root.appendChild(el("pre", {}, el("code", {}, highlightCode(code, lang))));
      continue;
    }

    const listMatch = raw.match(/^([ \t]*)([-*+]|\d+\.)\s+(.*)$/);
    if (listMatch) {
      const indent = listMatch[1].replace(/\t/g, "  ").length;
      const tag = /\d+\./.test(listMatch[2]) ? "ol" : "ul";
      while (listStack.length > 0 && (indent < listStack[listStack.length - 1].indent || (indent === listStack[listStack.length - 1].indent && listStack[listStack.length - 1].tag !== tag))) listStack.pop();
      if (listStack.length === 0 || indent > listStack[listStack.length - 1].indent || listStack[listStack.length - 1].tag !== tag) {
        const listEl = el(tag);
        if (listStack.length > 0 && listStack[listStack.length - 1].lastLi) {
          listStack[listStack.length - 1].lastLi.appendChild(listEl);
        } else {
          root.appendChild(listEl);
        }
        listStack.push({ indent, tag, el: listEl, lastLi: null });
      }
      const li = el("li");
      appendInline(li, listMatch[3], ctx);
      const top = listStack[listStack.length - 1];
      top.el.appendChild(li);
      top.lastLi = li;
      continue;
    }

    flushLists();
    if (!trim) continue;

    if (/^(?:---+|\*\*\*+|___+)$/.test(trim)) {
      root.appendChild(el("hr", { className: "dg-md-hr" }));
      continue;
    }

    const h = trim.match(/^(#{1,6})\s+(.*)$/);
    if (h) {
      const level = h[1].length;
      const id = slugify(h[2], seen);
      const hd = el(`h${level}`, { id, className: "dg-md-h" });
      appendInline(hd, h[2], ctx);
      hd.appendChild(el("a", {
        href: `#${id}`,
        className: "dg-md-anchor",
        "aria-label": `Link to ${h[2]}`,
        onClick: (ev) => { ev.preventDefault(); scrollAnchor(root, id); },
      }, "#"));
      root.appendChild(hd);
      continue;
    }

    if (trim.includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1])) {
      const headers = splitTableRow(trim);
      const aligns = splitTableRow(lines[i + 1]).map(tableAlign);
      const thead = el("thead", {}, el("tr", {}, headers.map((c, idx) => {
        const th = el("th", { className: aligns[idx] || null });
        appendInline(th, c, ctx);
        return th;
      })));
      const tbody = el("tbody");
      for (i += 2; i < lines.length && lines[i].trim().includes("|") && lines[i].trim() !== ""; i++) {
        const cells = splitTableRow(lines[i]);
        tbody.appendChild(el("tr", {}, headers.map((_, idx) => {
          const td = el("td", { className: aligns[idx] || null });
          appendInline(td, cells[idx] || "", ctx);
          return td;
        })));
      }
      i--;
      root.appendChild(el("div", { className: "dg-md-table-wrap" }, el("table", { className: "dg-md-table" }, thead, tbody)));
      continue;
    }

    if (trim.startsWith("> ")) {
      const bq = el("blockquote");
      const parts = [trim.slice(2)];
      while (i + 1 < lines.length && lines[i + 1].trim().startsWith("> ")) {
        i++;
        parts.push(lines[i].trim().slice(2));
      }
      appendInline(bq, parts.join(" "), ctx);
      root.appendChild(bq);
      continue;
    }

    const p = el("p");
    appendInline(p, trim, ctx);
    root.appendChild(p);
  }
  return root;
}

function drillRouteForValue(val, path, projectSlug) {
  const enc = encodeURIComponent;
  const parent = path[path.length - 1];
  const grandparent = path[path.length - 2];
  if (parent === "presets") {
    const src = val.includes("/") ? val.split("/")[0] : "official";
    return `#/store/${enc(src)}/preset/${enc(val)}`;
  }
  if (parent === "roles" || grandparent === "roles" || parent === "skills") {
    return projectSlug ? `#/projects/${enc(projectSlug)}/item/${enc(val)}` : `#/store/official/app/${enc(val)}`;
  }
  return null;
}

function drillRouteForKey(key, path, projectSlug) {
  const enc = encodeURIComponent;
  if (path[path.length - 1] === "apps") {
    return projectSlug ? `#/projects/${enc(projectSlug)}/item/${enc(key)}` : `#/store/official/app/${enc(key)}`;
  }
  return null;
}

function jsonLink(text, href, cls, onNavigate) {
  return el("a", {
    href,
    className: `dg-json-link dg-tok-${cls}`,
    onClick: (ev) => { ev.preventDefault(); if (onNavigate) onNavigate(href); else location.hash = href; },
  }, text);
}

function renderJsonNode(val, path, depth, opts) {
  const frag = document.createDocumentFragment();
  const pad = "  ".repeat(depth);
  const childPad = "  ".repeat(depth + 1);
  if (val === null) { frag.appendChild(tok("bool", "null")); return frag; }
  if (typeof val === "boolean") { frag.appendChild(tok("bool", String(val))); return frag; }
  if (typeof val === "number") { frag.appendChild(tok("num", String(val))); return frag; }
  if (typeof val === "string") {
    const href = drillRouteForValue(val, path, opts.projectSlug);
    const quoted = JSON.stringify(val);
    frag.appendChild(href ? jsonLink(quoted, href, "str", opts.onNavigate) : tok("str", quoted));
    return frag;
  }
  if (Array.isArray(val)) {
    if (val.length === 0) { frag.appendChild(tok("punc", "[]")); return frag; }
    frag.appendChild(tok("punc", "[\n"));
    val.forEach((item, idx) => {
      frag.appendChild(document.createTextNode(childPad));
      frag.appendChild(renderJsonNode(item, path, depth + 1, opts));
      frag.appendChild(tok("punc", idx < val.length - 1 ? ",\n" : "\n"));
    });
    frag.appendChild(document.createTextNode(pad));
    frag.appendChild(tok("punc", "]"));
    return frag;
  }
  const entries = Object.entries(val);
  if (entries.length === 0) { frag.appendChild(tok("punc", "{}")); return frag; }
  frag.appendChild(tok("punc", "{\n"));
  entries.forEach(([k, v], idx) => {
    frag.appendChild(document.createTextNode(childPad));
    const keyHref = drillRouteForKey(k, path, opts.projectSlug);
    const quotedKey = JSON.stringify(k);
    frag.appendChild(keyHref ? jsonLink(quotedKey, keyHref, "key", opts.onNavigate) : tok("key", quotedKey));
    frag.appendChild(tok("punc", ": "));
    frag.appendChild(renderJsonNode(v, [...path, k], depth + 1, opts));
    frag.appendChild(tok("punc", idx < entries.length - 1 ? ",\n" : "\n"));
  });
  frag.appendChild(document.createTextNode(pad));
  frag.appendChild(tok("punc", "}"));
  return frag;
}

export function JsonView({ data = {}, projectSlug = "", onNavigate, onCopy, bare = false } = {}) {
  const pre = el("pre", { className: bare ? "dg-fv-pre" : null }, el("code", {}, renderJsonNode(data, [], 0, { projectSlug, onNavigate })));
  if (bare) return pre;
  const raw = JSON.stringify(data, null, 2);
  const copyBtn = el("button", {
    type: "button",
    className: "dg-btn dg-btn--ghost",
    onClick: () => {
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(raw).catch(() => {});
      if (onCopy) onCopy(raw);
    },
  }, "Copy");
  return el("div", { className: "dg-codewell" },
    el("div", { className: "dg-codewell-bar" }, el("span", { className: "dg-mono" }, "json"), copyBtn),
    pre);
}
