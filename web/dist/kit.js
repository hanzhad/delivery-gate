// Zone A1: Delivery Gate Control Plane UI Kit Primitives
import { Icon } from "./icons.js";
import { JsonView, highlightCode, renderMarkdown } from "./rich.js";

function add(parent, child) {
  if (child === null || child === undefined || child === false) return;
  if (Array.isArray(child)) { for (const c of child) add(parent, c); return; }
  parent.appendChild(typeof child === "string" || typeof child === "number" ? document.createTextNode(String(child)) : child);
}

function el(tag, props, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "className") n.className = v;
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === "disabled" && v === true) n.disabled = true;
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children) add(n, c);
  return n;
}

export function Button({ label = "", variant = "secondary", icon, onClick, disabled, ariaLabel, type = "button" } = {}) {
  return el("button", { className: `dg-btn dg-btn--${variant}`, type, disabled, onClick, "aria-label": ariaLabel || (variant === "icon" ? label : null) },
    icon ? Icon(icon, { size: 16 }) : null, variant === "icon" ? null : label);
}

export function OverflowMenu({ items = [], ariaLabel = "More actions" } = {}) {
  const normalized = [];
  let hasAction = false;
  for (const it of Array.isArray(items) ? items : []) {
    if (!it) continue;
    if (it.separator) {
      if (normalized.length > 0 && !normalized[normalized.length - 1].separator) {
        normalized.push({ separator: true });
      }
      continue;
    }
    normalized.push(it);
    hasAction = true;
  }
  while (normalized.length > 0 && normalized[normalized.length - 1].separator) {
    normalized.pop();
  }
  if (!hasAction || normalized.length === 0) return null;

  let open = false;
  const trigger = Button({ icon: "more-vertical", variant: "ghost", ariaLabel });
  trigger.setAttribute("aria-haspopup", "menu");
  trigger.setAttribute("aria-expanded", "false");

  const menu = el("div", { className: "dg-menu", role: "menu", hidden: true });
  const wrap = el("div", { className: "dg-menu-wrap" }, trigger, menu);

  const onDocClick = (ev) => {
    if (!wrap.isConnected) {
      close(false);
      return;
    }
    if (!wrap.contains(ev.target)) close(false);
  };
  const onKey = (ev) => {
    if (!wrap.isConnected) {
      close(false);
      return;
    }
    if (ev.key === "Escape") {
      close(true);
    }
  };
  function close(restoreFocus = false) {
    document.removeEventListener("click", onDocClick);
    document.removeEventListener("keydown", onKey);
    if (!open) return;
    open = false;
    menu.hidden = true;
    trigger.setAttribute("aria-expanded", "false");
    if (restoreFocus && trigger.isConnected) trigger.focus();
  }
  const openMenu = () => {
    if (open) return;
    open = true;
    menu.hidden = false;
    trigger.setAttribute("aria-expanded", "true");
    document.addEventListener("click", onDocClick);
    document.addEventListener("keydown", onKey);
  };

  trigger.addEventListener("click", (ev) => {
    ev.stopPropagation();
    if (open) close(false);
    else openMenu();
  });

  for (const it of normalized) {
    if (it.separator) {
      menu.appendChild(el("div", { className: "dg-menu-sep", role: "separator" }));
      continue;
    }
    const cls = it.tone === "danger" ? "dg-menu-item dg-menu-item--danger" : "dg-menu-item";
    const iconNode = it.icon ? Icon(it.icon, { size: 15 }) : null;
    if (it.href) {
      menu.appendChild(el("a", {
        className: cls,
        role: "menuitem",
        href: it.href,
        target: "_blank",
        rel: "noopener noreferrer",
        onClick: () => close(false),
      }, iconNode, it.label || ""));
    } else {
      menu.appendChild(el("button", {
        type: "button",
        className: cls,
        role: "menuitem",
        onClick: () => {
          close(false);
          if (it.onClick) it.onClick();
        },
      }, iconNode, it.label || ""));
    }
  }

  wrap._dgMenuClose = () => close(false);
  return wrap;
}

export function Badge({ label = "", tone = "neutral", icon } = {}) {
  return el("span", { className: `dg-badge dg-badge--${tone}` }, icon ? Icon(icon, { size: 13 }) : null, label);
}

export function Card({ title, subtitle, actions, body, tone = "lowest" } = {}) {
  const head = (title || subtitle || actions)
    ? el("div", { className: "dg-card-head" }, el("div", {}, title ? el("h3", { className: "dg-card-title" }, title) : null, subtitle ? el("div", { className: "dg-card-sub" }, subtitle) : null), actions)
    : null;
  return el("section", { className: tone === "lowest" ? "dg-card" : `dg-card dg-card--${tone}` }, head, body);
}

export function Tabs({ items = [], activeId, onChange, ariaLabel = "Sections" } = {}) {
  return el("div", { className: "dg-tabs", role: "tablist", "aria-label": ariaLabel },
    items.map((it) => el("button", { className: "dg-tab", type: "button", role: "tab", "aria-selected": it.id === activeId ? "true" : "false", onClick: () => onChange && onChange(it.id) }, it.label)));
}

export function DisclosureCard({ icon = "info", label = "", value, expanded, details, onClick } = {}) {
  let open = Boolean(expanded);
  const bodyEl = details ? el("div", { className: "dg-disclosure-body", hidden: !open }, details) : null;
  const chev = el("span", {}, Icon(open ? "chevron-down" : "chevron-right", { size: 16 }));
  const trigger = el("button", {
    className: "dg-disclosure-trigger", type: "button", "aria-expanded": bodyEl ? String(open) : null,
    onClick: () => {
      if (bodyEl) {
        open = !open; bodyEl.hidden = !open;
        trigger.setAttribute("aria-expanded", String(open));
        chev.replaceChildren(Icon(open ? "chevron-down" : "chevron-right", { size: 16 }));
      }
      if (onClick) onClick(open);
    },
  }, Icon(icon, { size: 18 }), el("span", { className: "dg-disclosure-label" }, label), value ? el("span", { className: "dg-disclosure-val" }, value) : null, chev);
  return el("div", { className: "dg-disclosure" }, trigger, bodyEl);
}

export function Skeleton({ lines = 3 } = {}) {
  return el("div", { className: "dg-skeleton", role: "status", "aria-busy": "true", "aria-label": "Loading" },
    Array.from({ length: lines }, () => el("div", { className: "dg-skeleton-line" })));
}

export function EmptyState({ icon = "info", title, description, action } = {}) {
  return el("div", { className: "dg-empty" }, Icon(icon, { size: 28 }), title ? el("h3", {}, title) : null, description ? el("p", { className: "dg-card-sub" }, description) : null, action);
}

function overlay({ open, title = "", subtitle, onClose, body, footer, mode = "drawer" } = {}) {
  if (!open) return el("div", { hidden: true });
  let closed = false;
  const onKey = (ev) => { if (ev.key === "Escape") close(); };
  const close = () => {
    if (closed) return;
    closed = true;
    document.removeEventListener("keydown", onKey);
    if (onClose) onClose();
  };
  document.addEventListener("keydown", onKey);
  const panel = el("div", { className: mode === "modal" ? "dg-modal" : "dg-drawer", role: "dialog", "aria-modal": "true", "aria-label": title || "Inspector", onClick: (ev) => ev.stopPropagation() },
    el("div", { className: "dg-overlay-head" },
      el("div", {}, el("h2", { className: "dg-card-title" }, title), subtitle ? el("div", { className: "dg-card-sub" }, subtitle) : null),
      Button({ label: "Close", variant: "icon", icon: "close", ariaLabel: "Close", onClick: close })),
    el("div", { className: "dg-overlay-body" }, body),
    footer ? el("div", { className: "dg-overlay-foot" }, footer) : null);
  return el("div", { className: mode === "modal" ? "dg-scrim dg-scrim--center" : "dg-scrim", onClick: close }, panel);
}

export function Drawer(opts = {}) { return overlay({ ...opts, mode: "drawer" }); }
export function Modal(opts = {}) { return overlay({ ...opts, mode: "modal" }); }

export function Snackbar({ message = "", action, onDismiss } = {}) {
  return el("div", { className: "dg-snackbar", role: "status", "aria-live": "polite" },
    el("span", {}, message), action, onDismiss ? Button({ label: "Dismiss", variant: "icon", icon: "close", ariaLabel: "Dismiss", onClick: onDismiss }) : null);
}

export function CodeWell({ code = "", language, onCopy } = {}) {
  const copyBtn = Button({
    label: "Copy", variant: "ghost", icon: "copy",
    onClick: () => {
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(String(code)).catch(() => {});
      if (onCopy) onCopy(String(code));
    },
  });
  return el("div", { className: "dg-codewell" },
    el("div", { className: "dg-codewell-bar" }, el("span", { className: "dg-mono" }, language || "text"), copyBtn),
    el("pre", {}, el("code", {}, highlightCode(String(code), language))));
}

export function MarkdownView(opts = {}) {
  return renderMarkdown(opts, CodeWell);
}

function formatBytes(n) {
  if (n === null || n === undefined) return "";
  return n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`;
}

const GUT_CLS = { add: "dg-gut-add", mod: "dg-gut-mod", del: "dg-gut-del" };

function splitLines(text) {
  return String(text ?? "").replace(/\r\n/g, "\n").split("\n");
}

function computeDiffHunks(baseText, curText) {
  const baseLines = splitLines(baseText);
  const curLines = splitLines(curText);
  if (baseLines.length === curLines.length && baseLines.every((l, i) => l === curLines[i])) {
    return { curLines, hunks: [], lineMap: new Map() };
  }
  let pre = 0;
  const minLen = Math.min(baseLines.length, curLines.length);
  while (pre < minLen && baseLines[pre] === curLines[pre]) pre++;
  let suf = 0;
  while (
    suf < minLen - pre &&
    baseLines[baseLines.length - 1 - suf] === curLines[curLines.length - 1 - suf]
  ) suf++;

  const a = baseLines.slice(pre, baseLines.length - suf);
  const b = curLines.slice(pre, curLines.length - suf);
  const m = a.length;
  const n = b.length;
  const hunks = [];

  if (m === 0 || n === 0 || m * n > 400000) {
    hunks.push({
      baseStart: pre,
      baseEnd: pre + m,
      curStart: pre,
      curEnd: pre + n,
      oldLines: a,
      newLines: b,
      kind: m > 0 && n > 0 ? "mod" : n > 0 ? "add" : "del",
    });
  } else {
    const stride = n + 1;
    const dp = new Int32Array((m + 1) * stride);
    for (let i = m - 1; i >= 0; i--) {
      for (let j = n - 1; j >= 0; j--) {
        dp[i * stride + j] = a[i] === b[j]
          ? dp[(i + 1) * stride + (j + 1)] + 1
          : Math.max(dp[(i + 1) * stride + j], dp[i * stride + (j + 1)]);
      }
    }
    let i = 0;
    let j = 0;
    let hBase = -1;
    let hCur = -1;
    const flush = () => {
      if (hBase < 0) return;
      const bStart = pre + hBase;
      const bEnd = pre + i;
      const cStart = pre + hCur;
      const cEnd = pre + j;
      const oldLines = baseLines.slice(bStart, bEnd);
      const newLines = curLines.slice(cStart, cEnd);
      hunks.push({
        baseStart: bStart,
        baseEnd: bEnd,
        curStart: cStart,
        curEnd: cEnd,
        oldLines,
        newLines,
        kind: oldLines.length > 0 && newLines.length > 0 ? "mod" : newLines.length > 0 ? "add" : "del",
      });
      hBase = -1;
      hCur = -1;
    };
    while (i < m || j < n) {
      if (i < m && j < n && a[i] === b[j]) {
        flush();
        i++;
        j++;
      } else {
        if (hBase < 0) { hBase = i; hCur = j; }
        if (j < n && (i >= m || dp[i * stride + (j + 1)] >= dp[(i + 1) * stride + j])) j++;
        else i++;
      }
    }
    flush();
  }

  const lineMap = new Map();
  for (const h of hunks) {
    if (h.kind === "del") {
      const idx = Math.min(h.curStart, Math.max(0, curLines.length - 1));
      if (!lineMap.has(idx)) lineMap.set(idx, h);
    } else {
      for (let k = h.curStart; k < h.curEnd; k++) lineMap.set(k, h);
    }
  }
  return { curLines, hunks, lineMap };
}

export function FileViewer({
  filename = "",
  content = "",
  kind = "code",
  language = "",
  data = null,
  size = null,
  sha256 = "",
  projectSlug = "",
  editable = false,
  initialContent = null,
  onChange,
  onNavigate,
  onLink,
  onCopy,
  emptyTitle = "No content",
  emptyDescription = "",
} = {}) {
  let curText = String(content || "");
  const canCopy = kind !== "binary" && kind !== "empty";
  const copyText = () => {
    if (editable) return curText;
    if (kind === "json" && data !== null && data !== undefined) return JSON.stringify(data, null, 2);
    return String(content || "");
  };
  const copyBtn = canCopy ? Button({
    label: "Copy",
    variant: "ghost",
    icon: "copy",
    onClick: () => {
      const raw = copyText();
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(raw).catch(() => {});
      if (onCopy) onCopy(raw);
    },
  }) : null;
  const chgSlot = editable ? el("span", { className: "dg-fv-chg" }) : null;
  const meta = el("div", { className: "dg-fv-meta" },
    chgSlot,
    size !== null && size !== undefined ? Badge({ label: formatBytes(size), tone: "neutral" }) : null,
    sha256 ? Badge({ label: String(sha256).slice(0, 8), tone: "secondary" }) : null,
    copyBtn);

  if (editable) {
    const baseText = initialContent === null || initialContent === undefined ? curText : String(initialContent);
    const lang = language || (kind === "json" ? "json" : "text");
    const gut = el("div", { className: "dg-ed-gut", "aria-label": "Diff gutter" });
    const codeEl = el("code", {});
    const pre = el("pre", { className: "dg-ed-hl", "aria-hidden": "true" }, codeEl);
    const ta = el("textarea", {
      className: "dg-ed-ta",
      spellcheck: "false",
      wrap: "off",
      "aria-label": filename || "Editor",
    });
    ta.value = curText;
    const stage = el("div", { className: "dg-ed-stage" }, pre, ta);
    const wrap = el("div", { className: "dg-ed-wrap" }, gut, stage);
    const pop = el("div", { className: "dg-gut-pop", hidden: true });
    let activeHunk = null;
    let latest = { curLines: [], hunks: [], lineMap: new Map() };

    const syncScroll = () => {
      pre.scrollTop = ta.scrollTop;
      pre.scrollLeft = ta.scrollLeft;
      gut.scrollTop = ta.scrollTop;
    };

    const renderPop = () => {
      if (!activeHunk) {
        pop.hidden = true;
        pop.replaceChildren();
        return;
      }
      pop.hidden = false;
      const h = activeHunk;
      const kindLabel = h.kind === "add" ? "Added" : h.kind === "del" ? "Deleted" : "Modified";
      const startLn = h.curStart + 1;
      const endLn = Math.max(startLn, h.curEnd);
      const rangeLabel = h.kind === "del" ? `Line ${startLn}` : startLn === endLn ? `Line ${startLn}` : `Lines ${startLn}-${endLn}`;
      const revertBtn = Button({
        label: "Revert",
        variant: "ghost",
        icon: "refresh",
        onClick: () => {
          const nextLines = latest.curLines.slice(0, h.curStart).concat(h.oldLines, latest.curLines.slice(h.curEnd));
          curText = nextLines.join("\n");
          ta.value = curText;
          activeHunk = null;
          renderEditor();
          syncScroll();
          if (onChange) onChange(curText);
        },
      });
      const closeBtn = Button({
        label: "Close",
        variant: "ghost",
        icon: "close",
        onClick: () => {
          activeHunk = null;
          renderPop();
        },
      });
      const boxes = [];
      if (h.oldLines.length > 0) {
        boxes.push(el("div", { className: "dg-gut-diff-box dg-gut-diff-was" },
          el("div", { className: "dg-gut-diff-lbl" }, "Was"),
          el("pre", { className: "dg-gut-diff-pre" }, h.oldLines.join("\n"))));
      }
      if (h.newLines.length > 0) {
        boxes.push(el("div", { className: "dg-gut-diff-box dg-gut-diff-now" },
          el("div", { className: "dg-gut-diff-lbl" }, "Now"),
          el("pre", { className: "dg-gut-diff-pre" }, h.newLines.join("\n"))));
      }
      pop.replaceChildren(
        el("div", { className: "dg-gut-pop-bar" },
          el("span", { className: "dg-gut-pop-title" }, `${kindLabel} (${rangeLabel})`),
          el("div", { className: "dg-gut-pop-acts" }, revertBtn, closeBtn)),
        el("div", { className: "dg-gut-pop-grid" }, boxes));
    };

    const renderEditor = () => {
      latest = computeDiffHunks(baseText, curText);
      const hlText = curText.endsWith("\n") ? `${curText} ` : `${curText}\n`;
      codeEl.replaceChildren(highlightCode(hlText, lang));
      const rows = latest.curLines.map((_, idx) => {
        const h = latest.lineMap.get(idx);
        const marker = h
          ? el("button", {
            type: "button",
            className: `dg-gut-mark ${GUT_CLS[h.kind]}`,
            "aria-label": `Inspect ${h.kind} change at line ${idx + 1}`,
            onClick: () => {
              activeHunk = activeHunk === h ? null : h;
              renderPop();
            },
          })
          : el("span", { className: "dg-gut-slot", "aria-hidden": "true" });
        return el("div", { className: "dg-ed-gline" }, el("span", { className: "dg-ed-lnum" }, String(idx + 1)), marker);
      });
      gut.replaceChildren(...rows);
      if (latest.hunks.length > 0) {
        const n = latest.hunks.length;
        chgSlot.replaceChildren(Badge({ label: `${n} ${n === 1 ? "change" : "changes"}`, tone: "secondary" }));
      } else {
        chgSlot.replaceChildren();
      }
      renderPop();
    };

    ta.addEventListener("scroll", syncScroll);
    ta.addEventListener("input", () => {
      curText = ta.value;
      activeHunk = null;
      renderEditor();
      syncScroll();
      if (onChange) onChange(curText);
    });
    ta.addEventListener("keydown", (ev) => {
      if (ev.key === "Tab") {
        ev.preventDefault();
        const s = ta.selectionStart;
        const e = ta.selectionEnd;
        ta.value = `${ta.value.slice(0, s)}  ${ta.value.slice(e)}`;
        ta.selectionStart = ta.selectionEnd = s + 2;
        curText = ta.value;
        activeHunk = null;
        renderEditor();
        syncScroll();
        if (onChange) onChange(curText);
      }
    });
    renderEditor();
    return el("div", { className: "dg-fv" },
      el("div", { className: "dg-fv-bar" },
        el("span", { className: "dg-fv-name dg-mono", title: filename }, filename),
        meta),
      el("div", { className: "dg-fv-body dg-fv-body--ed" }, wrap, pop));
  }

  let bodyContent;
  if (kind === "markdown") {
    bodyContent = MarkdownView({ source: content, onNavigate, onLink });
  } else if (kind === "json") {
    let parsed = data;
    let ok = parsed !== null && parsed !== undefined;
    if (!ok) {
      try { parsed = JSON.parse(String(content || "")); ok = true; } catch { ok = false; }
    }
    bodyContent = ok
      ? JsonView({ data: parsed, projectSlug, onNavigate, bare: true })
      : el("pre", { className: "dg-fv-pre" }, el("code", {}, highlightCode(String(content || ""), "json")));
  } else if (kind === "binary") {
    bodyContent = EmptyState({ icon: "file", title: filename || "Binary file", description: emptyDescription || "Binary file cannot be previewed." });
  } else if (kind === "empty") {
    bodyContent = EmptyState({ icon: "file-text", title: emptyTitle, description: emptyDescription });
  } else {
    bodyContent = el("pre", { className: "dg-fv-pre" }, el("code", {}, highlightCode(String(content || ""), language)));
  }
  return el("div", { className: "dg-fv" },
    el("div", { className: "dg-fv-bar" },
      el("span", { className: "dg-fv-name dg-mono", title: filename }, filename),
      meta),
    el("div", { className: "dg-fv-body" }, bodyContent));
}

export function AppShell({ navItems = [], activeId, onNavigate, theme = "light", onToggleTheme, header, main } = {}) {
  const nextLabel = theme === "dark" ? "Switch to light theme" : "Switch to dark theme";
  const rail = el("aside", { className: "dg-rail" },
    el("nav", { className: "dg-rail-nav", "aria-label": "Primary" },
      navItems.map((it) => el("button", { className: "dg-rail-item", type: "button", title: it.label, "aria-label": it.label, "aria-current": it.id === activeId ? "page" : null, onClick: () => onNavigate && onNavigate(it.id) }, Icon(it.icon || "layers", { size: 20 })))),
    Button({ label: nextLabel, variant: "icon", icon: theme === "dark" ? "sun" : "moon", ariaLabel: nextLabel, onClick: onToggleTheme }));
  const ws = el("div", { className: "dg-workspace" }, header ? el("header", { className: "dg-header" }, header) : null, el("main", { className: "dg-main" }, main));
  return el("div", { className: "dg-shell" }, rail, ws);
}
