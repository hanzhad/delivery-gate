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

export function FileViewer({
  filename = "",
  content = "",
  kind = "code",
  language = "",
  data = null,
  size = null,
  sha256 = "",
  projectSlug = "",
  onNavigate,
  onLink,
  onCopy,
  emptyTitle = "No content",
  emptyDescription = "",
} = {}) {
  const canCopy = kind !== "binary" && kind !== "empty";
  const copyText = () => {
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
  const meta = el("div", { className: "dg-fv-meta" },
    size !== null && size !== undefined ? Badge({ label: formatBytes(size), tone: "neutral" }) : null,
    sha256 ? Badge({ label: String(sha256).slice(0, 8), tone: "secondary" }) : null,
    copyBtn);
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
