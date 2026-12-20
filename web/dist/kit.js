// Zone A1: Delivery Gate Control Plane UI Kit Primitives
import { Icon } from "./icons.js";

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
    el("pre", {}, el("code", {}, String(code))));
}

function inlineMd(parent, text) {
  let last = 0;
  for (const m of String(text).matchAll(/(`[^`]+`|\*\*[^*]+\*\*|\[[^\]]+\]\([^)]+\))/g)) {
    if (m.index > last) parent.appendChild(document.createTextNode(text.slice(last, m.index)));
    const tok = m[0];
    if (tok.startsWith("`")) parent.appendChild(el("code", {}, tok.slice(1, -1)));
    else if (tok.startsWith("**")) parent.appendChild(el("strong", {}, tok.slice(2, -2)));
    else {
      const i = tok.indexOf("](");
      const label = tok.slice(1, i), href = tok.slice(i + 2, -1).trim();
      parent.appendChild(/^(https?:\/\/|\/|#)/.test(href) ? el("a", { href, rel: "noopener noreferrer" }, label) : document.createTextNode(label));
    }
    last = m.index + tok.length;
  }
  if (last < text.length) parent.appendChild(document.createTextNode(text.slice(last)));
}

export function MarkdownView({ source = "" } = {}) {
  const root = el("div", { className: "dg-md" });
  const lines = String(source).replace(/\r\n/g, "\n").split("\n");
  let ul = null;
  const flush = () => { if (ul) { root.appendChild(ul); ul = null; } };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith("```")) {
      flush();
      const lang = line.slice(3).trim(), buf = [];
      for (i++; i < lines.length && !lines[i].startsWith("```"); i++) buf.push(lines[i]);
      root.appendChild(CodeWell({ code: buf.join("\n"), language: lang }));
      continue;
    }
    if (/^[-*]\s+/.test(line)) {
      if (!ul) ul = el("ul");
      const li = el("li"); inlineMd(li, line.replace(/^[-*]\s+/, "")); ul.appendChild(li);
      continue;
    }
    flush();
    const t = line.trim();
    if (!t) continue;
    const h = t.match(/^(#{1,3})\s+(.*)$/);
    if (h) { const hd = el(`h${h[1].length + 1}`); inlineMd(hd, h[2]); root.appendChild(hd); }
    else if (t.startsWith("> ")) { const bq = el("blockquote"); inlineMd(bq, t.slice(2)); root.appendChild(bq); }
    else { const p = el("p"); inlineMd(p, t); root.appendChild(p); }
  }
  flush();
  return root;
}

export function AppShell({ navItems = [], activeId, onNavigate, theme = "light", onToggleTheme, header, main } = {}) {
  const nextLabel = theme === "dark" ? "Switch to light theme" : "Switch to dark theme";
  const rail = el("aside", { className: "dg-rail" },
    el("div", { className: "dg-rail-brand", title: "Delivery Gate" }, Icon("shield", { size: 22, label: "Delivery Gate" })),
    el("nav", { className: "dg-rail-nav", "aria-label": "Primary" },
      navItems.map((it) => el("button", { className: "dg-rail-item", type: "button", title: it.label, "aria-label": it.label, "aria-current": it.id === activeId ? "page" : null, onClick: () => onNavigate && onNavigate(it.id) }, Icon(it.icon || "layers", { size: 20 })))),
    Button({ label: nextLabel, variant: "icon", icon: theme === "dark" ? "sun" : "moon", ariaLabel: nextLabel, onClick: onToggleTheme }));
  const ws = el("div", { className: "dg-workspace" }, header ? el("header", { className: "dg-header" }, header) : null, el("main", { className: "dg-main" }, main));
  return el("div", { className: "dg-shell" }, rail, ws);
}
