"""Self-contained local HTML/CSS/JS marketplace UI for delivery-gate catalog."""
from __future__ import annotations

_CATALOG_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Delivery Gate Catalog</title>
<style>
:root{--bg:#0f172a;--pn:#1e293b;--cd:#162033;--bd:#334155;--tx:#e2e8f0;--mu:#94a3b8;--ac:#38bdf8;--ab:#0c4a6e}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--tx)}
header,.bar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;padding:12px 18px;border-bottom:1px solid var(--bd);background:var(--pn)}
header{justify-content:space-between}header h1{margin:0;font-size:18px}
input,select,button{background:var(--bg);color:var(--tx);border:1px solid var(--bd);border-radius:6px;padding:6px 10px;font-size:13px}
.bar input{flex:1 1 220px}button{cursor:pointer}button:hover{border-color:var(--ac)}
.tags{display:flex;flex-wrap:wrap;gap:6px;padding:10px 18px 0}
.tag{font-size:12px;padding:3px 8px;border-radius:999px;background:var(--pn);color:var(--mu);border:1px solid var(--bd)}
.tag.on{background:var(--ab);color:var(--tx);border-color:var(--ac)}
.errs{margin:10px 18px 0;padding:10px 12px;border:1px solid #dc2626;background:#450a0a;color:#fecaca;border-radius:6px;font-size:13px}
main{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(290px,1fr);gap:14px;padding:14px 18px;align-items:start}
@media(max-width:900px){main{grid-template-columns:1fr}}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:10px}
.card{background:var(--cd);border:1px solid var(--bd);border-radius:8px;padding:12px;cursor:pointer;display:flex;flex-direction:column;gap:7px}
.card:hover,.card.sel{border-color:var(--ac)}
.row{display:flex;justify-content:space-between;align-items:baseline;gap:8px}
.ttl{font-weight:600;font-size:15px;word-break:break-word}
.bgs{display:flex;flex-wrap:wrap;gap:5px}
.bg{font-size:11px;padding:2px 6px;border-radius:999px;background:var(--pn);border:1px solid var(--bd);color:var(--mu)}
.sum,.mu{font-size:13px;color:var(--mu);margin:0;line-height:1.4}
.copy{font-size:12px;padding:4px 8px;background:var(--ab);border-color:var(--ac)}
.det{background:var(--pn);border:1px solid var(--bd);border-radius:8px;padding:14px;position:sticky;top:12px}
.det h2{margin:0 0 8px;font-size:17px}
.cmd{display:flex;gap:8px;align-items:center;background:var(--bg);border:1px solid var(--bd);border-radius:6px;padding:7px 9px;margin:10px 0}
.cmd code{flex:1;font-size:12px;overflow-x:auto;white-space:nowrap}
.md{border-top:1px solid var(--bd);padding-top:10px;font-size:13px;line-height:1.5;overflow-wrap:anywhere}
.md pre{background:var(--bg);border:1px solid var(--bd);border-radius:6px;padding:9px;overflow-x:auto}
.md code{background:var(--bg);padding:1px 4px;border-radius:4px;font-size:12px}.md pre code{background:none;padding:0}
.md a{color:var(--ac)}
</style>
</head>
<body>
<header>
  <h1>Delivery Gate Catalog</h1>
  <div><span id="count" class="mu">Loading...</span> <button id="refresh" type="button">Refresh</button></div>
</header>
<section class="bar" aria-label="Catalog filters">
  <input id="search" type="search" placeholder="Search apps, presets, tags, aliases..." aria-label="Search catalog">
  <select id="kind" aria-label="Filter by kind"><option value="">All kinds</option></select>
  <select id="source" aria-label="Filter by source"><option value="">All sources</option></select>
</section>
<div id="tags" class="tags" aria-label="Filter by tag"></div>
<div id="errors" class="errs" role="alert" hidden></div>
<main>
  <section id="grid" class="grid" aria-label="Catalog items"></section>
  <aside id="detail" class="det" aria-label="Item details">
    <p class="mu">Select a card to inspect metadata, copy its install command, and load its README.</p>
  </aside>
</main>
<script>
"use strict";
const S = { items: [], sources: [], errors: [], tags: new Set(), sel: null };
const cache = new Map();
const $ = (id) => document.getElementById(id);

function esc(v) {
  return String(v ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function inlineMd(s) {
  return s
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_m, lbl, href) => {
      const u = href.trim();
      return /^https?:\/\//i.test(u) ? '<a href="' + u + '" target="_blank" rel="noopener noreferrer">' + lbl + "</a>" : lbl + " (" + u + ")";
    })
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/\*([^*]+)\*/g, "<em>$1</em>");
}

function renderMd(md) {
  const out = [];
  let code = false, ul = false, buf = [];
  const endUl = () => { if (ul) { out.push("</ul>"); ul = false; } };
  for (const ln of String(md ?? "").replace(/\r\n/g, "\n").split("\n")) {
    if (ln.trim().startsWith("```")) {
      endUl();
      if (!code) { code = true; buf = []; }
      else { out.push("<pre><code>" + esc(buf.join("\n")) + "</code></pre>"); code = false; }
      continue;
    }
    if (code) { buf.push(ln); continue; }
    const h = ln.match(/^(#{1,3})\s+(.*)$/);
    if (h) { endUl(); const n = h[1].length + 2; out.push("<h" + n + ">" + inlineMd(esc(h[2])) + "</h" + n + ">"); continue; }
    const li = ln.match(/^\s*[-*]\s+(.*)$/);
    if (li) { if (!ul) { out.push("<ul>"); ul = true; } out.push("<li>" + inlineMd(esc(li[1])) + "</li>"); continue; }
    endUl();
    if (ln.trim()) out.push("<p>" + inlineMd(esc(ln)) + "</p>");
  }
  if (code) out.push("<pre><code>" + esc(buf.join("\n")) + "</code></pre>");
  endUl();
  return out.join("\n") || '<p class="mu">No README content.</p>';
}

async function copyCmd(text, btn) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) await navigator.clipboard.writeText(text);
    else { const t = document.createElement("textarea"); t.value = text; document.body.appendChild(t); t.select(); document.execCommand("copy"); t.remove(); }
    const old = btn.textContent; btn.textContent = "Copied"; setTimeout(() => { btn.textContent = old; }, 1200);
  } catch (_e) { btn.textContent = "Copy failed"; }
}

const keyOf = (it) => it.source + "::" + it.item_type + "::" + it.name;

function matches(it) {
  const q = $("search").value.trim().toLowerCase(), k = $("kind").value.trim().toLowerCase(), src = $("source").value.trim();
  if (src && it.source !== src) return false;
  if (k) {
    const prov = (it.provides || []).map((p) => String(p).toLowerCase());
    if (k !== String(it.item_type).toLowerCase() && k !== String(it.kind).toLowerCase() && !prov.includes(k)) return false;
  }
  if (S.tags.size) {
    const itTags = new Set((it.tags || []).map((t) => String(t).toLowerCase()));
    for (const t of S.tags) if (!itTags.has(t)) return false;
  }
  if (!q) return true;
  const hay = [it.name, it.summary, it.kind, it.source, it.item_type].concat(it.tags || [], it.aliases || [], it.provides || [], it.requires_apps || [], it.prerequisites || []);
  return hay.some((f) => String(f || "").toLowerCase().includes(q));
}

function renderFilters() {
  const ks = new Set(["app", "preset"]), ss = new Set(), ts = new Set();
  for (const it of S.items) {
    if (it.kind) ks.add(it.kind);
    for (const p of (it.provides || [])) ks.add(p);
    if (it.source) ss.add(it.source);
    for (const t of (it.tags || [])) ts.add(String(t).toLowerCase());
  }
  for (const s of S.sources) if (s.name) ss.add(s.name);
  const pk = $("kind").value, ps = $("source").value;
  $("kind").innerHTML = '<option value="">All kinds</option>' + Array.from(ks).sort().map((v) => '<option value="' + esc(v) + '">' + esc(v) + "</option>").join("");
  $("source").innerHTML = '<option value="">All sources</option>' + Array.from(ss).sort().map((v) => '<option value="' + esc(v) + '">' + esc(v) + "</option>").join("");
  $("kind").value = pk; $("source").value = ps;
  const el = $("tags"); el.innerHTML = "";
  for (const t of Array.from(ts).sort()) {
    const b = document.createElement("button");
    b.type = "button"; b.className = "tag" + (S.tags.has(t) ? " on" : ""); b.textContent = "#" + t;
    b.onclick = () => { S.tags.has(t) ? S.tags.delete(t) : S.tags.add(t); renderFilters(); renderGrid(); };
    el.appendChild(b);
  }
}

function renderErrors() {
  const el = $("errors");
  if (!S.errors.length) { el.hidden = true; el.innerHTML = ""; return; }
  el.hidden = false;
  el.innerHTML = "<strong>Source warnings:</strong><ul>" + S.errors.map((e) => "<li><code>" + esc(e.source) + "</code>: " + esc(e.error) + "</li>").join("") + "</ul>";
}

function renderGrid() {
  const list = S.items.filter(matches);
  $("count").textContent = list.length + " of " + S.items.length + " items";
  const g = $("grid"); g.innerHTML = "";
  if (!list.length) { g.innerHTML = '<p class="mu">No matching catalog items.</p>'; return; }
  for (const it of list) {
    const c = document.createElement("article");
    c.className = "card" + (S.sel === keyOf(it) ? " sel" : "");
    c.innerHTML =
      '<div class="row"><span class="ttl">' + esc(it.name) + '</span><span class="bg">' + esc(it.version || "latest") + "</span></div>" +
      '<div class="bgs"><span class="bg">' + esc(it.source) + '</span><span class="bg">' + esc(it.item_type + ":" + it.kind) + "</span></div>" +
      '<p class="sum">' + esc(it.summary || "No summary provided.") + "</p>" +
      '<div class="bgs">' + (it.tags || []).map((t) => '<span class="bg">#' + esc(t) + "</span>").join("") + "</div>" +
      '<div class="row"><span class="mu">Click for README</span><button type="button" class="copy">Copy install</button></div>';
    c.querySelector(".copy").onclick = (ev) => { ev.stopPropagation(); copyCmd(it.install_command || "", ev.currentTarget); };
    c.onclick = () => selectItem(it);
    g.appendChild(c);
  }
}

async function selectItem(it) {
  const k = keyOf(it); S.sel = k; renderGrid();
  const ex = [];
  if ((it.provides || []).length) ex.push("Provides: " + it.provides.join(", "));
  if ((it.requires_apps || []).length) ex.push("Requires: " + it.requires_apps.join(", "));
  if ((it.prerequisites || []).length) ex.push("Prereqs: " + it.prerequisites.join(", "));
  if ((it.aliases || []).length) ex.push("Aliases: " + it.aliases.join(", "));
  const d = $("detail");
  d.innerHTML = "<h2>" + esc(it.name) + '</h2><p class="mu">Source: <code>' + esc(it.source) + "</code> | Type: <code>" + esc(it.item_type) +
    "</code> | Kind: <code>" + esc(it.kind) + "</code> | Version: <code>" + esc(it.version || "-") + "</code>" +
    (ex.length ? "<br>" + esc(ex.join(" | ")) : "") + "</p>" +
    '<div class="cmd"><code>' + esc(it.install_command || "") + '</code><button type="button" class="copy" id="dcopy">Copy</button></div>' +
    '<div class="md" id="readme"><p class="mu">Loading README...</p></div>';
  $("dcopy").onclick = (ev) => copyCmd(it.install_command || "", ev.currentTarget);
  const body = $("readme");
  if (cache.has(k)) { body.innerHTML = renderMd(cache.get(k)); return; }
  try {
    const qs = new URLSearchParams({ source: it.source, item_type: it.item_type, name: it.name });
    const res = await fetch("/api/readme?" + qs.toString());
    const data = await res.json();
    if (!res.ok || !data.ok) { body.innerHTML = '<p class="mu">Failed to load README: ' + esc(data.error || res.statusText) + "</p>"; return; }
    cache.set(k, data.readme_markdown || "");
    if (S.sel === k) body.innerHTML = renderMd(data.readme_markdown || "");
  } catch (err) { body.innerHTML = '<p class="mu">Failed to load README: ' + esc(err.message || err) + "</p>"; }
}

async function load(refresh) {
  $("count").textContent = "Loading...";
  try {
    const res = await fetch(refresh ? "/api/catalog?refresh=1" : "/api/catalog");
    const data = await res.json();
    S.items = Array.isArray(data.items) ? data.items : [];
    S.sources = Array.isArray(data.sources) ? data.sources : [];
    S.errors = Array.isArray(data.errors) ? data.errors : [];
    renderErrors(); renderFilters(); renderGrid();
  } catch (err) { S.errors = [{ source: "server", error: String(err.message || err) }]; renderErrors(); }
}

$("search").oninput = renderGrid;
$("kind").onchange = renderGrid;
$("source").onchange = renderGrid;
$("refresh").onclick = () => { cache.clear(); load(true); };
load(false);
</script>
</body>
</html>
"""


def render_catalog_html() -> str:
    """Return the self-contained local marketplace HTML document."""
    return _CATALOG_HTML
