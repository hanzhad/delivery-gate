// Zone A1: Shared 2-column catalog layout for Store and Installed screens.
import { Icon } from "./icons.js";
import { EmptyState } from "./kit.js";
import { semverBump } from "./semver.js";
import { normalizeTags, partitionTags, tagClass } from "./tag-palette.js";

export const CATALOG_CATEGORIES = [
  { id: "all", label: "All", icon: "layers" },
  { id: "apps", label: "Apps", icon: "box" },
  { id: "skills", label: "Skills", icon: "book-open" },
  { id: "presets", label: "Presets", icon: "layers" },
  { id: "projects", label: "Projects", icon: "folder" },
  { id: "harnesses", label: "Harnesses", icon: "sliders" },
];

export const OFFICIAL_CATALOG_CATEGORIES = [
  { id: "presets", label: "Presets", icon: "layers" },
  { id: "skills", label: "Skills", icon: "book-open" },
  { id: "harnesses", label: "Harnesses", icon: "terminal" },
  { id: "apps", label: "Apps", icon: "box" },
  { id: "all", label: "All", icon: "grid" },
];

export const APP_DOMAINS = [
  { id: "all", label: "All" },
  { id: "security", label: "Security & Malware" },
  { id: "git-pr", label: "Git & PR" },
  { id: "trackers", label: "Trackers" },
  { id: "workspaces", label: "Workspaces" },
];

export function shortArtifactName(name) {
  const s = String(name || "").trim();
  const idx = s.lastIndexOf("/");
  return idx >= 0 ? s.slice(idx + 1) : s;
}

export function appDomainOf(item) {
  const roles = new Set([
    String(item?.kind || "").toLowerCase(),
    ...(Array.isArray(item?.provides) ? item.provides : []).map((p) => String(p || "").toLowerCase()),
  ].filter(Boolean));
  if (roles.has("workspace")) return "workspaces";
  if (roles.has("tracker")) return "trackers";
  if (roles.has("forge") || roles.has("reviewer")) return "git-pr";
  if (roles.has("guard")) return "security";
  if (roles.has("hooks")) {
    const tags = new Set((Array.isArray(item?.tags) ? item.tags : []).map((t) => String(t || "").toLowerCase()));
    if (tags.has("tracker") || tags.has("issues") || tags.has("linear")) return "trackers";
    if (tags.has("security") || tags.has("malware") || tags.has("supply-chain") || tags.has("host-security")) return "security";
    return "git-pr";
  }
  return "git-pr";
}

export function presetGroupOf(item) {
  if (Boolean(item?.defaultGlobal || item?.meta?.default_global)) return "global";
  if (String(item?.meta?.scope || "").toLowerCase() === "global") return "global";
  if (Array.isArray(item?.meta?.scopes) && item.meta.scopes.includes("global") && !item.meta.scopes.includes("project")) return "global";
  return "project";
}

const ROLE_ORDER = ["guard", "forge", "workspace", "reviewer", "hooks"];

function appRoleOf(item) {
  const provides = (Array.isArray(item?.provides) ? item.provides : []).map((p) => String(p || "").toLowerCase());
  for (const r of ROLE_ORDER) {
    if (provides.includes(r)) return r;
  }
  const kind = String(item?.kind || "").toLowerCase();
  if (ROLE_ORDER.includes(kind)) return kind;
  if (provides.includes("tracker") || kind === "tracker") return "forge";
  return "hooks";
}

export function itemCategory(item) {
  const entityType = String(item?.entityType || "").toLowerCase();
  const presetType = String(item?.preset_type || item?.presetType || item?.meta?.preset_type || "").toLowerCase();
  const folder = String(item?.folder || item?.meta?.folder || "").trim();
  if (entityType === "preset") return presetType === "project" || folder ? "projects" : "presets";
  const kind = String(item?.kind || "").toLowerCase();
  const provides = (Array.isArray(item?.provides) ? item.provides : []).map((p) => String(p || "").toLowerCase());
  if (kind === "skill" || provides.includes("skill")) return "skills";
  if (kind === "harness" || provides.includes("harness")) return "harnesses";
  return "apps";
}

export function buildFolderTree(items) {
  const root = { name: "", path: "", count: 0, children: new Map() };
  for (const it of Array.isArray(items) ? items : []) {
    if (itemCategory(it) !== "projects") continue;
    const raw = String(it?.folder || it?.meta?.folder || "").trim().replace(/^\/+|\/+$/g, "");
    if (!raw) continue;
    let node = root, cur = "";
    for (const seg of raw.split("/").filter(Boolean)) {
      cur = cur ? `${cur}/${seg}` : seg;
      if (!node.children.has(seg)) node.children.set(seg, { name: seg, path: cur, count: 0, children: new Map() });
      node = node.children.get(seg);
      node.count += 1;
    }
  }
  const toArray = (n) => Array.from(n.children.values())
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((c) => ({ name: c.name, path: c.path, count: c.count, children: toArray(c) }));
  return toArray(root);
}

export function isEngineIncompatible(minEngineVersion, currentEngineVersion) {
  const minVer = String(minEngineVersion || "").trim();
  const curVer = String(currentEngineVersion || "").trim();
  return Boolean(minVer && curVer) && semverBump(curVer, minVer) !== "none";
}

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "className") node.className = v;
      else if (k === "onClick" || k === "onInput") node.addEventListener(k.slice(2).toLowerCase(), v);
      else if (v === true) node.setAttribute(k, "");
      else node.setAttribute(k, String(v));
    }
  }
  for (const ch of children.flat(2)) {
    if (ch === null || ch === undefined || ch === false) continue;
    node.appendChild(typeof ch === "string" ? document.createTextNode(ch) : ch);
  }
  return node;
}

function renderFolders(nodes, activeFolder, onFolder) {
  return nodes.map((n) => {
    const active = activeFolder === n.path;
    const cls = active ? "dg-catalog-folder-btn dg-catalog-folder-btn--active" : "dg-catalog-folder-btn";
    const btn = el("button", { type: "button", className: cls, "aria-pressed": active ? "true" : "false", onClick: () => onFolder(active ? "" : n.path) },
      Icon("folder", { size: 13 }), el("span", { className: "dg-tree-label" }, n.name), el("span", { className: "dg-catalog-count" }, String(n.count)));
    const kids = n.children.length ? el("div", { className: "dg-tree-children" }, renderFolders(n.children, activeFolder, onFolder)) : null;
    return el("div", { className: "dg-catalog-folder-node" }, btn, kids);
  });
}

function tagChip(tag, activeTag, count, onTag) {
  const active = activeTag === tag;
  const cls = ["dg-tag", tagClass(tag), active ? "dg-tag--active" : ""].filter(Boolean).join(" ");
  return el("button", { type: "button", className: cls, "aria-pressed": active ? "true" : "false", onClick: () => onTag(active ? "" : tag) },
    count !== null ? `${tag} (${count})` : tag);
}

export function CatalogView({
  items = [], category = "all", folder = "", tag = "", query = "",
  engineVersion = "", showCompat = false, onCategory = () => {}, onFolder = () => {},
  onTag = () => {}, onQuery = () => {}, onSelect = () => {}, renderActions = null, renderBadge = null,
  emptyTitle = "No matches", searchPlaceholder = "Search catalog", showSearch = true,
  categories = CATALOG_CATEGORIES, richCards = false, registryBanner = null,
  appScope = "all", appDomain = "all", onAppScope = null, onAppDomain = null,
} = {}) {
  const list = Array.isArray(items) ? items : [];
  const categoryList = Array.isArray(categories) && categories.length > 0 ? categories : CATALOG_CATEGORIES;
  const hasProjectsCat = categoryList.some((c) => c.id === "projects");
  const effectiveCat = (it) => { const c = itemCategory(it); return !hasProjectsCat && c === "projects" ? "presets" : c; };
  const counts = { all: list.length, apps: 0, skills: 0, presets: 0, projects: 0, harnesses: 0 };
  for (const it of list) {
    const ec = effectiveCat(it);
    counts[ec] = (counts[ec] || 0) + 1;
  }

  const folderTree = buildFolderTree(list);
  const { popular, more } = partitionTags(list, 5);
  const activeCat = String(category || "all").toLowerCase();
  const activeFolder = String(folder || "").trim().replace(/^\/+|\/+$/g, "");
  const activeTag = String(tag || "").trim().toLowerCase();
  const activeScope = String(appScope || "all").toLowerCase();
  const activeDomain = String(appDomain || "all").toLowerCase();
  const qLower = String(query || "").trim().toLowerCase();

  const filtered = list.filter((it) => {
    const catId = effectiveCat(it);
    if (activeCat !== "all" && catId !== activeCat) return false;
    if (richCards && activeCat === "apps") {
      const inPresets = Array.isArray(it?.inPresets) ? it.inPresets : [];
      if (activeScope === "standalone" && inPresets.length > 0) return false;
      if (activeScope === "preset" && inPresets.length === 0) return false;
      if (activeDomain !== "all" && appDomainOf(it) !== activeDomain) return false;
    }
    if (activeFolder) {
      const f = String(it?.folder || it?.meta?.folder || "").trim().replace(/^\/+|\/+$/g, "");
      if (f !== activeFolder && !f.startsWith(`${activeFolder}/`)) return false;
    }
    if (activeTag && !normalizeTags(it?.tags, it?.provides).includes(activeTag)) return false;
    if (qLower && !`${it?.name || ""} ${it?.description || ""} ${(it?.tags || []).join(" ")}`.toLowerCase().includes(qLower)) return false;
    return true;
  });

  const navBtns = categoryList.map((cat) => {
    const active = activeCat === cat.id;
    const cls = active ? "dg-catalog-nav-btn dg-catalog-nav-btn--active" : "dg-catalog-nav-btn";
    const btn = el("button", { type: "button", className: cls, "aria-current": active ? "true" : "false", onClick: () => onCategory(cat.id) },
      Icon(cat.icon, { size: 15 }), el("span", { className: "dg-tree-label" }, cat.label), el("span", { className: "dg-catalog-count" }, String(counts[cat.id] || 0)));
    if (cat.id === "projects" && folderTree.length > 0) {
      return el("div", { className: "dg-catalog-nav-group" }, btn, el("div", { className: "dg-catalog-folder-tree" }, renderFolders(folderTree, activeFolder, onFolder)));
    }
    return btn;
  });

  const tagSection = (popular.length > 0 || more.length > 0)
    ? el("div", { className: "dg-catalog-tags" },
        el("div", { className: "dg-grp-h" }, "Tags"),
        popular.length > 0 ? el("div", { className: "dg-tag-list" }, popular.map((e) => tagChip(e.tag, activeTag, e.count, onTag))) : null,
        more.length > 0 ? el("details", { className: "dg-tag-more", open: more.some((e) => e.tag === activeTag) },
          el("summary", { className: "dg-tag-more-summary" }, `+ More (${more.length})`),
          el("div", { className: "dg-tag-list" }, more.map((e) => tagChip(e.tag, activeTag, e.count, onTag)))) : null)
    : null;

  const sidebar = el("aside", { className: "dg-catalog-side", "aria-label": "Catalog filters" },
    el("nav", { className: "dg-catalog-nav", "aria-label": "Categories" }, navBtns), tagSection);

  const search = el("input", { className: "dg-i", type: "search", value: query || "", placeholder: searchPlaceholder, "aria-label": searchPlaceholder, onInput: (e) => onQuery(e.target.value) });

  const renderStandardCard = (it) => {
    const provides = Array.isArray(it?.provides) ? it.provides : [];
    const visibleTags = normalizeTags(it?.tags, provides);
    const minVer = String(it?.minEngineVersion || it?.min_engine_version || it?.meta?.min_engine_version || "").trim();
    const incompatible = showCompat && isEngineIncompatible(minVer, engineVersion);
    const srcLabel = String(it?.source || "official");
    const metaText = it?.version ? `v${String(it.version).replace(/^v/i, "")} - ${srcLabel}` : srcLabel;

    const badgeNode = renderBadge
      ? renderBadge(it)
      : (it?.installed ? el("span", { className: "dg-badge dg-badge--primary" }, "Installed") : null);
    const onCardClick = (ev) => {
      if (ev.target && typeof ev.target.closest === "function" && ev.target.closest("button,a,summary,details,[role=\"switch\"]")) return;
      onSelect(it);
    };

    const actionNode = incompatible
      ? el("a", { className: "dg-btn dg-btn--tonal dg-ext", href: "#/upgrade" }, "Upgrade")
      : (renderActions ? renderActions(it, { incompatible, minEngineVersion: minVer }) : null);

    return el("article", { className: "dg-catalog-card dg-catalog-card--clickable", onClick: onCardClick },
      el("div", { className: "dg-catalog-card-head" },
        el("div", { className: "dg-ii" }, Icon(it?.icon || "layers", { size: 16 })),
        el("div", { className: "dg-in", title: it?.name || "" }, it?.name || ""),
        el("span", { className: "dg-catalog-card-open", "aria-hidden": "true" }, Icon("external-link", { size: 14 }))),
      el("div", { className: "dg-catalog-card-meta" },
        el("div", { className: "dg-im", title: metaText }, metaText),
        badgeNode),
      it?.description ? el("div", { className: "dg-catalog-card-desc" }, it.description) : null,
      visibleTags.length > 0 ? el("div", { className: "dg-tag-list" }, visibleTags.map((t) => tagChip(t, activeTag, null, onTag))) : null,
      incompatible ? el("div", { className: "dg-compat-badge" }, Icon("alert-triangle", { size: 13 }), `Requires engine >= ${minVer}`) : null,
      actionNode ? el("div", { className: "dg-catalog-card-foot" }, actionNode) : null);
  };

  const renderRichCard = (it, { showGroupPill = false } = {}) => {
    const catId = itemCategory(it);
    const minVer = String(it?.minEngineVersion || it?.min_engine_version || it?.meta?.min_engine_version || "").trim();
    const incompatible = showCompat && isEngineIncompatible(minVer, engineVersion);
    const srcLabel = String(it?.source || "official");
    const showSource = Boolean(registryBanner?.showInlineSource) || activeCat === "all";
    const displayName = shortArtifactName(it?.name);
    const verLabel = it?.version ? `v${String(it.version).replace(/^v/i, "")}` : "";

    const badgeNode = renderBadge
      ? renderBadge(it)
      : (it?.installed ? el("span", { className: "dg-badge dg-badge--primary" }, "Installed") : null);
    const onCardClick = (ev) => {
      if (ev.target && typeof ev.target.closest === "function" && ev.target.closest("button,a,summary,details,[role=\"switch\"]")) return;
      onSelect(it);
    };
    const actionNode = incompatible
      ? el("a", { className: "dg-btn dg-btn--tonal dg-ext", href: "#/upgrade" }, "Upgrade")
      : (renderActions ? renderActions(it, { incompatible, minEngineVersion: minVer }) : null);

    let archCls = "dg-card-app";
    let cardIcon = it?.icon || "box";
    const extraMeta = [];
    const extraBody = [];

    if (catId === "presets" || catId === "projects") {
      archCls = "dg-card-preset";
      cardIcon = "layers";
      const grp = presetGroupOf(it) === "global" ? "Global Security" : "Project Workflows";
      const reqApps = Array.isArray(it?.requiresApps) ? it.requiresApps : [];
      if (showGroupPill) {
        extraMeta.push(el("span", { className: "dg-card-pill" }, grp));
      }
      if (reqApps.length > 0) {
        const appCountLabel = reqApps.length === 1 ? "1 app" : `${reqApps.length} apps`;
        extraMeta.push(el("span", { className: "dg-card-pill" }, appCountLabel));
        extraBody.push(el("div", { className: "dg-preset-chips" }, reqApps.slice(0, 6).map((a) => el("span", { className: "dg-preset-chip" }, shortArtifactName(a)))));
      }
    } else if (catId === "skills") {
      archCls = "dg-card-skill";
      cardIcon = "book-open";
      extraMeta.push(el("span", { className: "dg-card-pill" }, "playbook / zero-code"));
    } else if (catId === "harnesses") {
      archCls = "dg-card-harness";
      cardIcon = "terminal";
      const env = it?.harnessEnv === "IDE" ? "IDE" : "CLI";
      extraMeta.push(el("span", { className: "dg-card-pill" }, env));
    } else {
      const role = appRoleOf(it);
      archCls = `dg-card-app dg-role-${role}`;
      const runtime = it?.runtime === "binary" ? "binary" : "declarative";
      const inPresets = Array.isArray(it?.inPresets) ? it.inPresets : [];
      extraMeta.push(el("span", { className: `dg-role-badge dg-role-badge--${role}` }, role));
      extraMeta.push(el("span", { className: "dg-card-pill" }, runtime));
      if (it?.requiresApiKey) {
        extraMeta.push(el("span", { className: "dg-api-key-badge" }, Icon("key", { size: 12 }), "Requires API key"));
      }
      if (inPresets.length > 0) {
        extraBody.push(el("div", { className: "dg-preset-chips" }, inPresets.slice(0, 3).map((p) => el("span", { className: "dg-preset-chip" }, `In: ${shortArtifactName(p)}`))));
      }
    }

    const headSub = [verLabel, showSource ? el("span", { className: "dg-source-inline" }, srcLabel) : null].filter(Boolean);

    return el("article", { className: `dg-catalog-card dg-catalog-card--clickable ${archCls}`, onClick: onCardClick },
      el("div", { className: "dg-catalog-card-head" },
        el("div", { className: "dg-ii" }, Icon(cardIcon, { size: 16 })),
        el("div", { className: "dg-in", title: it?.name || "" }, displayName),
        el("span", { className: "dg-catalog-card-open", "aria-hidden": "true" }, Icon("external-link", { size: 14 }))),
      el("div", { className: "dg-catalog-card-meta" },
        el("div", { className: "dg-tag-list" }, extraMeta),
        badgeNode),
      it?.description ? el("div", { className: "dg-catalog-card-desc" }, it.description) : null,
      ...extraBody,
      incompatible ? el("div", { className: "dg-compat-badge" }, Icon("alert-triangle", { size: 13 }), `Requires engine >= ${minVer}`) : null,
      (actionNode || headSub.length > 0)
        ? el("div", { className: "dg-catalog-card-foot" },
            el("div", { className: "dg-im" }, ...headSub),
            actionNode)
        : null);
  };

  const renderCard = richCards ? renderRichCard : renderStandardCard;

  const bannerNode = (richCards && registryBanner)
    ? el("div", { className: "dg-registry-banner" },
        Icon(registryBanner.icon || "shield", { size: 18 }),
        el("div", { className: "dg-registry-banner-text" },
          el("div", { className: "dg-registry-banner-title" }, registryBanner.title || ""),
          registryBanner.subtitle ? el("div", { className: "dg-registry-banner-sub" }, registryBanner.subtitle) : null))
    : null;

  const scopeOptions = [
    { id: "all", label: "All" },
    { id: "standalone", label: "Standalone" },
    { id: "preset", label: "Included in presets" },
  ];
  const appsFilterBar = (richCards && activeCat === "apps")
    ? el("div", { className: "dg-apps-filter-bar" },
        el("div", { className: "dg-apps-scope-switch", role: "group", "aria-label": "App scope" },
          scopeOptions.map((opt) => {
            const active = activeScope === opt.id;
            const cls = active ? "dg-source-pill dg-source-pill--active" : "dg-source-pill";
            return el("button", { type: "button", className: cls, "aria-pressed": active ? "true" : "false", onClick: () => { if (onAppScope) onAppScope(opt.id); } }, opt.label);
          })),
        el("div", { className: "dg-apps-domain-pills", role: "group", "aria-label": "App domain" },
          APP_DOMAINS.map((dom) => {
            const active = activeDomain === dom.id;
            const cls = active ? "dg-filter-toggle dg-filter-toggle--active" : "dg-filter-toggle";
            return el("button", { type: "button", className: cls, "aria-pressed": active ? "true" : "false", onClick: () => { if (onAppDomain) onAppDomain(dom.id); } }, dom.label);
          })))
    : null;

  let gridBody = null;
  if (filtered.length === 0) {
    gridBody = EmptyState({ icon: "search", title: emptyTitle });
  } else if (richCards && activeCat === "presets") {
    const globals = filtered.filter((it) => presetGroupOf(it) === "global");
    const workflows = filtered.filter((it) => presetGroupOf(it) !== "global");
    const sections = [];
    if (globals.length > 0) sections.push(el("section", { className: "dg-catalog-section" }, el("h3", { className: "dg-catalog-section-h" }, "Global Security"), el("div", { className: "dg-catalog-grid" }, globals.map((it) => renderCard(it, { showGroupPill: false })))));
    if (workflows.length > 0) sections.push(el("section", { className: "dg-catalog-section" }, el("h3", { className: "dg-catalog-section-h" }, "Project Workflows"), el("div", { className: "dg-catalog-grid" }, workflows.map((it) => renderCard(it, { showGroupPill: false })))));
    gridBody = el("div", { className: "dg-stack" }, sections);
  } else if (richCards && activeCat === "all") {
    const groups = [
      { id: "presets", title: "Presets" },
      ...(hasProjectsCat ? [{ id: "projects", title: "Projects" }] : []),
      { id: "skills", title: "Skills" },
      { id: "harnesses", title: "Harnesses" },
      { id: "apps", title: "Apps" },
    ];
    const sections = groups
      .map((g) => ({ title: g.title, items: filtered.filter((it) => effectiveCat(it) === g.id) }))
      .filter((g) => g.items.length > 0)
      .map((g) => el("section", { className: "dg-catalog-section" }, el("h3", { className: "dg-catalog-section-h" }, g.title), el("div", { className: "dg-catalog-grid" }, g.items.map((it) => renderCard(it, { showGroupPill: true })))));
    gridBody = sections.length > 0 ? el("div", { className: "dg-stack" }, sections) : el("div", { className: "dg-catalog-grid" }, filtered.map((it) => renderCard(it, { showGroupPill: true })));
  } else {
    gridBody = el("div", { className: "dg-catalog-grid" }, filtered.map((it) => renderCard(it)));
  }

  const searchBox = showSearch ? el("div", { className: "dg-catalog-search" }, search) : null;
  return el("div", { className: "dg-catalog" }, sidebar, el("div", { className: "dg-catalog-main" }, bannerNode, appsFilterBar, searchBox, gridBody));
}
