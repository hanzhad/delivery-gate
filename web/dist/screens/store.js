import { Button, EmptyState, Skeleton } from "../kit.js";
import { EntityInspector } from "../entity-inspector.js";
import { openEntityModal } from "../entity-modal.js";
import { SourceSwitcher, matchesSource } from "../source-switcher.js";
import { CATALOG_CATEGORIES, OFFICIAL_CATALOG_CATEGORIES, CatalogView } from "../catalog-view.js";
import { U } from "../app.js";

let catCache = null;

export function renderStore({ ctx, route, header, main }) {
  const [, s, k, n] = route.parts;
  return s && k && n ? detail(ctx, s, k, n, header, main) : catalog(ctx, header, main);
}

function openReg(ctx, done) {
  let path = "", name = "";
  ctx.openModal({
    title: "Register local",
    subtitle: "Snapshot folder.",
    body: U.stk(
      U.fld("dg-rp", "Path", U.el("input", { id: "dg-rp", className: "dg-i", type: "text", onInput: (e) => { path = e.target.value; } })),
      U.fld("dg-rn", "Name", U.el("input", { id: "dg-rn", className: "dg-i", type: "text", onInput: (e) => { name = e.target.value; } })),
    ),
    footer: [
      U.btn("Cancel", () => ctx.closeModal(), null, "ghost"),
      U.btn("Register local", () => ctx.ownerPost("Register local", "Confirm.", "/api/v1/store/register", { path, name }, "Registered.", () => { catCache = null; done(); }), "plus", "tonal"),
    ],
  });
}

function openSources(ctx, done) {
  const listHost = U.div("dg-s");
  const errHost = U.div("dg-s");
  let url = "", name = "", ref = "", busy = false, reqSeq = 0;

  const urlInput = U.el("input", {
    id: "dg-src-url",
    className: "dg-i",
    type: "text",
    placeholder: "https://github.com/owner/repo",
    onInput: (e) => { url = e.target.value; },
  });
  const nameInput = U.el("input", {
    id: "dg-src-name",
    className: "dg-i",
    type: "text",
    placeholder: "Optional",
    onInput: (e) => { name = e.target.value; },
  });
  const refInput = U.el("input", {
    id: "dg-src-ref",
    className: "dg-i",
    type: "text",
    placeholder: "main",
    onInput: (e) => { ref = e.target.value; },
  });

  const setErr = (msg) => {
    U.set(errHost, msg ? U.Err(msg) : null);
  };

  const renderRow = (title, subtitle, badge, action) => U.div(
    "dg-src-row",
    U.div(
      "dg-src-meta",
      U.el("span", { className: "dg-src-name", title }, title),
      subtitle ? U.el("span", { className: "dg-src-sub", title: subtitle }, subtitle) : null,
    ),
    U.row(badge, action),
  );

  const loadSources = async () => {
    const mySeq = ++reqSeq;
    U.set(listHost, Skeleton({ lines: 3 }));
    try {
      const res = await ctx.api("/api/v1/store/sources");
      if (mySeq !== reqSeq || !listHost.isConnected) return;
      const custom = Array.isArray(res?.sources) ? res.sources : [];
      const rows = [
        renderRow("official", "Built-in default catalog", U.bdg("Built-in", "primary"), null),
        ...custom.map((src) => {
          const srcName = String(src?.name || "");
          const srcUrl = String(src?.url || "");
          const srcRef = String(src?.ref || "");
          const meta = srcRef ? `${srcUrl} (${srcRef})` : srcUrl;
          return renderRow(
            srcName,
            meta,
            srcRef ? U.bdg(srcRef, "neutral") : null,
            Button({
              label: "Remove",
              variant: "ghost",
              icon: "trash",
              onClick: () => {
                ctx.confirmOwner({
                  title: `Remove source ${srcName}`,
                  subtitle: srcUrl || "Remove configured registry source.",
                  confirmLabel: "Remove",
                  onConfirm: async () => {
                    try {
                      await ctx.api("/api/v1/store/sources/remove", {
                        method: "POST",
                        body: { name: srcName, confirm_owner: true },
                      });
                      catCache = null;
                      done();
                      ctx.toast(`Removed source ${srcName}.`);
                      openSources(ctx, done);
                    } catch (e) {
                      ctx.toast(e.message);
                      openSources(ctx, done);
                    }
                  },
                });
              },
            }),
          );
        }),
      ];
      U.set(listHost, U.div("dg-src-list", rows));
    } catch (e) {
      if (mySeq !== reqSeq || !listHost.isConnected) return;
      U.set(listHost, U.Err(e.message));
    }
  };

  const addBtn = Button({
    label: "Add source",
    variant: "tonal",
    icon: "plus",
    onClick: async () => {
      if (busy) return;
      const cleanUrl = url.trim();
      const cleanName = name.trim();
      const cleanRef = ref.trim();
      if (!cleanUrl) {
        setErr("Repository URL is required.");
        return;
      }
      busy = true;
      addBtn.disabled = true;
      setErr("");
      try {
        await ctx.api("/api/v1/store/sources/add", {
          method: "POST",
          body: { url: cleanUrl, name: cleanName, ref: cleanRef, confirm_owner: true },
        });
        catCache = null;
        done();
        ctx.toast("Source added.");
        if (!listHost.isConnected) return;
        url = "";
        name = "";
        ref = "";
        urlInput.value = "";
        nameInput.value = "";
        refInput.value = "";
        await loadSources();
      } catch (e) {
        if (!listHost.isConnected) return;
        setErr(e.message);
      } finally {
        busy = false;
        if (listHost.isConnected) addBtn.disabled = false;
      }
    },
  });

  ctx.openModal({
    title: "Sources",
    subtitle: "Manage connected app and preset registries.",
    body: U.stk(
      U.el("div", { className: "dg-grp-h" }, "Connected sources"),
      listHost,
      U.el("div", { className: "dg-grp-h" }, "Add source"),
      errHost,
      U.fld("dg-src-url", "Repository URL", urlInput),
      U.row(
        U.fld("dg-src-name", "Name (optional)", nameInput),
        U.fld("dg-src-ref", "Ref / Branch (optional)", refInput),
      ),
      U.row(addBtn),
    ),
    footer: [
      U.btn("Close", () => ctx.closeModal(), null, "ghost"),
    ],
  });
  loadSources();
}

function isInstalled(cat, kind, name) {
  const list = kind === "preset" ? (cat?.installed_presets || []) : (cat?.installed_apps || []);
  return list.includes(name);
}

function detectRequiresApiKey(meta) {
  if (!meta) return false;
  if (meta.requires_api_key) return true;
  if (Array.isArray(meta.env_allowlist) && meta.env_allowlist.some((k) => /api[\s_-]?key|token|secret/i.test(String(k)))) return true;
  const text = `${meta.prerequisites || ""} ${meta.summary || ""}`;
  return /api[\s_-]?key/i.test(text);
}

function detectHarnessEnv(a) {
  const text = `${a?.name || ""} ${a?.meta?.description || ""} ${a?.meta?.summary || ""} ${(a?.meta?.tags || []).join(" ")}`.toLowerCase();
  if (/\b(ide|vscode|cursor|windsurf|zed|jetbrains|editor)\b/.test(text)) return "IDE";
  return "CLI";
}

function allCatalogItems(cat) {
  const presetsByApp = new Map();
  for (const p of cat?.presets || []) {
    const reqs = Array.isArray(p?.meta?.requires_apps) ? p.meta.requires_apps : [];
    for (const appName of reqs) {
      const key = String(appName || "").trim();
      if (!key) continue;
      if (!presetsByApp.has(key)) presetsByApp.set(key, []);
      presetsByApp.get(key).push(p.ref);
    }
  }
  return [
    ...(cat?.apps || []).map((a) => {
      const meta = a.meta || null;
      const artifacts = a.artifacts || meta?.artifacts || [];
      return {
        name: a.name,
        source: a.source,
        entityType: "app",
        kind: a.kind || meta?.provides?.[0] || "layers",
        icon: U.ti(a.kind || meta?.provides?.[0] || "layers"),
        provides: Array.isArray(meta?.provides) ? meta.provides : [a.kind || "layers"],
        tags: Array.isArray(meta?.tags) ? meta.tags : [],
        minEngineVersion: meta?.min_engine_version || "",
        version: a.version || meta?.version || "",
        description: meta?.description || meta?.summary || "",
        githubUrl: a.github_url || "",
        installed: isInstalled(cat, "app", a.name),
        inPresets: presetsByApp.get(a.name) || [],
        runtime: Array.isArray(artifacts) && artifacts.length > 0 ? "binary" : "declarative",
        requiresApiKey: detectRequiresApiKey(meta),
        harnessEnv: detectHarnessEnv(a),
        meta,
      };
    }),
    ...(cat?.presets || []).map((p) => {
      const meta = p.meta || null;
      return {
        name: p.ref,
        source: p.source,
        entityType: "preset",
        kind: "preset",
        icon: U.ti(meta?.preset_type === "project" || meta?.folder ? "folder" : "preset"),
        provides: ["preset"],
        tags: Array.isArray(meta?.tags) ? meta.tags : [],
        preset_type: meta?.preset_type || "",
        folder: meta?.folder || "",
        minEngineVersion: meta?.min_engine_version || "",
        version: p.version || meta?.version || "",
        description: meta?.description || meta?.summary || "",
        githubUrl: p.github_url || "",
        installed: isInstalled(cat, "preset", p.ref),
        requiresApps: Array.isArray(meta?.requires_apps) ? meta.requires_apps : [],
        defaultGlobal: Boolean(meta?.default_global),
        meta,
      };
    }),
  ].sort((a, b) => String(a.source).localeCompare(String(b.source)) || String(a.name).localeCompare(String(b.name)));
}

function registryBannerFor(tab) {
  if (tab === "official") return { icon: "shield", title: "Official catalog", subtitle: "Curated presets, skills, harnesses, and standalone apps from hanzhad/delivery-gate-apps.", showInlineSource: false };
  if (tab === "private") return { icon: "lock", title: "My Repos", subtitle: "Connected private repositories and team registries.", showInlineSource: true };
  if (tab === "local") return { icon: "folder", title: "Local", subtitle: "Snapshots registered directly from disk.", showInlineSource: false };
  return { icon: "grid", title: "All registries", subtitle: "Combined view across official, private, and local sources.", showInlineSource: true };
}

function catalog(ctx, header, main) {
  let l = !catCache, tab = "official", category = "presets", folder = "", tag = "", q = "", appScope = "all", appDomain = "all", cat = catCache, err = "", loadSeq = 0;
  const th = U.div(""), results = U.div("dg-scroll-list dg-scroll-list--full");
  const drawRes=() => {
    const inTab = (x) => matchesSource(x, tab);
    const items = allCatalogItems(cat).filter((it) => inTab(it.source));
    U.set(th, SourceSwitcher({
      value: tab,
      ariaLabel: "Sources",
      onChange: (id) => {
        tab = id;
        folder = "";
        tag = "";
        appScope = "all";
        appDomain = "all";
        if (tab === "official" && category === "projects") category = "presets";
        U.resetScroll();
        drawRes();
      },
    }));
    const view = l
      ? Skeleton({ lines: 5 })
      : CatalogView({
          items,
          category,
          folder,
          tag,
          query: q,
          engineVersion: cat?.engine_version || "",
          showCompat: true,
          showSearch: false,
          categories: tab === "official" ? OFFICIAL_CATALOG_CATEGORIES : CATALOG_CATEGORIES,
          richCards: true,
          registryBanner: registryBannerFor(tab),
          appScope,
          appDomain,
          onAppScope: (next) => { appScope = next; U.resetScroll(); drawRes(); },
          onAppDomain: (next) => { appDomain = next; U.resetScroll(); drawRes(); },
          onCategory: (next) => { category = next; folder = ""; U.resetScroll(); drawRes(); },
          onFolder: (next) => { folder = next; category = next ? "projects" : category; U.resetScroll(); drawRes(); },
          onTag: (next) => { tag = next; U.resetScroll(); drawRes(); },
          onQuery: (next) => { q = next; drawRes(); },
          onSelect: (it) => openEntityModal(ctx, it, {
            installedPresets: Array.isArray(cat?.installed_presets) ? cat.installed_presets : [],
            renderFooter: (ent, { close }) => (ent.installed
              ? [
                  Button({ label: "Add to project", variant: "tonal", icon: "plus", onClick: () => U.addToProjectModal(ctx, { name: ent.name, kind: ent.entityType, onDone: () => load(true) }) }),
                  ent.entityType === "preset"
                    ? Button({
                        label: "Uninstall",
                        variant: "ghost",
                        icon: "trash",
                        onClick: () => {
                          close();
                          ctx.ownerPost(`Uninstall ${ent.name}`, "Remove installed preset.", "/api/v1/store/remove", { name: ent.name, kind: "preset" }, "Removed.", () => load(true));
                        },
                      })
                    : U.btn("Uninstall", () => U.uninstallAppModal(ctx, ent.name, () => load(true), "/api/v1/store/remove"), "trash", "ghost"),
                ].filter(Boolean)
              : [Button({
                  label: "Install",
                  variant: "tonal",
                  icon: "plus",
                  onClick: () => {
                    close();
                    ctx.ownerPost(`Install ${ent.name}`, `From ${ent.source}.`, "/api/v1/store/install", { name: ent.name, source: ent.source, kind: ent.entityType }, "Installed.", () => load(true));
                  },
                })]),
          }),
          renderActions: (it, { incompatible }) => {
            if (it.installed || incompatible) return null;
            return Button({
              label: "Install",
              variant: "tonal",
              icon: "plus",
              onClick: () => ctx.ownerPost(`Install ${it.name}`, `From ${it.source}.`, "/api/v1/store/install", { name: it.name, source: it.source, kind: it.entityType }, "Installed.", () => load(true)),
            });
          },
          emptyTitle: "No matches",
        });
    results.replaceChildren(...U.nodes(
      err ? U.Err(err) : false,
      ...(cat?.errors || []).filter((e) => inTab(e.source)).map((e) => U.Err(`${e.source}: ${e.error}`)),
      view,
    ));
  };
  const load = async (force = false) => {
    const mySeq = ++loadSeq;
    if (!force && cat) {
      l = false;
      drawRes();
    } else {
      l = true;
      err = "";
      drawRes();
    }
    try {
      const next = await ctx.api("/api/v1/store/catalog");
      if (mySeq !== loadSeq || !main.isConnected) return;
      cat = next;
      catCache = next;
      err = "";
    } catch (e) {
      if (mySeq !== loadSeq || !main.isConnected) return;
      if (!cat) err = e.message;
    }
    l = false;
    drawRes();
  };
  U.set(header, U.h1("Store"), U.row(Button({ label: "Sources", variant: "tonal", icon: "sliders", onClick: () => openSources(ctx, () => load(true)) }), Button({ label: "Register local", variant: "primary", icon: "plus", onClick: () => openReg(ctx, () => load(true)) })));
  main.replaceChildren(
    U.div("dg-tb", th, U.fld("dg-sq", "Search", U.el("input", { id:"dg-sq", className: "dg-i", type: "search", value: q, onInput: (e) => { q = e.target.value; U.resetScroll(); drawRes(); } }))),
    results,
  );
  load();
}

function detail(ctx, src, kind, name, header, main) {
  let curSrc = src, curKind = kind, curName = name, cat = catCache, loadSeq = 0;
  const keyOf = (x, t, n) => `${x}\0${t}\0${n}`;
  let curKey = keyOf(src, kind, name);

  const refreshCat = () => {
    catCache = null;
    cat = null;
    loadCatalog(true);
  };

  const drawHeader = () => {
    const inst = isInstalled(cat, curKind, curName);
    const actions = inst
      ? [
          curKind === "preset"
            ? U.btn("Uninstall", () => ctx.ownerPost(`Uninstall ${curName}`, "Remove installed preset.", "/api/v1/store/remove", { name: curName, kind: curKind }, "Removed.", refreshCat), "trash", "ghost")
            : U.btn("Uninstall", () => U.uninstallAppModal(ctx, curName, refreshCat, "/api/v1/store/remove"), "trash", "ghost"),
          Button({ label: "Add to project", variant: "primary", icon: "plus", onClick: () => U.addToProjectModal(ctx, { name: curName, kind: curKind }) }),
        ]
      : [
          Button({ label: "Install", variant: "primary", icon: "plus", onClick: () => ctx.ownerPost(`Install ${curName}`, `From ${curSrc}.`, "/api/v1/store/install", { name: curName, source: curSrc, kind: curKind }, "Installed.", refreshCat) }),
        ];
    U.set(header, U.crumb([["Store", "#/store"], [curSrc], [curName]], "#/store"), U.row(...actions));
  };

  const mountSplit = () => {
    const sameSrc = (x) => (src === "official" ? x === "official" : src === "local" ? x === "local" : x !== "official" && x !== "local");
    const sideItems = allCatalogItems(cat).filter((it) => sameSrc(it.source));
    const entryByKey = new Map();
    const wbItems = sideItems.map((it) => {
      const key = keyOf(it.source, it.entityType, it.name);
      entryByKey.set(key, it);
      const badges = isInstalled(cat, it.entityType, it.name)
        ? [["Installed", "primary"], [it.kind, "neutral"]]
        : [[it.kind, "neutral"]];
      return {
        key,
        icon: U.ti(it.kind),
        title: it.name,
        subtitle: it.description || it.version || it.kind,
        badges,
        tip: it.name,
      };
    });

    let wb = null;
    const renderRight = (key) => {
      const entry = entryByKey.get(key) || allCatalogItems(cat).find((it) => it.source === curSrc && it.entityType === curKind && it.name === curName);
      if (!curName) {
        wb.setRight(EmptyState({ icon: "info", title: "Not found" }));
        return;
      }
      const inst = isInstalled(cat, curKind, curName);
      const itemKind = entry?.kind || (curKind === "preset" ? "preset" : "layers");
      const badges = [[itemKind, "neutral"]];
      if (inst) badges.unshift(["Installed", "primary"]);
      const entity = {
        id: key,
        name: curName,
        entityType: curKind === "preset" ? "preset" : "app",
        kind: itemKind,
        provides: entry?.provides || [itemKind],
        version: entry?.version || "",
        source: curSrc,
        description: entry?.description || "",
        githubUrl: entry?.githubUrl || "",
        installed: inst,
        badges,
        docs: { readme: "", rules: "", skill: "" },
        settings: curKind === "preset" ? null : (entry?.meta || null),
        filesAppName: curKind === "app" && inst ? curName : "",
        storeDocSource: curSrc,
        presetOrigin: "store",
      };
      wb.setRight(EntityInspector({
        ctx,
        entity,
        onNavigate: ctx.navigate,
      }));
    };

    wb = U.splitWorkbench({
      title: src,
      subtitle: `${wbItems.length} items`,
      items: wbItems,
      selectedKey: curKey,
      empty: { icon: "search", title: "No matches" },
      urlFor: (key) => {
        const it = entryByKey.get(key);
        if (!it) return `#/store/${U.enc(curSrc)}/${U.enc(curKind)}/${U.enc(curName)}`;
        return `#/store/${U.enc(it.source)}/${U.enc(it.entityType)}/${U.enc(it.name)}`;
      },
      onSelect: (key) => {
        const it = entryByKey.get(key);
        if (it) {
          curSrc = it.source;
          curKind = it.entityType;
          curName = it.name;
        }
        curKey = key;
        drawHeader();
        renderRight(key);
      },
    });

    renderRight(curKey);
    U.set(main, wb.root);
  };

  const loadCatalog = (force = false) => {
    const mySeq = ++loadSeq;
    if (!force && cat) {
      drawHeader();
      mountSplit();
    } else {
      drawHeader();
      U.set(main, Skeleton({ lines: 5 }));
    }
    ctx.api("/api/v1/store/catalog").then((c) => {
      if (mySeq !== loadSeq || !main.isConnected) return;
      const unchanged = cat && JSON.stringify(c) === JSON.stringify(cat);
      cat = c;
      catCache = c;
      if (!unchanged) {
        drawHeader();
        mountSplit();
      }
    }).catch(() => {
      if (mySeq !== loadSeq || !main.isConnected) return;
      if (!cat) {
        drawHeader();
        mountSplit();
      }
    });
  };

  loadCatalog();
}
