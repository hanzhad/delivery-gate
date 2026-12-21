import { Button, EmptyState, Skeleton } from "../kit.js";
import { EntityInspector } from "../entity-inspector.js";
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

function isInstalled(cat, kind, name) {
  const list = kind === "preset" ? (cat?.installed_presets || []) : (cat?.installed_apps || []);
  return list.includes(name);
}

function allCatalogItems(cat) {
  return [
    ...(cat?.apps || []).map((a) => ({
      name: a.name,
      source: a.source,
      entityType: "app",
      kind: a.kind || a.meta?.provides?.[0] || "layers",
      provides: Array.isArray(a.meta?.provides) ? a.meta.provides : [a.kind || "layers"],
      version: a.version || "",
      description: a.meta?.description || "",
      githubUrl: a.github_url || "",
      meta: a.meta || null,
    })),
    ...(cat?.presets || []).map((p) => ({
      name: p.ref,
      source: p.source,
      entityType: "preset",
      kind: "preset",
      provides: ["preset"],
      version: p.version || "",
      description: p.meta?.description || "",
      githubUrl: p.github_url || "",
      meta: p.meta || null,
    })),
  ].sort((a, b) => String(a.source).localeCompare(String(b.source)) || String(a.name).localeCompare(String(b.name)));
}

function catalog(ctx, header, main) {
  let l = !catCache, s = false, tab = "official", q = "", tf = "all", cat = catCache, err = "", loadSeq = 0;
  const th = U.div(""), results = U.div("dg-scroll-list dg-scroll-list--full");
  const drawRes=() => {
    const all = allCatalogItems(cat);
    const inTab = (x) => (tab === "official" ? x === "official" : tab === "local" ? x === "local" : x !== "official" && x !== "local");
    const items = all.filter((it) => inTab(it.source) && (tf === "all" || it.kind === tf) && (!q || it.name.toLowerCase().includes(q.toLowerCase())));
    U.set(th, U.tabs("Sources", tab, [["official", "Official"], ["private", "My Repos (Private)"], ["local", "Local"]], (id) => { tab = id; drawRes(); }));
    results.replaceChildren(...U.nodes(
      err ? U.Err(err) : false,
      ...(cat?.errors || []).filter((e) => inTab(e.source)).map((e) => U.Err(`${e.source}: ${e.error}`)),
      U.listState(l, s, items, { icon: "search", title: "No matches" }, (it) => {
        const badges = [[it.kind, "neutral"], [it.source, it.source === "official" ? "primary" : "secondary"]];
        if (isInstalled(cat, it.entityType, it.name)) badges.unshift(["Installed", "primary"]);
        return U.itemRow(U.ti(it.kind), it.name, it.description || it.version || it.kind, badges, () => ctx.navigate(`#/store/${U.enc(it.source)}/${U.enc(it.entityType)}/${U.enc(it.name)}`));
      }),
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
  U.set(header, U.h1("Store"), Button({ label: "Register local", variant: "primary", icon: "plus", onClick: () => openReg(ctx, () => load(true)) }));
  main.replaceChildren(
    U.div("dg-tb", th, U.row(
      U.fld("dg-sq", "Search", U.el("input", { id:"dg-sq", className: "dg-i", type: "search", value: q, onInput: (e) => { q = e.target.value; U.resetScroll(); drawRes(); } })),
      U.fld("dg-st", "Type", U.el("select", { id: "dg-st", className: "dg-i", value: tf, onChange: (e) => { tf = e.target.value; U.resetScroll(); drawRes(); } },
        ["all", "skill", "guard", "preset", "reviewer", "forge", "tracker", "workspace", "hooks", "harness"].map((v) => U.el("option", { value: v }, v === "all" ? "All" : v)))),
    )),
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
          curKind !== "preset" ? U.btn("Uninstall", () => U.uninstallAppModal(ctx, curName, refreshCat, "/api/v1/store/remove"), "trash", "ghost") : null,
          Button({ label: "Add to project", variant: "primary", icon: "plus", onClick: () => U.addToProjectModal(ctx, { name: curName, kind: curKind }) }),
        ]
      : [
          curKind !== "preset" ? Button({ label: "Install", variant: "primary", icon: "plus", onClick: () => ctx.ownerPost(`Install ${curName}`, `From ${curSrc}.`, "/api/v1/store/install", { name: curName, source: curSrc }, "Installed.", refreshCat) }) : null,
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
        settings: entry?.meta || (curKind === "preset" ? {} : null),
        filesAppName: curKind === "app" && inst ? curName : "",
        storeDocSource: curSrc,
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
