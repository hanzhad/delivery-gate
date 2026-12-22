import { EmptyState, Skeleton } from "../kit.js";
import { EntityInspector } from "../entity-inspector.js";
import { U } from "../app.js";

const ADAPTER_KINDS = new Set(["workspace", "forge", "tracker", "harness"]);
const ORIGINS = {
  store: ["Store", "#/store"],
  global: ["Global", "#/global"],
  projects: ["Projects", "#/projects"],
  updates: ["Installed", "#/updates"],
};

function parseTrailEntry(entry, fallbackSrc) {
  const idx = entry.indexOf("::");
  if (idx > 0) return { source: entry.slice(0, idx), ref: entry.slice(idx + 2) };
  return { source: fallbackSrc, ref: entry };
}

function buildPresetUrl(src, ref, from, trail, item = "") {
  const qs = new URLSearchParams();
  if (from) qs.set("from", from);
  if (trail.length) qs.set("trail", trail.join(","));
  if (item && item !== "__overview__") qs.set("item", item);
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return `#/preset/${U.enc(src)}/${U.enc(ref)}${suffix}`;
}

function groupPresetItems(data) {
  const cmp = (a, b) => String(a.title).localeCompare(String(b.title));
  const includedPresets = (Array.isArray(data?.presets) ? data.presets : [])
    .map((pRef) => ({
      key: `preset:${pRef}`,
      icon: U.ti("preset"),
      title: pRef,
      subtitle: "Included preset",
      badges: [["Preset", "neutral"]],
    }))
    .sort(cmp);

  const adapters = [];
  const apps = [];
  const skills = [];
  for (const a of Array.isArray(data?.apps) ? data.apps : []) {
    const provs = Array.isArray(a?.provides) ? a.provides : [];
    const k = provs[0] || "layers";
    const badges = [
      [a.enabled !== false ? "Enabled" : "Disabled", a.enabled !== false ? "primary" : "neutral"],
    ];
    if (!a.installed) badges.push(["Not installed", "secondary"]);
    const row = {
      key: `app:${a.name}`,
      icon: U.ti(k),
      title: a.name,
      subtitle: a.description || k,
      badges,
    };
    if (provs.some((x) => ADAPTER_KINDS.has(x))) adapters.push(row);
    else if (provs.includes("skill")) skills.push(row);
    else apps.push(row);
  }
  adapters.sort(cmp);
  apps.sort(cmp);
  skills.sort(cmp);

  return [
    { label: "Included Presets", items: includedPresets },
    { label: "Adapters", items: adapters },
    { label: "Apps", items: apps },
    { label: "Skills", items: skills },
  ];
}

export function renderPreset({ ctx, route, header, main }) {
  const src = route?.parts?.[1] || "official";
  const ref = route?.parts?.length >= 4
    ? `${route.parts[2]}/${route.parts.slice(3).join("/")}`
    : (route?.parts?.[2] || "");
  const query = route?.query || new URLSearchParams();
  const from = query.get("from") || "";
  const trailRaw = query.get("trail") || "";
  const trail = trailRaw.split(",").map((s) => s.trim()).filter(Boolean);
  let curKey = query.get("item") || "__overview__";
  let data = null;
  let loadSeq = 0;

  const urlFor = (key) => buildPresetUrl(src, ref, from, trail, key);

  const drawHeader = () => {
    const crumbs = [];
    if (ORIGINS[from]) crumbs.push(ORIGINS[from]);
    trail.forEach((entry, idx) => {
      const parent = parseTrailEntry(entry, src);
      const href = buildPresetUrl(parent.source, parent.ref, from, trail.slice(0, idx));
      crumbs.push([parent.ref, href, parent.ref]);
    });
    crumbs.push([ref || "Preset", null, ref || "Preset"]);
    const back = crumbs.length > 1 ? crumbs[crumbs.length - 2][1] : "";
    const actions = [
      data?.source || src
        ? U.btn("Open in Store", () => ctx.navigate(`#/store/${U.enc(data?.source || src)}/preset/${U.enc(ref)}`), "external-link", "ghost")
        : null,
    ].filter(Boolean);
    U.set(header, U.crumb(crumbs, back || ""), U.row(...actions));
  };

  const mountWorkbench = () => {
    drawHeader();
    const groups = groupPresetItems(data);
    const total = groups.reduce((n, g) => n + g.items.length, 0);
    const appByName = new Map((Array.isArray(data?.apps) ? data.apps : []).map((a) => [a.name, a]));
    const nextTrail = [...trail, `${data?.source || src}::${ref}`];
    let wb = null;

    const renderRight = (key) => {
      if (key === "__overview__") {
        const entity = {
          id: `preset:${ref}`,
          name: ref,
          entityType: "preset",
          kind: "preset",
          provides: ["preset"],
          version: data?.version || "",
          source: data?.source || src,
          githubUrl: data?.github_url || "",
          installed: Boolean(data?.installed),
          badges: [[data?.installed ? "Installed" : "Catalog", data?.installed ? "primary" : "neutral"]],
          docs: { readme: data?.readme || "", rules: data?.agents_md || "", skill: "" },
          settings: data?.config || {},
          storeDocSource: data?.source || src,
          presetOrigin: from,
          presetTrail: trail,
          hideOpenPreset: true,
        };
        wb.setRight(EntityInspector({
          ctx,
          entity,
          hideOpenPreset: true,
          onNavigate: ctx.navigate,
        }));
        return;
      }

      if (key.startsWith("preset:")) {
        const childRef = key.slice(7);
        const childSrc = childRef.includes("/") ? childRef.split("/")[0] : (data?.source || src);
        const entity = {
          id: key,
          name: childRef,
          entityType: "preset",
          kind: "preset",
          provides: ["preset"],
          source: childSrc,
          installed: false,
          badges: [["Preset", "neutral"]],
          docs: { readme: "", rules: "", skill: "" },
          settings: null,
          storeDocSource: childSrc,
          presetOrigin: from,
          presetTrail: nextTrail,
        };
        wb.setRight(EntityInspector({
          ctx,
          entity,
          onNavigate: ctx.navigate,
        }));
        return;
      }

      const appName = key.startsWith("app:") ? key.slice(4) : key;
      const app = appByName.get(appName);
      if (!app) {
        wb.setRight(EmptyState({ icon: "info", title: "Not found", description: `No item named "${appName}".` }));
        return;
      }
      const provs = Array.isArray(app.provides) ? app.provides : [];
      const k = provs[0] || "layers";
      const badges = [[app.enabled !== false ? "Enabled" : "Disabled", app.enabled !== false ? "primary" : "neutral"]];
      if (!app.installed) badges.push(["Not installed", "secondary"]);
      const entity = {
        id: key,
        name: app.name,
        entityType: "app",
        kind: k,
        provides: provs.length ? provs : [k],
        version: app.version || "",
        source: app.source || "",
        description: app.description || "",
        githubUrl: app.github_url || "",
        installed: Boolean(app.installed),
        filesAppName: app.installed ? app.name : "",
        badges,
        docs: { readme: app.readme || "", rules: app.agents_md || "", skill: app.skill_md || "" },
        settings: app.config || {},
      };
      wb.setRight(EntityInspector({
        ctx,
        entity,
        onNavigate: ctx.navigate,
      }));
    };

    wb = U.splitWorkbench({
      title: ref || "Preset",
      subtitle: `${total} items`,
      pinnedRow: {
        key: "__overview__",
        icon: U.ti("preset"),
        title: "Preset overview",
        subtitle: data?.version ? `v${data.version}` : (data?.source || src),
        badges: [],
      },
      groups,
      selectedKey: curKey,
      empty: { icon: U.ti("preset"), title: "Empty preset" },
      urlFor,
      onSelect: (key) => {
        curKey = key;
        renderRight(key);
      },
    });
    renderRight(curKey);
    U.set(main, wb.root);
  };

  drawHeader();
  if (!ref) {
    U.set(main, EmptyState({ icon: U.ti("preset"), title: "Missing preset reference" }));
    return;
  }

  U.set(main, Skeleton({ lines: 5 }));
  const mySeq = ++loadSeq;
  const qs = new URLSearchParams({ ref });
  if (src) qs.set("source", src);
  ctx.api(`/api/v1/presets/inspect?${qs.toString()}`).then((res) => {
    if (mySeq !== loadSeq || !main.isConnected) return;
    data = res;
    mountWorkbench();
  }).catch((e) => {
    if (mySeq !== loadSeq || !main.isConnected) return;
    U.set(main, U.Err(e.message));
  });
}
