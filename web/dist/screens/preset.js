import { EmptyState, Skeleton } from "../kit.js";
import { EntityInspector } from "../entity-inspector.js";
import { U } from "../app.js";

const ADAPTER_KINDS = new Set(["workspace", "forge", "tracker", "reviewer", "harness"]);

function originInfo(from) {
  if (from === "global") return ["Global", "#/global"];
  if (from === "updates") return ["Updates", "#/updates"];
  return ["Store", "#/store"];
}

function buildPresetUrl(src, ref, from, trail, itemLit = "", itemKey = "") {
  const base = itemLit && itemKey
    ? `#/preset/${U.enc(src)}/${U.enc(ref)}/${U.enc(itemLit)}/${U.enc(itemKey)}`
    : `#/preset/${U.enc(src)}/${U.enc(ref)}`;
  const qs = new URLSearchParams();
  if (from) qs.set("from", from);
  if (trail.length) qs.set("trail", trail.join(","));
  const q = qs.toString();
  return q ? `${base}?${q}` : base;
}

function classifyAppGroup(app) {
  const provs = Array.isArray(app?.provides) ? app.provides.map((p) => String(p || "").toLowerCase()) : [];
  if (provs.includes("skill")) return "Skills";
  if (provs.some((p) => ADAPTER_KINDS.has(p))) return "Adapters";
  return "Apps";
}

export function renderPreset({ ctx, route, header, main }) {
  const [, src = "", ref = "", itemLit = "", itemKey = ""] = route.parts || [];
  const from = route.query?.get("from") || "store";
  const trail = (route.query?.get("trail") || "").split(",").filter(Boolean);

  const [originLabel, originHref] = originInfo(from);
  const crumbs = [[originLabel, originHref]];
  trail.forEach((entry, idx) => {
    const [tSrc, tRef] = entry.split("|");
    if (!tSrc || !tRef) return;
    const parentTrail = trail.slice(0, idx);
    crumbs.push([tRef, buildPresetUrl(tSrc, tRef, from, parentTrail), tRef]);
  });
  crumbs.push([ref || "Preset", null, ref || "Preset"]);

  const backHref = trail.length
    ? (() => {
        const last = trail[trail.length - 1];
        const [tSrc, tRef] = last.split("|");
        return tSrc && tRef ? buildPresetUrl(tSrc, tRef, from, trail.slice(0, -1)) : originHref;
      })()
    : originHref;

  const drawHeader = () => {
    U.set(header, U.crumb(crumbs, backHref));
  };

  const urlFor = (key) => {
    if (!key || key === "__overview__") return buildPresetUrl(src, ref, from, trail);
    if (key.startsWith("preset:")) return buildPresetUrl(src, ref, from, trail, "preset", key.slice(7));
    if (key.startsWith("app:")) return buildPresetUrl(src, ref, from, trail, "app", key.slice(4));
    return buildPresetUrl(src, ref, from, trail);
  };

  let initSel = "__overview__";
  if (itemLit === "preset" && itemKey) initSel = `preset:${itemKey}`;
  else if (itemLit === "app" && itemKey) initSel = `app:${itemKey}`;

  let data = null;
  let loadSeq = 0;

  const draw = () => {
    drawHeader();
    if (!src || !ref) {
      U.set(main, U.Err("Missing preset source or reference."));
      return;
    }
    if (!data) {
      U.set(main, Skeleton({ lines: 5 }));
      return;
    }

    const nestedPresets = Array.isArray(data.presets) ? data.presets : [];
    const apps = Array.isArray(data.apps) ? data.apps : [];
    const presetByRef = new Map();
    const appByName = new Map();

    const presetRows = nestedPresets.map((p) => {
      const pRef = String(p.ref || "");
      const pSrc = String(p.source || (pRef.includes("/") ? pRef.split("/")[0] : src));
      presetByRef.set(pRef, { ...p, source: pSrc });
      return {
        key: `preset:${pRef}`,
        icon: U.ti("preset"),
        title: pRef,
        subtitle: p.version ? `v${String(p.version).replace(/^v/i, "")}` : pSrc,
        badges: p.installed ? [["Installed", "primary"]] : [],
        tip: pRef,
      };
    });

    const adapterRows = [];
    const appRows = [];
    const skillRows = [];
    for (const a of apps) {
      const aName = String(a.name || "");
      if (!aName) continue;
      appByName.set(aName, a);
      const group = classifyAppGroup(a);
      const provs = Array.isArray(a.provides) ? a.provides : [];
      const row = {
        key: `app:${aName}`,
        icon: U.ti(provs[0] || (group === "Skills" ? "skill" : "layers")),
        title: aName,
        subtitle: a.version ? `v${String(a.version).replace(/^v/i, "")}` : (provs[0] || ""),
        badges: a.installed ? [["Installed", "primary"]] : [],
        tip: aName,
      };
      if (group === "Skills") skillRows.push(row);
      else if (group === "Adapters") adapterRows.push(row);
      else appRows.push(row);
    }

    const groups = [
      { label: "Included Presets", items: presetRows },
      { label: "Adapters", items: adapterRows },
      { label: "Apps", items: appRows },
      { label: "Skills", items: skillRows },
    ];

    const openChildPreset = (childRef, childSrc) => {
      const nextTrail = [...trail, `${src}|${ref}`];
      ctx.navigate(buildPresetUrl(childSrc || src, childRef, from, nextTrail));
    };

    const pinnedRow = {
      key: "__overview__",
      icon: U.ti("preset"),
      title: ref,
      subtitle: "Overview",
      badges: data.installed ? [["Installed", "primary"]] : [],
      tip: ref,
    };

    let selectedKey = initSel;
    if (selectedKey.startsWith("preset:") && !presetByRef.has(selectedKey.slice(7))) {
      selectedKey = "__overview__";
    } else if (selectedKey.startsWith("app:") && !appByName.has(selectedKey.slice(4))) {
      selectedKey = "__overview__";
    }

    let wb = null;
    const renderRight = (key) => {
      if (key === "__overview__") {
        const entity = {
          id: `preset:${ref}`,
          name: ref,
          entityType: "preset",
          kind: "preset",
          provides: ["preset"],
          version: data.version || "",
          source: data.source || src,
          githubUrl: data.github_url || "",
          installed: Boolean(data.installed),
          badges: data.installed ? [["Installed", "primary"]] : [],
          docs: { readme: data.readme || "", rules: data.agents_md || "", skill: "" },
          settings: data.config || {},
          storeDocSource: data.source || src,
          hideOpenPreset: true,
          onOpenPreset: openChildPreset,
        };
        wb.setRight(EntityInspector({ ctx, entity, actions: [], onNavigate: ctx.navigate }));
        return;
      }

      if (key.startsWith("preset:")) {
        const pRef = key.slice(7);
        const p = presetByRef.get(pRef);
        if (!p) {
          wb.setRight(EmptyState({ icon: "info", title: "Preset not found" }));
          return;
        }
        const entity = {
          id: key,
          name: pRef,
          entityType: "preset",
          kind: "preset",
          provides: ["preset"],
          version: p.version || "",
          source: p.source || src,
          githubUrl: p.github_url || "",
          installed: Boolean(p.installed),
          badges: p.installed ? [["Installed", "primary"]] : [],
          docs: { readme: "", rules: "", skill: "" },
          storeDocSource: p.source || src,
          onOpenPreset: openChildPreset,
        };
        const actions = [
          U.btn("Open preset", () => openChildPreset(pRef, p.source || src), "layers", "tonal"),
        ];
        wb.setRight(EntityInspector({ ctx, entity, actions, onNavigate: ctx.navigate }));
        return;
      }

      if (key.startsWith("app:")) {
        const aName = key.slice(4);
        const a = appByName.get(aName);
        if (!a) {
          wb.setRight(EmptyState({ icon: "info", title: "App not found" }));
          return;
        }
        const provs = Array.isArray(a.provides) ? a.provides : [];
        const entity = {
          id: key,
          name: aName,
          entityType: "app",
          kind: provs[0] || "layers",
          provides: provs,
          version: a.version || "",
          source: a.source || src,
          description: a.description || "",
          githubUrl: a.github_url || "",
          installed: Boolean(a.installed),
          badges: a.installed ? [["Installed", "primary"]] : [],
          docs: {
            readme: a.readme || "",
            rules: a.agents_md || "",
            skill: a.skill_md || "",
          },
          settings: a.config !== undefined ? a.config : {},
          filesAppName: a.installed ? aName : "",
          storeDocSource: a.source || src,
        };
        wb.setRight(EntityInspector({ ctx, entity, actions: [], onNavigate: ctx.navigate }));
        return;
      }

      wb.setRight(EmptyState({ icon: "info", title: "Select an item" }));
    };

    wb = U.splitWorkbench({
      title: ref,
      subtitle: `${nestedPresets.length} presets · ${apps.length} apps`,
      pinnedRow,
      groups,
      selectedKey,
      empty: { icon: U.ti("preset"), title: "Empty preset" },
      urlFor,
      onSelect: (key) => {
        renderRight(key);
      },
    });
    renderRight(selectedKey);
    U.set(main, wb.root);
  };

  const load = async () => {
    const mySeq = ++loadSeq;
    drawHeader();
    if (!src || !ref) {
      U.set(main, U.Err("Missing preset source or reference."));
      return;
    }
    U.set(main, Skeleton({ lines: 5 }));
    try {
      const next = await ctx.api(`/api/v1/presets/inspect?ref=${U.enc(ref)}&source=${U.enc(src)}`);
      if (mySeq !== loadSeq || !main.isConnected) return;
      data = next;
      draw();
    } catch (e) {
      if (mySeq !== loadSeq || !main.isConnected) return;
      U.set(main, U.Err(e.message));
    }
  };

  load();
}
