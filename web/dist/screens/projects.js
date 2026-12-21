import { Icon } from "../icons.js";
import { Button, CodeWell, EmptyState, Skeleton } from "../kit.js";
import { EntityInspector } from "../entity-inspector.js";
import { U } from "../app.js";

const cache = { ins: new Map(), cfg: new Map() };
const ADAPTER_KINDS = new Set(["workspace", "forge", "tracker", "harness"]);

export function renderProjects({ ctx, route, header, main }) {
  const [, slug, s, item] = route.parts;
  if (!slug) return list(ctx, header, main);
  return detail(ctx, slug, s === "item" && item ? item : "", header, main);
}

function list(ctx, header, main) {
  let l = true, s = false, rows = [], err = "";
  const open = () => ctx.openModal({ title: "Connect project", subtitle: "Run in repo root.", body: CodeWell({ code: "delivery-gate init", language: "bash" }), footer: [U.btn("Close", () => ctx.closeModal(), null, "ghost"), U.btn("Refresh", () => { ctx.closeModal(); load(); }, "refresh")] });
  const draw = () => {
    U.set(header, U.h1("Projects"), Button({ label: "Connect project", variant: "primary", icon: "plus", onClick: open }));
    U.set(main, err ? U.Err(err) : null, U.div("dg-scroll-list dg-scroll-list--full", U.listState(l, s, rows, { icon: "layers", title: "No projects" }, (p) => U.itemRow("layers", U.projName(p.project_slug, p.project_root), p.project_root, [["Connected", "primary", "Active delivery-gate project"]], () => ctx.navigate(`#/projects/${U.enc(p.project_slug)}`), p.project_slug || p.project_root))));
  };
  const load = async () => { l = true; err = ""; draw(); try { rows = ((await ctx.api("/api/v1/projects")).projects || []).sort((a, b) => U.projName(a.project_slug, a.project_root).localeCompare(U.projName(b.project_slug, b.project_root))); } catch (x) { err = x.message; } l = false; draw(); };
  load();
}

function appBadges(a) {
  const on = a.enabled !== false;
  const st = on ? ["Enabled", "primary", "Enabled in this project"] : ["Disabled", "neutral", "Disabled in this project"];
  if (a.overridden) return [st, ["Overridden", "secondary", "Overridden in project config"]];
  return [st, a.origin === "preset" ? ["Preset", "neutral", "Inherited from preset"] : ["Project", "neutral", "Configured in project"]];
}

function groupProjectItems(ins, onToggleApp) {
  const cmp = (a, b) => String(a.title).localeCompare(String(b.title));
  const seen = new Set();
  const presets = [];
  for (const p of ins?.presets || []) {
    const key = `preset:${p.ref}`;
    if (seen.has(key)) continue;
    seen.add(key);
    presets.push({
      key, icon: U.ti("preset"), title: p.ref, subtitle: p.source || "preset",
      badges: [["Preset", "primary", "Active project preset"]],
    });
  }
  presets.sort(cmp);
  const adapters = [], apps = [], skills = [];
  for (const a of ins?.apps || []) {
    const key = `app:${a.name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const provs = Array.isArray(a.provides) ? a.provides : [];
    const k = provs[0] || "layers";
    const row = {
      key, icon: U.ti(k), title: a.name, subtitle: a.description || k, badges: appBadges(a),
      trailing: onToggleApp ? U.toggleSwitch({
        checked: a.enabled !== false,
        label: `Toggle ${a.name}`,
        onToggle: (next) => onToggleApp(a.name, next),
      }) : null,
    };
    if (provs.some((x) => ADAPTER_KINDS.has(x))) adapters.push(row);
    else if (provs.includes("skill")) skills.push(row);
    else apps.push(row);
  }
  adapters.sort(cmp); apps.sort(cmp); skills.sort(cmp);
  return [
    { label: "Presets", items: presets },
    { label: "Adapters", items: adapters },
    { label: "Apps", items: apps },
    { label: "Skills", items: skills },
  ];
}

function dedupEnv(list) {
  const m = new Map();
  for (const k of list || []) {
    const prev = m.get(k.key);
    m.set(k.key, { key: k.key, present: Boolean(prev?.present || k.present) });
  }
  return Array.from(m.values());
}

function envStrip(list) {
  const env = dedupEnv(list);
  const setCount = env.filter((k) => k.present).length;
  const meta = env.length ? `${setCount}/${env.length} set (presence only)` : "None";
  const body = env.length
    ? U.div("dg-p", env.map((k) => U.bdg(`${k.key}: ${k.present ? "set" : "missing"}`, k.present ? "primary" : "secondary", k.present ? "check" : "info")))
    : U.sub("No .env keys configured.");
  return U.el("details", { className: "dg-disclosure" },
    U.el("summary", { className: "dg-disclosure-trigger" },
      U.el("span", { className: "dg-disclosure-label" }, ".env keys"),
      U.el("span", { className: "dg-disclosure-val" }, meta)),
    U.div("dg-disclosure-body", body));
}

function detail(ctx, slug, initialItem, header, main) {
  let curKey = initialItem || "__config__", ins = cache.ins.get(slug) || null, cfgData = cache.cfg.get(slug) || null, err = "", wb = null, configBannerDismissed = false;
  const e = U.enc(slug), p = `/api/v1/projects/${e}`, title = U.projName(slug);

  const keyToName = (k) => String(k || "").replace(/^(?:preset|app):/, "");
  const normalizeKey = (raw) => {
    if (!raw || raw === "__config__") return "__config__";
    if (raw.startsWith("preset:") || raw.startsWith("app:")) return raw;
    if ((ins?.presets || []).some((x) => x.ref === raw)) return `preset:${raw}`;
    if ((ins?.apps || []).some((a) => a.name === raw)) return `app:${raw}`;
    return raw;
  };
  const resolveItem = (key) => {
    if (!key || key === "__config__") return null;
    if (key.startsWith("preset:")) {
      const ref = key.slice(7);
      const pr = (ins?.presets || []).find((x) => x.ref === ref);
      return pr ? { ...pr, name: pr.ref, provides: ["preset"], isPreset: true } : null;
    }
    const nm = key.startsWith("app:") ? key.slice(4) : key;
    const app = (ins?.apps || []).find((a) => a.name === nm);
    if (app) return app;
    const pr = (ins?.presets || []).find((x) => x.ref === nm);
    return pr ? { ...pr, name: pr.ref, provides: ["preset"], isPreset: true } : null;
  };

  const drawHeader = () => {
    const isItem = curKey && curKey !== "__config__";
    const crumbs = isItem ? [["Projects", "#/projects"], [title, `#/projects/${e}`, slug], [keyToName(curKey)]] : [["Projects", "#/projects"], [title, null, slug]];
    U.set(header, U.crumb(crumbs, "#/projects"), U.row(
      U.btn("Sync rules", async () => { try { await ctx.api(`${p}/rules-sync`, { method: "POST" }); ctx.toast("Synced."); } catch (x) { ctx.toast(x.message); } }, "refresh", "ghost")));
  };

  const drawRight = () => {
    if (!wb) return;
    if (curKey === "__config__") {
      const cfgErr = String(ins?.config_error || cfgData?.config_error || "");
      if (cfgErr && !configBannerDismissed) {
        wb.setRight(U.el("div", { className: "dg-eb", role: "alert" },
          Icon("alert-triangle", { size: 18 }),
          U.el("span", {}, cfgErr),
          Button({ label: "Open config", variant: "tonal", icon: "edit", onClick: () => { configBannerDismissed = true; drawRight(); } })));
        return;
      }
      const editor = U.configEditor(ctx, {
        title: `${title} config`,
        subtitle: "Form, Raw JSON, Resolved.",
        getUrl: `${p}/config`,
        rawKey: "raw",
        saveUrl: `${p}/config`,
        valUrl: `${p}/config/validate`,
        projectSlug: slug,
        initialData: cfgData,
        onSaved: () => { configBannerDismissed = false; cache.ins.delete(slug); cache.cfg.delete(slug); reload(); },
      });
      if (cfgErr) {
        const rawTab = Array.from(editor.querySelectorAll('[role="tab"]')).find((b) => b.textContent === "Raw JSON");
        if (rawTab) rawTab.click();
      }
      wb.setRight(
        cfgErr ? U.Err(cfgErr) : null,
        editor,
        envStrip(ins?.env_status));
      return;
    }
    const item = resolveItem(curKey);
    if (!item) { wb.setRight(EmptyState({ icon: "info", title: "Not found" })); return; }
    const presets = ins?.presets || [];
    const cfgBtn = U.btn("Project config", () => wb.select("__config__"), "sliders", "ghost");
    if (item.isPreset) {
      const entity = {
        id: curKey,
        name: item.name,
        entityType: "preset",
        kind: "preset",
        provides: ["preset"],
        version: item.version || "",
        source: item.source || "",
        description: item.description || "",
        githubUrl: item.github_url || "",
        installed: true,
        badges: [],
        docs: { readme: item.readme || "", rules: item.agents_md || "", skill: "" },
        settings: item.config || { ref: item.ref, source: item.source },
        settingsActions: [U.btn("Edit preset", () => ctx.navigate("#/store"), "external-link", "tonal")],
        settingsBanner: U.div("dg-hb", Icon("info", { size: 16 }), "Push to GitHub after editing personal presets."),
      };
      wb.setRight(EntityInspector({ ctx, entity, actions: [cfgBtn], projectSlug: slug, onNavigate: ctx.navigate }));
      return;
    }
    const k = item.provides?.[0] || "layers";
    const badges = [
      [item.enabled !== false ? "Enabled" : "Disabled", item.enabled !== false ? "primary" : "neutral"],
    ];
    if (item.overridden) badges.push(["Overridden", "secondary"]);
    const entity = {
      id: curKey,
      name: item.name,
      entityType: "app",
      kind: k,
      provides: item.provides || [],
      version: item.version || "",
      source: item.source || "",
      description: item.description || "",
      githubUrl: item.github_url || "",
      installed: true,
      badges,
      docs: { readme: item.readme || "", rules: item.agents_md || "", skill: item.skill_md || "" },
      settings: { enabled: item.enabled !== false, origin: item.origin || "project", overridden: Boolean(item.overridden), config: item.config || {}, raw_config: item.raw_config || null },
      settingsActions: [
        U.btn("Override in this project", () => wb.select("__config__"), "edit", "tonal"),
        U.btn("Edit preset", () => ctx.navigate("#/store"), "external-link", "ghost"),
      ],
      settingsBanner: presets.length ? U.div("dg-hb", Icon("info", { size: 16 }), "Push to GitHub after editing personal presets.") : null,
      filesAppName: item.name,
    };
    const appOn = item.enabled !== false;
    const toggleBtn = U.btn(appOn ? "Disable" : "Enable", () => toggleProjectApp(item.name, !appOn), appOn ? "alert-triangle" : "check-circle", "tonal");
    wb.setRight(EntityInspector({ ctx, entity, actions: [toggleBtn, cfgBtn], projectSlug: slug, onNavigate: ctx.navigate }));
  };

  const toggleProjectApp = async (name, nextEnabled) => {
    try {
      await ctx.api(`${p}/apps/${U.enc(name)}/toggle`, {
        method: "POST",
        body: { enabled: Boolean(nextEnabled), confirm_owner: true },
      });
      ctx.toast(`${name} ${nextEnabled ? "enabled" : "disabled"}.`);
      cache.ins.delete(slug);
      cache.cfg.delete(slug);
      reload();
    } catch (x) {
      ctx.toast(x.message);
    }
  };

  const mountSplit = () => {
    curKey = normalizeKey(curKey);
    const groups = groupProjectItems(ins, toggleProjectApp);
    const total = groups.reduce((n, g) => n + g.items.length, 0);
    wb = U.splitWorkbench({
      title: "Installed",
      subtitle: `${total} configured`,
      pinnedRow: { key: "__config__", icon: "sliders", title: "Project configuration", subtitle: "Form, Raw JSON, Resolved" },
      groups,
      selectedKey: curKey,
      empty: { icon: "layers", title: "No items" },
      urlFor: (key) => (key === "__config__" ? `#/projects/${e}` : `#/projects/${e}/item/${U.enc(key)}`),
      onSelect: (key) => {
        curKey = key;
        drawHeader();
        drawRight();
      },
    });
    drawHeader();
    drawRight();
    U.set(main, wb.root);
  };

  const reload = () => {
    Promise.all([ctx.api(`${p}/inspector`), ctx.api(`${p}/config`).catch(() => null)]).then(([i, cfg]) => {
      ins = i; cfgData = cfg; cache.ins.set(slug, i); if (cfg) cache.cfg.set(slug, cfg);
      mountSplit();
    }).catch((x) => { err = x.message; U.set(main, U.Err(err)); });
  };

  drawHeader();
  if (ins && cfgData) { mountSplit(); return; }
  U.set(main, Skeleton({ lines: 5 }));
  reload();
}