import { Icon } from "../icons.js";
import { Button, CodeWell, EmptyState, Skeleton } from "../kit.js";
import { EntityInspector } from "../entity-inspector.js";
import { EnvManager, openMissingEnvModal } from "../env-manager.js";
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
  const openPathModal = () => {
    const input = U.el("input", {
      id: "dg-init-path",
      className: "dg-input",
      type: "text",
      placeholder: "/path/to/project",
      autocomplete: "off",
      "aria-label": "Project directory path",
    });
    const connectBtn = Button({
      label: "Connect",
      variant: "primary",
      onClick: async () => {
        const path = input.value.trim();
        if (!path) {
          ctx.toast("Enter a project directory path.");
          input.focus();
          return;
        }
        connectBtn.disabled = true;
        try {
          const initRes = await ctx.api("/api/v1/projects/init", {
            method: "POST",
            body: { path, confirm_owner: true },
          });
          ctx.closeModal();
          ctx.toast("Project connected.");
          await load();
          if (initRes?.project_slug) ctx.navigate(`#/projects/${U.enc(initRes.project_slug)}`);
        } catch (x) {
          ctx.toast(x.message);
        } finally {
          connectBtn.disabled = false;
        }
      },
    });
    const body = U.stk(
      U.fld("dg-init-path", "Project folder path", input),
      U.sub("Or run in your repository root:"),
      CodeWell({ code: "delivery-gate init", language: "bash" }),
    );
    ctx.openModal({
      title: "Connect project",
      subtitle: "Enter a local repository path to initialize and connect.",
      body,
      footer: [U.btn("Close", () => ctx.closeModal(), null, "ghost"), connectBtn],
    });
  };
  const open = async () => {
    let caps = {};
    try {
      caps = await ctx.getCapabilities();
    } catch (_) {
      caps = {};
    }
    if (caps?.pick_directory) {
      try {
        const pickRes = await ctx.api("/api/v1/projects/pick", {
          method: "POST",
          body: { confirm_owner: true },
        });
        if (pickRes?.cancelled || !pickRes?.path) return;
        const initRes = await ctx.api("/api/v1/projects/init", {
          method: "POST",
          body: { path: pickRes.path, confirm_owner: true },
        });
        ctx.toast("Project connected.");
        await load();
        if (initRes?.project_slug) ctx.navigate(`#/projects/${U.enc(initRes.project_slug)}`);
      } catch (x) {
        ctx.toast(x.message);
      }
      return;
    }
    openPathModal();
  };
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
  const badges = [st];
  if (a.overridden) badges.push(["Overridden", "secondary", "Overridden in project config"]);
  else badges.push(a.origin === "preset" ? ["Preset", "neutral", "Inherited from preset"] : ["Project", "neutral", "Configured in project"]);
  if (Array.isArray(a.missing_env_keys) && a.missing_env_keys.length > 0) {
    badges.push([`${a.missing_env_keys.length} missing env`, "error", `Missing .env keys: ${a.missing_env_keys.join(", ")}`]);
  }
  return badges;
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

function envStrip(ctx, slug, list, onSaved, { envFile, prefillKeys, envPrefixes } = {}) {
  const env = dedupEnv(list).map((k) => ({ ...k, tone: k.present ? "primary" : "secondary" }));
  const setCount = env.filter((k) => k.present).length;
  const meta = env.length ? `${setCount}/${env.length} set (presence only)` : "None";
  const body = EnvManager
    ? EnvManager(ctx, {
        saveUrl: `/api/v1/projects/${U.enc(slug)}/env`,
        scope: "project",
        envStatus: list,
        envFile,
        prefillKeys,
        envPrefixes,
        onSaved,
      })
    : U.envEditor(ctx, {
        saveUrl: `/api/v1/projects/${U.enc(slug)}/env`,
        envStatus: env,
        onSaved,
      });
  const open = Array.isArray(prefillKeys) && prefillKeys.length > 0;
  return U.el("details", { className: "dg-disclosure", open },
    U.el("summary", { className: "dg-disclosure-trigger" },
      U.el("span", { className: "dg-disclosure-label" }, ".env keys"),
      U.el("span", { className: "dg-disclosure-val" }, meta)),
    U.div("dg-disclosure-body", body));
}

function openAddAppsModal(ctx, { title, p, ins, onAdded }) {
  let cancelled = false;
  const loadingBody = U.div("dg-modal-pick-loading", Skeleton({ lines: 4 }));
  const isActive = () => !cancelled && loadingBody.isConnected;
  ctx.openModal({
    title: `Add apps to ${title}`,
    subtitle: "Loading installed apps...",
    body: loadingBody,
    footer: [U.btn("Cancel", () => { cancelled = true; ctx.closeModal(); }, null, "ghost")],
  });
  Promise.all([
    ctx.api("/api/v1/global"),
    ins ? Promise.resolve(ins) : ctx.api(`${p}/inspector`),
  ]).then(([g, projIns]) => {
    if (!isActive()) return;
    const seen = new Set();
    const list = (Array.isArray(g?.installed_apps) ? g.installed_apps : []).filter((a) => {
      const n = String(a?.name || "");
      if (!n || seen.has(n)) return false;
      seen.add(n);
      return true;
    }).sort((a, b) => String(a.name).localeCompare(String(b.name)));
    if (!list.length) {
      ctx.openModal({
        title: `Add apps to ${title}`,
        subtitle: "No installed apps available.",
        body: EmptyState({ icon: "layers", title: "No installed apps" }),
        footer: [
          U.btn("Close", () => ctx.closeModal(), null, "ghost"),
          U.btn("Open Store", () => { ctx.closeModal(); ctx.navigate("#/store"); }, "external-link", "tonal"),
        ],
      });
      return;
    }
    const present = new Set((projIns?.apps || []).map((a) => String(a.name || "").toLowerCase()));
    const selected = new Set();
    const submitBtn = Button({
      label: "Add",
      variant: "primary",
      icon: "plus",
      disabled: true,
      onClick: async () => {
        const chosen = list.filter((a) => selected.has(a.name));
        if (!chosen.length) return;
        ctx.closeModal();
        const results = await Promise.allSettled(chosen.map(async (a) => {
          await ctx.api(`${p}/apps/add`, {
            method: "POST",
            body: { name: a.name, kind: "app", confirm_owner: true },
          });
          return a.name;
        }));
        const ok = [];
        const failed = [];
        results.forEach((r, i) => {
          if (r.status === "fulfilled") ok.push(chosen[i].name);
          else failed.push(`${chosen[i].name}: ${r.reason?.message || String(r.reason || "failed")}`);
        });
        if (failed.length && ok.length) {
          ctx.toast(`Added ${ok.length} (${ok.join(", ")}); failed ${failed.length}: ${failed.join("; ")}`);
        } else if (failed.length) {
          ctx.toast(`Failed to add apps: ${failed.join("; ")}`);
        } else {
          ctx.toast(`Added ${ok.join(", ")} to ${title}.`);
        }
        if (ok.length && onAdded) onAdded();
      },
    });
    const syncSubmit = () => {
      const n = selected.size;
      const lbl = n === 0 ? "Add" : n === 1 ? "Add 1 app" : `Add ${n} apps`;
      submitBtn.disabled = n === 0;
      U.set(submitBtn, Icon("plus", { size: 16 }), lbl);
    };
    const rowEntries = list.map((a) => {
      const added = present.has(String(a.name || "").toLowerCase());
      const sub = a.description || (a.version ? `v${a.version}` : a.source || a.kind || "");
      const cb = U.el("input", {
        type: "checkbox",
        className: "dg-proj-pick-cb",
        disabled: added,
        checked: added,
        onChange: (ev) => {
          if (ev.target.checked) selected.add(a.name);
          else selected.delete(a.name);
          syncSubmit();
        },
      });
      const rowEl = U.el("label", { className: `dg-proj-pick-row${added ? " dg-proj-pick-row--added" : ""}` },
        cb,
        U.div("dg-proj-pick-meta",
          U.el("span", { className: "dg-proj-pick-name" }, a.name),
          sub ? U.el("span", { className: "dg-proj-pick-sub" }, sub) : null,
        ),
        added ? U.bdg("Added", "primary", "check-circle") : null,
      );
      const searchText = [a.name, a.description, a.source, a.kind].filter(Boolean).join(" ").toLowerCase();
      return { rowEl, searchText };
    });
    const noMatchEl = EmptyState({ icon: "search", title: "No matching apps" });
    noMatchEl.hidden = true;
    const checklist = U.div("dg-proj-pick", rowEntries.map((r) => r.rowEl), noMatchEl);
    const searchBar = U.div("dg-side-search", Icon("search", { size: 15 }), U.el("input", {
      type: "search",
      placeholder: "Search apps...",
      "aria-label": "Search apps",
      onInput: (ev) => {
        const q = String(ev.target.value || "").trim().toLowerCase();
        let matched = 0;
        for (const r of rowEntries) {
          const match = !q || r.searchText.includes(q);
          r.rowEl.hidden = !match;
          if (match) matched++;
        }
        noMatchEl.hidden = matched > 0;
      },
    }));
    ctx.openModal({
      title: `Add apps to ${title}`,
      subtitle: "Select one or more installed apps. Sends confirm_owner: true.",
      body: U.stk(searchBar, checklist),
      footer: [U.btn("Cancel", () => ctx.closeModal(), null, "ghost"), submitBtn],
    });
  }).catch((x) => {
    if (!isActive()) return;
    ctx.openModal({
      title: `Add apps to ${title}`,
      subtitle: "Failed to load installed apps.",
      body: U.Err(x.message),
      footer: [U.btn("Close", () => ctx.closeModal(), null, "ghost")],
    });
  });
}

function detail(ctx, slug, initialItem, header, main) {
  let curKey = initialItem || "__config__", ins = cache.ins.get(slug) || null, cfgData = cache.cfg.get(slug) || null, err = "", wb = null, configBannerDismissed = false, pendingEnvKeys = [];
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

  const openRemoveModal = () => {
    const delBox = U.el("input", { type: "checkbox", className: "dg-proj-pick-cb", id: "dg-remove-cfg" });
    const confirmBtn = Button({
      label: "Remove",
      variant: "tonal",
      icon: "trash",
      onClick: async () => {
        confirmBtn.disabled = true;
        try {
          await ctx.api(`${p}/remove`, {
            method: "POST",
            body: { confirm_owner: true, delete_config: Boolean(delBox.checked) },
          });
          cache.ins.delete(slug);
          cache.cfg.delete(slug);
          ctx.closeModal();
          ctx.toast("Project removed.");
          ctx.navigate("#/projects");
        } catch (x) {
          ctx.toast(x.message);
        } finally {
          confirmBtn.disabled = false;
        }
      },
    });
    const body = U.stk(
      U.el("label", { className: "dg-proj-pick-row", for: "dg-remove-cfg" },
        delBox,
        U.div("dg-proj-pick-meta",
          U.el("span", { className: "dg-proj-pick-name" }, "Also delete .delivery-gate folder from disk"),
        ),
      ),
    );
    ctx.openModal({
      title: `Remove ${title}`,
      subtitle: "Disconnect this project from delivery-gate.",
      body,
      footer: [U.btn("Cancel", () => ctx.closeModal(), null, "ghost"), confirmBtn],
    });
  };

  const drawHeader = () => {
    const isItem = curKey && curKey !== "__config__";
    const crumbs = isItem ? [["Projects", "#/projects"], [title, `#/projects/${e}`, slug], [keyToName(curKey)]] : [["Projects", "#/projects"], [title, null, slug]];
    const addBtn = U.btn("Add apps", () => openAddAppsModal(ctx, { title, p, ins, onAdded: () => { cache.ins.delete(slug); cache.cfg.delete(slug); reload(); } }), "plus", "tonal");
    addBtn.disabled = !ins;
    U.set(header, U.crumb(crumbs, "#/projects"), U.row(
      addBtn,
      U.btn("Sync rules", async () => { try { await ctx.api(`${p}/rules-sync`, { method: "POST" }); ctx.toast("Synced."); } catch (x) { ctx.toast(x.message); } }, "refresh", "ghost"),
      U.btn("Remove", openRemoveModal, "trash", "ghost")));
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
        subtitle: "Raw JSON, Resolved.",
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
      const envPrefixes = Array.from(new Set((ins?.apps || [])
        .filter((a) => a && a.enabled !== false)
        .flatMap((a) => (Array.isArray(a.env_prefixes) ? a.env_prefixes : []))
        .map((x) => String(x || "").trim())
        .filter(Boolean))).sort();
      wb.setRight(
        cfgErr ? U.Err(cfgErr) : null,
        editor,
        envStrip(ctx, slug, ins?.env_status, () => { pendingEnvKeys = []; cache.ins.delete(slug); reload(); }, { envFile: ins?.env_file, prefillKeys: pendingEnvKeys, envPrefixes }));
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
        settings: item.config || null,
        settingsActions: [U.btn("Edit preset", () => ctx.navigate("#/store"), "external-link", "tonal")],
        settingsBanner: U.div("dg-hb", Icon("info", { size: 16 }), "Push to GitHub after editing personal presets."),
        presetOrigin: "projects",
      };
      wb.setRight(EntityInspector({ ctx, entity, actions: [U.btn("Remove from project", () => removeFromProject(item.name, true), "x-circle", "ghost"), cfgBtn], projectSlug: slug, onNavigate: ctx.navigate }));
      return;
    }
    const k = item.provides?.[0] || "layers";
    const badges = [
      [item.enabled !== false ? "Enabled" : "Disabled", item.enabled !== false ? "primary" : "neutral"],
    ];
    if (item.overridden) badges.push(["Overridden", "secondary"]);
    if (Array.isArray(item.missing_env_keys) && item.missing_env_keys.length > 0) {
      badges.push([`${item.missing_env_keys.length} missing env`, "error"]);
    }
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
    wb.setRight(EntityInspector({ ctx, entity, actions: [toggleBtn, U.btn("Remove from project", () => removeFromProject(item.name, false), "x-circle", "ghost"), cfgBtn], projectSlug: slug, onNavigate: ctx.navigate }));
  };

  const removeFromProject = (name, isPreset) => {
    ctx.confirmOwner({
      title: `Remove ${name} from ${title}`,
      subtitle: isPreset ? "Remove preset from project config." : "Remove app from project config.",
      confirmLabel: "Remove",
      onConfirm: async () => {
        try {
          if (isPreset) {
            const pCfg = await ctx.api(`${p}/config`);
            const base = (pCfg && (pCfg.raw || pCfg.config)) || {};
            const cur = Array.isArray(base.presets)
              ? base.presets.filter((x) => {
                if (typeof x === "string") return x !== name;
                if (x && typeof x === "object") return `${x.app}/${x.name}` !== name;
                return true;
              })
              : [];
            const cfg = Object.assign({}, base, { presets: cur });
            await ctx.api(`${p}/config`, { method: "PUT", body: { config: cfg, confirm_owner: true } });
          } else {
            await ctx.api(`${p}/apps/${U.enc(name)}/remove`, {
              method: "POST",
              body: { confirm_owner: true },
            });
          }
          cache.ins.delete(slug);
          cache.cfg.delete(slug);
          curKey = "__config__";
          ctx.toast(`Removed ${name} from ${title}.`);
          reload();
        } catch (x) {
          ctx.toast(x.message);
        }
      },
    });
  };

  const toggleProjectApp = async (name, nextEnabled) => {
    try {
      const res = await ctx.api(`${p}/apps/${U.enc(name)}/toggle`, {
        method: "POST",
        body: { enabled: Boolean(nextEnabled), confirm_owner: true },
      });
      ctx.toast(`${name} ${nextEnabled ? "enabled" : "disabled"}.`);
      cache.ins.delete(slug);
      cache.cfg.delete(slug);
      reload();
      if (nextEnabled && Array.isArray(res?.missing_env_keys) && res.missing_env_keys.length > 0) {
        openMissingEnvModal(ctx, {
          appName: name,
          missingKeys: res.missing_env_keys,
          scopeLabel: "project .env",
          onConfigure: (keys) => {
            pendingEnvKeys = keys;
            curKey = "__config__";
            if (wb) wb.select("__config__");
            else drawRight();
          },
        });
      }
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
      pinnedRow: { key: "__config__", icon: "sliders", title: "Project configuration", subtitle: "Raw JSON, Resolved" },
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