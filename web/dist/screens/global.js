import { Icon } from "../icons.js";
import { DisclosureCard, EmptyState, Skeleton } from "../kit.js";
import { EntityInspector } from "../entity-inspector.js";
import { U } from "../app.js";

let glCache = null;

function healthBtn(ctx, data) {
  const checks = data?.doctor?.checks || [];
  const bad = checks.filter((c) => !c.ok).length;
  const open = () => ctx.openModal({
    title: "System Health",
    subtitle: checks.length ? `${checks.length - bad}/${checks.length} checks passed` : "Doctor status",
    body: checks.length
      ? U.stk(checks.map((c) => DisclosureCard({
          icon: c.ok ? "check-circle" : "alert-triangle",
          label: c.name || c.check || "Check",
          value: c.ok ? "OK" : "Attention",
          details: c.detail ? U.sub(c.detail) : null,
        })))
      : U.sub("All checks passed."),
    footer: [U.btn("Close", () => ctx.closeModal(), null, "ghost")],
  });
  return U.btn(bad ? `System Health (${bad})` : "System Health", open, bad ? "alert-triangle" : "check-circle", "ghost");
}


async function toggleGlobalApp(ctx, name, nextEnabled, onDone) {
  try {
    await ctx.api(`/api/v1/global/apps/${U.enc(name)}/toggle`, {
      method: "POST",
      body: { enabled: Boolean(nextEnabled), confirm_owner: true },
    });
    ctx.toast(`${name} ${nextEnabled ? "enabled" : "disabled"}.`);
    if (onDone) onDone();
  } catch (e) {
    ctx.toast(e.message);
  }
}

function systemProtectionBanner(ctx, data, onToggled) {
  const sysGuards = (data?.guards || []).filter((g) => Boolean(g.is_system));
  if (!sysGuards.length) return null;
  const g = sysGuards[0];
  const on = g.enabled !== false;
  return U.div(on ? "dg-sys-banner" : "dg-sys-banner dg-sys-banner--off",
    U.div("dg-sys-banner-info",
      Icon(on ? "shield" : "alert-triangle", { size: 18 }),
      U.div("",
        U.el("div", { className: "dg-in" }, `System Protection: ${on ? "Active" : "Disabled"}`),
        U.el("div", { className: "dg-im" }, on
          ? `${g.app} protects delivery-gate config and guard perimeter.`
          : `${g.app} kill-switch active. Self-protection barriers are bypassed.`))),
    U.row(
      U.toggleSwitch({
        checked: on,
        label: `Toggle System Protection (${g.app})`,
        onToggle: (next) => toggleGlobalApp(ctx, g.app, next, onToggled),
      }),
      U.btn(on ? "Disable" : "Re-enable", () => toggleGlobalApp(ctx, g.app, !on, onToggled), on ? "alert-triangle" : "shield", "tonal"),
    ));
}

function collectGlobalGroups(data, onToggleGuard) {
  const byName = new Map((data?.apps || []).map((a) => [a.name, a]));
  const cmp = (a, b) => String(a.title).localeCompare(String(b.title));
  const seen = new Set();
  const dedupe = (items) => items.filter((it) => {
    if (!it || !it.key || seen.has(it.key)) return false;
    seen.add(it.key);
    return true;
  });

  const skills = dedupe((data?.skills || []).map((n) => ({
    key: n,
    icon: U.ti("skill"),
    title: n,
    subtitle: byName.get(n)?.description || "Global skill",
    badges: [["Global", "neutral"]],
  })).sort(cmp));

  const guards = dedupe((data?.guards || []).map((g) => {
    const rules = Array.isArray(g.ask_rules) ? g.ask_rules : [];
    const on = g.enabled !== false;
    const status = on ? "Enabled" : "Disabled";
    const execCount = rules.filter((x) => x?.exec_only).length;
    return {
      key: g.app,
      icon: U.ti("guard"),
      title: g.app,
      subtitle: byName.get(g.app)?.description || `${rules.length} ask, ${execCount} exec_only`,
      badges: [[status, on ? "primary" : "neutral"], [`Layer ${g.layer || "A+B"}`, "secondary"]],
      trailing: onToggleGuard ? U.toggleSwitch({
        checked: on,
        label: `Toggle ${g.app}`,
        onToggle: (next) => onToggleGuard(g.app, next),
      }) : null,
    };
  }).sort(cmp));

  const harnesses = dedupe((data?.rules_sync?.harnesses || []).map((h) => ({
    key: h.app,
    icon: U.ti("harness"),
    title: h.app,
    subtitle: byName.get(h.app)?.description || "Global rules harness",
    badges: [[h.global_rules_sync ? "Synced" : "Manual", h.global_rules_sync ? "primary" : "neutral"]],
  })).sort(cmp));

  const installed = dedupe((data?.installed_apps || []).map((a) => {
    const badges = [];
    if (a.used_in_global) badges.push(["Global", "primary"]);
    const pc = Array.isArray(a.used_in_projects) ? a.used_in_projects.length : 0;
    if (pc > 0) badges.push([pc === 1 ? "1 project" : `${pc} projects`, "secondary"]);
    if (!badges.length) badges.push(["Unused", "neutral"]);
    return {
      key: a.name,
      icon: U.ti(a.kind || "layers"),
      title: a.name,
      subtitle: a.description || (a.version ? `v${a.version}` : a.source || "Installed app"),
      badges,
    };
  }).sort(cmp));

  const groups = [
    { label: "Global Skills", items: skills },
    { label: "Global Guards", items: guards },
    { label: "Global Rules", items: harnesses },
    { label: "Installed on this PC", items: installed },
  ];
  return { groups, total: seen.size };
}

function resolveGlobalItem(data, nm) {
  const meta = (data?.apps || []).find((a) => a.name === nm);
  const guard = (data?.guards || []).find((g) => g.app === nm);
  const harness = (data?.rules_sync?.harnesses || []).find((h) => h.app === nm);
  const inst = (data?.installed_apps || []).find((a) => a.name === nm);
  if (meta) return { ...meta, guard, harness, isInstalled: Boolean(inst) };
  if (inst) {
    return {
      name: nm,
      provides: [inst.kind || "layers"],
      version: inst.version || "",
      source: inst.source || "",
      description: inst.description || "",
      github_url: inst.github_url || "",
      guard,
      harness,
      isInstalled: true,
    };
  }
  if (guard) return { name: nm, provides: ["guard"], guard, isInstalled: false };
  if (harness) return { name: nm, provides: ["harness"], harness, isInstalled: false };
  if ((data?.skills || []).includes(nm)) return { name: nm, provides: ["skill"], isInstalled: false };
  return null;
}

function buildEntity(data, nm, item, onOpenConfig) {
  const kind = item.provides?.[0] || "layers";
  const g = item.guard;
  const badges = [[kind, "primary"]];
  if (g) {
    const rules = Array.isArray(g.ask_rules) ? g.ask_rules : [];
    const on = g.enabled !== false;
    const execCount = rules.filter((x) => x?.exec_only).length;
    badges.push([on ? "Enabled" : "Disabled", on ? "primary" : "neutral"]);
    badges.push([`Layer ${g.layer || "A+B"}`, "secondary"]);
    badges.push([`${rules.length} ask`, "secondary"]);
    badges.push([`${execCount} exec_only`, "primary"]);
  }
  const settings = g
    ? { app: nm, enabled: g.enabled !== false, layer: g.layer || "A+B", ask_rules: g.ask_rules || [], triggers: g.triggers || [] }
    : item.harness
      ? { app: nm, global_rules_sync: Boolean(item.harness.global_rules_sync) }
      : { app: nm, config: data?.config?.apps?.[nm] || { enabled: true } };

  return {
    id: nm,
    name: nm,
    entityType: "app",
    kind,
    provides: Array.isArray(item.provides) ? item.provides : [kind],
    version: item.version || "",
    source: item.source || "",
    description: item.description || "",
    githubUrl: item.github_url || "",
    installed: Boolean(item.isInstalled),
    filesAppName: item.isInstalled ? nm : "",
    storeDocSource: item.source || "",
    badges,
    docs: {
      readme: item.readme || "",
      rules: item.agents_md || "",
      skill: item.skill_md || "",
    },
    settings,
    settingsActions: [U.btn("Global config", onOpenConfig, "sliders", "tonal")],
  };
}

export function renderGlobal({ ctx, route, header, main }) {
  let curKey = route.parts[1] === "item" && route.parts[2] ? route.parts[2] : "__config__";
  let data = glCache;
  let loadSeq = 0;

  const drawHeader = () => {
    U.set(header, U.h1("Global"), U.row(
      healthBtn(ctx, data),
      U.btn("Sync rules", async () => {
        try {
          await ctx.api("/api/v1/global/rules-sync", { method: "POST" });
          ctx.toast("Synced.");
          load();
        } catch (e) {
          ctx.toast(e.message);
        }
      }, "refresh", "secondary"),
    ));
  };

  const onToggled = () => {
    glCache = null;
    load();
  };

  const mountWorkbench = () => {
    drawHeader();
    const { groups, total } = collectGlobalGroups(data, (name, next) => toggleGlobalApp(ctx, name, next, onToggled));
    let wb = null;

    const renderRight = (key) => {
      if (key === "__config__") {
        const editor = U.configEditor(ctx, {
          title: "Global config",
          getUrl: "/api/v1/global",
          rawKey: "config",
          saveUrl: "/api/v1/global/config",
          initialData: data,
          onSaved: () => {
            glCache = null;
            load();
          },
        });
        wb.setRight(data?.config_error ? U.Err(data.config_error) : null, editor);
        return;
      }

      const item = resolveGlobalItem(data, key);
      if (!item) {
        wb.setRight(EmptyState({ icon: "info", title: "Not found", description: `No global item named "${key}".` }));
        return;
      }

      const isInstalledApp = (data?.installed_apps || []).some((a) => a.name === key);
      const openConfig = () => wb.select("__config__");
      const guardOn = item.guard ? item.guard.enabled !== false : false;
      const actions = [
        item.guard ? U.btn(guardOn ? "Disable" : "Enable", () => toggleGlobalApp(ctx, key, !guardOn, onToggled), guardOn ? "alert-triangle" : "shield", "tonal") : null,
        isInstalledApp ? U.btn("Add / Remove", () => U.addToProjectModal(ctx, { name: key, kind: "app", onDone: () => { glCache = null; load(); } }), "plus", "tonal") : null,
        isInstalledApp ? U.btn("Uninstall", () => U.uninstallAppModal(ctx, key, () => {
          glCache = null;
          curKey = "__config__";
          history.replaceState(null, "", "#/global");
          load();
        }), "trash", "ghost") : null,
        U.btn("Global config", openConfig, "sliders", "ghost"),
      ];

      wb.setRight(EntityInspector({
        ctx,
        entity: buildEntity(data, key, { ...item, isInstalled: isInstalledApp }, openConfig),
        actions,
        onNavigate: ctx.navigate,
      }));
    };

    wb = U.splitWorkbench({
      title: "Global",
      subtitle: `${total} installed`,
      pinnedRow: {
        key: "__config__",
        icon: "sliders",
        title: "Global configuration",
        subtitle: "Raw JSON, Resolved",
        badges: [],
      },
      groups,
      selectedKey: curKey,
      empty: { icon: "shield", title: "No global items" },
      onSelect: (key) => {
        curKey = key;
        history.replaceState(null, "", key === "__config__" ? "#/global" : `#/global/item/${U.enc(key)}`);
        renderRight(key);
      },
    });

    renderRight(curKey);
    const sysBanner = systemProtectionBanner(ctx, data, onToggled);
    U.set(main, sysBanner, wb.root);
  };

  const load = () => {
    const mySeq = ++loadSeq;
    ctx.api("/api/v1/global").then((d) => {
      if (mySeq !== loadSeq || !main.isConnected) return;
      const unchanged = data && JSON.stringify(d) === JSON.stringify(data);
      data = d;
      glCache = d;
      if (!unchanged) mountWorkbench();
    }).catch((e) => {
      if (mySeq !== loadSeq || !main.isConnected) return;
      if (!data) {
        drawHeader();
        U.set(main, U.Err(e.message));
      }
    });
  };

  drawHeader();
  if (data) {
    mountWorkbench();
    load();
    return;
  }
  U.set(main, Skeleton({ lines: 5 }));
  load();
}
