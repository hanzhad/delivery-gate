import { DisclosureCard, EmptyState, Skeleton } from "../kit.js";
import { EntityInspector } from "../entity-inspector.js";
import { U } from "../app.js";

let glCache = null;

function healthBtn(ctx, data) {
  const checks = data?.doctor?.checks || [], bad = checks.filter((c) => !c.ok).length;
  const open = () => ctx.openModal({
    title: "System Health",
    subtitle: checks.length ? `${checks.length - bad}/${checks.length} checks passed` : "Doctor status",
    body: checks.length ? U.stk(checks.map((c) => DisclosureCard({ icon: c.ok ? "check-circle" : "alert-triangle", label: c.name || c.check || "Check", value: c.ok ? "OK" : "Attention", details: c.detail ? U.sub(c.detail) : null }))) : U.sub("All checks passed."),
    footer: [U.btn("Close", () => ctx.closeModal(), null, "ghost")],
  });
  return U.btn(bad ? `System Health (${bad})` : "System Health", open, bad ? "alert-triangle" : "check-circle", "ghost");
}

function collectGlobal(data) {
  const byName = new Map((data?.apps || []).map((a) => [a.name, a]));
  const cmp = (a, b) => String(a.title).localeCompare(String(b.title));
  const skills = (data?.skills || []).map((n) => ({
    key: n, icon: U.ti("skill"), title: n, subtitle: byName.get(n)?.description || "Global skill", badges: [["Global", "neutral"]],
  })).sort(cmp);
  const guards = (data?.guards || []).map((g) => {
    const r = Array.isArray(g.ask_rules) ? g.ask_rules : [], on = g.enabled !== false, st = on ? "Enabled" : "Disabled";
    const ex = r.filter((x) => x?.exec_only).length;
    return {
      key: g.app, icon: U.ti("guard"), title: g.app,
      subtitle: byName.get(g.app)?.description || `${r.length} ask / ${ex} exec_only`,
      badges: [[st, on ? "primary" : "neutral"], [`Layer ${g.layer || "A+B"}`, "secondary"]],
    };
  }).sort(cmp);
  const harnesses = (data?.rules_sync?.harnesses || []).map((h) => ({
    key: h.app, icon: U.ti("harness"), title: h.app,
    subtitle: byName.get(h.app)?.description || "Global rules harness",
    badges: [[h.global_rules_sync ? "Synced" : "Manual", h.global_rules_sync ? "primary" : "neutral"]],
  })).sort(cmp);
  const installed = (data?.installed_apps || []).map((a) => {
    const badges = [];
    if (a.used_in_global) badges.push(["Global", "primary"]);
    const pc = Array.isArray(a.used_in_projects) ? a.used_in_projects.length : 0;
    if (pc > 0) badges.push([pc === 1 ? "1 project" : `${pc} projects`, "secondary"]);
    if (!badges.length) badges.push(["Unused", "neutral"]);
    return {
      key: a.name, icon: U.ti(a.kind || "layers"), title: a.name,
      subtitle: a.description || (a.version ? `v${a.version}` : a.source || "Installed app"),
      badges,
    };
  }).sort(cmp);
  const seen = new Set();
  const claim = (list) => list.filter((it) => { if (seen.has(it.key)) return false; seen.add(it.key); return true; });
  const gSkills = claim(skills), gGuards = claim(guards), gHarnesses = claim(harnesses), gInstalled = claim(installed);
  return {
    groups: [
      { label: "Global Skills", items: gSkills },
      { label: "Global Guards", items: gGuards },
      { label: "Global Rules", items: gHarnesses },
      { label: "Installed on this PC", items: gInstalled },
    ],
    total: seen.size,
  };
}

export function renderGlobal({ ctx, route, header, main }) {
  let data = glCache, err = "", wb = null;
  let curKey = route.parts[1] === "item" && route.parts[2] ? route.parts[2] : "__config__";

  const resolveItem = (nm) => {
    const meta = (data?.apps || []).find((a) => a.name === nm);
    const guard = (data?.guards || []).find((g) => g.app === nm);
    const harness = (data?.rules_sync?.harnesses || []).find((h) => h.app === nm);
    const inst = (data?.installed_apps || []).find((a) => a.name === nm);
    if (meta) return { ...meta, guard, harness, installed: Boolean(inst || meta) };
    if (inst) return { name: nm, provides: [inst.kind || "layers"], version: inst.version, source: inst.source, description: inst.description, github_url: inst.github_url, guard, harness, installed: true };
    if (guard) return { name: nm, provides: ["guard"], guard, installed: true };
    if (harness) return { name: nm, provides: ["harness"], harness, installed: true };
    if ((data?.skills || []).includes(nm)) return { name: nm, provides: ["skill"], installed: true };
    return null;
  };

  const drawHeader = () => {
    U.set(header, U.h1("Global"), U.row(
      healthBtn(ctx, data),
      U.btn("Sync rules", async () => {
        try {
          await ctx.api("/api/v1/global/rules-sync", { method: "POST" });
          ctx.toast("Synced.");
          glCache = null;
          reload();
        } catch (e) { ctx.toast(e.message); }
      }, "refresh", "secondary")));
  };

  const drawRight = () => {
    if (!wb) return;
    if (curKey === "__config__") {
      wb.setRight(
        data?.config_error ? U.Err(data.config_error) : null,
        U.configEditor(ctx, {
          title: "Global config",
          subtitle: "Form, Raw JSON, Resolved.",
          getUrl: "/api/v1/global",
          rawKey: "config",
          saveUrl: "/api/v1/global/config",
          initialData: data,
          onSaved: () => { glCache = null; reload(); },
        }));
      return;
    }
    const item = resolveItem(curKey);
    if (!item) { wb.setRight(EmptyState({ icon: "info", title: "Not found" })); return; }
    const g = item.guard;
    const isInstalledApp = (data?.installed_apps || []).some((a) => a.name === curKey);
    const guardBadges = () => {
      if (!g) return [];
      const r = Array.isArray(g.ask_rules) ? g.ask_rules : [], on = g.enabled !== false;
      return [
        [on ? "Enabled" : "Disabled", on ? "primary" : "neutral"],
        [`Layer ${g.layer || "A+B"}`, "secondary"],
        [`${r.length} ask`, "secondary"],
        [`${r.filter((x) => x?.exec_only).length} exec_only`, "primary"],
      ];
    };
    const settings = g
      ? { app: curKey, enabled: g.enabled !== false, layer: g.layer || "A+B", ask_rules: g.ask_rules || [], triggers: g.triggers || [] }
      : item.harness
        ? { app: curKey, global_rules_sync: Boolean(item.harness.global_rules_sync) }
        : { app: curKey, config: data?.config?.apps?.[curKey] || { enabled: true } };
    const actions = [
      isInstalledApp ? U.btn("Add to project", () => U.addToProjectModal(ctx, { name: curKey, kind: "app" }), "plus", "tonal") : null,
      isInstalledApp ? U.btn("Uninstall", () => U.uninstallAppModal(ctx, curKey, () => { glCache = null; curKey = "__config__"; reload(); }), "trash", "ghost") : null,
      U.btn("Global config", () => wb.select("__config__"), "sliders", "ghost"),
    ];
    const entity = {
      id: curKey,
      name: curKey,
      entityType: "app",
      kind: item.provides?.[0] || "layers",
      provides: item.provides || [],
      version: item.version || "",
      source: item.source || "",
      description: item.description || "",
      githubUrl: item.github_url || "",
      installed: true,
      badges: guardBadges(),
      docs: { readme: item.readme || "", rules: item.agents_md || "", skill: item.skill_md || "" },
      settings,
      settingsActions: [U.btn("Global config", () => wb.select("__config__"), "edit", "tonal")],
      filesAppName: curKey,
    };
    wb.setRight(EntityInspector({ ctx, entity, actions, onNavigate: ctx.navigate }));
  };

  const mountWorkbench = () => {
    const { groups, total } = collectGlobal(data);
    wb = U.splitWorkbench({
      title: "Global",
      subtitle: `${total} installed`,
      pinnedRow: { key: "__config__", icon: "sliders", title: "Global configuration", subtitle: "Form, Raw JSON, Resolved" },
      groups,
      selectedKey: curKey,
      empty: { icon: "shield", title: "No items" },
      onSelect: (key) => {
        curKey = key;
        history.replaceState(null, "", key === "__config__" ? "#/global" : `#/global/item/${U.enc(key)}`);
        drawRight();
      },
    });
    drawHeader();
    drawRight();
    U.set(main, wb.root);
  };

  const reload = () => {
    ctx.api("/api/v1/global").then((d) => {
      data = d; glCache = d; err = "";
      mountWorkbench();
    }).catch((e) => { err = e.message; U.set(main, U.Err(err)); });
  };

  drawHeader();
  if (data) { mountWorkbench(); return; }
  U.set(main, Skeleton({ lines: 5 }));
  reload();
}