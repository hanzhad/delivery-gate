import { Icon } from "../icons.js";
import { Button, DisclosureCard, EmptyState, Skeleton } from "../kit.js";
import { EntityInspector } from "../entity-inspector.js";
import { EnvManager, openMissingEnvModal } from "../env-manager.js";
import { U } from "../app.js";

let glCache = null;

function isShadowedSystemPathCheck(c) {
  return String(c?.code || c?.warning || c?.detail || c?.message || c?.Message || "").includes("SHADOWED_BY_SYSTEM_PATH");
}

function harnessNameFromCheck(c) {
  if (c?.app) return String(c.app);
  if (c?.harness) return String(c.harness);
  const raw = String(c?.name || c?.check || c?.id || c?.ID || "");
  if (raw.startsWith("harness_status:")) return raw.slice(15);
  if (raw.startsWith("harness:")) return raw.slice(8);
  return raw;
}

function healthBtn(ctx, data) {
  const checks = data?.doctor?.checks || data?.doctor?.Checks || [];
  const bad = checks.filter((c) => !(c.ok ?? c.OK)).length;
  const open = () => ctx.openModal({
    title: "System Health",
    subtitle: checks.length ? `${checks.length - bad}/${checks.length} checks passed` : "Doctor status",
    body: checks.length
      ? U.stk(checks.map((c) => {
          const ok = Boolean(c.ok ?? c.OK);
          const msg = c.detail || c.message || c.Message || "";
          const label = c.name || c.check || c.id || c.ID || "Check";
          const shadowed = isShadowedSystemPathCheck(c);
          const hName = harnessNameFromCheck(c);
          const actions = shadowed && hName
            ? Button({
                label: "Enable system-wide (Admin)",
                variant: "tonal",
                icon: "shield",
                onClick: () => ctx.ownerPost(
                  `Enable ${hName} system-wide`,
                  "Request elevated system PATH registration for this global harness.",
                  `/api/v1/global/harnesses/${U.enc(hName)}/install`,
                  { elevate_system_path: true },
                  `Enabled ${hName} system-wide.`,
                  () => ctx.closeModal(),
                ),
              })
            : null;
          const details = msg || actions
            ? U.stk(msg ? U.sub(msg) : null, actions)
            : null;
          return DisclosureCard({
            icon: ok ? "check-circle" : "alert-triangle",
            label,
            value: shadowed ? "SHADOWED_BY_SYSTEM_PATH" : (ok ? "OK" : "Attention"),
            details,
          });
        }))
      : U.sub("All checks passed."),
    footer: [U.btn("Close", () => ctx.closeModal(), null, "ghost")],
  });
  return U.btn(bad ? `System Health (${bad})` : "System Health", open, bad ? "alert-triangle" : "check-circle", "ghost");
}


async function toggleGlobalApp(ctx, name, nextEnabled, onDone, onConfigureEnv) {
  try {
    const res = await ctx.api(`/api/v1/global/apps/${U.enc(name)}/toggle`, {
      method: "POST",
      body: { enabled: Boolean(nextEnabled), confirm_owner: true },
    });
    ctx.toast(`${name} ${nextEnabled ? "enabled" : "disabled"}.`);
    if (onDone) onDone();
    if (nextEnabled && Array.isArray(res?.missing_env_keys) && res.missing_env_keys.length > 0) {
      openMissingEnvModal(ctx, {
        appName: name,
        missingKeys: res.missing_env_keys,
        scopeLabel: "global .env",
        onConfigure: onConfigureEnv,
      });
    }
  } catch (e) {
    ctx.toast(e.message);
  }
}

function confirmDisableGuard(ctx, data, name, onDone) {
  const meta = (data?.apps || []).find((a) => a.name === name);
  const guard = (data?.guards || []).find((g) => g.app === name);
  const layer = guard?.layer || "A+B";
  const desc = meta?.description || (guard?.is_system
    ? `${name} protects delivery-gate config and guard perimeter.`
    : "Global security guard.");
  const rules = Array.isArray(guard?.ask_rules) ? guard.ask_rules : [];
  const execCount = rules.filter((r) => r?.exec_only).length;
  const ruleNames = rules
    .slice(0, 5)
    .map((r) => (typeof r === "string" ? r : r?.name || r?.pattern || r?.id || ""))
    .filter(Boolean);
  const summary = `${rules.length} ask_rules (${execCount} exec_only).`;
  const ruleItems = ruleNames.length
    ? U.stk(
        ruleNames.map((r) => U.el("div", { className: "dg-im" }, r)),
        rules.length > 5 ? U.sub(`And ${rules.length - 5} more rules.`) : null,
      )
    : null;
  const warnIcon = () => Icon("alert-triangle", { size: 16 });

  let armed = false;
  const disableBtn = Button({
    label: "Disable",
    variant: "ghost",
    icon: "alert-triangle",
    onClick: async () => {
      if (!armed) {
        armed = true;
        U.set(disableBtn, warnIcon(), "I am sure, disable");
        return;
      }
      disableBtn.disabled = true;
      try {
        await toggleGlobalApp(ctx, name, false, onDone);
      } finally {
        ctx.closeModal();
      }
    },
  });
  const cancelBtn = Button({
    label: "Cancel",
    variant: "primary",
    onClick: () => ctx.closeModal(),
  });

  ctx.openModal({
    title: `Disable ${name}?`,
    subtitle: `Host-global Layer ${layer} security guard`,
    body: U.stk(
      U.Err(`Disabling ${name} removes host-global Layer ${layer} security enforcement across all repositories.`),
      U.sub(desc),
      U.sub(summary),
      ruleItems,
    ),
    footer: [cancelBtn, disableBtn],
  });
}

function isSystemProtectionDisabled(data) {
  return (data?.guards || []).some((g) => Boolean(g.is_system) && g.enabled === false);
}

function systemProtectionBanner(ctx, data, onToggled, onConfigureEnv) {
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
        onToggle: (next) => (next ? toggleGlobalApp(ctx, g.app, true, onToggled, onConfigureEnv) : confirmDisableGuard(ctx, data, g.app, onToggled)),
      }),
      U.btn(on ? "Disable" : "Re-enable", () => (on ? confirmDisableGuard(ctx, data, g.app, onToggled) : toggleGlobalApp(ctx, g.app, true, onToggled, onConfigureEnv)), on ? "alert-triangle" : "shield", "tonal"),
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
    const missingEnv = Array.isArray(g.missing_env_keys) ? g.missing_env_keys : [];
    const badges = [[status, on ? "primary" : "neutral"], [`Layer ${g.layer || "A+B"}`, "secondary"]];
    if (missingEnv.length > 0) badges.push([`${missingEnv.length} missing env`, "error", `Missing .env keys: ${missingEnv.join(", ")}`]);
    return {
      key: g.app,
      icon: U.ti("guard"),
      title: g.app,
      subtitle: byName.get(g.app)?.description || `${rules.length} ask, ${execCount} exec_only`,
      badges,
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

  const globalApps = dedupe((data?.installed_apps || []).filter((a) => Boolean(a?.used_in_global)).map((a) => {
    const badges = [["Global", "primary"]];
    const missingEnv = Array.isArray(byName.get(a.name)?.missing_env_keys) ? byName.get(a.name).missing_env_keys : [];
    if (missingEnv.length > 0) badges.push([`${missingEnv.length} missing env`, "error", `Missing .env keys: ${missingEnv.join(", ")}`]);
    return {
      key: a.name,
      icon: U.ti(a.kind || "layers"),
      title: a.name,
      subtitle: a.description || (a.version ? `v${a.version}` : a.source || "Installed app"),
      badges,
    };
  }).sort(cmp));

  const presets = dedupe((data?.installed_presets || []).filter((p) => Boolean(p?.used_in_global)).map((p) => ({
    key: `preset:${p.ref}`,
    icon: U.ti("preset"),
    title: p.ref,
    subtitle: p.version ? `v${p.version}` : (p.source || "preset"),
    badges: [["Global", "primary"]],
  })).sort(cmp));

  const groups = [
    { label: "Presets", items: presets },
    { label: "Global Skills", items: skills },

    { label: "Global Guards", items: guards },
    { label: "Global Rules", items: harnesses },
    { label: "Global Apps", items: globalApps },
  ];
  return { groups, total: seen.size };
}

function resolveGlobalItem(data, nm) {
  if (nm.startsWith("preset:")) {
    const ref = nm.slice(7);
    const pr = (data?.installed_presets || []).find((p) => p.ref === ref);
    return pr ? { ...pr, name: pr.ref, provides: ["preset"], isPreset: true, isInstalled: true } : null;
  }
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
  const missingEnv = Array.isArray(item.missing_env_keys) ? item.missing_env_keys : [];
  if (missingEnv.length > 0) badges.push([`${missingEnv.length} missing env`, "error"]);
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
  let pendingEnvKeys = [];
  let activeWb = null;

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

  const removeFromGlobal = (name, isPreset) => {
    ctx.confirmOwner({
      title: `Remove ${name} from Global`,
      subtitle: isPreset ? "Remove preset from global config." : "Remove app from global config.",
      confirmLabel: "Remove",
      onConfirm: async () => {
        try {
          if (isPreset) {
            const g = await ctx.api("/api/v1/global");
            const base = (g && (g.config || g.raw)) || {};
            const cfg = Object.assign({}, base, { presets: U.removePresetRef(base.presets, name) });
            await ctx.api("/api/v1/global/config", { method: "PUT", body: { config: cfg, confirm_owner: true } });
          } else {
            await ctx.api(`/api/v1/global/apps/${U.enc(name)}/remove`, {
              method: "POST",
              body: { confirm_owner: true },
            });
          }
          glCache = null;
          curKey = "__config__";
          history.replaceState(null, "", "#/global");
          ctx.toast(`Removed ${name} from Global.`);
          load();
        } catch (e) {
          ctx.toast(e.message);
        }
      },
    });
  };

  const openConfigureEnv = (keys) => {
    pendingEnvKeys = Array.isArray(keys) ? keys : [];
    curKey = "__config__";
    if (activeWb) activeWb.select("__config__");
  };

  const mountWorkbench = () => {
    drawHeader();
    const { groups, total } = collectGlobalGroups(data, (name, next) => (next ? toggleGlobalApp(ctx, name, true, onToggled, openConfigureEnv) : confirmDisableGuard(ctx, data, name, onToggled)));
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
        const envStatus = data?.env_status || [];
        const envFile = data?.env_file || null;
        const prefixSet = new Set();
        for (const g of data?.guards || []) {
          if (!g || g.enabled === false) continue;
          for (const px of Array.isArray(g.env_prefixes) ? g.env_prefixes : []) {
            const v = String(px || "").trim();
            if (v) prefixSet.add(v);
          }
        }
        const cfgApps = data?.config?.apps || {};
        for (const a of data?.installed_apps || []) {
          if (!a || !a.name) continue;
          const entry = cfgApps[a.name];
          if (!entry || entry.enabled === false) continue;
          for (const px of Array.isArray(a.env_prefixes) ? a.env_prefixes : []) {
            const v = String(px || "").trim();
            if (v) prefixSet.add(v);
          }
        }
        const envPrefixes = Array.from(prefixSet).sort();
        const setCount = new Set(envStatus.filter((x) => x?.present).map((x) => x.key)).size;
        const totalKeys = new Set([...envStatus.map((x) => x.key), ...(envFile?.keys || [])].filter(Boolean)).size;
        const envMeta = totalKeys ? `${setCount}/${totalKeys} set (presence only)` : "None";
        const envPanel = U.el("details", { className: "dg-disclosure", open: pendingEnvKeys.length > 0 },
          U.el("summary", { className: "dg-disclosure-trigger" },
            U.el("span", { className: "dg-disclosure-label" }, "Global .env"),
            U.el("span", { className: "dg-disclosure-val" }, envMeta)),
          U.div("dg-disclosure-body", EnvManager(ctx, {
            saveUrl: "/api/v1/global/env",
            scope: "global",
            envStatus,
            envFile,
            prefillKeys: pendingEnvKeys,
            envPrefixes,
            onSaved: () => {
              pendingEnvKeys = [];
              glCache = null;
              load();
            },
          })));
        const sysBannerInConfig = !isSystemProtectionDisabled(data)
          ? systemProtectionBanner(ctx, data, onToggled, openConfigureEnv)
          : null;
        wb.setRight(data?.config_error ? U.Err(data.config_error) : null, sysBannerInConfig, editor, envPanel);
        return;
      }

      const item = resolveGlobalItem(data, key);
      if (!item) {
        wb.setRight(EmptyState({ icon: "info", title: "Not found", description: `No global item named "${key}".` }));
        return;
      }

      const openConfig = () => wb.select("__config__");
      if (item.isPreset) {
        const entity = {
          id: key,
          name: item.name,
          entityType: "preset",
          kind: "preset",
          provides: ["preset"],
          version: item.version || "",
          source: item.source || "",
          githubUrl: item.github_url || "",
          installed: true,
          badges: [["preset", "neutral"]],
          docs: { readme: "", rules: "", skill: "" },
          settings: null,
          storeDocSource: item.source || "",
          presetOrigin: "global",
          settingsActions: [U.btn("Global config", openConfig, "sliders", "tonal")],
        };
        wb.setRight(EntityInspector({
          ctx,
          entity,
          actions: [],
          menuActions: [
            {
              label: "Remove from Global",
              icon: "x-circle",
              onClick: () => removeFromGlobal(item.name, true),
            },
          ],
          onNavigate: ctx.navigate,
        }));
        return;
      }
      const isInstalledApp = (data?.installed_apps || []).some((a) => a.name === key);

      const guardOn = item.guard ? item.guard.enabled !== false : false;
      const actions = [
        item.guard ? U.btn(guardOn ? "Disable" : "Enable", () => (guardOn ? confirmDisableGuard(ctx, data, key, onToggled) : toggleGlobalApp(ctx, key, true, onToggled, openConfigureEnv)), guardOn ? "alert-triangle" : "shield", "tonal") : null,
        isInstalledApp ? U.btn("Projects & Global", () => U.addToProjectModal(ctx, { name: key, kind: "app", onDone: () => { glCache = null; load(); } }), "layers", "secondary") : null,
      ];
      const menuActions = [
        !item.guard?.is_system ? {
          label: "Remove from Global",
          icon: "x-circle",
          onClick: () => removeFromGlobal(key, false),
        } : null,
        isInstalledApp ? {
          label: "Uninstall",
          icon: "trash",
          tone: "danger",
          onClick: () => U.uninstallAppModal(ctx, key, () => {
            glCache = null;
            curKey = "__config__";
            history.replaceState(null, "", "#/global");
            load();
          }),
        } : null,
      ];

      wb.setRight(EntityInspector({
        ctx,
        entity: buildEntity(data, key, { ...item, isInstalled: isInstalledApp }, openConfig),
        actions,
        menuActions,
        onNavigate: ctx.navigate,
      }));
    };

    wb = U.splitWorkbench({
      title: "Global",
      subtitle: `${total} global`,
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

    activeWb = wb;
    renderRight(curKey);
    const sysBannerDisabled = isSystemProtectionDisabled(data)
      ? systemProtectionBanner(ctx, data, onToggled, openConfigureEnv)
      : null;
    U.set(main, sysBannerDisabled, wb.root);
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
