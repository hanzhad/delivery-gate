import { Icon } from "../icons.js";
import { Button, EmptyState, Skeleton } from "../kit.js";
import { EntityInspector } from "../entity-inspector.js";
import { openEntityModal } from "../entity-modal.js";
import { SourceSwitcher, matchesSource } from "../source-switcher.js";
import { CatalogView } from "../catalog-view.js";
import { U } from "../app.js";

let updatesCache = null;

export function renderUpdates({ ctx, route, header, main }) {
  const initKind = route?.parts?.[1] || "";
  const initName = route?.parts?.[2] || "";
  let tab = initKind === "preset" ? "presets" : "apps";
  let selKey = initKind === "preset" && initName
    ? `preset:${initName}`
    : initKind === "app" && initName
      ? `app:${initName}`
      : "";
  let l = !updatesCache, s = false, d = updatesCache, err = "", loadSeq = 0;
  let sourceFilter = "all", globalOnly = false, category = "all", folder = "", tag = "", query = "";

  const keyOf = (isPre, nm) => (isPre ? `preset:${nm}` : `app:${nm}`);
  const urlForKey = (key) => (key.startsWith("preset:")
    ? `#/updates/preset/${U.enc(key.slice(7))}`
    : `#/updates/app/${U.enc(key.slice(4))}`);

  const refresh = () => {
    updatesCache = null;
    d = null;
    load(true);
  };

  const draw = () => {
    U.set(header, U.row(
      U.h1("Installed"),
    ), Button({
      label: "Update",
      variant: "primary",
      icon: "refresh",
      disabled: l || s,
      onClick: () => ctx.ownerPost("Update", "Update installed presets and apps.", "/api/v1/updates/all", {}, "Updated.", refresh),
    }));
    if (l || s) {
      U.set(main, Skeleton({ lines: 5 }));
      return;
    }
    if (err) {
      U.set(main, U.Err(err));
      return;
    }

    const cmp = (a, b) => String(a || "").localeCompare(String(b || ""));
    const matchEntry = (x) => matchesSource(x.source, sourceFilter) && (!globalOnly || Boolean(x.used_in_global));
    const apps = [...(d?.apps || [])].filter(matchEntry).sort((a, b) => cmp(a.name, b.name));
    const pre = [...(d?.presets || [])].filter(matchEntry).sort((a, b) => cmp(a.ref, b.ref));
    const loc = [...(d?.local_apps || [])].filter(matchEntry).sort((a, b) => cmp(a.name, b.name));

    if (selKey && selKey.startsWith("app:") && tab === "apps") {
      const targetName = selKey.slice(4);
      if (!apps.some((a) => a.name === targetName) && loc.some((a) => a.name === targetName)) {
        tab = "local";
      }
    }

    const isPreTab = tab === "presets";
    const items = tab === "apps" ? apps : isPreTab ? pre : loc;
    const itemName = (x) => (isPreTab ? (x.ref || "Unknown preset") : (x.name || "Unknown app"));
    const itemKind = (x) => (isPreTab ? "preset" : (x.kind || "layers"));
    const tabAct = tab === "apps"
      ? U.btn("Update apps", () => ctx.ownerPost("Update apps", "Refresh.", "/api/v1/updates/apps", {}, "Updated.", refresh), "refresh")
      : isPreTab
        ? U.btn("Update presets", () => ctx.ownerPost("Update presets", "Refresh.", "/api/v1/updates/presets", {}, "Updated.", refresh), "refresh")
        : null;
    const tabTitle = tab === "apps" ? "Installed apps" : isPreTab ? "Installed presets" : "Local apps";

    const pick = (it) => {
      selKey = keyOf(isPreTab, itemName(it));
      history.replaceState(null, "", urlForKey(selKey));
      draw();
    };

    let body = null;
    if (selKey) {
      const entryByKey = new Map();
      const wbItems = items.map((it) => {
        const nm = itemName(it);
        const src = it.source || "official";
        const key = keyOf(isPreTab, nm);
        entryByKey.set(key, it);
        return {
          key,
          icon: U.ti(itemKind(it)),
          title: nm,
          subtitle: it.version || "0.0.0",
          badges: [[src, src === "local" ? "secondary" : "primary"]],
          tip: nm,
        };
      });

      let wb = null;
      const renderRight = (key) => {
        const it = entryByKey.get(key);
        if (!it) {
          wb.setRight(EmptyState({ icon: "info", title: "Not found" }));
          return;
        }
        const sName = itemName(it);
        const sKind = itemKind(it);
        const sSrc = it.source || "official";
        const actions = [
          Button({ label: "Add to project", variant: "tonal", icon: "plus", onClick: () => U.addToProjectModal(ctx, { name: sName, kind: isPreTab ? "preset" : "app", onDone: refresh }) }),
          tab === "local"
            ? U.btn("Re-register", () => ctx.ownerPost(`Re-register ${sName}`, "Refresh.", "/api/v1/store/register", { name: sName, path: it.source_path || "", force: true }, "Done.", refresh), "refresh", "tonal")
            : isPreTab
              ? U.btn("Update preset", () => ctx.ownerPost(`Update ${sName}`, "Refresh.", "/api/v1/updates/presets", { ref: sName, source: sSrc }, "Updated.", refresh), "refresh", "tonal")
              : U.btn("Update app", () => ctx.ownerPost(`Update ${sName}`, "Refresh.", "/api/v1/updates/apps", { name: sName }, "Updated.", refresh), "refresh", "tonal"),
          U.btn("Open in Store", () => ctx.navigate(`#/store/${U.enc(sSrc)}/${isPreTab ? "preset" : "app"}/${U.enc(sName)}`), "external-link", "ghost"),
          U.btn("Close", () => {
            selKey = "";
            history.replaceState(null, "", "#/updates");
            draw();
          }, "close", "ghost"),
        ];
        const entity = {
          id: key,
          name: sName,
          entityType: isPreTab ? "preset" : "app",
          kind: sKind,
          provides: [sKind],
          version: it.version || "0.0.0",
          source: sSrc,
          description: it.description || "",
          githubUrl: it.github_url || "",
          installed: true,
          badges: [[sSrc, sSrc === "local" ? "secondary" : "primary"]],
          docs: { readme: "", rules: "", skill: "" },
          settings: null,
          settingsBanner: tab === "local" ? "Source changed? Re-register to refresh local snapshot." : null,
          filesAppName: isPreTab ? "" : sName,
          storeDocSource: sSrc,
          presetOrigin: "updates",
        };
        const banner = tab === "local"
          ? U.div("dg-hb", Icon("alert-triangle", { size: 16 }), "Source changed? Re-register to refresh local snapshot.")
          : null;
        wb.setRight(banner, EntityInspector({ ctx, entity, actions, onNavigate: ctx.navigate }));
      };

      wb = U.splitWorkbench({
        title: tabTitle,
        subtitle: `${items.length} ${tab === "local" ? "local" : "installed"}`,
        actions: tabAct,
        items: wbItems,
        selectedKey: selKey,
        empty: { icon: U.ti(isPreTab ? "preset" : "layers"), title: isPreTab ? "No presets" : tab === "local" ? "No local apps" : "No apps" },
        urlFor: urlForKey,
        onSelect: (key) => {
          selKey = key;
          renderRight(key);
        },
      });
      renderRight(selKey);
      body = wb.root;
    } else {
      const toggleGlobal = async (it, nextEnabled) => {
        try {
          const isPreset = it.entityType === "preset" || Boolean(it.isPre);
          if (isPreset) {
            const g = await ctx.api("/api/v1/global");
            const base = (g && (g.config || g.raw)) || {};
            const cur = Array.isArray(base.presets) ? base.presets.slice() : [];
            const nextPresets = nextEnabled
              ? (cur.some((x) => U.matchesPresetRef(x, it.name)) ? cur : [...cur, it.name])
              : U.removePresetRef(cur, it.name);
            const cfg = Object.assign({}, base, { presets: nextPresets });
            await ctx.api("/api/v1/global/config", { method: "PUT", body: { config: cfg, confirm_owner: true } });
          } else {
            await ctx.api(`/api/v1/global/apps/${U.enc(it.name)}/toggle`, {
              method: "POST",
              body: { enabled: Boolean(nextEnabled), confirm_owner: true },
            });
          }
          if (it.raw) it.raw.used_in_global = Boolean(nextEnabled);
          it.globalEnabled = Boolean(nextEnabled);
          updatesCache = null;
          ctx.toast(`${it.name} ${nextEnabled ? "enabled" : "disabled"} globally.`);
          renderCatalog();
          return true;
        } catch (e) {
          ctx.toast(e.message);
          return false;
        }
      };

      const mapApp = (a) => ({
        raw: a,
        isPre: false,
        isLocal: a.source === "local",
        name: a.name || "Unknown app",
        source: a.source || "official",
        entityType: "app",
        kind: a.kind || "layers",
        icon: U.ti(a.kind || "layers"),
        provides: [a.kind || "layers"],
        tags: Array.isArray(a.tags) ? a.tags : [],
        version: a.version || "0.0.0",
        description: a.description || "",
        githubUrl: a.github_url || "",
        installed: true,
        globalEnabled: Boolean(a.used_in_global),
      });
      const mapPreset = (p) => ({
        raw: p,
        isPre: true,
        isLocal: false,
        name: p.ref || "Unknown preset",
        source: p.source || "official",
        entityType: "preset",
        kind: "preset",
        icon: U.ti(p.preset_type === "project" || p.folder ? "folder" : "preset"),
        provides: ["preset"],
        tags: Array.isArray(p.tags) ? p.tags : [],
        preset_type: p.preset_type || "",
        folder: p.folder || "",
        version: p.version || "0.0.0",
        description: p.description || "",
        githubUrl: p.github_url || "",
        installed: true,
        globalEnabled: Boolean(p.used_in_global),
      });
      const catalogItems = tab === "presets"
        ? pre.map(mapPreset)
        : tab === "local"
          ? loc.map(mapApp)
          : apps.map(mapApp);
      const catalogHost = U.div("dg-scroll-list dg-scroll-list--full");
      const renderCatalog = () => {
        catalogHost.replaceChildren(CatalogView({
          items: catalogItems,
          category,
          folder,
          tag,
          query,
          showCompat: false,
          showSearch: false,
          onCategory: (next) => { category = next; folder = ""; renderCatalog(); },
          onFolder: (next) => { folder = next; category = next ? "projects" : category; renderCatalog(); },
          onTag: (next) => { tag = next; renderCatalog(); },
          onSelect: (it) => openEntityModal(ctx, it, {
            installedPresets: (d?.presets || []).map((p) => p.ref),
            onToggleGlobal: (ent, next) => toggleGlobal(
              catalogItems.find((x) => x.name === ent.name) || ent,
              next,
            ),
            renderFooter: (ent, { close }) => {
              const target = catalogItems.find((x) => x.name === ent.name) || ent;
              const isLocal = Boolean(target.isLocal) || ent.source === "local";
              const isPre = Boolean(target.isPre) || ent.entityType === "preset";
              const actBtn = isLocal
                ? U.btn("Re-register", () => {
                  close();
                  ctx.ownerPost(`Re-register ${ent.name}`, "Refresh.", "/api/v1/store/register", { name: ent.name, path: target.raw?.source_path || "", force: true }, "Done.", refresh);
                }, "refresh", "ghost")
                : isPre
                  ? U.btn("Update preset", () => {
                    close();
                    ctx.ownerPost(`Update ${ent.name}`, "Refresh.", "/api/v1/updates/presets", { ref: ent.name, source: ent.source }, "Updated.", refresh);
                  }, "refresh", "ghost")
                  : U.btn("Update app", () => {
                    close();
                    ctx.ownerPost(`Update ${ent.name}`, "Refresh.", "/api/v1/updates/apps", { name: ent.name }, "Updated.", refresh);
                  }, "refresh", "ghost");
              return [
                Button({ label: "Add to project", variant: "tonal", icon: "plus", onClick: () => U.addToProjectModal(ctx, { name: ent.name, kind: ent.entityType, onDone: refresh }) }),
                actBtn,
                U.btn("Open in Store", () => {
                  close();
                  ctx.navigate(`#/store/${U.enc(ent.source)}/${ent.entityType === "preset" ? "preset" : "app"}/${U.enc(ent.name)}`);
                }, "external-link", "ghost"),
              ];
            },
          }),
          renderBadge: (it) => (it.globalEnabled ? U.bdg("Global", "primary") : null),
          emptyTitle: "No matches",
        }));
      };
      const searchRow = U.div("dg-catalog-search", U.el("input", {
        id: "dg-uq",
        className: "dg-i",
        type: "search",
        value: query,
        placeholder: "Search installed",
        "aria-label": "Search installed",
        onInput: (e) => { query = e.target.value; renderCatalog(); },
      }));
      renderCatalog();
      body = U.stk(searchRow, catalogHost);
    }

    const globalToggle = U.el("button", {
      type: "button",
      className: globalOnly ? "dg-filter-toggle dg-filter-toggle--active" : "dg-filter-toggle",
      "aria-pressed": globalOnly ? "true" : "false",
      onClick: () => {
        globalOnly = !globalOnly;
        selKey = "";
        history.replaceState(null, "", "#/updates");
        draw();
      },
    }, Icon("shield", { size: 14 }), "Global");

    const allApps = d?.apps || [];
    const allPre = d?.presets || [];
    const pendingDefaults = Array.isArray(d?.pending_default_global_presets) ? d.pending_default_global_presets : [];
    const appUpdates = allApps.filter((x) => Boolean(x.update_available));
    const preUpdates = allPre.filter((x) => Boolean(x.update_available));
    const retiredApps = allApps.filter((x) => Boolean(x.removed_from_source));
    const retiredPre = allPre.filter((x) => Boolean(x.removed_from_source));
    const shadowedChecks = (d?.doctor?.checks || d?.doctor?.Checks || []).filter((c) => String(c?.code || c?.warning || c?.detail || c?.message || c?.Message || "").includes("SHADOWED_BY_SYSTEM_PATH"));
    const summaryParts = [];
    if (pendingDefaults.length) summaryParts.push(`${pendingDefaults.length} pending default_global preset${pendingDefaults.length === 1 ? "" : "s"}`);
    if (preUpdates.length) summaryParts.push(`${preUpdates.length} preset update${preUpdates.length === 1 ? "" : "s"}`);
    if (appUpdates.length) summaryParts.push(`${appUpdates.length} app update${appUpdates.length === 1 ? "" : "s"}`);
    if (retiredPre.length + retiredApps.length) summaryParts.push(`${retiredPre.length + retiredApps.length} retired from source`);
    const elevationButtons = shadowedChecks.map((c) => {
      const rawName = String(c?.name || c?.check || c?.id || c?.ID || "");
      const hName = String(c?.app || c?.harness || (rawName.startsWith("harness_status:") ? rawName.slice(15) : (rawName.startsWith("harness:") ? rawName.slice(8) : "")));
      if (!hName) return null;
      return Button({
        label: "Enable system-wide (Admin)",
        variant: "tonal",
        icon: "shield",
        onClick: () => ctx.ownerPost(
          `Enable ${hName} system-wide`,
          "Request elevated system PATH registration for this global harness.",
          `/api/v1/global/harnesses/${U.enc(hName)}/install`,
          { elevate_system_path: true },
          `Enabled ${hName} system-wide.`,
          refresh,
        ),
      });
    }).filter(Boolean);
    const hasSummary = summaryParts.length > 0 || elevationButtons.length > 0;
    const summaryBanner = hasSummary
      ? U.div("dg-banner dg-banner--warn",
          U.row(
            Icon("refresh", { size: 16 }),
            U.div("dg-banner__body",
              U.el("strong", {}, "Available Updates"),
              summaryParts.length ? U.sub(summaryParts.join(" · ")) : null,
            ),
            summaryParts.length
              ? Button({
                  label: "Update All",
                  variant: "tonal",
                  icon: "refresh",
                  onClick: () => ctx.ownerPost("Update All", "Reconcile default_global presets and update installed presets and apps.", "/api/v1/updates/all", {}, "Updated.", refresh),
                })
              : null,
            ...elevationButtons,
          ),
        )
      : null;

    U.set(main,
      summaryBanner,
      U.div("dg-tb",
        SourceSwitcher({
          value: sourceFilter,
          ariaLabel: "Sources",
          onChange: (id) => {
            sourceFilter = id;
            selKey = "";
            history.replaceState(null, "", "#/updates");
            draw();
          },
        }),
        globalToggle,
      ),
      U.tabs("Installed sections", tab, [
        ["apps", `Installed apps (${apps.length})`],
        ["presets", `Installed presets (${pre.length})`],
        ["local", `Local apps (${loc.length})`],
      ], (id) => {
        tab = id;
        selKey = "";
        history.replaceState(null, "", "#/updates");
        draw();
      }),
      body);
  };

  const load = async (force = false) => {
    const mySeq = ++loadSeq;
    if (!force && d) {
      l = false;
      draw();
    } else {
      l = true;
      err = "";
      draw();
    }
    try {
      const next = await ctx.api("/api/v1/updates");
      if (mySeq !== loadSeq || !main.isConnected) return;
      const unchanged = !force && d && JSON.stringify(next) === JSON.stringify(d);
      d = next;
      updatesCache = next;
      err = "";
      l = false;
      if (!unchanged) draw();
    } catch (e) {
      if (mySeq !== loadSeq || !main.isConnected) return;
      if (!d) err = e.message;
      l = false;
      draw();
    }
  };

  load();
}
