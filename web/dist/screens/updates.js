import { Icon } from "../icons.js";
import { Button, EmptyState, Skeleton } from "../kit.js";
import { EntityInspector } from "../entity-inspector.js";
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
    const up = d?.upgrade || {};
    const curVer = up.current_version || "dev";
    const latestVer = up.latest_version || curVer;
    const verText = up.update_available ? `${curVer} -> ${latestVer}` : `v${curVer.replace(/^v/i, "")}`;
    U.set(header, U.row(
      U.h1("Updates"),
      d?.upgrade ? U.bdg(verText, "neutral") : null,
      d?.upgrade ? U.bdg(up.update_available ? "Update available" : "Up to date", up.update_available ? "secondary" : "primary") : null,
      up.platform ? U.bdg(up.platform, "neutral") : null,
    ), Button({
      label: up.update_available ? `Upgrade ${up.latest_version}` : "Upgrade",
      variant: "primary",
      icon: "refresh",
      onClick: () => ctx.ownerPost("Upgrade", "Install release.", "/api/v1/updates/upgrade", {}, "Upgraded.", refresh),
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
    const apps = [...(d?.apps || [])].sort((a, b) => cmp(a.name, b.name));
    const pre = [...(d?.presets || [])].sort((a, b) => cmp(a.ref, b.ref));
    const loc = [...(d?.local_apps || [])].sort((a, b) => cmp(a.name, b.name));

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
          settings: isPreTab ? { ref: sName, source: sSrc, version: it.version || "" } : null,
          settingsBanner: tab === "local" ? "Source changed? Re-register to refresh local snapshot." : null,
          filesAppName: isPreTab ? "" : sName,
          storeDocSource: sSrc,
          presetOrigin: isPreTab ? "updates" : "",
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
    } else if (tab === "local") {
      body = U.crd("Local apps", loc.length
        ? U.div("dg-scroll-list", U.div("dg-l", loc.map((a) => U.div("dg-rb",
            U.row(U.bdg("Source changed", "secondary", "alert-triangle"), U.el("strong", {}, a.name)),
            U.row(
              U.btn("Inspect", () => pick(a), "eye", "ghost"),
              U.btn("Re-register", () => ctx.ownerPost(`Re-register ${a.name}`, "Refresh.", "/api/v1/store/register", { name: a.name, path: a.source_path || "", force: true }, "Done.", refresh), "refresh", "tonal"),
            )))))
        : EmptyState({ icon: "layers", title: "No local apps" }), { subtitle: `${loc.length} local` });
    } else {
      body = U.crd(tabTitle, U.div("dg-scroll-list", U.listState(l, s, items, {
        icon: U.ti(isPreTab ? "preset" : "layers"),
        title: isPreTab ? "No presets" : "No apps",
      }, (it) => U.itemRow(U.ti(itemKind(it)), itemName(it), it.version || "0.0.0", [[it.source || "official", it.source === "local" ? "secondary" : "primary"]], () => pick(it)))), { subtitle: `${items.length} installed`, actions: tabAct });
    }

    U.set(main,
      d?.upgrade_error ? U.Err(d.upgrade_error) : null,
      U.tabs("Updates sections", tab, [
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
