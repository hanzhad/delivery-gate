import { Icon } from "./icons.js";
import { FileViewer, OverflowMenu, Skeleton, Tabs } from "./kit.js";
import { U } from "./app.js";

const DOC_TABS = {
  readme: {
    label: "README",
    filename: "README.md",
    candidates: ["README.md", "readme.md"],
  },
  rules: {
    label: "Rules",
    filename: "AGENTS.md",
    candidates: ["rules/AGENTS.md", "AGENTS.md"],
  },
  skill: {
    label: "Skill",
    filename: "SKILL.md",
    candidates: ["skills/SKILL.md", "SKILL.md"],
  },
};

function findAppFile(files, candidates) {
  if (!Array.isArray(files) || files.length === 0) return null;
  const lowerMap = new Map();
  for (const f of files) {
    if (f && typeof f.path === "string" && !f.binary) {
      lowerMap.set(f.path.toLowerCase(), f);
    }
  }
  for (const cand of candidates) {
    const exact = lowerMap.get(cand.toLowerCase());
    if (exact) return exact;
  }
  for (const cand of candidates) {
    const base = cand.split("/").pop().toLowerCase();
    for (const f of files) {
      if (f && typeof f.path === "string" && !f.binary && f.path.split("/").pop().toLowerCase() === base) {
        return f;
      }
    }
  }
  return null;
}

export function EntityInspector({
  ctx,
  actions = [],
  menuActions = [],
  entity = {},
  projectSlug = "",
  hideOpenPreset = false,
  onNavigate,
} = {}) {
  const ent = entity || {};
  const entityType = ent.entityType === "preset" ? "preset" : "app";
  const name = String(ent.name || ent.id || "");
  const provides = Array.isArray(ent.provides) ? ent.provides : [];
  const kind = ent.kind || provides[0] || (entityType === "preset" ? "preset" : "layers");
  const version = ent.version ? String(ent.version) : "";
  const source = ent.source ? String(ent.source) : "";
  const description = ent.description ? String(ent.description) : "";
  const installed = Boolean(ent.installed);
  const filesAppName = String(ent.filesAppName || (entityType === "app" && installed ? name : ""));
  const storeDocSource = String(ent.storeDocSource || source || "");
  const presetOrigin = String(ent.presetOrigin || "");
  const presetTrail = Array.isArray(ent.presetTrail) ? ent.presetTrail : [];
  const nav = onNavigate || (ctx && ctx.navigate);

  const rawDocs = ent.docs && typeof ent.docs === "object" ? ent.docs : {};
  const docs = {
    readme: typeof rawDocs.readme === "string" ? rawDocs.readme : "",
    rules: typeof rawDocs.rules === "string" ? rawDocs.rules : "",
    skill: typeof rawDocs.skill === "string" ? rawDocs.skill : "",
  };
  const attemptedDocs = new Set();
  let githubUrl = typeof ent.githubUrl === "string" ? ent.githubUrl : "";
  let settingsData = ent.settings !== undefined ? ent.settings : null;
  let attemptedSettings = settingsData !== null;
  let appIndexPromise = null;
  let presetInspectPromise = null;
  let presetInspectData = null;
  let reqId = 0;

  const root = U.div("dg-ei dg-cfg");
  const menuSlot = U.el("span", { className: "dg-r" });
  const tabsHost = U.div("dg-ei-tabs");
  const body = U.div("dg-ei-body dg-cfg-body");
  let activeMenu = null;

  const drawMenu = () => {
    if (activeMenu && typeof activeMenu._dgMenuClose === "function") activeMenu._dgMenuClose();
    const rawMenu = Array.isArray(menuActions) ? menuActions.filter(Boolean) : [];
    const normalMenuActions = rawMenu.filter((it) => it.tone !== "danger");
    const dangerMenuActions = rawMenu.filter((it) => it.tone === "danger");
    const regularItems = [
      githubUrl ? { label: "Open on GitHub", icon: "external-link", href: githubUrl } : null,
      ...normalMenuActions,
    ].filter(Boolean);
    const menuItems = [
      ...regularItems,
      ...(regularItems.length > 0 && dangerMenuActions.length > 0 ? [{ separator: true }] : []),
      ...dangerMenuActions,
    ];
    activeMenu = OverflowMenu({ items: menuItems, ariaLabel: "More actions" });
    U.set(menuSlot, activeMenu);
  };
  drawMenu();

  const badgeNodes = (Array.isArray(ent.badges) ? ent.badges : []).map(([label, tone, tip]) =>
    U.bdg(label, tone || "neutral", null, tip)
  );
  const metaNodes = [
    U.el("span", { className: "dg-ii" }, Icon(U.ti(kind), { size: 18 })),
    U.h1(name),
    ...badgeNodes,
    version ? U.bdg(`v${version.replace(/^v/i, "")}`, "neutral") : null,
    source ? U.bdg(source, "secondary") : null,
  ];
  const buildPresetHref = (pSrc, pRef, pTrail = presetTrail, itemKey = "") => {
    const qs = new URLSearchParams();
    if (presetOrigin) qs.set("from", presetOrigin);
    if (pTrail.length) qs.set("trail", pTrail.join(","));
    if (itemKey) qs.set("item", itemKey);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return `#/preset/${U.enc(pSrc || source || "official")}/${U.enc(pRef)}${suffix}`;
  };
  const openPresetBtn = entityType === "preset" && !hideOpenPreset && !ent.hideOpenPreset && name.includes("/")
    ? U.btn("Open preset", () => { if (nav) nav(buildPresetHref(source || storeDocSource, name)); }, "external-link", "tonal")
    : null;
  const actionNodes = [openPresetBtn, ...(Array.isArray(actions) ? actions : [])].filter(Boolean);
  const header = U.div("dg-rb", U.row(...metaNodes), U.row(...actionNodes, menuSlot));


  const tabItems = [];
  const hasPresetReadme = entityType === "preset" && (Boolean(docs.readme) || Boolean(storeDocSource));
  if (entityType !== "preset" || hasPresetReadme) {
    tabItems.push({ id: "readme", label: "README" });
  }
  tabItems.push({ id: "rules", label: "Rules" });
  if (entityType !== "preset") {
    tabItems.push({ id: "skill", label: "Skill" });
  }
  if (entityType === "preset") {
    tabItems.push({ id: "apps", label: "Apps" });
  }
  tabItems.push({ id: "settings", label: "Settings" });
  if (entityType !== "preset" && installed && filesAppName) {
    tabItems.push({ id: "files", label: "Files" });
  }

  let activeTab = tabItems[0] ? tabItems[0].id : "readme";

  const ensureAppIndex = () => {
    if (!filesAppName || !ctx || typeof ctx.api !== "function") return Promise.resolve([]);
    if (!appIndexPromise) {
      appIndexPromise = ctx.api(`/api/v1/apps/${U.enc(filesAppName)}/files`).then((res) => {
        if (!githubUrl && res && typeof res.github_url === "string" && res.github_url) {
          githubUrl = res.github_url;
          drawMenu();
        }
        return Array.isArray(res && res.files) ? res.files : [];
      }).catch((err) => {
        appIndexPromise = null;
        throw err;
      });
    }
    return appIndexPromise;
  };

  const ensurePresetInspect = () => {
    if (entityType !== "preset" || !name.includes("/") || !ctx || typeof ctx.api !== "function") {
      return Promise.resolve(null);
    }
    if (presetInspectData) return Promise.resolve(presetInspectData);
    if (!presetInspectPromise) {
      const qs = new URLSearchParams({ ref: name });
      if (source || storeDocSource) qs.set("source", source || storeDocSource);
      presetInspectPromise = ctx.api(`/api/v1/presets/inspect?${qs.toString()}`).then((res) => {
        presetInspectData = res;
        if (!githubUrl && res && typeof res.github_url === "string" && res.github_url) {
          githubUrl = res.github_url;
          drawMenu();
        }
        return res;
      }).catch((err) => {
        presetInspectPromise = null;
        throw err;
      });
    }
    return presetInspectPromise;
  };

  const renderApps = (myReq) => {
    U.set(body, Skeleton({ lines: 4 }));
    ensurePresetInspect().then((res) => {
      if (myReq !== reqId) return;
      const curSrc = (res && res.source) || source || storeDocSource || "official";
      const nextTrail = [...presetTrail, `${curSrc}::${name}`];
      const nested = Array.isArray(res && res.presets) ? res.presets : [];
      const apps = Array.isArray(res && res.apps) ? res.apps : [];
      const sections = [];
      if (nested.length) {
        sections.push(U.div("dg-s",
          U.el("div", { className: "dg-grp-h" }, "Included Presets"),
          U.div("dg-l", nested.map((pRef) => {
            const cSrc = pRef.includes("/") ? pRef.split("/")[0] : curSrc;
            return U.itemRow(U.ti("preset"), pRef, "Included preset", [["Preset", "neutral"]], () => {
              if (nav) nav(buildPresetHref(cSrc, pRef, nextTrail));
            });
          })),
        ));
      }
      if (apps.length) {
        sections.push(U.div("dg-s",
          U.el("div", { className: "dg-grp-h" }, "Included Apps"),
          U.div("dg-l", apps.map((a) => {
            const provs = Array.isArray(a.provides) ? a.provides : [];
            const k = provs[0] || "layers";
            const bs = [[a.enabled !== false ? "Enabled" : "Disabled", a.enabled !== false ? "primary" : "neutral"]];
            if (!a.installed) bs.push(["Not installed", "secondary"]);
            return U.itemRow(U.ti(k), a.name, a.description || k, bs, () => {
              if (nav) nav(buildPresetHref(curSrc, name, presetTrail, `app:${a.name}`));
            });
          })),
        ));
      }
      if (!sections.length) {
        U.set(body, FileViewer({ filename: "preset.json", kind: "empty", emptyTitle: "No included presets or apps", emptyDescription: "This preset declares no nested presets or apps." }));
        return;
      }
      U.set(body, U.div("dg-scroll-list", sections));
    }).catch(() => {
      if (myReq !== reqId) return;
      U.set(body, FileViewer({ filename: "preset.json", kind: "empty", emptyTitle: "Failed to load preset apps", emptyDescription: "Select Apps again to retry." }));
    });
  };

  const fetchDocContent = async (tabKey) => {

    const spec = DOC_TABS[tabKey];
    if (!spec || !ctx || typeof ctx.api !== "function") return "";

    if (filesAppName) {
      const files = await ensureAppIndex();
      const match = findAppFile(files, spec.candidates);
      if (match) {
        const res = await ctx.api(`/api/v1/apps/${U.enc(filesAppName)}/files?path=${U.enc(match.path)}`);
        return res && typeof res.content === "string" ? res.content : "";
      }
    }

    if (storeDocSource && name) {
      const shortName = entityType === "preset" && name.includes("/")
        ? name.split("/").slice(1).join("/")
        : name;
      const prefix = entityType === "preset" ? `presets/${shortName}` : `apps/${name}`;
      let lastErr = null;
      for (const cand of spec.candidates) {
        const rel = `${prefix}/${cand}`;
        try {
          const res = await ctx.api(`/api/v1/store/readme?source=${U.enc(storeDocSource)}&path=${U.enc(rel)}`);
          if (res && typeof res.content === "string" && res.content) return res.content;
        } catch (err) {
          if (!/not found|404/i.test(String(err && err.message ? err.message : ""))) {
            lastErr = err;
          }
        }
      }
      if (lastErr) throw lastErr;
    }
    return "";
  };

  const renderDoc = (tabKey, myReq) => {
    const spec = DOC_TABS[tabKey] || DOC_TABS.readme;
    const cached = docs[tabKey];
    if (cached) {
      U.set(body, FileViewer({ filename: spec.filename, kind: "markdown", content: cached, onNavigate: nav }));
      return;
    }
    if (attemptedDocs.has(tabKey) || (!filesAppName && !storeDocSource)) {
      U.set(body, FileViewer({
        filename: spec.filename,
        kind: "empty",
        emptyTitle: `No ${spec.label} available`,
        emptyDescription: `This ${entityType} does not provide ${spec.filename}.`,
      }));
      return;
    }
    U.set(body, Skeleton({ lines: 4 }));
    fetchDocContent(tabKey).then((content) => {
      if (myReq !== reqId) return;
      attemptedDocs.add(tabKey);
      docs[tabKey] = content || "";
      if (docs[tabKey]) {
        U.set(body, FileViewer({ filename: spec.filename, kind: "markdown", content: docs[tabKey], onNavigate: nav }));
      } else {
        U.set(body, FileViewer({
          filename: spec.filename,
          kind: "empty",
          emptyTitle: `No ${spec.label} available`,
          emptyDescription: `This ${entityType} does not provide ${spec.filename}.`,
        }));
      }
    }).catch(() => {
      if (myReq !== reqId) return;
      U.set(body, FileViewer({
        filename: spec.filename,
        kind: "empty",
        emptyTitle: `Failed to load ${spec.label}`,
        emptyDescription: "Select this tab again to retry.",
      }));
    });
  };

  const renderSettingsContent = () => {
    const settingsActions = Array.isArray(ent.settingsActions) ? ent.settingsActions.filter(Boolean) : [];
    const actionsRow = settingsActions.length ? U.row(...settingsActions) : null;
    let bannerNode = null;
    if (ent.settingsBanner) {
      bannerNode = typeof ent.settingsBanner === "string"
        ? U.div("dg-hb", Icon("info", { size: 16 }), U.el("span", {}, ent.settingsBanner))
        : ent.settingsBanner;
    }
    const viewer = FileViewer({
      filename: "settings.json",
      kind: "json",
      data: settingsData !== null ? settingsData : {},
      projectSlug,
      onNavigate: nav,
    });
    U.set(body, actionsRow, bannerNode, viewer);
  };

  const renderSettings = (myReq) => {
    if (entityType === "preset" && !attemptedSettings && name.includes("/") && ctx && typeof ctx.api === "function") {
      U.set(body, Skeleton({ lines: 4 }));
      ensurePresetInspect().then((res) => {
        if (myReq !== reqId) return;
        attemptedSettings = true;
        settingsData = (res && res.config) || settingsData || {};
        renderSettingsContent();
      }).catch(() => {
        if (myReq !== reqId) return;
        U.set(body, FileViewer({
          filename: "preset.json",
          kind: "empty",
          emptyTitle: "Failed to load settings",
          emptyDescription: "Select Settings again to retry.",
        }));
      });
      return;
    }
    if (settingsData !== null || attemptedSettings || !filesAppName || !ctx || typeof ctx.api !== "function") {
      renderSettingsContent();
      return;
    }
    U.set(body, Skeleton({ lines: 4 }));
    ensureAppIndex().then(async (files) => {
      const match = findAppFile(files, ["app.json"]);
      let parsed = {};
      if (match) {
        const res = await ctx.api(`/api/v1/apps/${U.enc(filesAppName)}/files?path=${U.enc(match.path)}`);
        if (res && typeof res.content === "string") {
          try {
            parsed = JSON.parse(res.content);
          } catch {
            parsed = {};
          }
        }
      }
      if (myReq !== reqId) return;
      attemptedSettings = true;
      settingsData = parsed;
      renderSettingsContent();
    }).catch(() => {
      if (myReq !== reqId) return;
      U.set(body, FileViewer({
        filename: "settings.json",
        kind: "empty",
        emptyTitle: "Failed to load settings",
        emptyDescription: "Select Settings again to retry.",
      }));
    });
  };

  function drawBody() {
    const myReq = ++reqId;
    if (activeTab === "apps") {
      renderApps(myReq);
      return;
    }
    if (activeTab === "files") {
      U.set(body, U.appFilesView(ctx, filesAppName || name, { onNavigate: nav }));
      return;
    }
    if (activeTab === "settings") {
      renderSettings(myReq);
      return;
    }
    renderDoc(activeTab, myReq);
  }

  const drawTabs = () => {
    U.set(tabsHost, Tabs({
      ariaLabel: `${name || "Entity"} sections`,
      activeId: activeTab,
      items: tabItems,
      onChange: (next) => {
        if (next === activeTab) return;
        activeTab = next;
        drawTabs();
        drawBody();
      },
    }));
  };

  drawTabs();
  drawBody();
  U.set(root, header, description ? U.sub(description) : null, tabsHost, body);
  return root;
}
