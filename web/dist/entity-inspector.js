import { Icon } from "./icons.js";
import { EmptyState, FileViewer, Skeleton } from "./kit.js";
import { U } from "./app.js";

const DOC_META = {
  readme: { file: "README.md", empty: "No README" },
  rules: { file: "AGENTS.md", empty: "No rules" },
  skill: { file: "SKILL.md", empty: "No skill" },
};

export function EntityInspector({ ctx, entity, actions = [], projectSlug = "", onNavigate } = {}) {
  const nav = onNavigate || ctx?.navigate;
  const host = U.div("dg-ei");
  if (!entity) {
    U.set(host, EmptyState({ icon: "info", title: "Not found" }));
    return host;
  }

  const isPreset = entity.entityType === "preset";
  const installed = Boolean(entity.installed);
  const docs = {
    readme: String(entity.docs?.readme || ""),
    rules: String(entity.docs?.rules || ""),
    skill: String(entity.docs?.skill || ""),
  };
  let ghUrl = String(entity.githubUrl || "");
  let appFilesIndex = null;
  let reqId = 0;

  const tabItems = isPreset
    ? (docs.readme || entity.storeDocSource ? [["readme", "README"], ["rules", "Rules"], ["settings", "Settings"]] : [["rules", "Rules"], ["settings", "Settings"]])
    : (installed
      ? [["readme", "README"], ["rules", "Rules"], ["skill", "Skill"], ["settings", "Settings"], ["files", "Files"]]
      : [["readme", "README"], ["rules", "Rules"], ["skill", "Skill"], ["settings", "Settings"]]);

  const pickTab = () => {
    if (isPreset) return docs.rules ? "rules" : (docs.readme ? "readme" : "settings");
    if (docs.readme) return "readme";
    if (docs.rules) return "rules";
    if (docs.skill) return "skill";
    if (installed && (entity.filesAppName || entity.name)) return "readme";
    if (entity.storeDocSource) return "readme";
    return "settings";
  };

  let curTab = pickTab();
  const headerEl = U.div("dg-rb");
  const tabHost = U.div("dg-r");
  const bodyEl = U.div("dg-ei-body");

  const drawHeader = () => {
    const k = entity.kind || (isPreset ? "preset" : (entity.provides?.[0] || "layers"));
    const badges = [U.bdg(k, "primary")];
    for (const b of (entity.badges || [])) badges.push(U.bdg(b[0], b[1] || "neutral", null, b[2]));
    if (entity.version) badges.push(U.bdg(`v${entity.version}`, "neutral"));
    if (entity.source) badges.push(U.bdg(entity.source, "secondary"));
    const ghBtn = ghUrl ? U.extLink("Open on GitHub", ghUrl) : null;
    U.set(headerEl,
      U.row(U.el("span", { className: "dg-ii" }, Icon(U.ti(k), { size: 20 })), U.h1(entity.name || ""), ...badges),
      U.row(ghBtn, ...actions));
  };

  const renderDoc = (tabId) => {
    const meta = DOC_META[tabId];
    const text = docs[tabId];
    if (text) {
      U.set(bodyEl, FileViewer({ filename: meta.file, kind: "markdown", content: text, onNavigate: nav }));
      return;
    }
    const appName = !isPreset && installed ? (entity.filesAppName || entity.name) : "";
    if (appName && ctx?.api) {
      const myReq = ++reqId;
      U.set(bodyEl, Skeleton({ lines: 4 }));
      const loadIndex = appFilesIndex
        ? Promise.resolve(appFilesIndex)
        : ctx.api(`/api/v1/apps/${U.enc(appName)}/files`).then((d) => {
          appFilesIndex = d;
          if (!ghUrl && d.github_url) { ghUrl = d.github_url; drawHeader(); }
          return d;
        });
      loadIndex.then((d) => {
        if (myReq !== reqId) return;
        const match = (d.files || []).find((f) => String(f.path || "").toLowerCase() === meta.file.toLowerCase());
        if (!match) {
          U.set(bodyEl, EmptyState({ icon: "file-text", title: meta.empty, description: entity.description || "" }));
          return;
        }
        return ctx.api(`/api/v1/apps/${U.enc(appName)}/files?path=${U.enc(match.path)}`).then((res) => {
          if (myReq !== reqId) return;
          docs[tabId] = String(res.content || "");
          U.set(bodyEl, docs[tabId]
            ? FileViewer({ filename: res.path || meta.file, kind: "markdown", content: docs[tabId], size: res.size, sha256: res.sha256 || "", onNavigate: nav })
            : EmptyState({ icon: "file-text", title: meta.empty, description: entity.description || "" }));
        });
      }).catch(() => {
        if (myReq === reqId) U.set(bodyEl, EmptyState({ icon: "file-text", title: meta.empty, description: entity.description || "" }));
      });
      return;
    }
    if (entity.storeDocSource && ctx?.api) {
      const myReq = ++reqId;
      U.set(bodyEl, Skeleton({ lines: 4 }));
      const prefix = isPreset ? "presets" : "apps";
      const rel = `${prefix}/${entity.name}/${meta.file}`;
      ctx.api(`/api/v1/store/readme?source=${U.enc(entity.storeDocSource)}&path=${U.enc(rel)}`).then((res) => {
        if (myReq !== reqId) return;
        docs[tabId] = String(res.content || "");
        U.set(bodyEl, docs[tabId]
          ? FileViewer({ filename: meta.file, kind: "markdown", content: docs[tabId], onNavigate: nav })
          : EmptyState({ icon: "file-text", title: meta.empty, description: entity.description || "" }));
      }).catch(() => {
        if (myReq === reqId) U.set(bodyEl, EmptyState({ icon: "file-text", title: meta.empty, description: entity.description || "" }));
      });
      return;
    }
    U.set(bodyEl, EmptyState({ icon: "file-text", title: meta.empty, description: entity.description || "" }));
  };

  const drawBody = () => {
    U.set(tabHost, U.tabs("Detail", curTab, tabItems, (id) => { curTab = id; drawBody(); }));
    if (curTab === "readme" || curTab === "rules" || curTab === "skill") {
      renderDoc(curTab);
    } else if (curTab === "settings") {
      const acts = entity.settingsActions && entity.settingsActions.length ? U.row(...entity.settingsActions) : null;
      U.set(bodyEl, acts, entity.settingsBanner || null, FileViewer({ filename: "settings.json", kind: "json", data: entity.settings || {}, projectSlug, onNavigate: nav }));
    } else if (curTab === "files") {
      U.set(bodyEl, U.appFilesView(ctx, entity.filesAppName || entity.name, { onNavigate: nav }));
    }
  };

  drawHeader();
  drawBody();
  U.set(host, headerEl, entity.description ? U.sub(entity.description) : null, tabHost, bodyEl);
  return host;
}