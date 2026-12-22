// Zone A1: Single centered entity modal with breadcrumbs, nested preset accordion, and lazy docs.
import { Icon } from "./icons.js";
import { FileViewer, Skeleton, Tabs } from "./kit.js";
import { U } from "./app.js";

const DOC_META = {
  readme: { label: "README", filename: "README.md", field: "readme", paths: ["README.md", "readme.md"] },
  rules: { label: "Rules", filename: "AGENTS.md", field: "agents_md", paths: ["rules/AGENTS.md", "AGENTS.md"] },
  skill: { label: "Skill", filename: "SKILL.md", field: "skill_md", paths: ["skills/SKILL.md", "SKILL.md"] },
};

function shortLabel(name) {
  const s = String(name || "");
  return s.includes("/") ? s.split("/").slice(1).join("/") : s;
}

function normalizeEntry(raw) {
  const e = raw || {};
  const entityType = e.entityType === "preset" ? "preset" : "app";
  const name = String(e.name || e.ref || e.id || "");
  return {
    name,
    entityType,
    source: String(e.source || "official"),
    kind: String(e.kind || (entityType === "preset" ? "preset" : "layers")),
    version: String(e.version || ""),
    description: String(e.description || ""),
    githubUrl: String(e.githubUrl || e.github_url || ""),
    installed: Boolean(e.installed),
    globalEnabled: Boolean(e.globalEnabled ?? e.used_in_global),
    provides: Array.isArray(e.provides) ? e.provides : [e.kind || (entityType === "preset" ? "preset" : "layers")],
    meta: e.meta || null,
    raw: e.raw || e,
  };
}

export function openEntityModal(ctx, initialItem, options = {}) {
  const opts = options || {};
  const trail = [normalizeEntry(initialItem)];
  const docCache = new Map();
  const inspectCache = new Map();
  let activeTab = "readme";
  let reqSeq = 0;
  let closed = false;

  const isAlive = () => !closed;
  const host = U.div("dg-entity-modal");
  const crumbHost = U.div("dg-modal-crumbs-host");
  const metaHost = U.div("dg-entity-modal-meta");
  const tabsHost = U.div("dg-ei-tabs");
  const contentHost = U.div("dg-entity-modal-body");

  const current = () => trail[trail.length - 1];
  const cacheKey = (ent) => `${ent.source}::${ent.entityType}::${ent.name}`;

  const closeModal = () => {
    closed = true;
    if (ctx && typeof ctx.closeModal === "function") ctx.closeModal();
  };

  const renderCrumbs = () => {
    if (trail.length <= 1) {
      U.set(crumbHost);
      return;
    }
    const backBtn = U.el("button", {
      type: "button",
      className: "dg-modal-crumb-btn",
      "aria-label": "Back",
      onClick: () => {
        if (trail.length > 1) {
          trail.pop();
          activeTab = "readme";
          renderCurrent();
        }
      },
    }, Icon("chevron-left", { size: 14 }));
    const parts = [backBtn];
    trail.forEach((ent, idx) => {
      if (idx > 0) parts.push(U.el("span", { className: "dg-modal-crumb-sep", "aria-hidden": "true" }, "/"));
      const lbl = shortLabel(ent.name);
      if (idx < trail.length - 1) {
        parts.push(U.el("button", {
          type: "button",
          className: "dg-modal-crumb-btn",
          onClick: () => {
            trail.length = idx + 1;
            activeTab = "readme";
            renderCurrent();
          },
        }, lbl));
      } else {
        parts.push(U.el("span", { className: "dg-modal-crumb-cur" }, lbl));
      }
    });
    U.set(crumbHost, U.el("nav", { className: "dg-modal-crumbs", "aria-label": "Modal trail" }, parts));
  };

  const renderMeta = (ent) => {
    const badges = [
      ent.version ? U.bdg(`v${ent.version.replace(/^v/i, "")}`, "neutral") : null,
      ent.source ? U.bdg(ent.source, "secondary") : null,
      ent.installed ? U.bdg("Installed", "primary") : null,
    ].filter(Boolean);
    const toggleNode = typeof opts.onToggleGlobal === "function" && ent.installed
      ? U.div("dg-card-global-toggle",
          U.el("span", { className: "dg-im" }, "Global"),
          U.toggleSwitch({
            checked: ent.globalEnabled,
            label: `Toggle ${ent.name} global`,
            onToggle: async (next) => {
              const ok = await opts.onToggleGlobal(ent, next);
              if (ok !== false && isAlive()) {
                ent.globalEnabled = Boolean(next);
                renderMeta(ent);
              }
            },
          }))
      : null;
    const ghLink = ent.githubUrl ? U.extLink("GitHub", ent.githubUrl) : null;
    U.set(metaHost,
      U.div("dg-rb",
        U.row(
          U.el("span", { className: "dg-ii" }, Icon(U.ti(ent.kind), { size: 18 })),
          U.el("div", { className: "dg-it" },
            U.el("div", { className: "dg-in" }, ent.name),
            ent.description ? U.el("div", { className: "dg-im" }, ent.description) : null),
        ),
        U.row(...badges, ghLink, toggleNode)));
  };

  const fetchInspect = (ent) => {
    const key = cacheKey(ent);
    if (inspectCache.has(key)) return inspectCache.get(key);
    const qs = new URLSearchParams({ ref: ent.name });
    if (ent.source) qs.set("source", ent.source);
    const p = ctx.api(`/api/v1/presets/inspect?${qs.toString()}`).catch((err) => {
      inspectCache.delete(key);
      throw err;
    });
    inspectCache.set(key, p);
    return p;
  };

  const fetchDocs = async (ent, tabKey) => {
    const key = cacheKey(ent);
    if (ent.installed && ent.entityType === "app") {
      if (!docCache.has(key)) {
        const p = ctx.api(`/api/v1/apps/${U.enc(ent.name)}/docs`).catch((err) => {
          docCache.delete(key);
          throw err;
        });
        docCache.set(key, p);
      }
      const res = await docCache.get(key);
      const spec = DOC_META[tabKey];
      return spec && res && typeof res[spec.field] === "string" ? res[spec.field] : "";
    }
    const spec = DOC_META[tabKey];
    if (!spec || !ent.source || !ent.name) return "";
    const docKey = `${key}::${tabKey}`;
    if (!docCache.has(docKey)) {
      const prefix = ent.entityType === "preset" ? `presets/${shortLabel(ent.name)}` : `apps/${ent.name}`;
      const p = (async () => {
        for (const cand of spec.paths) {
          const rel = `${prefix}/${cand}`;
          try {
            const res = await ctx.api(`/api/v1/store/readme?source=${U.enc(ent.source)}&path=${U.enc(rel)}`);
            if (res && typeof res.content === "string" && res.content) return res.content;
          } catch (err) {
            if (!/not found|404/i.test(String(err && err.message ? err.message : ""))) throw err;
          }
        }
        return "";
      })().catch((err) => {
        docCache.delete(docKey);
        throw err;
      });
      docCache.set(docKey, p);
    }
    return docCache.get(docKey);
  };

  const pushEntity = (next) => {
    trail.push(normalizeEntry(next));
    activeTab = "readme";
    renderCurrent();
  };

  const buildPresetAccordion = (parentSrc, pRef) => {
    const cSrc = pRef.includes("/") ? pRef.split("/")[0] : parentSrc;
    const accBody = U.div("dg-accordion-body", Skeleton({ lines: 2 }));
    let loaded = false;
    const det = el("details", { className: "dg-accordion" },
      el("summary", { className: "dg-accordion-summary" },
        Icon(U.ti("preset"), { size: 15 }),
        U.el("span", { className: "dg-in" }, pRef),
        U.bdg("Preset", "neutral")),
      accBody);
    det.addEventListener("toggle", () => {
      if (!det.open || loaded) return;
      loaded = true;
      fetchInspect({ name: pRef, source: cSrc, entityType: "preset" }).then((res) => {
        if (!isAlive()) return;
        const subPresets = Array.isArray(res && res.presets) ? res.presets : [];
        const subApps = Array.isArray(res && res.apps) ? res.apps : [];
        const items = [
          U.row(U.btn("Open preset card", () => pushEntity({
            name: pRef,
            source: cSrc,
            entityType: "preset",
            kind: "preset",
            installed: Boolean(opts.installedPresets && opts.installedPresets.includes(pRef)),
          }), "external-link", "tonal")),
          ...subPresets.map((np) => buildPresetAccordion(cSrc, np)),
          ...subApps.map((a) => U.itemRow(
            U.ti((a.provides && a.provides[0]) || "layers"),
            a.name,
            a.description || "Included app",
            [[a.enabled !== false ? "Enabled" : "Disabled", a.enabled !== false ? "primary" : "neutral"]],
            () => pushEntity({
              name: a.name,
              source: a.source || cSrc,
              entityType: "app",
              kind: (a.provides && a.provides[0]) || "layers",
              description: a.description || "",
              installed: Boolean(a.installed),
              provides: Array.isArray(a.provides) ? a.provides : ["layers"],
            }),
          )),
        ];
        U.set(accBody, items);
      }).catch(() => {
        if (!isAlive()) return;
        loaded = false;
        U.set(accBody, U.sub("Failed to load nested preset."));
      });
    });
    return det;
  };

  function el(tag, props, ...children) {
    return U.el(tag, props, ...children);
  }

  const renderAppsTab = (ent, myReq) => {
    U.set(contentHost, Skeleton({ lines: 3 }));
    fetchInspect(ent).then((res) => {
      if (!isAlive() || myReq !== reqSeq) return;
      const curSrc = (res && res.source) || ent.source || "official";
      const nested = Array.isArray(res && res.presets) ? res.presets : [];
      const apps = Array.isArray(res && res.apps) ? res.apps : [];
      const blocks = [];
      if (nested.length) {
        blocks.push(U.div("dg-s",
          U.el("div", { className: "dg-grp-h" }, "Included Presets"),
          ...nested.map((pRef) => buildPresetAccordion(curSrc, pRef)),
        ));
      }
      if (apps.length) {
        blocks.push(U.div("dg-s",
          U.el("div", { className: "dg-grp-h" }, "Included Apps"),
          U.div("dg-l", apps.map((a) => U.itemRow(
            U.ti((a.provides && a.provides[0]) || "layers"),
            a.name,
            a.description || "Included app",
            [[a.enabled !== false ? "Enabled" : "Disabled", a.enabled !== false ? "primary" : "neutral"]],
            () => pushEntity({
              name: a.name,
              source: a.source || curSrc,
              entityType: "app",
              kind: (a.provides && a.provides[0]) || "layers",
              description: a.description || "",
              installed: Boolean(a.installed),
              provides: Array.isArray(a.provides) ? a.provides : ["layers"],
            }),
          ))),
        ));
      }
      if (!blocks.length) {
        U.set(contentHost, FileViewer({ filename: "preset.json", kind: "empty", emptyTitle: "No included presets or apps" }));
        return;
      }
      U.set(contentHost, U.div("dg-stk", blocks));
    }).catch(() => {
      if (!isAlive() || myReq !== reqSeq) return;
      U.set(contentHost, FileViewer({ filename: "preset.json", kind: "empty", emptyTitle: "Failed to load preset contents" }));
    });
  };

  const renderDocTab = (ent, tabKey, myReq) => {
    const spec = DOC_META[tabKey] || DOC_META.readme;
    U.set(contentHost, Skeleton({ lines: 4 }));
    fetchDocs(ent, tabKey).then((text) => {
      if (!isAlive() || myReq !== reqSeq) return;
      if (text) {
        U.set(contentHost, FileViewer({ filename: spec.filename, kind: "markdown", content: text }));
      } else {
        U.set(contentHost, FileViewer({
          filename: spec.filename,
          kind: "empty",
          emptyTitle: `No ${spec.label} available`,
          emptyDescription: `This ${ent.entityType} does not provide ${spec.filename}.`,
        }));
      }
    }).catch(() => {
      if (!isAlive() || myReq !== reqSeq) return;
      U.set(contentHost, FileViewer({
        filename: spec.filename,
        kind: "empty",
        emptyTitle: `Failed to load ${spec.label}`,
        emptyDescription: "Select this tab again to retry.",
      }));
    });
  };

  const buildFooter = (ent) => {
    const extraFooter = typeof opts.renderFooter === "function" ? opts.renderFooter(ent, { close: closeModal }) : [];
    return [
      ...(Array.isArray(extraFooter) ? extraFooter : [extraFooter]).filter(Boolean),
      U.btn("Close", closeModal, null, "ghost"),
    ];
  };

  const modalState = {
    title: current().name,
    subtitle: current().entityType === "preset" ? "Preset details" : "Details",
    body: host,
    footer: [],
  };

  const syncModalChrome = (ent) => {
    const titleText = ent.name;
    const subText = ent.entityType === "preset" ? "Preset details" : "Details";
    const nextFooter = buildFooter(ent);
    modalState.title = titleText;
    modalState.subtitle = subText;
    modalState.footer = nextFooter;
    const panel = host.closest ? host.closest(".dg-modal") : null;
    if (!panel) return;
    panel.setAttribute("aria-label", titleText || "Inspector");
    const headTitle = panel.querySelector(".dg-overlay-head .dg-card-title");
    if (headTitle) headTitle.textContent = titleText;
    const headSub = panel.querySelector(".dg-overlay-head .dg-card-sub");
    if (headSub) headSub.textContent = subText;
    const foot = panel.querySelector(".dg-overlay-foot");
    if (foot) U.set(foot, nextFooter);
  };

  const renderCurrent = () => {
    const ent = current();
    const myReq = ++reqSeq;
    syncModalChrome(ent);
    renderCrumbs();
    renderMeta(ent);
    const items = [
      { id: "readme", label: "README" },
      { id: "rules", label: "Rules" },
      ent.entityType === "preset" ? { id: "apps", label: "Included" } : { id: "skill", label: "Skill" },
      { id: "settings", label: "Settings" },
    ];
    if (!items.some((x) => x.id === activeTab)) activeTab = "readme";
    U.set(tabsHost, Tabs({
      ariaLabel: `${ent.name} sections`,
      activeId: activeTab,
      items,
      onChange: (next) => {
        if (next === activeTab) return;
        activeTab = next;
        renderCurrent();
      },
    }));
    if (activeTab === "apps") {
      renderAppsTab(ent, myReq);
      return;
    }
    if (activeTab === "settings") {
      if (ent.entityType === "preset") {
        U.set(contentHost, Skeleton({ lines: 3 }));
        fetchInspect(ent).then((res) => {
          if (!isAlive() || myReq !== reqSeq) return;
          U.set(contentHost, FileViewer({ filename: "preset.json", kind: "json", data: (res && res.config) || ent.meta || {} }));
        }).catch(() => {
          if (!isAlive() || myReq !== reqSeq) return;
          U.set(contentHost, FileViewer({ filename: "preset.json", kind: "empty", emptyTitle: "Failed to load settings" }));
        });
        return;
      }
      U.set(contentHost, FileViewer({ filename: "settings.json", kind: "json", data: ent.meta || ent.raw || {} }));
      return;
    }
    renderDocTab(ent, activeTab, myReq);
  };

  U.set(host, crumbHost, metaHost, tabsHost, contentHost);
  renderCurrent();

  ctx.openModal(modalState);
}
