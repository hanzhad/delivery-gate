import { Icon } from "./icons.js";
import { U } from "./app.js";

const SOURCE_META = {
  global: ["global", "secondary"],
  project: ["project", "secondary"],
  os: ["os", "neutral"],
};

function mergeEnvEntries(envStatus, envFile, prefillKeys, scope) {
  const byKey = new Map();
  const prefillSet = new Set((prefillKeys || []).map((k) => String(k || "").trim()).filter(Boolean));

  const ensure = (key) => {
    let cur = byKey.get(key);
    if (!cur) {
      cur = { key, present: false, source: "missing", apps: [], prefilled: prefillSet.has(key) };
      byKey.set(key, cur);
    }
    return cur;
  };

  for (const item of envStatus || []) {
    const key = String(item?.key || "").trim();
    if (!key) continue;
    const cur = ensure(key);
    if (item.present) cur.present = true;
    const src = String(item?.source || "").trim();
    if (src && (cur.source === "missing" || src === "global" || src === "project")) {
      cur.source = src;
    } else if (cur.present && cur.source === "missing") {
      cur.source = scope || "project";
    }
    const app = String(item?.app || "").trim();
    if (app && !cur.apps.includes(app)) cur.apps.push(app);
  }

  for (const rawKey of envFile?.keys || []) {
    const key = String(rawKey || "").trim();
    if (!key) continue;
    const cur = ensure(key);
    cur.present = true;
    if (cur.source === "missing" || cur.source === "os") {
      cur.source = scope || "project";
    }
  }

  for (const key of prefillSet) {
    const cur = ensure(key);
    cur.prefilled = true;
  }

  const list = Array.from(byKey.values());
  list.sort((a, b) => {
    if (a.prefilled !== b.prefilled) return a.prefilled ? -1 : 1;
    if (a.present !== b.present) return a.present ? 1 : -1;
    return a.key.localeCompare(b.key);
  });
  return list;
}

export function EnvManager(ctx, { saveUrl, scope = "project", envStatus, envFile, prefillKeys, envPrefixes = [], onSaved } = {}) {
  const entries = mergeEnvEntries(envStatus, envFile, prefillKeys, scope);
  const fileKeys = new Set((envFile?.keys || []).map((k) => String(k || "").trim()).filter(Boolean));
  const prefixes = Array.from(new Set((envPrefixes || []).map((p) => String(p || "").trim()).filter(Boolean))).sort();

  const rows = entries.map((k) => {
    const valInput = U.el("input", {
      type: "password",
      className: "dg-i dg-env-val",
      placeholder: k.present ? "Enter new value" : "Enter value",
      autocomplete: "off",
      "aria-label": `Value for ${k.key}`,
    });

    const saveBtn = U.btn(k.present ? "Replace" : "Save", async () => {
      const val = valInput.value;
      if (!val) {
        ctx.toast("Enter a value first.");
        valInput.focus();
        return;
      }
      saveBtn.disabled = true;
      try {
        await ctx.api(saveUrl, {
          method: "PUT",
          body: { set: { [k.key]: val }, confirm_owner: true },
        });
        valInput.value = "";
        ctx.toast(`Saved ${k.key}.`);
        if (onSaved) onSaved();
      } catch (e) {
        ctx.toast(e.message);
      } finally {
        saveBtn.disabled = false;
      }
    }, "check", "tonal");

    const canUnset = k.present && (k.source !== "os" || fileKeys.has(k.key));
    const unsetBtn = canUnset ? U.btn("Unset", () => {
      ctx.confirmOwner({
        title: `Unset ${k.key}`,
        subtitle: `Remove ${k.key} from ${scope === "global" ? "global .env" : "project .env"}.`,
        confirmLabel: "Unset",
        onConfirm: async () => {
          try {
            await ctx.api(saveUrl, {
              method: "PUT",
              body: { unset: [k.key], confirm_owner: true },
            });
            valInput.value = "";
            ctx.toast(`Removed ${k.key}.`);
            if (onSaved) onSaved();
          } catch (e) {
            ctx.toast(e.message);
          }
        },
      });
    }, "trash", "ghost") : null;

    const srcMeta = SOURCE_META[k.source];
    const sourceBadge = k.present && srcMeta ? U.bdg(srcMeta[0], srcMeta[1]) : null;
    const appsMeta = k.apps.length
      ? U.el("span", { className: "dg-env-apps", title: k.apps.join(", ") }, k.apps.join(", "))
      : null;

    const rowClass = k.prefilled && !k.present ? "dg-env-row dg-env-row--highlight" : "dg-env-row";
    return U.div(rowClass,
      U.div("dg-env-meta",
        U.el("span", { className: "dg-env-key", title: k.key }, k.key),
        U.bdg(k.present ? "Set" : "Missing", k.present ? "primary" : "error", k.present ? "check" : "alert-triangle"),
        sourceBadge,
        appsMeta),
      U.div("dg-env-controls", valInput, saveBtn, unsetBtn));
  });

  let addToggleBtn = null;
  let addRow = null;
  if (prefixes.length > 0) {
    const prefixSelect = U.el("select", {
      className: "dg-i dg-env-prefix-sel",
      "aria-label": "Key prefix",
    }, ...prefixes.map((p) => U.el("option", { value: p }, p)));
    const keyInput = U.el("input", {
      type: "text",
      className: "dg-i dg-env-key-in",
      placeholder: "KEY_SUFFIX",
      autocomplete: "off",
      "aria-label": "Key suffix",
    });
    const addValInput = U.el("input", {
      type: "password",
      className: "dg-i dg-env-val",
      placeholder: "Secret value",
      autocomplete: "off",
      "aria-label": "Secret value",
    });

    const collapseAddForm = () => {
      keyInput.value = "";
      addValInput.value = "";
      addRow.hidden = true;
      addToggleBtn.setAttribute("aria-expanded", "false");
    };

    const addBtn = U.btn("Add", async () => {
      const suffix = keyInput.value.trim().toUpperCase();
      const val = addValInput.value;
      if (!suffix) {
        ctx.toast("Enter a key suffix.");
        keyInput.focus();
        return;
      }
      if (!val) {
        ctx.toast("Enter a value.");
        addValInput.focus();
        return;
      }
      const fullKey = `${prefixSelect.value}${suffix}`;
      addBtn.disabled = true;
      try {
        await ctx.api(saveUrl, {
          method: "PUT",
          body: { set: { [fullKey]: val }, confirm_owner: true },
        });
        collapseAddForm();
        ctx.toast(`Saved ${fullKey}.`);
        if (onSaved) onSaved();
      } catch (e) {
        ctx.toast(e.message);
      } finally {
        addBtn.disabled = false;
      }
    }, "plus", "tonal");

    const cancelBtn = U.btn("Cancel", () => {
      collapseAddForm();
    }, null, "ghost");

    addRow = U.div("dg-env-add",
      U.el("div", { className: "dg-env-add-label" }, "Add prefix key"),
      U.div("dg-env-add-controls", prefixSelect, keyInput, addValInput, addBtn, cancelBtn));
    addRow.hidden = true;

    addToggleBtn = U.btn("Add prefix key", () => {
      const nextOpen = addRow.hidden;
      addRow.hidden = !nextOpen;
      addToggleBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
      if (nextOpen) keyInput.focus();
    }, "plus", "tonal");
    addToggleBtn.classList.add("dg-env-add-toggle");
    addToggleBtn.setAttribute("aria-expanded", "false");
  }

  return U.div("dg-env",
    envFile?.error ? U.Err(envFile.error) : null,
    rows.length ? U.div("dg-env-list", rows) : U.sub("No .env keys configured."),
    addToggleBtn,
    addRow);
}

export function openMissingEnvModal(ctx, { appName, missingKeys = [], scopeLabel = ".env", onConfigure } = {}) {
  const keys = Array.from(new Set((missingKeys || []).map((k) => String(k || "").trim()).filter(Boolean)));
  if (!keys.length) return;

  const list = U.div("dg-env-missing-list",
    keys.map((key) => U.div("dg-env-missing-item",
      Icon("alert-triangle", { size: 15 }),
      U.el("span", { className: "dg-env-key" }, key),
      U.bdg("Missing", "error"))));

  const closeBtn = U.btn("Close", () => ctx.closeModal(), null, "ghost");
  const configureBtn = U.btn("Configure .env", () => {
    ctx.closeModal();
    if (onConfigure) onConfigure(keys);
  }, "sliders", "tonal");

  ctx.openModal({
    title: `${appName} enabled with missing .env keys`,
    subtitle: `Add required keys in ${scopeLabel} so ${appName} can run.`,
    body: U.stk(
      U.sub(`The following required keys are not set in ${scopeLabel} or the OS environment:`),
      list,
    ),
    footer: [closeBtn, configureBtn],
  });
}
