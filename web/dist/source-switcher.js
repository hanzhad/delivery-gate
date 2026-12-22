// Zone A1: Shared source switcher control for Store and Installed views.
export const SOURCE_OPTIONS = [
  { id: "all", label: "All", defaultVisible: true },
  { id: "official", label: "Official", defaultVisible: true },
  { id: "private", label: "My Repos", defaultVisible: true },
  { id: "local", label: "Local", defaultVisible: true },
  { id: "community", label: "Community", defaultVisible: false },
];

export function matchesSource(source, filter = "all") {
  const f = String(filter || "all").trim().toLowerCase();
  const s = String(source || "").trim().toLowerCase();
  if (!f || f === "all") return true;
  if (f === "official") return s === "official";
  if (f === "local") return s === "local";
  if (f === "community") return s === "community" || s.startsWith("community:");
  if (f === "private") {
    return Boolean(s) && s !== "official" && s !== "local" && s !== "community" && !s.startsWith("community:");
  }
  return s === f;
}

export function SourceSwitcher({
  value = "all",
  onChange,
  options = null,
  includeCommunity = false,
  ariaLabel = "Source filter",
} = {}) {
  const active = String(value || "all").trim().toLowerCase();
  const list = Array.isArray(options)
    ? options
    : SOURCE_OPTIONS.filter((opt) => opt.defaultVisible || (includeCommunity && opt.id === "community"));
  const root = document.createElement("div");
  const attrs = { class: "dg-source-switch", role: "group", "aria-label": ariaLabel };
  for (const [k, v] of Object.entries(attrs)) root.setAttribute(k, v);
  for (const opt of list) {
    const isSelected = active === opt.id;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = isSelected ? "dg-source-pill dg-source-pill--active" : "dg-source-pill";
    btn.setAttribute("aria-pressed", isSelected ? "true" : "false");
    btn.textContent = opt.label;
    btn.addEventListener("click", () => {
      if (typeof onChange === "function") onChange(opt.id);
    });
    root.appendChild(btn);
  }
  return root;
}
