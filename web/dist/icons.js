// Zone A0: Inline SVG Vector Icon Primitives
const SVG_NS = "http://www.w3.org/2000/svg";

export const ICONS = {
  "shield": ["M12 2l7 4v6c0 5-3 8-7 10-4-2-7-5-7-10V6l7-4z"],
  "layers": ["M12 2L2 7l10 5 10-5-10-5z", "M2 17l10 5 10-5", "M2 12l10 5 10-5"],
  "sliders": ["M4 21v-7", "M4 10V3", "M12 21v-9", "M12 8V3", "M20 21v-5", "M20 12V3", "M1 14h6", "M9 8h6", "M17 16h6"],
  "lock": ["M5 11h14v10H5z", "M7 11V7a5 5 0 0110 0v4"],
  "file-text": ["M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z", "M14 2v6h6", "M8 13h8", "M8 17h6"],
  "terminal": ["M4 17l6-5-6-5", "M12 19h8"],
  "activity": ["M22 12h-4l-3 9-6-18-3 9H2"],
  "close": ["M18 6L6 18", "M6 6l12 12"],
  "chevron-left": ["M15 18l-6-6 6-6"],
  "chevron-right": ["M9 18l6-6-6-6"],
  "chevron-down": ["M6 9l6 6 6-6"],
  "copy": ["M9 9h11v11H9z", "M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"],
  "check": ["M20 6L9 17l-5-5"],
  "refresh": ["M23 4v6h-6", "M1 20v-6h6", "M3.5 9a9 9 0 0114.8-3.4L23 10", "M1 14l4.7 4.4A9 9 0 0020.5 15"],
  "arrow-up-circle": ["M12 2a10 10 0 100 20 10 10 0 000-20z", "M16 12l-4-4-4 4", "M12 16V8"],
  "search": ["M11 3a8 8 0 100 16 8 8 0 000-16z", "M21 21l-4.35-4.35"],
  "sun": ["M12 7a5 5 0 100 10 5 5 0 000-10z", "M12 1v2", "M12 21v2", "M4.2 4.2l1.4 1.4", "M18.4 18.4l1.4 1.4", "M1 12h2", "M21 12h2", "M4.2 19.8l1.4-1.4", "M18.4 5.6l1.4-1.4"],
  "moon": ["M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z"],
  "plus": ["M12 5v14", "M5 12h14"],
  "trash": ["M3 6h18", "M8 6V4h8v2", "M6 6l1 14h10l1-14"],
  "edit": ["M12 20h9", "M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4z"],
  "eye": ["M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z", "M12 9a3 3 0 100 6 3 3 0 000-6z"],
  "eye-off": ["M17.9 17.9A10.9 10.9 0 0112 20c-7 0-11-8-11-8a18.5 18.5 0 015.1-5.9", "M1 1l22 22"],
  "external-link": ["M18 13v6a2 2 0 01-2 2H5a2 2 0 01-2-2V8a2 2 0 012-2h6", "M15 3h6v6", "M10 14L21 3"],
  "check-circle": ["M12 2a10 10 0 100 20 10 10 0 000-20z", "M9 12l2 2 4-4"],
  "alert-triangle": ["M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z", "M12 9v4", "M12 17h.01"],
  "x-circle": ["M12 2a10 10 0 100 20 10 10 0 000-20z", "M15 9l-6 6", "M9 9l6 6"],
  "info": ["M12 2a10 10 0 100 20 10 10 0 000-20z", "M12 16v-4", "M12 8h.01"],
  "folder": ["M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2V7z"],
  "folder-open": ["M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v1H3V7z", "M3 10h18l-1.5 8a2 2 0 01-2 1.5H6.5a2 2 0 01-2-1.5L3 10z"],
  "file": ["M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z", "M14 2v6h6"],
  "box": ["M21 16V8a2 2 0 00-1-1.73l-7-4a2 2 0 00-2 0l-7 4A2 2 0 003 8v8a2 2 0 001 1.73l7 4a2 2 0 002 0l7-4A2 2 0 0021 16z", "M3.27 6.96L12 12.01l8.73-5.05", "M12 22.08V12"],
  "book-open": ["M2 3h6a4 4 0 014 4v14a3 3 0 00-3-3H2z", "M22 3h-6a4 4 0 00-4 4v14a3 3 0 013-3h7z"],
  "key": ["M21 2l-2 2m-7.61 7.61a5.5 5.5 0 11-7.778 7.778 5.5 5.5 0 017.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"],
  "grid": ["M3 3h7v7H3z", "M14 3h7v7h-7z", "M14 14h7v7h-7z", "M3 14h7v7H3z"],
  "more-vertical": [
    "M12 5a1 1 0 100 2 1 1 0 000-2z",
    "M12 11a1 1 0 100 2 1 1 0 000-2z",
    "M12 17a1 1 0 100 2 1 1 0 000-2z",
  ],
};

export function Icon(name, { size = 18, label = "", className = "" } = {}) {
  const svg = document.createElementNS(SVG_NS, "svg");
  const attrs = { viewBox: "0 0 24 24", width: size, height: size, fill: "none", stroke: "currentColor", "stroke-width": "1.75", "stroke-linecap": "round", "stroke-linejoin": "round", class: className ? `dg-icon ${className}` : "dg-icon" };
  for (const [k, v] of Object.entries(attrs)) svg.setAttribute(k, String(v));
  if (label) { svg.setAttribute("role", "img"); svg.setAttribute("aria-label", label); }
  else svg.setAttribute("aria-hidden", "true");
  for (const d of (ICONS[name] || ICONS.info)) {
    const p = document.createElementNS(SVG_NS, "path");
    p.setAttribute("d", d);
    svg.appendChild(p);
  }
  return svg;
}
