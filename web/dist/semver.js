// Zone A0: Pure SemVer parsing and bump classification helpers.
export function parseSemver(raw) {
  const clean = String(raw || "").trim().replace(/^[vV]/, "").split(/[+-]/)[0];
  if (!clean) return null;
  const parts = clean.split(".");
  if (parts.length < 2 || parts.length > 3) return null;
  const nums = parts.map((p) => (/^\d+$/.test(p) ? Number.parseInt(p, 10) : Number.NaN));
  if (nums.some((n) => !Number.isFinite(n) || n < 0)) return null;
  return { major: nums[0], minor: nums[1], patch: nums[2] ?? 0 };
}

export function semverBump(current, latest) {
  const c = parseSemver(current);
  const l = parseSemver(latest);
  if (!c || !l) return "none";
  if (l.major > c.major) return "major";
  if (l.major < c.major) return "none";
  if (l.minor > c.minor) return "minor";
  if (l.minor < c.minor) return "none";
  if (l.patch > c.patch) return "patch";
  return "none";
}

export function bumpBadgeTone(bump) {
  const b = String(bump || "").trim().toLowerCase();
  if (b === "major") return "bump-major";
  if (b === "minor") return "bump-minor";
  if (b === "patch") return "bump-patch";
  return "neutral";
}
