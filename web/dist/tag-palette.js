// Zone A0: Fixed semantic and deterministic tag palette (CSS tokens only).
export const TAG_PALETTE_SIZE = 10;

export const SEMANTIC_TAG_INDEX = {
  safety: 0,
  testing: 0,
  patch: 0,
  ci: 1,
  lint: 1,
  github: 1,
  policy: 2,
  rules: 2,
  budget: 2,
  review: 3,
  ai: 3,
  skill: 3,
  security: 4,
  guard: 4,
  audit: 4,
  workspace: 5,
  container: 5,
  sandbox: 5,
  forge: 6,
  git: 6,
  pr: 6,
  tracker: 7,
  issues: 7,
  release: 7,
  harness: 8,
  sync: 8,
  preset: 9,
  project: 9,
  docs: 9,
};

export function hashTag(tag) {
  const s = String(tag || "").trim().toLowerCase();
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

export function tagColorIndex(tag) {
  const key = String(tag || "").trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(SEMANTIC_TAG_INDEX, key)) {
    return SEMANTIC_TAG_INDEX[key] % TAG_PALETTE_SIZE;
  }
  return hashTag(key) % TAG_PALETTE_SIZE;
}

export function tagClass(tag) {
  return `dg-tag--${tagColorIndex(tag)}`;
}

export function normalizeTags(tags, provides = []) {
  const hidden = new Set(
    (Array.isArray(provides) ? provides : [])
      .map((p) => String(p || "").trim().toLowerCase())
      .filter(Boolean),
  );
  const seen = new Set();
  const out = [];
  for (const raw of Array.isArray(tags) ? tags : []) {
    const clean = String(raw || "").trim().toLowerCase();
    if (!clean || hidden.has(clean) || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
  }
  return out;
}

export function partitionTags(items, minCount = 5) {
  const counts = new Map();
  for (const it of Array.isArray(items) ? items : []) {
    const tags = normalizeTags(it?.tags, it?.provides);
    for (const tag of tags) {
      counts.set(tag, (counts.get(tag) || 0) + 1);
    }
  }
  const all = Array.from(counts.entries())
    .map(([tag, count]) => ({ tag, count }))
    .sort((a, b) => b.count - a.count || a.tag.localeCompare(b.tag));
  return {
    popular: all.filter((entry) => entry.count >= minCount),
    more: all.filter((entry) => entry.count < minCount),
  };
}
