"""Catalog search and on-demand README lookup across official and private sources."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from runtime import marketplace as mkt


def _str_list(raw: Any) -> list[str]:
    """Return a clean list of non-empty strings from raw metadata."""
    if not isinstance(raw, (list, tuple)):
        return []
    return [str(x).strip() for x in raw if isinstance(x, str) and x.strip()]


def _resolve_sources(home: Path, source_name: str | None) -> list[tuple[str, dict[str, Any] | None]]:
    """Resolve official and configured sources.json entries for catalog queries."""
    if source_name == "official":
        return [("official", None)]
    return mkt._srcs(home, source_name)


def _install_command(item_type: str, source: str, name: str) -> str:
    """Build the install command for a catalog app or preset."""
    if item_type == "preset":
        return f"delivery-gate init --preset {source}/{name}"
    if source == "official":
        return f"delivery-gate app install {name}"
    return f"delivery-gate app install {name} --source {source}"


def _build_item(item_type: str, source: str, name: str, meta: Mapping[str, Any]) -> dict[str, Any]:
    """Build a normalized catalog item dictionary from thin index metadata."""
    tags = _str_list(meta.get("tags"))
    prerequisites = _str_list(meta.get("prerequisites"))
    default_readme = f"apps/{name}/README.md" if item_type == "app" else f"presets/{name}/README.md"
    readme = str(meta.get("readme") or "").strip() or default_readme
    item: dict[str, Any] = {
        "name": name,
        "item_type": item_type,
        "source": source,
        "version": str(meta.get("version") or ""),
        "summary": str(meta.get("summary") or ""),
        "tags": tags,
        "prerequisites": prerequisites,
        "readme": readme,
        "install_command": _install_command(item_type, source, name),
    }
    if item_type == "app":
        provides = _str_list(meta.get("provides"))
        item["kind"] = str(meta.get("kind") or "").strip() or (provides[0] if provides else "app")
        item["provides"] = provides
        item["aliases"] = _str_list(meta.get("aliases"))
        item["is_harness"] = "harness" in provides
        item["config_snippet"] = None if item["is_harness"] else {"apps": {name: {"app": name}}}
    else:
        item["kind"] = str(meta.get("kind") or "").strip() or "preset"
        item["requires_apps"] = _str_list(meta.get("requires_apps"))
        item["requires_presets"] = _str_list(meta.get("requires_presets"))
        item["config_snippet"] = {"version": 3, "presets": [{"app": source, "name": name}]}
    return item


def _safe_readme_rel(path: str) -> str:
    rel = path.strip()
    if not rel or "\x00" in rel or "\\" in rel or rel.startswith("/"):
        raise mkt.MarketplaceError(f"unsafe readme path: {path!r}", code="CONFIG_ERROR")
    parts = [p for p in rel.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise mkt.MarketplaceError(f"unsafe readme path: {path!r}", code="CONFIG_ERROR")
    return rel


def _normalize_tags_filter(tag: str | Sequence[str] | None) -> list[str]:
    """Normalize a single tag or sequence of tags to lowercase values."""
    if tag is None:
        return []
    if isinstance(tag, str):
        val = tag.strip().lower()
        return [val] if val else []
    return [str(t).strip().lower() for t in tag if str(t).strip()]


def _matches_item(item: Mapping[str, Any], query: str, kind: str | None, tags: Sequence[str]) -> bool:
    """Return True when a catalog item satisfies query, kind, and tag filters."""
    if kind:
        k = kind.strip().lower()
        provides = [p.lower() for p in item.get("provides", ())]
        if k != str(item["item_type"]).lower() and k != str(item["kind"]).lower() and k not in provides:
            return False
    if tags:
        item_tags = {t.lower() for t in item.get("tags", ())}
        if not all(t in item_tags for t in tags):
            return False
    if not query:
        return True
    haystack = [
        str(item["name"]),
        str(item["summary"]),
        str(item["kind"]),
        str(item["source"]),
        *(str(x) for x in item.get("tags", ())),
        *(str(x) for x in item.get("aliases", ())),
        *(str(x) for x in item.get("provides", ())),
        *(str(x) for x in item.get("requires_apps", ())),
        *(str(x) for x in item.get("requires_presets", ())),
        *(str(x) for x in item.get("prerequisites", ())),
    ]
    return any(query in field.lower() for field in haystack)


def search_catalog(
    env: Any,
    query: str = "",
    *,
    kind: str | None = None,
    tag: str | Sequence[str] | None = None,
    source_name: str | None = None,
    offline: bool = False,
    official_index_url: str | None = None,
    http_get: Any = None,
    runner: Any = None,
) -> list[dict[str, Any]]:
    """Search apps and presets across official and configured sources using thin indexes."""
    home = mkt._home(env)
    net = mkt._N(offline, official_index_url, http_get, runner)
    q = query.strip().lower()
    tag_filters = _normalize_tags_filter(tag)
    results: list[dict[str, Any]] = []
    for src_label, src_obj in _resolve_sources(home, source_name):
        idx = mkt._li(src_obj, net)
        apps = idx.get("apps") or {}
        if isinstance(apps, Mapping):
            for name, meta in sorted(apps.items()):
                if not isinstance(meta, Mapping):
                    continue
                item = _build_item("app", src_label, str(name), meta)
                if _matches_item(item, q, kind, tag_filters):
                    results.append(item)
        presets = idx.get("presets") or {}
        if isinstance(presets, Mapping):
            for name, meta in sorted(presets.items()):
                if not isinstance(meta, Mapping):
                    continue
                item = _build_item("preset", src_label, str(name), meta)
                if _matches_item(item, q, kind, tag_filters):
                    results.append(item)
    return results


def show_catalog_item(
    env: Any,
    name: str,
    *,
    source_name: str | None = None,
    kind: str | None = None,
    offline: bool = False,
    official_index_url: str | None = None,
    http_get: Any = None,
    runner: Any = None,
) -> dict[str, Any]:
    """Resolve one app or preset and load its README.md content on demand."""
    target = name.strip()
    if not target:
        raise mkt.MarketplaceError("catalog item name required", code="NOT_FOUND")
    if kind is not None and kind not in ("app", "preset"):
        raise ValueError(f"invalid kind: {kind}")
    eff_source = source_name
    if not eff_source and "/" in target:
        eff_source, target = target.split("/", 1)
    home = mkt._home(env)
    net = mkt._N(offline, official_index_url, http_get, runner)
    for src_label, src_obj in _resolve_sources(home, eff_source):
        idx = mkt._li(src_obj, net)
        if kind in (None, "app"):
            hit = mkt._ri(idx, target)
            if hit is not None:
                canon_name, meta = hit
                item = _build_item("app", src_label, canon_name, meta)
                raw = mkt._fr(src_obj, _safe_readme_rel(item["readme"]), net)
                item["readme_markdown"] = raw.decode("utf-8", errors="replace")
                return item
        if kind in (None, "preset"):
            presets = idx.get("presets") or {}
            if isinstance(presets, Mapping) and target in presets and isinstance(presets[target], Mapping):
                item = _build_item("preset", src_label, target, presets[target])
                raw = mkt._fr(src_obj, _safe_readme_rel(item["readme"]), net)
                item["readme_markdown"] = raw.decode("utf-8", errors="replace")
                return item
    raise mkt.MarketplaceError(f"catalog item not found: {name}", code="NOT_FOUND")
