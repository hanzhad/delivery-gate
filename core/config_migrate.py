"""Fail-closed v1/v2 to v3 configuration and preset migration."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from core.config import (
    CONFIG_VERSION,
    MAX_PRESET_DEPTH,
    PRESET_FORBIDDEN,
    PRESET_KEYS_LEGACY,
    AppManifestLoader,
    ConfigError,
    PresetLoader,
    _deep_merge,
    _ident,
    _map,
    _mhooks,
    _mrules,
    _parse_v3,
    _req,
    _str,
    _validate_untrusted_fields,
    _walk_untrusted,
)
from core.models import PresetRef, ProjectConfig

_SIZE_DEFAULTS: dict[str, Any] = {
    "max_prod_lines": 600,
    "max_prod_bytes": 24576,
    "max_test_lines": 1500,
    "max_test_bytes": 61440,
    "max_zero_bucket_bytes": 2097152,
}
_POLICY_KEYS = (
    "merge_policy",
    "manual_merge_labels",
    "require_owner_labels",
    "protected_path_globs",
    "protected_branch_globs",
    "max_review_rejections",
)
_POLICY_DEFAULTS: dict[str, Any] = {"merge_policy": "auto", "max_review_rejections": 3}


@dataclass(frozen=True)
class MigrationSpec:
    """Explicit app and alias mapping injected by the host for v1/v2 translation."""

    ci_app: str | None = None
    ci_id: str = "ci"
    lint_id: str = "lint"
    size_app: str | None = None
    size_id: str | None = None
    policy_app: str | None = None
    policy_id: str | None = None
    legacy_flag_disables: Mapping[str, tuple[tuple[str, ...], tuple[str, ...]]] = field(default_factory=dict)
    app_aliases: Mapping[str, str] = field(default_factory=dict)
    tracker_kind_aliases: Mapping[str, str] = field(default_factory=dict)
    gate_key_aliases: Mapping[str, str] = field(default_factory=dict)
    hook_app_aliases: Mapping[str, str] = field(default_factory=dict)


def _normalize_gates(raw: Mapping[str, Any], aliases: Mapping[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in raw.items():
        nk = aliases.get(k, k)
        if nk not in out or k == nk:
            out[nk] = v
    return out


def _unique_id(base: str, apps: Mapping[str, Any]) -> str:
    if base not in apps:
        return base
    idx = 2
    while f"{base}-{idx}" in apps:
        idx += 1
    return f"{base}-{idx}"


def _put_app(apps: dict[str, dict[str, Any]], inst_id: str, app_name: str | None, opts: Mapping[str, Any], *, enabled: bool | None = None) -> None:
    cur = dict(apps.get(inst_id, {}))
    if app_name is not None and app_name != inst_id:
        cur["app"] = app_name
    if enabled is not None:
        cur["enabled"] = enabled
    cur.update(opts)
    apps[inst_id] = cur


def _translate_gates_section(
    raw_gates: Mapping[str, Any],
    spec: MigrationSpec,
    *,
    materialize_defaults: bool,
    is_delta: bool,
    has_trackers: bool | None,
    existing_apps: Mapping[str, Any] | None = None,
) -> tuple[bool | None, dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    g = _normalize_gates(raw_gates, spec.gate_key_aliases)
    pr_req: bool | None = g["pr_gate_required"] if "pr_gate_required" in g else (True if materialize_defaults else None)
    if pr_req is not None:
        _req(type(pr_req) is bool, "bad pr_gate_required")
    apps: dict[str, dict[str, Any]] = {}
    roles: dict[str, dict[str, Any]] = {}
    known_apps = existing_apps or {}
    disabled_apps: set[str] = set()
    for flag, (flag_apps, flag_roles) in spec.legacy_flag_disables.items():
        if flag not in g:
            continue
        flag_val = g[flag]
        _req(type(flag_val) is bool, f"bad {flag}")
        if flag_val is True:
            disabled_apps.update(flag_apps)
            for aid in flag_apps:
                if is_delta:
                    apps[aid] = {"enabled": False}
                elif aid in (spec.ci_id, spec.lint_id):
                    if spec.ci_app or aid in known_apps:
                        _put_app(apps, aid, spec.ci_app, {}, enabled=False)
                elif aid in known_apps:
                    apps[aid] = {"enabled": False}
            for rname in flag_roles:
                roles[rname] = {"enabled": False}
    ci_disabled = spec.ci_id in disabled_apps
    lint_disabled = spec.lint_id in disabled_apps
    if "task_required" in g:
        _req(type(g["task_required"]) is bool, "bad task_required")
    task_req = g.get("task_required", True if materialize_defaults else None)
    if task_req is True and has_trackers is False:
        raise ConfigError("task_required=true requires non-empty trackers")
    if task_req is False or has_trackers is False:
        roles.setdefault("tracker", {})["enabled"] = False
    if materialize_defaults or any(k in g for k in ("ci_required", "allow_commit_status")):
        if not is_delta and not ci_disabled:
            _req(bool(spec.ci_app), "missing migration ci_app")
        if not ci_disabled or any(k in g for k in ("ci_required", "allow_commit_status")):
            ci_opts: dict[str, Any] = {}
            if "ci_required" in g:
                _req(type(g["ci_required"]) is bool, "bad ci_required")
                ci_opts["require_ci"] = g["ci_required"]
            elif materialize_defaults:
                ci_opts["require_ci"] = True
            if "allow_commit_status" in g:
                _req(type(g["allow_commit_status"]) is bool, "bad allow_commit_status")
                ci_opts["allow_commit_status"] = g["allow_commit_status"]
            elif materialize_defaults:
                ci_opts["allow_commit_status"] = False
            if ci_opts:
                _put_app(apps, spec.ci_id, None if is_delta else spec.ci_app, ci_opts)
    if materialize_defaults or any(k in g for k in ("linter_required", "lint_check", "allow_commit_status")):
        if not is_delta and not lint_disabled:
            _req(bool(spec.ci_app), "missing migration ci_app")
        if not lint_disabled or any(k in g for k in ("linter_required", "lint_check", "allow_commit_status")):
            lint_opts: dict[str, Any] = {}
            if "linter_required" in g:
                _req(type(g["linter_required"]) is bool, "bad linter_required")
                lint_opts["require_lint"] = g["linter_required"]
            elif materialize_defaults:
                lint_opts["require_lint"] = True
            if g.get("lint_check") is not None:
                lint_opts["lint_check"] = _str(g["lint_check"], "lint_check")
            if "allow_commit_status" in g:
                _req(type(g["allow_commit_status"]) is bool, "bad allow_commit_status")
                lint_opts["allow_commit_status"] = g["allow_commit_status"]
            elif materialize_defaults:
                lint_opts["allow_commit_status"] = False
            if lint_opts:
                _put_app(apps, spec.lint_id, None if is_delta else spec.ci_app, lint_opts)
    if materialize_defaults or "size" in g:
        raw_sz = _map(g["size"], "gates.size") if "size" in g else {}
        sz_opts = {**_SIZE_DEFAULTS, **raw_sz} if materialize_defaults else dict(raw_sz)
        if not is_delta:
            _req(bool(spec.size_app), "missing migration size_app")
        if sz_opts or not is_delta:
            _put_app(apps, spec.size_id or spec.size_app or "size", None if is_delta else spec.size_app, sz_opts)
    if materialize_defaults or any(k in g for k in _POLICY_KEYS):
        pol_opts = {k: g[k] for k in _POLICY_KEYS if k in g}
        if materialize_defaults:
            pol_opts = {**_POLICY_DEFAULTS, **pol_opts}
        if not is_delta:
            _req(bool(spec.policy_app), "missing migration policy_app")
        if pol_opts or not is_delta:
            _put_app(apps, spec.policy_id or spec.policy_app or "policy", None if is_delta else spec.policy_app, pol_opts)
    if "reviewers" in g:
        _req(isinstance(g["reviewers"], list), "bad reviewers")
        for rv in g["reviewers"]:
            rm = _map(rv, "reviewer")
            rapp = spec.app_aliases.get(_ident(rm.get("kind"), "reviewer.kind"), _ident(rm.get("kind"), "reviewer.kind"))
            ren = rm.get("enabled")
            if ren is not None:
                _req(type(ren) is bool, "bad reviewer.enabled")
            _put_app(apps, _unique_id(rapp, apps), rapp, {k: v for k, v in rm.items() if k not in ("kind", "enabled")}, enabled=ren)
    return pr_req, apps, roles


def _attach_hooks(apps: dict[str, dict[str, Any]], hooks: Sequence[Any], spec: MigrationSpec) -> None:
    _req(isinstance(hooks, list), "bad hooks")
    for raw_h in hooks:
        hm = dict(_map(raw_h, "hook"))
        _req(hm.get("app") is not None, "hook requires app during migration")
        app_id = _ident(hm["app"], "hook.app")
        mapped = spec.hook_app_aliases.get(app_id, spec.app_aliases.get(app_id, app_id))
        hm["app"] = mapped
        target_id = next((aid for aid, rec in apps.items() if rec.get("app", aid) == mapped), None)
        if target_id is None:
            apps[mapped] = {"hooks": [hm]}
        else:
            apps[target_id].setdefault("hooks", []).append(hm)


def migrate_config_dict(
    raw: Mapping[str, Any],
    *,
    spec: MigrationSpec | None = None,
    is_preset: bool = False,
) -> dict[str, Any]:
    """Translate a v1/v2 config or preset dict into v3 shape."""
    ms = spec or MigrationSpec()
    m = _map(raw, "config")
    _walk_untrusted(m, "config", "CONFIG_ERROR")
    ver = m.get("version")
    if ver == CONFIG_VERSION:
        return dict(m)
    _req(ver in (1, 2), f"unsupported version: {ver!r}")
    kind = m.get("kind", "repo")
    if not is_preset:
        _req(kind in ("repo", "workspace"), f"bad kind: {kind!r}")
    is_repo_root = (not is_preset) and (kind == "repo")

    out: dict[str, Any] = {"version": CONFIG_VERSION}
    if not is_preset and "kind" in m:
        out["kind"] = kind
    elif is_repo_root:
        out["kind"] = "repo"
    if not is_preset and "inherit" in m:
        out["inherit"] = m["inherit"]
    if "presets" in m:
        _req(isinstance(m["presets"], list), "bad presets")
        out["presets"] = [dict(_map(p, "preset")) for p in m["presets"]]
    if is_preset and "tags" in m:
        out["tags"] = list(m["tags"])

    apps: dict[str, dict[str, Any]] = {}
    roles: dict[str, dict[str, Any]] = {}

    def _add_kind(entry: Mapping[str, Any], label: str, aliases: Mapping[str, str], *, skip: tuple[str, ...] = ("kind", "enabled")) -> None:
        k = _ident(entry.get("kind"), f"{label}.kind")
        app = aliases.get(k, ms.app_aliases.get(k, k))
        en = entry.get("enabled")
        if en is not None:
            _req(type(en) is bool, f"bad {label}.enabled")
        _put_app(apps, _unique_id(app, apps), app, {x: y for x, y in entry.items() if x not in skip}, enabled=en)

    if "workspace" in m:
        _add_kind(_map(m["workspace"], "workspace"), "workspace", ms.app_aliases)
    if "forge" in m:
        fm = _map(m["forge"], "forge")
        if fm.get("repo") is not None:
            out["repo"] = _str(fm["repo"], "repo")
        if fm.get("default_branch") is not None:
            out["default_branch"] = _str(fm["default_branch"], "default_branch")
        fopts = {k: v for k, v in fm.items() if k not in ("kind", "repo", "default_branch", "enabled")}
        if "kind" in fm:
            _add_kind(fm, "forge", ms.app_aliases, skip=("kind", "repo", "default_branch", "enabled"))
        elif fopts or "enabled" in fm:
            raise ConfigError("forge options require forge.kind")

    has_trackers: bool | None = None
    if "trackers" in m:
        raw_tr = m["trackers"]
        _req(isinstance(raw_tr, list), "bad trackers")
        has_trackers = len(raw_tr) > 0
        for tr in raw_tr:
            _add_kind(_map(tr, "tracker"), "tracker", ms.tracker_kind_aliases)
    elif is_repo_root and not m.get("presets") and not m.get("inherit"):
        has_trackers = False

    raw_gates = _map(m.get("gates", {}), "gates") if ("gates" in m or is_repo_root) else None
    if raw_gates is not None:
        pr_req, g_apps, g_roles = _translate_gates_section(
            raw_gates,
            ms,
            materialize_defaults=is_repo_root,
            is_delta=False,
            has_trackers=has_trackers,
            existing_apps=apps,
        )
        if pr_req is not None:
            out["pr_gate_required"] = pr_req
        apps, roles = _deep_merge(apps, g_apps), _deep_merge(roles, g_roles)
    elif has_trackers is False and not is_preset:
        roles.setdefault("tracker", {})["enabled"] = False
    if "hooks" in m:
        _attach_hooks(apps, m["hooks"], ms)
    if raw_gates is not None:
        ng = _normalize_gates(raw_gates, ms.gate_key_aliases)
        for flag, (flag_apps, _flag_roles) in ms.legacy_flag_disables.items():
            if ng.get(flag) is True:
                for aid in flag_apps:
                    if aid in apps:
                        apps[aid]["enabled"] = False
    if roles:
        out["roles"] = roles
    if apps:
        out["apps"] = apps

    if "path_rules" in m:
        _req(isinstance(m["path_rules"], list), "bad path_rules")
        rules_out: list[dict[str, Any]] = []
        for rr in m["path_rules"]:
            rm = _map(rr, "path_rule")
            r_out: dict[str, Any] = {"name": _str(rm.get("name"), "path_rule.name"), "when_all_files_match": list(rm.get("when_all_files_match", ()))}
            if "enabled" in rm:
                _req(type(rm["enabled"]) is bool, "bad path_rule.enabled")
                r_out["enabled"] = rm["enabled"]
            if "gates" in rm:
                _, ra, rro = _translate_gates_section(_map(rm["gates"], "path_rule.gates"), ms, materialize_defaults=False, is_delta=True, has_trackers=None)
                if ra:
                    r_out["apps"] = ra
                if rro:
                    r_out["roles"] = rro
            rules_out.append(r_out)
        out["path_rules"] = rules_out

    if "overrides" in m and not is_preset:
        _req(isinstance(m["overrides"], list), "bad overrides")
        ov_out: list[dict[str, Any]] = []
        for ro in m["overrides"]:
            om = _map(ro, "override")
            o_copy = {k: v for k, v in om.items() if k != "gates"}
            if "gates" in om:
                opr, oa, oro = _translate_gates_section(
                    _map(om["gates"], "override.gates"),
                    ms,
                    materialize_defaults=False,
                    is_delta=True,
                    has_trackers=None,
                )
                if opr is not None:
                    o_copy["pr_gate_required"] = opr
                if oa:
                    o_copy["apps"] = oa
                if oro:
                    o_copy["roles"] = oro
            ov_out.append(o_copy)
        out["overrides"] = ov_out

    if not is_preset and kind == "workspace" and "repos" in m:
        raw_repos = _map(m["repos"], "repos")
        repos_out: dict[str, Any] = {}
        for rk, rv in raw_repos.items():
            ent = _map(rv, f"repos.{rk}")
            sub = migrate_config_dict({"version": ver, **ent}, spec=ms, is_preset=True)
            sub.pop("version", None)
            repos_out[rk] = sub
        out["repos"] = repos_out

    return out


def migrate_preset_dict(raw: Mapping[str, Any], *, spec: MigrationSpec | None = None) -> dict[str, Any]:
    """Translate a v1/v2 preset dict into minimal v3 preset shape without implicit repo defaults."""
    return migrate_config_dict(raw, spec=spec, is_preset=True)


def _expand_legacy_presets(
    raw_presets: Any,
    loader: PresetLoader | None,
    *,
    depth: int = 1,
    stack: tuple[tuple[str, str], ...] = (),
) -> tuple[list[dict[str, Any]], list[PresetRef]]:
    _req(isinstance(raw_presets, list), "bad presets")
    if raw_presets and loader is None:
        raise ConfigError("presets require preset_loader")
    layers: list[dict[str, Any]] = []
    refs: list[PresetRef] = []
    for item in raw_presets:
        pm = _map(item, "preset")
        _req(not (set(pm) - {"app", "name"}), "bad preset ref")
        nm = _ident(pm.get("name"), "preset.name")
        ap = "local" if pm.get("app") is None else _ident(pm["app"], "preset.app")
        _req(depth <= MAX_PRESET_DEPTH and (ap, nm) not in stack, f"preset error {ap}/{nm}")
        assert loader is not None
        pd = loader(ap, nm)
        _req(
            isinstance(pd, Mapping)
            and all(k not in pd for k in PRESET_FORBIDDEN)
            and not (set(pd) - PRESET_KEYS_LEGACY),
            f"bad preset {ap}/{nm}",
        )
        _walk_untrusted(pd, "preset", "CONFIG_ERROR")
        _validate_untrusted_fields(pd, lv=2)
        if "version" in pd:
            _req(type(pd["version"]) is int and pd["version"] in (1, 2), "bad preset version")
        if "presets" in pd:
            sl, sr = _expand_legacy_presets(pd["presets"], loader, depth=depth + 1, stack=(*stack, (ap, nm)))
            layers.extend(sl)
            refs.extend(sr)
        layers.append({k: v for k, v in pd.items() if k not in ("version", "presets", "tags")})
        refs.append(PresetRef(ap, nm))
    return layers, refs


def _merge_legacy_layers(layers: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for layer in layers:
        for k, v in layer.items():
            if k == "hooks":
                merged["hooks"] = _mhooks(merged.get("hooks", ()), v, in_p=False)
            elif k == "path_rules":
                merged["path_rules"] = _mrules(merged.get("path_rules", ()), v)
            elif k == "overrides":
                merged["overrides"] = [*merged.get("overrides", ()), *list(v)]
            elif isinstance(merged.get(k), dict) and isinstance(v, Mapping):
                merged[k] = _deep_merge(merged[k], v)
            else:
                merged[k] = v
    return merged


def merge_and_translate_legacy(
    raw: Mapping[str, Any],
    project_root: Path,
    *,
    parent: Mapping[str, Any] | None = None,
    entry: Mapping[str, Any] | None = None,
    now: datetime | None = None,
    require_unexpired: bool = False,
    preset_loader: PresetLoader | None = None,
    app_manifest_loader: AppManifestLoader | None = None,
    migration_spec: MigrationSpec | None = None,
    **_kw: Any,
) -> ProjectConfig:
    """Merge v1/v2 workspace, preset, and repo layers, translate to v3, and fail closed."""
    kind = str(raw.get("kind", "repo"))
    refs: list[PresetRef] = []
    layers: list[dict[str, Any]] = []

    if parent is not None:
        if "presets" in parent:
            sl, sr = _expand_legacy_presets(parent["presets"], preset_loader)
            layers.extend(sl)
            refs.extend(sr)
        if entry is not None and "presets" in entry:
            sl, sr = _expand_legacy_presets(entry["presets"], preset_loader)
            layers.extend(sl)
            refs.extend(sr)
    if "presets" in raw:
        sl, sr = _expand_legacy_presets(raw["presets"], preset_loader)
        layers.extend(sl)
        refs.extend(sr)

    if parent is not None:
        layers.append({k: v for k, v in parent.items() if k not in ("kind", "repos", "inherit", "presets")})
    if entry is not None:
        layers.append({k: v for k, v in entry.items() if k != "presets"})
    layers.append({k: v for k, v in raw.items() if k not in ("presets", "inherit", "repos", "kind")})

    merged_v2 = _merge_legacy_layers(layers)
    merged_v2["version"] = raw.get("version", 2)
    merged_v2["kind"] = kind
    if kind == "workspace" and "repos" in raw:
        merged_v2["repos"] = dict(_map(raw["repos"], "repos"))

    v3 = migrate_config_dict(merged_v2, spec=migration_spec, is_preset=False)
    v3_layer = {k: v for k, v in v3.items() if k not in ("version", "kind", "presets", "repos", "inherit")}
    return _parse_v3(
        [(v3_layer, False)],
        project_root,
        kind=kind,
        refs=tuple(refs),
        now=now,
        req_u=require_unexpired,
        mf_l=app_manifest_loader,
        p_l=preset_loader,
        p_raw=v3 if kind == "workspace" else None,
    )
