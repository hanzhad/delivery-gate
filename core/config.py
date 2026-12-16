"""Config v1 parser, validator, atomic writer, override policy, and repo discovery."""
from __future__ import annotations
import hashlib, json, os, re, tempfile
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence, TypeVar
from core.models import ForgeConfig, GateOverride, GatePolicy, HookSpec, PathRule, PresetRef, ProjectConfig, ReviewerConfig, TrackerConfig, WorkspaceConfig
from core.ports import WorkspacePort
from core.state_store import is_path_link

PresetLoader = Callable[[str, str], Mapping[str, Any]]
SUPPORTED_VERSIONS, CONFIG_VERSION, MAX_OVERRIDE_TTL, MAX_PRESET_DEPTH, MAX_INHERIT_DEPTH = (1, 2), 1, timedelta(days=7), 3, 3
HEX64_RE, PR_MANUAL_RE = re.compile(r"^[0-9a-f]{64}$"), re.compile(r"<!--\s*gate:\s*merge\s*=\s*manual\s*-->", re.IGNORECASE)
MERGE_RANK = {"auto": 0, "staging_only": 1, "manual": 2}
BOOL_PROTECT = ("pr_gate_required", "ci_required", "linter_required", "task_required")
BOOL_INVERT = ("allow_commit_status", "docs_only")
SIZE_INTS = ("max_prod_lines", "max_prod_bytes", "max_test_lines", "max_test_bytes", "max_zero_bucket_bytes")
SIZE_GLOBS = ("test_globs", "generated_globs", "fixture_globs")
GATE_STR_LISTS = ("protected_path_globs", "protected_branch_globs", "require_owner_labels", "manual_merge_labels")
GATE_KEYS = set(BOOL_PROTECT) | set(BOOL_INVERT) | set(GATE_STR_LISTS) | {"lint_check", "merge_policy", "reviewers", "size", "max_review_rejections"}
SCOPE_KEYS = {"repo", "pr", "task", "session", "session_sha256"}
TOP_KEYS = {"version", "kind", "inherit", "presets", "workspace", "forge", "trackers", "gates", "path_rules", "hooks", "overrides", "repos"}
PRESET_FORBIDDEN, PRESET_KEYS = ("overrides", "kind", "repos", "inherit", "apps"), {"version", "presets", "workspace", "forge", "trackers", "gates", "path_rules", "hooks", "tags"}
FORBIDDEN_CONFIG_KEYS = frozenset({"apps", "sources", "command", "artifacts", "source_url", "download_url", "url"})
IDENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_URL_SCHEME_RE = re.compile(r"(?:https?|ssh|git|file)://", re.IGNORECASE)
_HOME_PATH_RE = re.compile(r"(?:^|[^A-Za-z0-9_.-])/(?:home|Users)/[^/\s'\"]+")
_WIN_DRIVE_RE = re.compile(r"(?:^|[^A-Za-z0-9_])[A-Za-z]:[/\\]")
HOOK_STAGES = ("acquire", "implement", "open_pr", "fix", "triage", "release", "gate_evaluate", "merge")
HOOK_REQUIRED = {"stage", "when", "mode", "app", "action"}
HOOK_KEYS = HOOK_REQUIRED | {"id", "timeout_sec", "enabled", "options"}
_GLOB_RE, _GLOB_MAP = re.compile(r"\*\*/|/\*\*|\*\*|\*|\?|."), {"**/": "(?:.+/)?", "/**": "/.+", "**": ".*", "*": "[^/]*", "?": "[^/]"}
_T = TypeVar("_T")

class ConfigError(ValueError):
    def __init__(self, msg: str, *, code: str = "CONFIG_ERROR") -> None:
        super().__init__(msg); self.code = code
def _req(cond: bool, msg: str, code: str = "CONFIG_ERROR") -> None:
    if not cond: raise ConfigError(msg, code=code)
def _v2(m: Mapping[str, Any], ver: Any, c: str = "CONFIG_ERROR") -> None:
    if "presets" in m or "hooks" in m: _req(ver == 2, "needs v2", c)
def _str(v: Any, name: str, code: str = "CONFIG_ERROR") -> str:
    _req(isinstance(v, str) and bool(v.strip()), f"bad {name}", code); return v.strip()
def _map(v: Any, name: str, code: str = "CONFIG_ERROR") -> Mapping[str, Any]:
    _req(isinstance(v, Mapping), f"bad {name}", code); return v
def _ident(v: Any, name: str, code: str = "CONFIG_ERROR") -> str:
    s = _str(v, name, code)
    _req(bool(IDENT_RE.fullmatch(s)) and s != "." and ".." not in s, f"bad {name}", code); return s
def _rel_slash(v: Any, name: str, code: str = "CONFIG_ERROR") -> str:
    s = _str(v, name, code)
    _req(not s.startswith("/") and "\\" not in s and ".." not in s.split("/") and ".." not in s, f"bad {name}", code); return s
def _repo_key(v: Any, name: str = "repos.key", code: str = "CONFIG_ERROR") -> str:
    _req(isinstance(v, str) and bool(v) and not v.startswith("/") and not v.endswith("/"), f"bad {name}", code)
    _req(all(bool(seg) and seg not in (".", "..") and bool(IDENT_RE.fullmatch(seg)) for seg in v.split("/")), f"bad {name}", code)
    return v
def _walk_untrusted(val: Any, path: str, code: str, *, allow_repo_keys: bool = False) -> None:
    if isinstance(val, str):
        _req(not _URL_SCHEME_RE.search(val), f"forbidden URL scheme in {path}", code)
        _req(not _HOME_PATH_RE.search(val), f"forbidden home path in {path}", code)
        _req(not _WIN_DRIVE_RE.search(val), f"forbidden drive path in {path}", code)
        return
    if isinstance(val, Mapping):
        for k, v in val.items():
            ks = str(k)
            if not allow_repo_keys:
                _req(ks not in FORBIDDEN_CONFIG_KEYS, f"forbidden key {k!r}", code)
            _walk_untrusted(v, f"{path}.{ks}", code, allow_repo_keys=(not allow_repo_keys and path == "config" and ks == "repos" and val.get("kind") == "workspace"))
        return
    if isinstance(val, Sequence) and not isinstance(val, (bytes, bytearray)):
        for idx, item in enumerate(val):
            _walk_untrusted(item, f"{path}[{idx}]", code)
def _norm_gates(raw_g: Any, aliases: Mapping[str, str] | None, code: str = "CONFIG_ERROR") -> Any:
    if not aliases or not isinstance(raw_g, Mapping): return raw_g
    out: dict[str, Any] = {}
    for k, v in raw_g.items():
        nk = aliases.get(k, k)
        _req(nk not in out, f"conflicting gate key: {k}", code)
        out[nk] = v
    return out
def _norm_layer(raw_m: Mapping[str, Any], aliases: Mapping[str, str] | None, code: str = "CONFIG_ERROR") -> dict[str, Any]:
    out = dict(raw_m)
    if not aliases: return out
    if "gates" in out and isinstance(out["gates"], Mapping):
        out["gates"] = _norm_gates(out["gates"], aliases, code)
    if "path_rules" in out and isinstance(out["path_rules"], list):
        out["path_rules"] = [{**r, "gates": _norm_gates(r["gates"], aliases, code)} if isinstance(r, Mapping) and isinstance(r.get("gates"), Mapping) else r for r in out["path_rules"]]
    if "overrides" in out and isinstance(out["overrides"], list):
        out["overrides"] = [{**o, "gates": _norm_gates(o["gates"], aliases, code)} if isinstance(o, Mapping) and isinstance(o.get("gates"), Mapping) else o for o in out["overrides"]]
    if "repos" in out and isinstance(out["repos"], Mapping):
        out["repos"] = {rk: (_norm_layer(rv, aliases, code) if isinstance(rv, Mapping) else rv) for rk, rv in out["repos"].items()}
    return out
def _validate_gates_raw(raw_g: Any, code: str, *, gate_key_aliases: Mapping[str, str] | None = None) -> None:
    gm = _norm_gates(_map(raw_g, "gates", code), gate_key_aliases, code)
    if "reviewers" in gm:
        _req(isinstance(gm["reviewers"], list), "bad reviewers", code)
        for rv in gm["reviewers"]: _ident(_map(rv, "reviewers", code).get("kind"), "reviewers.kind", code)
    if "size" in gm:
        sm = _map(gm["size"], "size", code)
        for gk in SIZE_GLOBS:
            if gk in sm:
                _req(isinstance(sm[gk], list), f"bad {gk}", code)
                for g in sm[gk]: _rel_slash(g, f"size.{gk}", code)
    for k in ("protected_path_globs", "protected_branch_globs", "require_owner_labels", "manual_merge_labels"):
        if k in gm:
            _req(isinstance(gm[k], list), f"bad {k}", code)
            for x in gm[k]: _str(x, f"gates.{k}", code) if "labels" in k else _rel_slash(x, f"gates.{k}", code)
def _validate_tags(raw: Any, code: str = "CONFIG_ERROR") -> None:
    _req(isinstance(raw, list), "bad tags", code)
    for item in raw:
        _str(item, "tags", code)
def _validate_untrusted_fields(m: Mapping[str, Any], code: str, *, gate_key_aliases: Mapping[str, str] | None = None) -> None:
    if "tags" in m: _validate_tags(m["tags"], code)
    if "presets" in m:
        _req(isinstance(m["presets"], list), "bad presets", code)
        for it in m["presets"]:
            pm = _map(it, "preset", code)
            _ident(pm.get("name"), "preset.name", code)
            if pm.get("app") is not None: _ident(pm.get("app"), "preset.app", code)
    if "workspace" in m:
        wm = _map(m["workspace"], "workspace", code)
        if "kind" in wm: _ident(wm.get("kind"), "workspace.kind", code)
    if "forge" in m:
        fm = _map(m["forge"], "forge", code)
        if "kind" in fm: _ident(fm.get("kind"), "forge.kind", code)
        if "repo" in fm and fm["repo"] is not None:
            slug = _rel_slash(fm.get("repo"), "forge.repo", code); pts = slug.split("/")
            _req(len(pts) >= 2 and all(pt and pt != "." for pt in pts), "bad forge.repo", code)
        if "default_branch" in fm and fm["default_branch"] is not None: _rel_slash(fm.get("default_branch"), "forge.default_branch", code)
        for opt_src in (fm, fm.get("options") if isinstance(fm.get("options"), Mapping) else {}):
            if "protected_path_globs" in opt_src and opt_src["protected_path_globs"] is not None:
                _req(isinstance(opt_src["protected_path_globs"], list), "bad protected_path_globs", code)
                for g in opt_src["protected_path_globs"]: _rel_slash(g, "forge.options.protected_path_globs", code)
    if "trackers" in m:
        _req(isinstance(m["trackers"], list), "bad trackers", code)
        for t in m["trackers"]: _ident(_map(t, "trackers", code).get("kind"), "trackers.kind", code)
    if "gates" in m: _validate_gates_raw(m["gates"], code, gate_key_aliases=gate_key_aliases)
    if "path_rules" in m:
        _req(isinstance(m["path_rules"], list), "bad path_rules", code)
        for pr in m["path_rules"]:
            pm = _map(pr, "path_rule", code)
            if "when_all_files_match" in pm:
                _req(isinstance(pm["when_all_files_match"], list), "bad path_rule", code)
                for g in pm["when_all_files_match"]: _rel_slash(g, "path_rule.when_all_files_match", code)
            if "gates" in pm: _validate_gates_raw(pm["gates"], code, gate_key_aliases=gate_key_aliases)
    if "hooks" in m:
        _req(isinstance(m["hooks"], list), "bad hooks", code)
        for hk in m["hooks"]:
            hm = _map(hk, "hook", code)
            if "app" in hm: _ident(hm.get("app"), "hooks.app", code)
            if "action" in hm: _ident(hm.get("action"), "hooks.action", code)
    if "overrides" in m:
        _req(isinstance(m["overrides"], list), "bad overrides", code)
        for ov in m["overrides"]:
            om = _map(ov, "override", code)
            if "gates" in om: _validate_gates_raw(om["gates"], code, gate_key_aliases=gate_key_aliases)
    if "repos" in m and isinstance(m["repos"], Mapping):
        for rk, rv in m["repos"].items():
            _repo_key(rk, "repos.key", code)
            if isinstance(rv, Mapping): _validate_untrusted_fields(rv, code, gate_key_aliases=gate_key_aliases)
def _validate_untrusted_raw(raw: Any, code: str = "CONFIG_ERROR", *, gate_key_aliases: Mapping[str, str] | None = None) -> Mapping[str, Any]:
    m = _map(raw, "config", code)
    _walk_untrusted(m, "config", code)
    _validate_untrusted_fields(m, code, gate_key_aliases=gate_key_aliases)
    return m
def hash_session_id(session_id: str) -> str:
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()
def parse_utc_timestamp(raw: Any) -> datetime:
    t = _str(raw, "expires_at")
    try: dt = datetime.fromisoformat(t[:-1] + "+00:00" if t.endswith("Z") else t)
    except ValueError as err: raise ConfigError(f"bad timestamp: {raw}") from err
    _req(dt.tzinfo is not None, f"needs UTC: {raw}"); return dt.astimezone(timezone.utc)
def _check_symlinks(root: Path, code: str = "CONFIG_ERROR") -> Path:
    dg = root / ".delivery-gate"
    for p in (root, dg, dg / "config.json", dg / ".gitignore"): _req(not is_path_link(p), f"symlink: {p}", code)
    return dg / "config.json"
def _read_json(path: Path, code: str = "CONFIG_ERROR") -> dict[str, Any]:
    _req(path.is_file(), f"missing: {path}", code)
    try: data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err: raise ConfigError(f"bad JSON: {err}", code=code) from err
    _req(isinstance(data, dict), "must be object", code); return data
def _deep_merge(base: Mapping[str, Any], over: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in over.items():
        if k == "overrides" and isinstance(out.get(k), list) and isinstance(v, list): out[k] = [*out[k], *v]
        elif isinstance(out.get(k), dict) and isinstance(v, dict): out[k] = _deep_merge(out[k], v)
        else: out[k] = v
    return out
def _mrules(base: Sequence[Any], over: Sequence[Any]) -> list[dict[str, Any]]:
    m = [dict(_map(r, "rule")) for r in base]
    for rr in over:
        rm = dict(_map(rr, "rule")); nm, en = _str(rm.get("name"), "name"), rm.pop("enabled", True); _req(type(en) is bool, "bad enabled")
        idx = next((i for i, x in enumerate(m) if x.get("name") == nm), None)
        if not en:
            if idx is not None: del m[idx]
        elif idx is not None: m[idx] = {**m[idx], **rm, **({"gates": _deep_merge(m[idx]["gates"], rm["gates"])} if isinstance(m[idx].get("gates"), Mapping) and isinstance(rm.get("gates"), Mapping) else {})}
        else: m.append(rm)
    return m
def _mhooks(base: Sequence[Any], over: Sequence[Any], *, in_p: bool = False) -> list[dict[str, Any]]:
    m = [dict(h) for h in base]; bid = {h["id"]: i for i, h in enumerate(m) if h.get("id")}; seen: set[str] = set()
    for rh in over:
        _req(isinstance(rh, Mapping), "bad hook"); hm = dict(rh); _req(not (set(hm) - HOOK_KEYS), "bad hook")
        hid = _str(hm.get("id"), "id") if in_p else (_str(hm["id"], "id") if hm.get("id") is not None else "")
        if hid: _req(hid not in seen, f"dup hook: {hid}"); seen.add(hid)
        if hid and hid in bid:
            pv = m[bid[hid]]; m[bid[hid]] = {**pv, **hm, **({"options": _deep_merge(pv["options"], hm["options"])} if isinstance(pv.get("options"), Mapping) and isinstance(hm.get("options"), Mapping) else {})}
        else:
            _req(not (HOOK_REQUIRED - set(hm)), f"unknown hook {hid}")
            if hid: bid[hid] = len(m)
            hm["id"] = hid; m.append(hm)
    return m
def _mlayer(base: Mapping[str, Any], over: Mapping[str, Any], *, p: bool = False) -> dict[str, Any]:
    out = dict(base)
    for k, v in over.items():
        if k in ("workspace", "forge"):
            om, bm = _map(v, k), out.get(k)
            out[k] = _deep_merge(bm, om) if isinstance(bm, Mapping) and not ("kind" in om and "kind" in bm and om["kind"] != bm["kind"]) else dict(om)
        elif k == "trackers": _req(isinstance(v, list), "bad trackers"); out[k] = list(v)
        elif k == "gates": og, bg = _map(v, "gates"), out.get(k); out[k] = _deep_merge(bg, og) if isinstance(bg, Mapping) else dict(og)
        elif k == "path_rules": _req(isinstance(v, list), "bad path_rules"); out[k] = _mrules(out.get("path_rules", []), v)
        elif k == "hooks": _req(isinstance(v, list), "bad hooks"); out[k] = _mhooks(out.get("hooks", []), v, in_p=p)
        elif k == "overrides": _req(isinstance(v, list), "bad overrides"); out[k] = [*(out.get(k) or []), *v]
        else: out[k] = v
    return out
def _expand_presets(raw_p: Any, ldr: PresetLoader | None, *, d: int = 1, stk: tuple[tuple[str, str], ...] = (), gate_key_aliases: Mapping[str, str] | None = None) -> tuple[list[dict[str, Any]], list[PresetRef]]:
    _req(isinstance(raw_p, list), "bad presets")
    if raw_p and ldr is None: raise ConfigError("no preset_loader")
    lys: list[dict[str, Any]] = []; refs: list[PresetRef] = []
    for it in raw_p:
        pm = _map(it, "preset"); _req(not (set(pm) - {"app", "name"}), "bad preset ref")
        nm, ap = _ident(pm.get("name"), "preset.name"), "local" if pm.get("app") is None else _ident(pm.get("app"), "preset.app")
        _req(d <= MAX_PRESET_DEPTH and (ap, nm) not in stk, f"bad preset: {ap}/{nm}")
        pd = ldr(ap, nm)
        _req(isinstance(pd, Mapping) and all(k not in pd for k in PRESET_FORBIDDEN) and not (set(pd) - PRESET_KEYS), f"bad preset {ap}/{nm}")
        if "version" in pd: _req(type(pd["version"]) is int and pd["version"] in SUPPORTED_VERSIONS and (("presets" not in pd and "hooks" not in pd) or pd["version"] == 2), "bad ver")
        if "tags" in pd: _validate_tags(pd["tags"])
        if "presets" in pd: sl, sr = _expand_presets(pd["presets"], ldr, d=d + 1, stk=(*stk, (ap, nm)), gate_key_aliases=gate_key_aliases); lys.extend(sl); refs.extend(sr)
        lys.append(_norm_layer({k: v for k, v in pd.items() if k not in ("version", "presets", "tags")}, gate_key_aliases)); refs.append(PresetRef(ap, nm))
    return lys, refs
def _parse_hooks(raw: Any) -> tuple[HookSpec, ...]:
    _req(isinstance(raw, list), "bad hooks"); out: list[HookSpec] = []
    for it in raw:
        hm = _map(it, "hook"); _req(not (set(hm) - HOOK_KEYS), "bad hook")
        hid = _str(hm["id"], "id") if hm.get("id") not in (None, "") else ""
        st, wh, md = _str(hm.get("stage"), "stage"), _str(hm.get("when"), "when"), _str(hm.get("mode"), "mode")
        _req(st in HOOK_STAGES and wh in ("before", "after") and md in ("sync", "async"), "bad hook")
        ap, ac, ts, en = _ident(hm.get("app"), "app"), _ident(hm.get("action"), "action"), hm.get("timeout_sec", 30), hm.get("enabled", True)
        _req(type(ts) is int and ts > 0 and type(en) is bool, "bad hook")
        out.append(HookSpec(hid, st, wh, md, ap, ac, ts, en, dict(_map(hm.get("options", {}), "options"))))
    return tuple(out)
def _kind_list(raw: Any, cls: type[_T], name: str) -> tuple[_T, ...]:
    _req(isinstance(raw, list), f"bad {name}")
    return tuple(cls(kind=_ident(_map(e, name).get("kind"), f"{name}.kind"), options={k: v for k, v in e.items() if k != "kind"}) for e in raw)
def _parse_gates(raw: Any, base: GatePolicy | None = None, *, gate_key_aliases: Mapping[str, str] | None = None) -> GatePolicy:
    m = _norm_gates(_map(raw, "gates"), gate_key_aliases); _req(not (set(m) - GATE_KEYS), "bad gates")
    cur, upd = base or GatePolicy(), {}
    for k in BOOL_PROTECT + BOOL_INVERT:
        if k in m: _req(type(m[k]) is bool, f"bad {k}"); upd[k] = m[k]
    if "lint_check" in m: upd["lint_check"] = None if m["lint_check"] is None else _str(m["lint_check"], "lint_check")
    if "merge_policy" in m: _req(m["merge_policy"] in MERGE_RANK, "bad merge_policy"); upd["merge_policy"] = m["merge_policy"]
    if "max_review_rejections" in m:
        _req(type(m["max_review_rejections"]) is int and m["max_review_rejections"] >= 0, "bad max_review_rejections")
        upd["max_review_rejections"] = m["max_review_rejections"]
    if "reviewers" in m: upd["reviewers"] = _kind_list(m["reviewers"], ReviewerConfig, "reviewers")
    if "size" in m:
        sm, su = _map(m["size"], "size"), {}; _req(not (set(sm) - set(SIZE_INTS) - set(SIZE_GLOBS)), "bad size")
        for k, v in sm.items():
            if k in SIZE_INTS: _req(type(v) is int and v >= 0, f"bad {k}"); su[k] = v
            else: _req(isinstance(v, list) and all(isinstance(x, str) and x for x in v), f"bad {k}"); su[k] = tuple(v)
        upd["size"] = replace(cur.size, **su)
    for k in GATE_STR_LISTS:
        if k in m:
            _req(isinstance(m[k], list) and all(isinstance(x, str) and x.strip() for x in m[k]), f"bad {k}")
            upd[k] = tuple(x.strip() for x in m[k])
    return replace(cur, **upd)
def is_weakening_override(override_gates: Mapping[str, Any], base_gates: GatePolicy | None = None) -> bool:
    base = base_gates or GatePolicy()
    for k, v in override_gates.items():
        if (k in BOOL_PROTECT and v is False) or (k in BOOL_INVERT and v is True): return True
        if k == "merge_policy" and (v == "auto" or MERGE_RANK[v] < MERGE_RANK[base.merge_policy]): return True
        if k == "max_review_rejections" and type(v) is int and v > base.max_review_rejections: return True
        if (k == "lint_check" and v is None) or (k == "reviewers" and (not v or not {r.kind for r in base.reviewers}.issubset({r["kind"].strip() for r in v}))): return True
        if k == "size" and (any(v[s] > getattr(base.size, s) for s in SIZE_INTS if s in v) or any(v.get(s) for s in SIZE_GLOBS)): return True
        if k in GATE_STR_LISTS:
            ci = k in ("require_owner_labels", "manual_merge_labels")
            fn = (lambda x: str(x).strip().lower()) if ci else (lambda x: str(x).strip())
            if not {fn(x) for x in (getattr(base, k) or ())}.issubset({fn(x) for x in v}): return True
    return False
def _validate_override(raw: Any, base: GatePolicy, *, now: datetime, require_unexpired: bool, gate_key_aliases: Mapping[str, str] | None = None) -> tuple[GateOverride, dict[str, Any]]:
    m = _map(raw, "override"); oid, reason = _str(m.get("id"), "id"), _str(m.get("reason"), "reason")
    sc, gt = _map(m.get("scope"), "scope"), _norm_gates(_map(m.get("gates"), "gates"), gate_key_aliases)
    _req(bool(sc) and not (set(sc) - SCOPE_KEYS) and bool(gt), f"bad override '{oid}'"); _parse_gates(gt, base)
    ns: dict[str, Any] = {k: _str(sc[k], f"scope.{k}") for k in ("repo", "task") if k in sc}
    if "pr" in sc: _req(type(sc["pr"]) is int and sc["pr"] > 0, "bad pr"); ns["pr"] = sc["pr"]
    s_sha = hash_session_id(_str(sc["session"], "session")) if "session" in sc else None
    if "session_sha256" in sc:
        _req(isinstance(sc["session_sha256"], str) and bool(HEX64_RE.fullmatch(sc["session_sha256"])), "bad session_sha256")
        _req(s_sha is None or s_sha == sc["session_sha256"], "session mismatch"); s_sha = sc["session_sha256"]
    if s_sha: ns["session_sha256"] = s_sha
    weak, wild = is_weakening_override(gt, base), ns.get("repo") == "*"
    _req(not (weak and wild), f"cannot weaken repo='*' ('{oid}')")
    _req(not weak or bool(set(ns) & {"pr", "task", "session_sha256"}), f"weaken '{oid}' needs pr/task/session")
    exp_raw, exp_str = m.get("expires_at"), None
    _req(exp_raw is not None or not ((weak and s_sha) or (not weak and wild)), f"'{oid}' needs expires_at<=7d")
    if exp_raw is not None:
        exp_dt = parse_utc_timestamp(exp_raw)
        _req(exp_dt <= now + MAX_OVERRIDE_TTL, f"'{oid}' expires_at > 7d")
        _req(not require_unexpired or exp_dt > now, f"'{oid}' expired")
        exp_str = exp_dt.isoformat().replace("+00:00", "Z")
    ovr = GateOverride(oid, ns, dict(gt), reason, exp_str, s_sha)
    return ovr, {"id": ovr.id, "scope": ns, "gates": dict(gt), "reason": ovr.reason, **({"expires_at": exp_str} if exp_str else {})}
def _validate_workspace_repos(
    parent: Mapping[str, Any],
    parent_pls: Sequence[Mapping[str, Any]],
    parent_refs: Sequence[PresetRef],
    ver: int,
    project_root: Path,
    *,
    now: datetime | None,
    require_unexpired: bool,
    preset_loader: PresetLoader | None,
    gate_key_aliases: Mapping[str, str] | None = None,
) -> None:
    repos = _map(parent.get("repos"), "repos")
    parent_own = {k: v for k, v in parent.items() if k not in ("kind", "repos", "inherit", "presets")}
    for rk, raw_entry in repos.items():
        _repo_key(rk, "repos.key")
        entry = _norm_layer(_map(raw_entry, f"repos.{rk}"), gate_key_aliases)
        _req("apps" not in entry and "repos" not in entry and "inherit" not in entry and "kind" not in entry, f"bad repos.{rk}")
        _v2(entry, ver)
        e_pls, e_refs = _expand_presets(entry["presets"], preset_loader, gate_key_aliases=gate_key_aliases) if "presets" in entry else ([], [])
        c_acc: dict[str, Any] = {}
        for pl in (*parent_pls, *e_pls):
            c_acc = _mlayer(c_acc, pl, p=True)
        for ly in (parent_own, {k: v for k, v in entry.items() if k != "presets"}):
            c_acc = _mlayer(c_acc, ly)
        c_refs = (*parent_refs, *e_refs)
        c_acc["kind"], c_acc["version"] = "repo", ver
        if c_refs:
            c_acc["presets"] = [{"app": r.app, "name": r.name} for r in c_refs]
        _parse_merged(c_acc, project_root / rk, preset_refs=c_refs, now=now, require_unexpired=require_unexpired, gate_key_aliases=gate_key_aliases)
def _parse_merged(raw: Mapping[str, Any], project_root: Path, *, preset_refs: tuple[PresetRef, ...] = (), now: datetime | None = None, require_unexpired: bool = False, preset_loader: PresetLoader | None = None, parent_raw: Mapping[str, Any] | None = None, parent_pls: Sequence[Mapping[str, Any]] = (), gate_key_aliases: Mapping[str, str] | None = None) -> ProjectConfig:
    ts, kind, ver = now or datetime.now(timezone.utc), raw.get("kind", "repo"), raw.get("version")
    _req("apps" not in raw and not (set(raw) - TOP_KEYS) and type(ver) is int and ver in SUPPORTED_VERSIONS and kind in ("repo", "workspace"), "bad hdr")
    _v2(raw, ver)
    ws_in, fg_in = _map(raw.get("workspace"), "workspace"), raw.get("forge")
    ws = WorkspaceConfig(_ident(ws_in.get("kind"), "workspace.kind"), {k: v for k, v in ws_in.items() if k != "kind"})
    if kind == "repo":
        fm = _map(fg_in, "forge"); slug = _str(fm.get("repo"), "forge.repo"); _req("/" in slug, "bad forge.repo")
        fg = ForgeConfig(_ident(fm.get("kind"), "forge.kind"), slug, _str(fm.get("default_branch", "main"), "default_branch"), {k: v for k, v in fm.items() if k not in ("kind", "repo", "default_branch")})
    else:
        _map(raw.get("repos"), "repos")
        fg = ForgeConfig(str(fg_in.get("kind", "")) if isinstance(fg_in, Mapping) else "", str(fg_in.get("repo", "")) if isinstance(fg_in, Mapping) else "")
    trackers, gates = _kind_list(raw.get("trackers", []), TrackerConfig, "trackers"), _parse_gates(raw.get("gates", {}), gate_key_aliases=gate_key_aliases)
    rules_in, ovrs_in, hooks = raw.get("path_rules", []), raw.get("overrides", []), _parse_hooks(raw.get("hooks", []))
    _req(isinstance(rules_in, list) and isinstance(ovrs_in, list), "bad lists")
    rules, ovrs, seen = [], [], set()
    for r in rules_in:
        rm = _map(r, "path_rule"); rn, globs, rg = _str(rm.get("name"), "name"), rm.get("when_all_files_match"), _norm_gates(_map(rm.get("gates"), "gates"), gate_key_aliases)
        _req(isinstance(globs, list) and bool(globs) and all(isinstance(g, str) and g for g in globs) and bool(rg), f"bad path_rule '{rn}'")
        _parse_gates(rg, gates); rules.append(PathRule(rn, tuple(globs), dict(rg)))
    for o in ovrs_in:
        ovr, _ = _validate_override(o, gates, now=ts, require_unexpired=require_unexpired, gate_key_aliases=gate_key_aliases)
        _req(ovr.id not in seen, f"duplicate: {ovr.id}"); seen.add(ovr.id); ovrs.append(ovr)
    cfg = ProjectConfig(ver, kind, project_root, ws, fg, trackers, gates, tuple(rules), tuple(ovrs), preset_refs, hooks)
    if kind == "workspace":
        _validate_workspace_repos(parent_raw or raw, parent_pls, preset_refs, ver, project_root, now=ts, require_unexpired=require_unexpired, preset_loader=preset_loader, gate_key_aliases=gate_key_aliases)
    return cfg
def _parse_inherit_depth(raw: Any, code: str = "CONFIG_ERROR") -> int:
    if type(raw) is bool: return 1 if raw else 0
    if isinstance(raw, str):
        parts = raw.split("/")
        if 1 <= len(parts) <= MAX_INHERIT_DEPTH and all(p == ".." for p in parts): return len(parts)
    raise ConfigError("bad inherit", code=code)
def _resolve_parent_root(root: Path, depth: int, code: str = "CONFIG_ERROR") -> Path:
    _check_symlinks(root, code)
    cur = root
    for _ in range(depth):
        nxt = cur.parent
        _req(nxt != cur, "bad inherit parent", code)
        _req(not is_path_link(nxt), f"symlink: {nxt}", code)
        cur = nxt
    return cur
def _lookup_workspace_repo(repos: Mapping[str, Any], root: Path, parent_root: Path) -> tuple[str, Any]:
    rel = root.relative_to(parent_root).as_posix()
    return rel, (repos[rel] if rel in repos else repos.get(root.name))
def parse_config(raw: Mapping[str, Any], project_root: Path, *, now: datetime | None = None, require_unexpired: bool = False, preset_loader: PresetLoader | None = None, gate_key_aliases: Mapping[str, str] | None = None) -> ProjectConfig:
    m = _norm_layer(_validate_untrusted_raw(raw, gate_key_aliases=gate_key_aliases), gate_key_aliases); ver = m.get("version")
    _req("apps" not in m and not (set(m) - TOP_KEYS) and type(ver) is int and ver in SUPPORTED_VERSIONS, "bad hdr")
    _v2(m, ver)
    if "inherit" in m:
        depth = _parse_inherit_depth(m["inherit"])
        if m.get("kind") == "workspace": _req(depth == 0, "workspace cannot inherit")
    pls, refs = _expand_presets(m["presets"], preset_loader, gate_key_aliases=gate_key_aliases) if "presets" in m else ([], [])
    acc: dict[str, Any] = {}
    for pl in pls: acc = _mlayer(acc, pl, p=True)
    acc = _mlayer(acc, {k: v for k, v in m.items() if k != "presets"})
    if "presets" in m: acc["presets"] = [{"app": r.app, "name": r.name} for r in refs]
    return _parse_merged(acc, project_root, preset_refs=tuple(refs), now=now, require_unexpired=require_unexpired, preset_loader=preset_loader, parent_raw=m, parent_pls=pls, gate_key_aliases=gate_key_aliases)
def _merge_parent(root: Path, raw: Mapping[str, Any], code: str = "CONFIG_ERROR", *, preset_loader=None, expand_presets: bool = False, gate_key_aliases: Mapping[str, str] | None = None) -> tuple[dict[str, Any], tuple[PresetRef, ...]]:
    m = _validate_untrusted_raw(raw, code, gate_key_aliases=gate_key_aliases); _req("apps" not in m, "apps forbidden", code)
    depth = _parse_inherit_depth(m.get("inherit", False), code)
    if not depth: return _norm_layer(m, gate_key_aliases, code), ()
    _req(m.get("kind") != "workspace", "workspace cannot inherit", code)
    parent_root = _resolve_parent_root(root, depth, code)
    parent = _validate_untrusted_raw(_read_json(_check_symlinks(parent_root, code), code), code, gate_key_aliases=gate_key_aliases)
    _req("apps" not in parent and parent.get("inherit", False) is False and parent.get("kind") == "workspace", "bad inherit parent", code)
    pv = parent.get("version"); _req(type(pv) is int and pv in SUPPORTED_VERSIONS, "bad hdr", code)
    repos = _map(parent.get("repos"), "repos", code)
    rel, raw_entry = _lookup_workspace_repo(repos, root, parent_root)
    entry = _map(raw_entry, f"repo {chr(39)}{rel}{chr(39)}", code); _validate_untrusted_fields(entry, code, gate_key_aliases=gate_key_aliases)
    cv = m.get("version", pv); _req("apps" not in entry, "apps forbidden", code)
    _v2(parent, pv, code)
    _v2(entry, cv, code); _v2(m, cv, code)
    pls, refs, acc = [], [], {}
    for src in ((parent, entry, m) if expand_presets else ()):
        if "presets" in src: sl, sr = _expand_presets(src["presets"], preset_loader, gate_key_aliases=gate_key_aliases); pls.extend(sl); refs.extend(sr)
    for pl in pls: acc = _mlayer(acc, pl, p=True)
    pn, en, mn = _norm_layer(parent, gate_key_aliases, code), _norm_layer(entry, gate_key_aliases, code), _norm_layer(m, gate_key_aliases, code)
    for ly in ({k: v for k, v in pn.items() if k not in ("kind", "repos", "inherit", "presets")}, {k: v for k, v in en.items() if k != "presets"}, {k: v for k, v in mn.items() if k not in ("inherit", "presets")}): acc = _mlayer(acc, ly)
    acc["kind"], acc["version"] = "repo", cv
    if refs: acc["presets"] = [{"app": r.app, "name": r.name} for r in refs]
    return acc, tuple(refs)
def _resolve_raw(root: Path, raw: Mapping[str, Any], *, now: datetime | None, require_unexpired: bool, preset_loader=None, gate_key_aliases: Mapping[str, str] | None = None) -> ProjectConfig:
    if raw.get("inherit", False) is False: return parse_config(raw, root, now=now, require_unexpired=require_unexpired, preset_loader=preset_loader, gate_key_aliases=gate_key_aliases)
    merged, refs = _merge_parent(root, raw, preset_loader=preset_loader, expand_presets=True, gate_key_aliases=gate_key_aliases)
    return _parse_merged(merged, root, preset_refs=refs, now=now, require_unexpired=require_unexpired, gate_key_aliases=gate_key_aliases)
def load_config(project_root: Path, *, now: datetime | None = None, preset_loader=None, gate_key_aliases: Mapping[str, str] | None = None) -> ProjectConfig:
    return _resolve_raw(project_root, _read_json(_check_symlinks(project_root)), now=now, require_unexpired=False, preset_loader=preset_loader, gate_key_aliases=gate_key_aliases)
def _glob_match(path: str, pattern: str) -> bool:
    norm, pat = re.sub(r"^(?:\./)+", "", path.replace("\\", "/")), re.sub(r"^(?:\./)+", "", pattern.replace("\\", "/"))
    return re.match("^" + _GLOB_RE.sub(lambda m: _GLOB_MAP.get(m.group(0), re.escape(m.group(0))), pat) + "$", norm) is not None
def extract_pr_strengthen_directives(body: str, labels: Sequence[str] = (), *, manual_merge_labels: Sequence[str] = ()) -> dict[str, Any]:
    mml = {str(x).strip().lower() for x in manual_merge_labels if str(x).strip()}
    return {"merge_policy": "manual"} if (PR_MANUAL_RE.search(body or "") or ({x.strip().lower() for x in labels} & mml)) else {}
def resolve_effective_gates(config: ProjectConfig, *, changed_files: Sequence[str] | None = None, pr_number: int | None = None, task_id: str | None = None, session_id: str | None = None, head_ref: str | None = None, workspace: WorkspacePort | None = None, now: datetime | None = None) -> tuple[GatePolicy, dict[str, Any]]:
    ts, eff, matched, applied, rejected = now or datetime.now(timezone.utc), config.gates, [], [], []
    for rule in (config.path_rules if changed_files else ()):
        if all(any(_glob_match(f, pat) for pat in rule.when_all_files_match) for f in changed_files or ()): eff = _parse_gates(rule.gates, eff); matched.append(rule.name)
    s_sha = hash_session_id(session_id) if session_id else None
    for ovr in config.overrides:
        sc = ovr.scope
        if (ovr.expires_at and parse_utc_timestamp(ovr.expires_at) <= ts) or ("repo" in sc and sc["repo"] not in ("*", config.forge.repo)) or ("pr" in sc and sc["pr"] != pr_number) or ("task" in sc and sc["task"] != task_id): continue
        if ovr.session_sha256:
            if s_sha != ovr.session_sha256: continue
            if is_weakening_override(ovr.gates, config.gates) and (workspace is None or not head_ref or not workspace.verify_session_lease(config.project_root, head_ref, session_id or "")):
                rejected.append({"id": ovr.id, "reason": "session_lease_mismatch"}); continue
        eff = _parse_gates(ovr.gates, eff); applied.append(override_to_dict(ovr))
    return eff, {"matched_path_rules": matched, "applied_overrides": applied, "rejected_overrides": rejected}
def _save_config(root: Path, data: Mapping[str, Any]) -> None:
    dg = root / ".delivery-gate"; dg.mkdir(exist_ok=True); _check_symlinks(root)
    for name, content in ((".gitignore", "*\n"), ("config.json", json.dumps(data, indent=2) + "\n")):
        tmp: str | None = None
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(dg), prefix=".tmp-", delete=False) as fh:
                tmp = fh.name; fh.write(content); fh.flush(); os.fsync(fh.fileno())
            os.replace(tmp, dg / name); tmp = None
        finally:
            if tmp and os.path.exists(tmp): os.unlink(tmp)
def write_config(project_root: Path, raw: Mapping[str, Any], *, now: datetime | None = None, preset_loader=None, gate_key_aliases: Mapping[str, str] | None = None) -> ProjectConfig:
    m, ts = _map(raw, "config"), now or datetime.now(timezone.utc)
    _check_symlinks(project_root); _req(project_root.is_dir(), f"missing: {project_root}")
    cfg = _resolve_raw(project_root, m, now=ts, require_unexpired=True, preset_loader=preset_loader, gate_key_aliases=gate_key_aliases)
    stored = {**m, **({"overrides": [_validate_override(o, cfg.gates, now=ts, require_unexpired=True, gate_key_aliases=gate_key_aliases)[1] for o in m["overrides"]]} if "overrides" in m else {})}
    _save_config(project_root, stored); return cfg
def add_override(project_root: Path, override_raw: Mapping[str, Any], *, session_id: str | None = None, now: datetime | None = None, preset_loader=None, gate_key_aliases: Mapping[str, str] | None = None) -> GateOverride:
    cand, ts = dict(_map(override_raw, "override")), now or datetime.now(timezone.utc)
    _walk_untrusted(cand, "override", "CONFIG_ERROR")
    if "gates" in cand: _validate_gates_raw(cand["gates"], "CONFIG_ERROR", gate_key_aliases=gate_key_aliases)
    cfg, raw = load_config(project_root, now=ts, preset_loader=preset_loader, gate_key_aliases=gate_key_aliases), _read_json(_check_symlinks(project_root))
    if session_id:
        raw_sc = cand.get("scope"); _req(raw_sc is None or isinstance(raw_sc, Mapping), "bad scope"); sc = dict(raw_sc or {})
        _req(("session" not in sc or sc["session"] == session_id) and ("session_sha256" not in sc or sc["session_sha256"] == hash_session_id(session_id)), "session mismatch")
        cand["scope"] = {**sc, "session": session_id}
    ovr, stored = _validate_override(cand, cfg.gates, now=ts, require_unexpired=True, gate_key_aliases=gate_key_aliases)
    _req(all(e.id != ovr.id for e in cfg.overrides), f"duplicate: {ovr.id}")
    _save_config(project_root, {**raw, "overrides": [*raw.get("overrides", []), stored]}); return ovr
def clear_override(project_root: Path, override_id: str) -> str:
    raw = _read_json(_check_symlinks(project_root)); ovrs = raw.get("overrides", []); _req(isinstance(ovrs, list), "bad overrides")
    kept = [o for o in ovrs if not (isinstance(o, Mapping) and o.get("id") == override_id)]
    _req(len(kept) < len(ovrs), f"not found: {override_id}", "NOT_FOUND")
    _save_config(project_root, {**raw, "overrides": kept}); return override_id
def find_project_root(start: Path) -> Path | None:
    d = start if start.is_dir() else start.parent
    while not (is_path_link(d / ".delivery-gate") or (d / ".delivery-gate" / "config.json").exists()):
        if d.parent == d: return None
        d = d.parent
    return d
def _flat(obj: Any) -> dict[str, Any]:
    return {"kind": obj.kind, **dict(obj.options)}
def override_to_dict(ovr: GateOverride) -> dict[str, Any]:
    sc = {k: v for k, v in ovr.scope.items() if k != "session"}
    if ovr.session_sha256: sc["session_sha256"] = ovr.session_sha256
    return {"id": ovr.id, "scope": sc, "gates": dict(ovr.gates), "reason": ovr.reason, "expires_at": ovr.expires_at, **({"session_sha256": ovr.session_sha256} if ovr.session_sha256 else {})}
def gate_policy_to_dict(policy: GatePolicy) -> dict[str, Any]:
    d = asdict(policy); d["reviewers"] = [_flat(r) for r in policy.reviewers]
    for k in GATE_STR_LISTS: d[k] = list(d[k])
    d["size"] = {**d["size"], **{k: list(d["size"][k]) for k in SIZE_GLOBS}}; return d
def config_to_dict(cfg: ProjectConfig) -> dict[str, Any]:
    return {"version": cfg.version, "kind": cfg.kind, "presets": [asdict(p) for p in cfg.presets], "workspace": _flat(cfg.workspace), "forge": {"kind": cfg.forge.kind, "repo": cfg.forge.repo, "default_branch": cfg.forge.default_branch, **dict(cfg.forge.options)}, "trackers": [_flat(t) for t in cfg.trackers], "gates": gate_policy_to_dict(cfg.gates), "path_rules": [{"name": r.name, "when_all_files_match": list(r.when_all_files_match), "gates": dict(r.gates)} for r in cfg.path_rules], "hooks": [asdict(h) for h in cfg.hooks], "overrides": [override_to_dict(o) for o in cfg.overrides]}
