"""Config v1 parser, validator, atomic writer, override policy, and repo discovery."""
from __future__ import annotations
import hashlib, json, os, re, tempfile
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence, TypeVar
from core.models import ForgeConfig, GateOverride, GatePolicy, PathRule, ProjectConfig, ReviewerConfig, TrackerConfig, WorkspaceConfig
from core.ports import WorkspacePort

CONFIG_VERSION, MAX_OVERRIDE_TTL = 1, timedelta(days=7)
HEX64_RE, PR_MANUAL_RE = re.compile(r"^[0-9a-f]{64}$"), re.compile(r"<!--\s*gate:\s*merge\s*=\s*manual\s*-->", re.IGNORECASE)
MERGE_RANK = {"auto": 0, "staging_only": 1, "manual": 2}
BOOL_PROTECT = ("pr_gate_required", "ci_required", "linter_required", "task_required", "test_agent_required")
BOOL_INVERT = ("allow_commit_status", "docs_only")
SIZE_INTS = ("max_prod_lines", "max_prod_bytes", "max_test_lines", "max_test_bytes", "max_zero_bucket_bytes")
SIZE_GLOBS = ("test_globs", "generated_globs", "fixture_globs")
GATE_KEYS = set(BOOL_PROTECT) | set(BOOL_INVERT) | {"lint_check", "merge_policy", "reviewers", "size"}
SCOPE_KEYS = {"repo", "pr", "task", "session", "session_sha256"}
TOP_KEYS = {"version", "kind", "inherit", "workspace", "forge", "trackers", "gates", "path_rules", "overrides", "repos"}
_GLOB_RE, _GLOB_MAP = re.compile(r"\*\*/|/\*\*|\*\*|\*|\?|."), {"**/": "(?:.+/)?", "/**": "/.+", "**": ".*", "*": "[^/]*", "?": "[^/]"}
_T = TypeVar("_T")

class ConfigError(ValueError):
    def __init__(self, message: str, *, code: str = "CONFIG_ERROR") -> None:
        super().__init__(message); self.code = code
def _req(cond: bool, msg: str, code: str = "CONFIG_ERROR") -> None:
    if not cond: raise ConfigError(msg, code=code)
def _str(val: Any, name: str, code: str = "CONFIG_ERROR") -> str:
    _req(isinstance(val, str) and bool(val.strip()), f"invalid {name}", code); return val.strip()
def hash_session_id(session_id: str) -> str:
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()
def parse_utc_timestamp(raw: Any) -> datetime:
    t = _str(raw, "expires_at")
    try: dt = datetime.fromisoformat(t[:-1] + "+00:00" if t.endswith("Z") else t)
    except ValueError as err: raise ConfigError(f"invalid timestamp: {raw}") from err
    _req(dt.tzinfo is not None, f"timestamp needs UTC: {raw}"); return dt.astimezone(timezone.utc)
def _check_symlinks(root: Path, code: str = "CONFIG_ERROR") -> Path:
    hb = root / ".handbook"
    for p in (root, hb, hb / "config.json", hb / ".gitignore"): _req(not p.is_symlink(), f"symlink: {p}", code)
    return hb / "config.json"
def _read_json(path: Path, code: str = "CONFIG_ERROR") -> dict[str, Any]:
    _req(path.is_file(), f"missing: {path}", code)
    try: data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err: raise ConfigError(f"bad JSON: {err}", code=code) from err
    _req(isinstance(data, dict), "config must be object", code); return data
def _deep_merge(base: Mapping[str, Any], overlay: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in overlay.items():
        if k == "overrides" and isinstance(out.get(k), list) and isinstance(v, list): out[k] = [*out[k], *v]
        elif isinstance(out.get(k), dict) and isinstance(v, dict): out[k] = _deep_merge(out[k], v)
        else: out[k] = v
    return out
def _kind_list(raw: Any, cls: type[_T], name: str) -> tuple[_T, ...]:
    _req(isinstance(raw, list), f"{name} must be list"); out = []
    for e in raw:
        _req(isinstance(e, Mapping), f"{name} item must be object")
        out.append(cls(kind=_str(e.get("kind"), f"{name}.kind"), options={k: v for k, v in e.items() if k != "kind"}))
    return tuple(out)
def _parse_gates(raw: Any, base: GatePolicy | None = None) -> GatePolicy:
    _req(isinstance(raw, Mapping) and not (set(raw) - GATE_KEYS), "invalid gates")
    cur, upd = base or GatePolicy(), {}
    for k in BOOL_PROTECT + BOOL_INVERT:
        if k in raw: _req(type(raw[k]) is bool, f"gates.{k} must be bool"); upd[k] = raw[k]
    if "lint_check" in raw: upd["lint_check"] = None if raw["lint_check"] is None else _str(raw["lint_check"], "lint_check")
    if "merge_policy" in raw: _req(raw["merge_policy"] in MERGE_RANK, "invalid merge_policy"); upd["merge_policy"] = raw["merge_policy"]
    if "reviewers" in raw: upd["reviewers"] = _kind_list(raw["reviewers"], ReviewerConfig, "reviewers")
    if "size" in raw:
        sm, su = raw["size"], {}
        _req(isinstance(sm, Mapping) and not (set(sm) - set(SIZE_INTS) - set(SIZE_GLOBS)), "invalid size")
        for k, v in sm.items():
            if k in SIZE_INTS: _req(type(v) is int and v >= 0, f"bad size.{k}"); su[k] = v
            else: _req(isinstance(v, list) and all(isinstance(x, str) and x for x in v), f"bad size.{k}"); su[k] = tuple(v)
        upd["size"] = replace(cur.size, **su)
    return replace(cur, **upd)
def is_weakening_override(override_gates: Mapping[str, Any], base_gates: GatePolicy | None = None) -> bool:
    base = base_gates or GatePolicy()
    for k, v in override_gates.items():
        if (k in BOOL_PROTECT and v is False) or (k in BOOL_INVERT and v is True): return True
        if k == "merge_policy" and (v == "auto" or MERGE_RANK[v] < MERGE_RANK[base.merge_policy]): return True
        if (k == "lint_check" and v is None) or (k == "reviewers" and (not v or not {r.kind for r in base.reviewers}.issubset({r["kind"].strip() for r in v}))): return True
        if k == "size" and (any(v[s] > getattr(base.size, s) for s in SIZE_INTS if s in v) or any(v.get(s) for s in SIZE_GLOBS)): return True
    return False
def _validate_override(raw: Any, base_gates: GatePolicy, *, now: datetime, require_unexpired: bool) -> tuple[GateOverride, dict[str, Any]]:
    _req(isinstance(raw, Mapping), "override must be object")
    ovr_id, reason, sc, gt = _str(raw.get("id"), "override.id"), _str(raw.get("reason"), "override.reason"), raw.get("scope"), raw.get("gates")
    _req(isinstance(sc, Mapping) and bool(sc) and not (set(sc) - SCOPE_KEYS) and isinstance(gt, Mapping) and bool(gt), f"bad override '{ovr_id}'")
    _parse_gates(gt, base_gates)
    ns: dict[str, Any] = {k: _str(sc[k], f"scope.{k}") for k in ("repo", "task") if k in sc}
    if "pr" in sc: _req(type(sc["pr"]) is int and sc["pr"] > 0, "bad scope.pr"); ns["pr"] = sc["pr"]
    s_sha = hash_session_id(_str(sc["session"], "scope.session")) if "session" in sc else None
    if "session_sha256" in sc:
        _req(isinstance(sc["session_sha256"], str) and bool(HEX64_RE.fullmatch(sc["session_sha256"])), "bad session_sha256")
        _req(s_sha is None or s_sha == sc["session_sha256"], "session mismatch"); s_sha = sc["session_sha256"]
    if s_sha: ns["session_sha256"] = s_sha
    weak, wild = is_weakening_override(gt, base_gates), ns.get("repo") == "*"
    _req(not (weak and wild), f"cannot weaken repo='*' ('{ovr_id}')")
    _req(not weak or bool(set(ns) & {"pr", "task", "session_sha256"}), f"weaken '{ovr_id}' needs pr/task/session")
    exp_raw, exp_str = raw.get("expires_at"), None
    _req(exp_raw is not None or not ((weak and s_sha) or (not weak and wild)), f"'{ovr_id}' needs expires_at<=7d")
    if exp_raw is not None:
        exp_dt = parse_utc_timestamp(exp_raw)
        _req(exp_dt <= now + MAX_OVERRIDE_TTL, f"'{ovr_id}' expires_at > 7d")
        _req(not require_unexpired or exp_dt > now, f"'{ovr_id}' expired")
        exp_str = exp_dt.isoformat().replace("+00:00", "Z")
    ovr = GateOverride(ovr_id, ns, dict(gt), reason, exp_str, s_sha)
    return ovr, {"id": ovr.id, "scope": ns, "gates": dict(gt), "reason": ovr.reason, **({"expires_at": exp_str} if exp_str else {})}
def parse_config(raw: Mapping[str, Any], project_root: Path, *, now: datetime | None = None, require_unexpired: bool = False) -> ProjectConfig:
    ts, kind = now or datetime.now(timezone.utc), raw.get("kind", "repo")
    _req(not (set(raw) - TOP_KEYS) and type(raw.get("version")) is int and raw["version"] == CONFIG_VERSION and kind in ("repo", "workspace"), "bad config header")
    ws_in, fg_in = raw.get("workspace"), raw.get("forge"); _req(isinstance(ws_in, Mapping), "workspace must be object")
    ws = WorkspaceConfig(_str(ws_in.get("kind"), "workspace.kind"), {k: v for k, v in ws_in.items() if k != "kind"})
    if kind == "repo":
        _req(isinstance(fg_in, Mapping), "forge must be object"); slug = _str(fg_in.get("repo"), "forge.repo"); _req("/" in slug, "forge.repo needs '/'")
        fg = ForgeConfig(_str(fg_in.get("kind"), "forge.kind"), slug, _str(fg_in.get("default_branch", "main"), "default_branch"), {k: v for k, v in fg_in.items() if k not in ("kind", "repo", "default_branch")})
    else:
        _req(isinstance(raw.get("repos"), Mapping), "workspace needs repos")
        fg = ForgeConfig(str(fg_in.get("kind", "")) if isinstance(fg_in, Mapping) else "", str(fg_in.get("repo", "")) if isinstance(fg_in, Mapping) else "")
    trackers, gates = _kind_list(raw.get("trackers", []), TrackerConfig, "trackers"), _parse_gates(raw.get("gates", {}))
    rules_in, ovrs_in = raw.get("path_rules", []), raw.get("overrides", [])
    _req(isinstance(rules_in, list) and isinstance(ovrs_in, list), "path_rules/overrides must be lists")
    path_rules, overrides, seen = [], [], set()
    for r in rules_in:
        _req(isinstance(r, Mapping), "path_rule must be object"); rn, globs, rg = _str(r.get("name"), "path_rule.name"), r.get("when_all_files_match"), r.get("gates")
        _req(isinstance(globs, list) and bool(globs) and all(isinstance(g, str) and g for g in globs) and isinstance(rg, Mapping) and bool(rg), f"bad path_rule '{rn}'")
        _parse_gates(rg, gates); path_rules.append(PathRule(rn, tuple(globs), dict(rg)))
    for o in ovrs_in:
        ovr, _ = _validate_override(o, gates, now=ts, require_unexpired=require_unexpired)
        _req(ovr.id not in seen, f"duplicate override: {ovr.id}"); seen.add(ovr.id); overrides.append(ovr)
    return ProjectConfig(CONFIG_VERSION, kind, project_root, ws, fg, trackers, gates, tuple(path_rules), tuple(overrides))
def _merge_parent(project_root: Path, raw: Mapping[str, Any], code: str = "CONFIG_ERROR") -> dict[str, Any]:
    inherit = raw.get("inherit", False); _req(type(inherit) is bool, "inherit must be bool", code)
    if not inherit: return dict(raw)
    _req(raw.get("kind") != "workspace", "workspace cannot inherit", code)
    parent = _read_json(_check_symlinks(project_root.parent, code), code)
    _req(parent.get("inherit") is not True and parent.get("kind") == "workspace", "parent must be non-inheriting workspace", code)
    repos = parent.get("repos")
    _req(isinstance(repos, Mapping) and isinstance(repos.get(project_root.name), Mapping), f"repo '{project_root.name}' not in parent repos", code)
    base = {k: v for k, v in parent.items() if k not in ("kind", "repos", "inherit")}
    return {**_deep_merge(_deep_merge(base, repos[project_root.name]), {k: v for k, v in raw.items() if k != "inherit"}), "kind": "repo"}
def load_config(project_root: Path, *, now: datetime | None = None) -> ProjectConfig:
    return parse_config(_merge_parent(project_root, _read_json(_check_symlinks(project_root))), project_root, now=now)
def _glob_match(path: str, pattern: str) -> bool:
    norm, pat = path.lstrip("./").replace("\\", "/"), pattern.lstrip("./").replace("\\", "/")
    return re.match("^" + _GLOB_RE.sub(lambda m: _GLOB_MAP.get(m.group(0), re.escape(m.group(0))), pat) + "$", norm) is not None
def extract_pr_strengthen_directives(body: str, labels: Sequence[str] = ()) -> dict[str, Any]:
    return {"merge_policy": "manual"} if (PR_MANUAL_RE.search(body or "") or {x.strip().lower() for x in labels} & {"hold", "manual-merge"}) else {}
def resolve_effective_gates(config: ProjectConfig, *, changed_files: Sequence[str] | None = None, pr_number: int | None = None, task_id: str | None = None, session_id: str | None = None, head_ref: str | None = None, workspace: WorkspacePort | None = None, now: datetime | None = None) -> tuple[GatePolicy, dict[str, Any]]:
    ts, eff, matched, applied, rejected = now or datetime.now(timezone.utc), config.gates, [], [], []
    for rule in (config.path_rules if changed_files else ()):
        if all(any(_glob_match(f, pat) for pat in rule.when_all_files_match) for f in changed_files or ()): eff = _parse_gates(rule.gates, eff); matched.append(rule.name)
    sess_sha = hash_session_id(session_id) if session_id else None
    for ovr in config.overrides:
        if (ovr.expires_at and parse_utc_timestamp(ovr.expires_at) <= ts) or ("repo" in ovr.scope and ovr.scope["repo"] not in ("*", config.forge.repo)) or ("pr" in ovr.scope and ovr.scope["pr"] != pr_number) or ("task" in ovr.scope and ovr.scope["task"] != task_id): continue
        if ovr.session_sha256:
            if sess_sha != ovr.session_sha256: continue
            if is_weakening_override(ovr.gates, config.gates) and (workspace is not None or head_ref is not None):
                if workspace is None or head_ref is None or not workspace.verify_session_lease(config.project_root, head_ref, session_id or ""):
                    rejected.append({"id": ovr.id, "reason": "session_lease_mismatch"}); continue
        eff = _parse_gates(ovr.gates, eff); applied.append(override_to_dict(ovr))
    return eff, {"matched_path_rules": matched, "applied_overrides": applied, "rejected_overrides": rejected}
def _save_handbook(project_root: Path, data: Mapping[str, Any]) -> None:
    hb = project_root / ".handbook"; hb.mkdir(exist_ok=True); _check_symlinks(project_root)
    for name, content in ((".gitignore", "*\n"), ("config.json", json.dumps(data, indent=2) + "\n")):
        tmp: str | None = None
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(hb), prefix=".tmp-", delete=False) as fh:
                tmp = fh.name; fh.write(content); fh.flush(); os.fsync(fh.fileno())
            os.replace(tmp, hb / name); tmp = None
        finally:
            if tmp and os.path.exists(tmp): os.unlink(tmp)
def write_config(project_root: Path, raw: Mapping[str, Any], *, now: datetime | None = None) -> ProjectConfig:
    _req(isinstance(raw, Mapping), "config must be object"); ts = now or datetime.now(timezone.utc)
    _check_symlinks(project_root); _req(project_root.is_dir(), f"missing dir: {project_root}")
    cfg = parse_config(_merge_parent(project_root, raw), project_root, now=ts, require_unexpired=True)
    stored = {**raw, **({"overrides": [_validate_override(o, cfg.gates, now=ts, require_unexpired=True)[1] for o in raw["overrides"]]} if "overrides" in raw else {})}
    _save_handbook(project_root, stored); return cfg
def add_override(project_root: Path, override_raw: Mapping[str, Any], *, session_id: str | None = None, now: datetime | None = None) -> GateOverride:
    _req(isinstance(override_raw, Mapping), "override must be object"); ts = now or datetime.now(timezone.utc)
    cfg, raw, cand = load_config(project_root, now=ts), _read_json(_check_symlinks(project_root)), dict(override_raw)
    if session_id:
        raw_sc = cand.get("scope")
        _req(raw_sc is None or isinstance(raw_sc, Mapping), "invalid scope")
        sc = dict(raw_sc or {})
        _req(("session" not in sc or sc["session"] == session_id) and ("session_sha256" not in sc or sc["session_sha256"] == hash_session_id(session_id)), "session mismatch")
        cand["scope"] = {**sc, "session": session_id}
    ovr, stored = _validate_override(cand, cfg.gates, now=ts, require_unexpired=True)
    _req(all(e.id != ovr.id for e in cfg.overrides), f"duplicate override: {ovr.id}")
    _save_handbook(project_root, {**raw, "overrides": list(raw.get("overrides", [])) + [stored]}); return ovr
def clear_override(project_root: Path, override_id: str) -> str:
    raw = _read_json(_check_symlinks(project_root)); ovrs = raw.get("overrides", []); _req(isinstance(ovrs, list), "overrides must be list")
    kept = [o for o in ovrs if not (isinstance(o, Mapping) and o.get("id") == override_id)]
    _req(len(kept) < len(ovrs), f"override '{override_id}' not found", "NOT_FOUND")
    _save_handbook(project_root, {**raw, "overrides": kept}); return override_id
def _opt_json(path: Path) -> dict[str, Any]:
    try: d = json.loads(path.read_text(encoding="utf-8")); return d if isinstance(d, dict) else {}
    except (OSError, json.JSONDecodeError): return {}
def discover_project_root_by_repo(projects_root: Path, repo: str) -> Path:
    _req(projects_root.exists() and not projects_root.is_symlink() and projects_root.is_dir(), f"bad projects_root: {projects_root}", "NEEDS_OWNER")
    matches, seen = [], set()
    cands = [d for d1 in sorted(projects_root.iterdir()) if not d1.name.startswith(".") for d in ([d1] + ([d2 for d2 in sorted(d1.iterdir()) if not d2.name.startswith(".")] if not d1.is_symlink() and d1.is_dir() else []))]
    for cand in cands:
        d = _opt_json(cand / ".handbook" / "config.json")
        if d.get("kind") == "workspace" and isinstance(d.get("repos"), Mapping):
            hits = [cand / n for n, e in d["repos"].items() if isinstance(e, Mapping) and (e.get("forge") or {}).get("repo") == repo]
        elif d.get("inherit") is True:
            hits = [cand] if ((_opt_json(cand.parent / ".handbook" / "config.json").get("repos") or {}).get(cand.name, {}).get("forge") or {}).get("repo") == repo else []
        else: hits = [cand] if (d.get("forge") or {}).get("repo") == repo else []
        if not hits: continue
        _check_symlinks(cand, "NEEDS_OWNER")
        for hit in hits:
            _req(not hit.is_symlink() and hit.is_dir(), f"bad project path: {hit}", "NEEDS_OWNER")
            _check_symlinks(hit, "NEEDS_OWNER"); _merge_parent(hit, _read_json(hit / ".handbook" / "config.json", "NEEDS_OWNER"), "NEEDS_OWNER")
            if hit.resolve() not in seen: seen.add(hit.resolve()); matches.append(hit)
    _req(len(matches) == 1, f"missing config for '{repo}'" if not matches else f"collision for '{repo}': {[str(p) for p in matches]}", "NEEDS_OWNER")
    return matches[0]
def override_to_dict(ovr: GateOverride) -> dict[str, Any]:
    sc = {k: v for k, v in ovr.scope.items() if k != "session"}
    if ovr.session_sha256: sc["session_sha256"] = ovr.session_sha256
    return {"id": ovr.id, "scope": sc, "gates": dict(ovr.gates), "reason": ovr.reason, "expires_at": ovr.expires_at, **({"session_sha256": ovr.session_sha256} if ovr.session_sha256 else {})}
def gate_policy_to_dict(policy: GatePolicy) -> dict[str, Any]:
    d = asdict(policy); d["reviewers"] = [{"kind": r.kind, **dict(r.options)} for r in policy.reviewers]
    d["size"] = {**d["size"], **{k: list(d["size"][k]) for k in SIZE_GLOBS}}; return d
def config_to_dict(config: ProjectConfig) -> dict[str, Any]:
    return {"version": config.version, "kind": config.kind, "workspace": {"kind": config.workspace.kind, **dict(config.workspace.options)}, "forge": {"kind": config.forge.kind, "repo": config.forge.repo, "default_branch": config.forge.default_branch, **dict(config.forge.options)}, "trackers": [{"kind": t.kind, **dict(t.options)} for t in config.trackers], "gates": gate_policy_to_dict(config.gates), "path_rules": [{"name": r.name, "when_all_files_match": list(r.when_all_files_match), "gates": dict(r.gates)} for r in config.path_rules], "overrides": [override_to_dict(o) for o in config.overrides]}
