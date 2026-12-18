"""Config v3 parser, validator, atomic writer, override policy, and repo discovery."""
from __future__ import annotations
import hashlib, json, os, re, tempfile
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from core.models import AppBinding, GateOverride, GatePolicy, HookSpec, PathRule, PresetRef, ProjectConfig, RoleOverride
from core.ports import WorkspacePort
from core.state_store import is_path_link

_M, _S, _Mp, _fs, _is, _dc = Mapping[str, Any], Sequence[Any], Mapping, lambda s: frozenset(s.split()), isinstance, asdict
PresetLoader, AppManifestLoader = Callable[[str, str], _M], Callable[[str], _M | None]
SUPPORTED_VERSIONS, CONFIG_VERSION, MAX_OVERRIDE_TTL, MAX_PRESET_DEPTH, MAX_INHERIT_DEPTH = (3,), 3, timedelta(days=7), 3, 3
HEX64_RE, PR_MANUAL_RE = re.compile(r"^[0-9a-f]{64}$"), re.compile(r"<!--\s*gate:\s*merge\s*=\s*manual\s*-->", re.I)
LEGACY_TOP_KEYS, MANIFEST_ONLY_KEYS = _fs("workspace forge trackers hooks gates"), _fs("provides priority run_last evaluates_on_findings singleton option_weakening default_hooks")
TOP_KEYS_V3 = _fs("version kind inherit repo default_branch pr_gate_required presets roles apps path_rules overrides repos")
PRESET_FORBIDDEN, PRESET_KEYS = ("overrides", "kind", "repos", "inherit"), _fs("version presets pr_gate_required roles apps path_rules tags")
FORBIDDEN_CONFIG_KEYS = _fs("sources command artifacts source_url download_url url rules_dir")
APP_RES, ROLE_KEYS, VALID_ROLES = _fs("app enabled hooks options"), _fs("enabled options"), _fs("workspace forge tracker reviewer hooks guard harness")
WEAK_MODES = _fs("increase decrease true false subset_of_base superset_of_base any_change never")
_GOPT, _MISSING = "protected_path_globs protected_branch_globs test_globs generated_globs fixture_globs non_prod_globs".split(), object()
SCOPE_KEYS = {"repo", "pr", "task", "session", "session_sha256"}
IDENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_URL_SCHEME_RE = re.compile(r"(?:https?|ssh|git|file)://", re.IGNORECASE)
_OVR_REASON_RE = re.compile(r"(?:^|\.)overrides\[\d+\]\.reason\Z|^override\.reason\Z")
_HOME_PATH_RE = re.compile(r"(?:^|[^A-Za-z0-9_.*-])/(?:home|Users)/[^/\s'\"]+")
_WIN_DRIVE_RE = re.compile(r"(?:^|[^A-Za-z0-9_])[A-Za-z]:[/\\]")
HOOK_STAGES = ("acquire", "open_pr", "release", "gate_evaluate", "merge")
HOOK_REQUIRED = {"stage", "when", "mode", "action"}
HOOK_KEYS = HOOK_REQUIRED | {"id", "app", "timeout_sec", "enabled", "options"}
_GLOB_RE, _GLOB_MAP = re.compile(r"\*\*/|/\*\*|\*\*|\*|\?|."), {"**/": "(?:.+/)?", "/**": "/.+", "**": ".*", "*": "[^/]*", "?": "[^/]"}

class ConfigError(ValueError):
    def __init__(self, msg: str, *, code: str = "CONFIG_ERROR") -> None:
        super().__init__(msg); self.code = code
def _req(cond: bool, msg: str, code: str = "CONFIG_ERROR") -> None:
    if not cond: raise ConfigError(msg, code=code)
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
        if not _OVR_REASON_RE.search(path):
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
_isb = lambda v, n="b", c="CONFIG_ERROR": _req(type(v) is bool, n, c)
_sq = lambda v: _is(v, Sequence) and not _is(v, (str, bytes))
_slug = lambda v, n, c="CONFIG_ERROR": s if len(pts := (s := _rel_slash(v, n, c)).split("/")) >= 2 and all(p and p != "." for p in pts) else _req(False, n, c) or ""  # type: ignore[func-returns-value]
def _va(raw: Any, p: str, c: str) -> None:
  _req(isinstance(raw, Mapping), f'bad {p}: expected mapping of app id to object (e.g. {{"<app>": {{"enabled": false}}}})', c)
  for k, v in raw.items():
    _ident(k, p, c)
    _req(isinstance(v, Mapping), f'bad {p}.{k}: expected object (e.g. {{"enabled": false}} or {{"options": {{...}}}})', c)
    em = v
    for d in (em, _map(em["options"], "o", c) if "options" in em else {}):
      [_req(mk not in d, mk, c) for mk in MANIFEST_ONLY_KEYS]
      [_req(_is(d[g], list), g, c) or [_rel_slash(x, g, c) for x in d[g]] for g in _GOPT if d.get(g) is not None]
    "app" in em and _ident(em["app"], "app", c); "enabled" in em and _isb(em["enabled"], "en", c)
    if "hooks" in em: _req(_is(em["hooks"], list), "hk", c); [("app" in h and _ident(h["app"], "a", c), "action" in h and _ident(h["action"], "ac", c)) for h in (_map(x, "hk", c) for x in em["hooks"])]
def _vr(raw: Any, p: str, c: str) -> None:
  _req(isinstance(raw, Mapping), f'bad {p}: expected mapping of role name to object (e.g. {{"<role>": {{"enabled": false}}}})', c)
  for k, v in raw.items():
    _ident(k, p, c)
    _req(isinstance(v, Mapping), f'bad {p}.{k}: expected object (e.g. {{"enabled": false}} or {{"options": {{...}}}})', c)
    s = v; "enabled" in s and _isb(s["enabled"], "en", c); "options" in s and _map(s["options"], "o", c)
def _validate_tags(raw: Any, code: str = "CONFIG_ERROR") -> None:
    _req(isinstance(raw, list), "bad tags", code)
    for item in raw:
        _str(item, "tags", code)
def _validate_untrusted_fields(m: _M, c: str = "CONFIG_ERROR", *, lv: int | None = None) -> None:
  v = m.get("version", lv)
  [_req(lk not in m, lk, c) for lk in LEGACY_TOP_KEYS]
  "tags" in m and _validate_tags(m["tags"], c); m.get("repo") is not None and _slug(m["repo"], "repo", c); m.get("default_branch") is not None and _rel_slash(m["default_branch"], "dbr", c)
  "pr_gate_required" in m and _isb(m["pr_gate_required"], "pr", c); "roles" in m and _vr(m["roles"], "roles", c); "apps" in m and _va(m["apps"], "apps", c)
  if "presets" in m: _req(_is(m["presets"], list), "p", c); [(_ident(pm.get("name"), "p", c), pm.get("app") is not None and _ident(pm["app"], "p", c)) for pm in (_map(it, "p", c) for it in m["presets"])]
  for k in ("path_rules", "overrides"):
    if k in m:
      _req(_is(m[k], list), k, c)
      for xm in (_map(x, k, c) for x in m[k]):
        _req("gates" not in xm, "gates", c); "apps" in xm and _va(xm["apps"], k, c); "roles" in xm and _vr(xm["roles"], k, c)
        if "when_all_files_match" in xm: _req(_is(xm["when_all_files_match"], list), "gl", c); [_rel_slash(g, "gl", c) for g in xm["when_all_files_match"]]
        xm.get("pr_gate_required") is not None and _isb(xm["pr_gate_required"], "pr", c)
  if _is(m.get("repos"), _Mp): [_repo_key(rk, "rk", c) and (_is(rv, _Mp) and _validate_untrusted_fields(rv, c, lv=v if _is(v, int) else None)) for rk, rv in m["repos"].items()]
def _validate_untrusted_raw(raw: Any, c: str = "CONFIG_ERROR") -> _M:
  m = _map(raw, "config", c); _walk_untrusted(m, "config", c); _validate_untrusted_fields(m, c); return m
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
def _nd(raw: _M, res: frozenset[str], ia: bool = True) -> dict[str, Any]:
  o: dict[str, Any] = {}
  if ia and "app" in raw: o["app"] = _ident(raw["app"], "app")
  if "enabled" in raw: _isb(raw["enabled"], "en"); o["enabled"] = raw["enabled"]
  if ia and "hooks" in raw: _req(_is(raw["hooks"], list), "hk"); o["hooks"] = list(raw["hooks"])
  op = {**{k: v for k, v in raw.items() if k not in res}, **(dict(_map(raw["options"], "o")) if "options" in raw else {})}
  if op or (ia and "options" in raw): o["options"] = op
  return o
def _mrules(base: _S, over: _S) -> list[dict[str, Any]]:
  m = [dict(_map(r, "r")) for r in base]
  for rm in (dict(_map(rr, "r")) for rr in over):
    nm, en = _str(rm.get("name"), "nm"), rm.pop("enabled", True); _isb(en, "en")
    if not en: m = [x for x in m if x.get("name") != nm]
    elif (i := next((j for j, x in enumerate(m) if x.get("name") == nm), None)) is not None: m[i] = {**m[i], **rm, **{s: _deep_merge(m[i][s], rm[s]) for s in ("apps", "roles") if _is(m[i].get(s), _Mp) and _is(rm.get(s), _Mp)}}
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
def _parse_hooks(raw: Any, *, da: str | None = None) -> tuple[HookSpec, ...]:
  _req(_is(raw, list), "hk"); out: list[HookSpec] = []
  for hm in (_map(it, "hk") for it in raw):
    _req(not (set(hm) - HOOK_KEYS), "hk"); hid = _str(hm["id"], "id") if hm.get("id") not in (None, "") else ""
    st, wh, md = _str(hm.get("stage"), "st"), _str(hm.get("when"), "wh"), _str(hm.get("mode"), "md"); _req(st in HOOK_STAGES and wh in ("before", "after") and md in ("sync", "async"), "hk")
    ap, ac, ts, en = _ident(hm.get("app", da), "app"), _ident(hm.get("action"), "act"), hm.get("timeout_sec", 30), hm.get("enabled", True); _req(type(ts) is int and ts > 0 and type(en) is bool, "hk")
    out.append(HookSpec(hid, st, wh, md, ap, ac, ts, en, dict(_map(hm.get("options", {}), "o"))))
  return tuple(out)
def _val_mf(an: str, raw: _M | None) -> dict[str, Any]:
  _req(_is(raw, _Mp), f"missing:{an}"); assert raw is not None
  pr = raw.get("provides", ()); _req(_sq(pr), "prov"); prov = tuple(_ident(r, "p") for r in pr); [_req(r in VALID_ROLES, r) for r in prov]; _req("harness" not in prov, "harness")
  [_isb(raw[k], k) for k in ("singleton", "run_last", "evaluates_on_findings") if k in raw]; pri = raw.get("priority", 100); _req(type(pri) is int, "pri")
  dhr = raw.get("default_hooks", ()); _req(_sq(dhr), "dh"); dh = [{**dict(_map(h, "dh")), **({} if "app" in h else {"app": an})} for h in dhr]; _parse_hooks(dh, da=an); ow: dict[str, Any] = {}
  for ok, rl in _map(raw.get("option_weakening", {}), "ow").items():
    ks = _str(ok, "ow")
    if _is(rl, str): _req(rl in WEAK_MODES, "ow"); ow[ks] = rl
    elif _is(rl, _Mp) and set(rl) == {"mode", "order"} and rl.get("mode") == "rank" and _sq(rl.get("order")) and rl["order"]: ow[ks] = {"mode": "rank", "order": list(rl["order"])}
    else: raise ConfigError(f"ow {ks}")
  return {"provides": prov, "singleton": raw.get("singleton", False), "priority": pri, "run_last": raw.get("run_last", False), "evaluates_on_findings": raw.get("evaluates_on_findings", False), "default_hooks": dh, "option_weakening": ow}
def _expand_presets(raw_p: Any, ldr: PresetLoader | None, *, d: int = 1, stk: tuple[tuple[str, str], ...] = ()) -> tuple[list[tuple[_M, bool]], list[PresetRef]]:
  _req(_is(raw_p, list), "presets")
  if raw_p and ldr is None: raise ConfigError("no preset_loader")
  lys: list[tuple[_M, bool]] = []; refs: list[PresetRef] = []
  for pm in (_map(it, "p") for it in raw_p):
    _req(not (set(pm) - {"app", "name"}), "p"); nm, ap = _ident(pm.get("name"), "p"), "local" if pm.get("app") is None else _ident(pm["app"], "p")
    _req(d <= MAX_PRESET_DEPTH and (ap, nm) not in stk, f"p {ap}/{nm}"); pd = ldr(ap, nm)
    _req(_is(pd, _Mp) and all(k not in pd for k in PRESET_FORBIDDEN) and not (set(pd) - PRESET_KEYS), f"p {ap}/{nm}"); _walk_untrusted(pd, "p", "CONFIG_ERROR"); _validate_untrusted_fields(pd, lv=3)
    "version" in pd and _req(type(pd["version"]) is int and pd["version"] == 3, "ver")
    if "presets" in pd: sl, sr = _expand_presets(pd["presets"], ldr, d=d + 1, stk=(*stk, (ap, nm))); lys.extend(sl); refs.extend(sr)
    lys.append(({k: v for k, v in pd.items() if k not in ("version", "presets", "tags")}, True)); refs.append(PresetRef(ap, nm))
  return lys, refs
def _wk_opt(rl: Any, bv: Any, nv: Any) -> bool:
  if rl == "never": return False
  if rl == "any_change": return bv is _MISSING or nv != bv
  if rl == "true": return bool(nv) and not (False if bv is _MISSING else bool(bv))
  if rl == "false": return (not bool(nv)) if bv is _MISSING else (not bool(nv) and bool(bv))
  if rl in ("increase", "decrease"):
    if bv is _MISSING or type(nv) is bool or type(bv) is bool: return True
    if nv is None or bv is None: return nv is None and bv is not None
    return True if not (_is(nv, (int, float)) and _is(bv, (int, float))) else ((nv > bv) if rl == "increase" else (nv < bv))
  if rl in ("subset_of_base", "superset_of_base"):
    bs = () if bv is _MISSING else bv; return True if not (_sq(nv) and _sq(bs)) else (not (set(nv) <= set(bs)) if rl == "subset_of_base" else not (set(nv) >= set(bs)))
  if _is(rl, _Mp) and rl.get("mode") == "rank": od = rl["order"]; return True if (bv is _MISSING or bv not in od or nv not in od) else (od.index(nv) > od.index(bv))
  return True
def is_weakening_override(ovr: GateOverride | _M, cfg: ProjectConfig) -> bool:
  pr_req, ad_m, rd_m = (ovr.pr_gate_required, ovr.apps, ovr.roles) if _is(ovr, GateOverride) else (ovr.get("pr_gate_required"), ovr.get("apps", {}), ovr.get("roles", {}))
  if pr_req is False and cfg.gates.pr_gate_required: return True
  act, by_id = {b.id: b for b in cfg.apps if b.enabled}, {b.id: b for b in cfg.apps}
  chk = lambda b, o: any(ok not in b.option_weakening or _wk_opt(b.option_weakening[ok], b.options.get(ok, _MISSING), nv) for ok, nv in o.items())
  for rn, r_rd in rd_m.items():
    rd, prov = _nd(_map(r_rd, "r"), ROLE_KEYS, False), [b for b in cfg.apps if b.enabled and rn in b.provides]
    if (rd.get("enabled") is False and prov) or any(chk(b, rd.get("options", {})) for b in prov): return True
  for aid, r_ad in ad_m.items():
    ad, bb = _nd(r_ad, APP_RES), by_id.get(aid)
    if bb is None:
      if ad.get("enabled") is False: continue
      return True
    if (ad.get("enabled") is False and aid in act) or ("hooks" in ad and aid in act) or ((aid in act or ad.get("enabled") is True) and chk(bb, ad.get("options", {}))): return True
  return False
def _val_ovr(raw: Any, bc: ProjectConfig, now: datetime, req_u: bool) -> tuple[GateOverride, dict[str, Any]]:
  m = _map(raw, "ov"); oid, rsn, sc = _str(m.get("id"), "id"), _str(m.get("reason"), "rsn"), _map(m.get("scope"), "sc")
  _req("gates" not in m, "gates"); ar, rr, pr = m.get("apps", {}), m.get("roles", {}), m.get("pr_gate_required")
  _req(_is(ar, _Mp) and _is(rr, _Mp) and (pr is None or type(pr) is bool) and bool(sc) and not (set(sc) - SCOPE_KEYS) and (bool(ar) or bool(rr) or pr is not None), oid)
  an, rn = {_ident(k, "a"): _nd(_map(v, "a"), APP_RES) for k, v in ar.items()}, {_ident(k, "r"): _nd(_map(v, "r"), ROLE_KEYS, False) for k, v in rr.items()}
  [_parse_hooks(ad["hooks"], da=ad.get("app") or next((b.app for b in bc.apps if b.id == aid), aid)) for aid, ad in an.items() if "hooks" in ad]
  ns: dict[str, Any] = {k: _str(sc[k], k) for k in ("repo", "task") if k in sc}
  if "pr" in sc: _req(type(sc["pr"]) is int and sc["pr"] > 0, "pr"); ns["pr"] = sc["pr"]
  s_sha = hash_session_id(_str(sc["session"], "session")) if "session" in sc else None
  if "session_sha256" in sc: _req(_is(sc["session_sha256"], str) and bool(HEX64_RE.fullmatch(sc["session_sha256"])) and (s_sha is None or s_sha == sc["session_sha256"]), "sha"); s_sha = sc["session_sha256"]
  if s_sha: ns["session_sha256"] = s_sha
  ovr = GateOverride(oid, ns, an, rn, pr, rsn, None, s_sha); wk, wd = is_weakening_override(ovr, bc), ns.get("repo") == "*"
  _req(not (wk and wd) and (not wk or bool(set(ns) & {"pr", "task", "session_sha256"})), oid)
  er, es = m.get("expires_at"), None; _req(er is not None or not (wk or wd), "exp")
  if er is not None: dt = parse_utc_timestamp(er); _req(dt <= now + MAX_OVERRIDE_TTL and (not req_u or dt > now), "exp"); es = dt.isoformat().replace("+00:00", "Z")
  ovr = replace(ovr, expires_at=es); return ovr, override_to_dict(ovr)
def _check_card(kind: str, bindings: Sequence[AppBinding]) -> None:
  act = [b for b in bindings if b.enabled]; _req(sum(1 for b in act if "workspace" in b.provides) <= 1, "ws>1")
  fg = sum(1 for b in act if "forge" in b.provides); _req(fg <= 1 and (kind != "repo" or fg == 1), "forge"); cts: dict[str, int] = {}
  for b in act:
    if b.singleton: cts[b.app] = cts.get(b.app, 0) + 1; _req(cts[b.app] <= 1, b.app)
def _parse_v3(lys: Sequence[tuple[_M, bool]], root: Path, *, kind: str, refs: tuple[PresetRef, ...] = (), now: datetime | None = None, req_u: bool = False, mf_l: AppManifestLoader | None = None, p_l: PresetLoader | None = None, p_lys: Sequence[tuple[_M, bool]] = (), p_raw: _M | None = None) -> ProjectConfig:
  ts, repo, dbr, pr_req, rr, orw, mc, bds, rst = now or datetime.now(timezone.utc), "", "main", True, [], [], {}, {}, {}
  for ly, in_p in lys:
    if ly.get("repo") is not None: repo = _slug(ly["repo"], "repo")
    if ly.get("default_branch") is not None: dbr = _rel_slash(ly["default_branch"], "dbr")
    if "pr_gate_required" in ly: _isb(ly["pr_gate_required"], "pr"); pr_req = ly["pr_gate_required"]
    for rk, rv in (_map(ly["roles"], "r").items() if "roles" in ly else ()):
      rn, rd = _ident(rk, "r"), _nd(_map(rv, "r"), ROLE_KEYS, False); pr = rst.get(rn, {"enabled": None, "options": {}})
      rst[rn] = {"enabled": rd.get("enabled", pr["enabled"]), "options": _deep_merge(pr["options"], rd.get("options", {}))}
      for rec in bds.values():
        if rn in rec["provides"]:
          if rd.get("enabled") is False: rec["enabled"] = False
          elif rd.get("enabled") is True and rec["base_en"] and not any(rst.get(r, {}).get("enabled") is False for r in rec["provides"]): rec["enabled"] = True
          if rd.get("options"): rec["options"] = _deep_merge(rec["options"], rd["options"])
    for ar, av in (_map(ly["apps"], "a").items() if "apps" in ly else ()):
      aid, ad = _ident(ar, "a"), _nd(_map(av, "a"), APP_RES)
      if aid not in bds or ("app" in ad and ad["app"] != bds[aid]["app"]):
        an = ad.get("app", aid); _req(an in mc or mf_l is not None, f"mf:{an!r}"); mf = mc.setdefault(an, _val_mf(an, mf_l(an)) if an not in mc else mc[an])  # type: ignore[misc]
        ropts: dict[str, Any] = {}
        for prn in mf["provides"]:
          if prn in rst and rst[prn]["options"]: ropts = _deep_merge(ropts, rst[prn]["options"])
        ren = False if any(rst.get(prn, {}).get("enabled") is False for prn in mf["provides"]) else True
        bds[aid] = {**mf, "id": aid, "app": an, "base_en": ad.get("enabled", True), "enabled": ad.get("enabled", ren), "options": _deep_merge(ropts, ad.get("options", {})), "hooks": _mhooks(mf["default_hooks"], ad.get("hooks", ()), in_p=in_p), "idx": len(bds)}
      else:
        rec = bds[aid]
        if "enabled" in ad: rec["base_en"] = rec["enabled"] = ad["enabled"]
        if "options" in ad: rec["options"] = _deep_merge(rec["options"], ad["options"])
        if "hooks" in ad: rec["hooks"] = _mhooks(rec["hooks"], ad["hooks"], in_p=in_p)
    if "path_rules" in ly: _req(_is(ly["path_rules"], list), "pr"); rr = _mrules(rr, ly["path_rules"])
    if "overrides" in ly: _req(_is(ly["overrides"], list), "ov"); orw.extend(ly["overrides"])
  if kind == "repo": _req(bool(repo) and "/" in repo, "repo")
  mk_b = lambda r: AppBinding(r["id"], r["app"], r["enabled"], dict(r["options"]), _parse_hooks(r["hooks"], da=r["app"]), r["provides"], r["priority"], r["run_last"], r["evaluates_on_findings"], r["singleton"], dict(r["option_weakening"]))
  ordered = tuple(b for _, b in sorted([(r["idx"], mk_b(r)) for r in bds.values()], key=lambda p: (1 if p[1].run_last else 0, p[1].priority, p[0], p[1].id)))
  _check_card(kind, ordered); rmap, rules = {rk: RoleOverride(rk, rs["enabled"], dict(rs["options"])) for rk, rs in rst.items()}, []
  for rm in (_map(r, "pr") for r in rr):
    rn, gl = _str(rm.get("name"), "nm"), rm.get("when_all_files_match"); _req(_is(gl, list) and bool(gl) and all(_is(g, str) and g for g in gl), rn)
    ra, rro = {_ident(k, "a"): _nd(_map(v, "a"), APP_RES) for k, v in _map(rm.get("apps", {}), "a").items()}, {_ident(k, "r"): _nd(_map(v, "r"), ROLE_KEYS, False) for k, v in _map(rm.get("roles", {}), "r").items()}
    _req(bool(ra) or bool(rro), rn); rules.append(PathRule(rn, tuple(gl), ra, rro))
  base = ProjectConfig(CONFIG_VERSION, kind, root, repo, dbr, GatePolicy(pr_req), ordered, tuple(rules), (), refs, rmap)  # type: ignore[arg-type]
  ovrs, seen = [], set()
  for o in orw: ovr, _ = _val_ovr(o, base, ts, req_u); _req(ovr.id not in seen, ovr.id); seen.add(ovr.id); ovrs.append(ovr)
  cfg = replace(base, overrides=tuple(ovrs))
  if kind == "workspace" and p_raw is not None:
    ws_own = {k: v for k, v in p_raw.items() if k not in ("kind", "repos", "inherit", "presets")}
    for rk, raw_e in _map(p_raw.get("repos"), "repos").items():
      _repo_key(rk, "rk"); ent = _map(raw_e, "repo"); _req(not ({"repos", "inherit", "kind"} & set(ent)), rk); ep, er = _expand_presets(ent["presets"], p_l) if "presets" in ent else ([], [])
      _parse_v3([*p_lys, *ep, (ws_own, False), ({k: v for k, v in ent.items() if k != "presets"}, False)], root / rk, kind="repo", refs=(*refs, *er), now=ts, req_u=req_u, mf_l=mf_l, p_l=p_l)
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
def parse_config(raw: _M, project_root: Path, *, now: datetime | None = None, require_unexpired: bool = False, preset_loader: PresetLoader | None = None, app_manifest_loader: AppManifestLoader | None = None) -> ProjectConfig:
  m = _validate_untrusted_raw(raw); ver, kind = m.get("version"), m.get("kind", "repo"); _req(type(ver) is int and ver in SUPPORTED_VERSIONS and kind in ("repo", "workspace"), "hdr")
  if "inherit" in m and _parse_inherit_depth(m["inherit"]) and kind == "workspace": raise ConfigError("ws inherit")
  _req(not (set(m) - TOP_KEYS_V3), "hdr"); kind == "workspace" and _map(m.get("repos"), "repos")
  pls, refs = _expand_presets(m["presets"], preset_loader) if "presets" in m else ([], [])
  return _parse_v3([*pls, ({k: v for k, v in m.items() if k not in ("presets", "repos", "inherit", "kind")}, False)], project_root, kind=kind, refs=tuple(refs), now=now, req_u=require_unexpired, mf_l=app_manifest_loader, p_l=preset_loader, p_lys=pls, p_raw=m if kind == "workspace" else None)
def _resolve_raw(root: Path, raw: _M, **kw: Any) -> ProjectConfig:
  if raw.get("inherit", False) is False: return parse_config(raw, root, **kw)
  m = _validate_untrusted_raw(raw); depth = _parse_inherit_depth(m.get("inherit", False)); _req(m.get("kind") != "workspace", "ws inherit")
  pr_root = _resolve_parent_root(root, depth); parent = _validate_untrusted_raw(_read_json(_check_symlinks(pr_root)))
  _req(parent.get("inherit", False) is False and parent.get("kind") == "workspace", "inherit"); pv = parent.get("version"); _req(type(pv) is int and pv in SUPPORTED_VERSIONS, "hdr")
  rel, raw_e = _lookup_workspace_repo(_map(parent.get("repos"), "repos"), root, pr_root); ent = _map(raw_e, f"repo '{rel}'"); _validate_untrusted_fields(ent, lv=pv)
  cv = m.get("version", pv); _req(type(cv) is int and cv in SUPPORTED_VERSIONS, "hdr")
  _req(not (set(parent) - TOP_KEYS_V3) and not (set(ent) - TOP_KEYS_V3) and not (set(m) - TOP_KEYS_V3), "hdr")
  lys, refs, p_ldr = [], [], kw.get("preset_loader")
  for src in (parent, ent, m):
    if "presets" in src: sl, sr = _expand_presets(src["presets"], p_ldr); lys.extend(sl); refs.extend(sr)
  lys.extend([({k: v for k, v in s.items() if k not in ex}, False) for s, ex in ((parent, ("kind", "repos", "inherit", "presets")), (ent, ("presets",)), (m, ("inherit", "presets")))])
  return _parse_v3(lys, root, kind="repo", refs=tuple(refs), now=kw.get("now"), req_u=kw.get("require_unexpired", False), mf_l=kw.get("app_manifest_loader"), p_l=p_ldr)
def load_config(project_root: Path, **kw: Any) -> ProjectConfig:
  return _resolve_raw(project_root, _read_json(_check_symlinks(project_root)), require_unexpired=False, **kw)
def _glob_match(path: str, pattern: str) -> bool:
    norm, pat = re.sub(r"^(?:\./)+", "", path.replace("\\", "/")), re.sub(r"^(?:\./)+", "", pattern.replace("\\", "/"))
    return re.match("^" + _GLOB_RE.sub(lambda m: _GLOB_MAP.get(m.group(0), re.escape(m.group(0))), pat) + "$", norm) is not None
def extract_pr_strengthen_directives(body: str, labels: Sequence[str] = (), *, manual_merge_labels: Sequence[str] = ()) -> dict[str, Any]:
    mml = {str(x).strip().lower() for x in manual_merge_labels if str(x).strip()}
    return {"merge_policy": "manual"} if (PR_MANUAL_RE.search(body or "") or ({x.strip().lower() for x in labels} & mml)) else {}
def _apply_delta(apps_map: dict[str, AppBinding], roles_map: dict[str, RoleOverride], pr_req: bool, *, base_en: Mapping[str, bool], apps_delta: Mapping[str, _M] = {}, roles_delta: Mapping[str, _M] = {}, pr_gate_delta: bool | None = None) -> bool:
  if pr_gate_delta is not None: pr_req = pr_gate_delta
  for rk, r_raw in roles_delta.items():
    rd, cur = _nd(_map(r_raw, "r"), ROLE_KEYS, False), roles_map.get(rk)
    roles_map[rk] = RoleOverride(rk, rd.get("enabled", cur.enabled if cur else None), _deep_merge(cur.options if cur else {}, rd.get("options", {})))
    for aid, b in list(apps_map.items()):
      if rk in b.provides:
        en = False if rd.get("enabled") is False else (base_en.get(aid, b.enabled) if rd.get("enabled") is True else b.enabled)
        apps_map[aid] = replace(b, enabled=en, options=_deep_merge(b.options, rd["options"]) if rd.get("options") else b.options)
  for aid, a_raw in apps_delta.items():
    ad = _nd(_map(a_raw, "a"), APP_RES)
    if aid not in apps_map:
      if ad.get("enabled") is False and not ad.get("options") and "hooks" not in ad: continue
      raise ConfigError(f"unknown app in delta: {aid}")
    b = apps_map[aid]
    hooks = _parse_hooks(_mhooks([_dc(h) for h in b.hooks], ad["hooks"]), da=b.app) if "hooks" in ad else b.hooks
    apps_map[aid] = replace(b, enabled=ad.get("enabled", b.enabled), options=_deep_merge(b.options, ad["options"]) if "options" in ad else b.options, hooks=hooks)
  return pr_req
def resolve_effective_config(cfg: ProjectConfig, *, changed_files: Sequence[str] | None = None, pr_number: int | None = None, task_id: str | None = None, session_id: str | None = None, head_ref: str | None = None, workspace: WorkspacePort | None = None, now: datetime | None = None) -> tuple[ProjectConfig, dict[str, Any]]:
  ts = now or datetime.now(timezone.utc)
  s_sha = hash_session_id(session_id) if session_id and str(session_id).strip() else None
  base_en, apps_map, roles_map, pr_req = {b.id: b.enabled for b in cfg.apps}, {b.id: b for b in cfg.apps}, dict(cfg.roles), cfg.gates.pr_gate_required
  matched: list[str] = []
  if changed_files:
    cfiles = list(changed_files)
    for rule in cfg.path_rules:
      if all(any(_glob_match(cf, pat) for pat in rule.when_all_files_match) for cf in cfiles):
        pr_req = _apply_delta(apps_map, roles_map, pr_req, base_en=base_en, apps_delta=rule.apps, roles_delta=rule.roles)
        matched.append(rule.name)
  applied, skipped = [], []
  for ovr in cfg.overrides:
    if ovr.expires_at is not None and parse_utc_timestamp(ovr.expires_at) <= ts: skipped.append({"id": ovr.id, "reason": "expired"}); continue
    sc = ovr.scope
    if ("repo" in sc and sc["repo"] not in ("*", cfg.repo)) or ("pr" in sc and sc["pr"] != pr_number) or ("task" in sc and sc["task"] != task_id):
      skipped.append({"id": ovr.id, "reason": "scope_mismatch"}); continue
    if ovr.session_sha256 is not None and s_sha != ovr.session_sha256: skipped.append({"id": ovr.id, "reason": "session_mismatch"}); continue
    if is_weakening_override(ovr, cfg) and ovr.session_sha256 is not None and workspace is not None and head_ref:
      if not session_id or not workspace.verify_session_lease(cfg.project_root, head_ref, session_id):
        skipped.append({"id": ovr.id, "reason": "session_lease_mismatch"}); continue
    pr_req = _apply_delta(apps_map, roles_map, pr_req, base_en=base_en, apps_delta=ovr.apps, roles_delta=ovr.roles, pr_gate_delta=ovr.pr_gate_required)
    applied.append(override_to_dict(ovr))
  eff_apps = tuple(apps_map[b.id] for b in cfg.apps if b.id in apps_map)
  act = [b for b in eff_apps if b.enabled]
  _req(sum(1 for b in act if "workspace" in b.provides) <= 1 and sum(1 for b in act if "forge" in b.provides) <= 1, "role_card")
  cts: dict[str, int] = {}
  for b in act:
    if b.singleton: cts[b.app] = cts.get(b.app, 0) + 1; _req(cts[b.app] <= 1, b.app)
  return replace(cfg, gates=GatePolicy(pr_gate_required=pr_req), apps=eff_apps, roles=roles_map), {"matched_path_rules": matched, "applied_overrides": applied, "skipped_overrides": skipped}
def resolve_effective_gates(cfg: ProjectConfig, **kw: Any) -> tuple[GatePolicy, dict[str, Any]]:
  eff, meta = resolve_effective_config(cfg, **kw)
  return eff.gates, meta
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
def _is_expired_ovr(o: Any, ts: datetime) -> bool:
  if not _is(o, _Mp): return False
  exp = o.get("expires_at")
  if exp is None: return False
  try: return parse_utc_timestamp(exp) <= ts
  except ConfigError: return False
def write_config(project_root: Path, raw: _M, *, now: datetime | None = None, **kw: Any) -> ProjectConfig:
  m, ts = _map(raw, "config"), now or datetime.now(timezone.utc); _check_symlinks(project_root); _req(project_root.is_dir(), f"missing: {project_root}")
  if m.get("version") == 3 and isinstance(m.get("overrides"), list):
    m = {**m, "overrides": [o for o in m["overrides"] if not _is_expired_ovr(o, ts)]}
  cfg = _resolve_raw(project_root, m, now=ts, require_unexpired=True, **kw)
  stored = {**m, **({"overrides": [_val_ovr(o, cfg, ts, True)[1] for o in m["overrides"]]} if m.get("version") == 3 and "overrides" in m else {})}
  _save_config(project_root, stored); return cfg
def add_override(project_root: Path, raw_override: _M, *, session_id: str | None = None, now: datetime | None = None, **kw: Any) -> GateOverride:
  ts = now or datetime.now(timezone.utc)
  _check_symlinks(project_root)
  _req(project_root.is_dir(), f"missing: {project_root}")
  raw = _read_json(project_root / ".delivery-gate" / "config.json")
  _req(raw.get("version") not in (1, 2) and not any(k in raw for k in LEGACY_TOP_KEYS), "migrate config to v3 before adding override")
  base_cfg = _resolve_raw(project_root, raw, now=ts, require_unexpired=False, **kw)
  _req(base_cfg.version == CONFIG_VERSION, "migrate config to v3 before adding override")
  _walk_untrusted(raw_override, "override", "CONFIG_ERROR")
  om = dict(_map(raw_override, "override"))
  _req("gates" not in om, "legacy override.gates requires v3 apps/roles")
  if "apps" in om: _va(om["apps"], "override.apps", "CONFIG_ERROR")
  if "roles" in om: _vr(om["roles"], "override.roles", "CONFIG_ERROR")
  sc = dict(_map(om.get("scope"), "scope"))
  if session_id and "session" not in sc and "session_sha256" not in sc and "pr" not in sc and "task" not in sc:
    sc["session_sha256"] = hash_session_id(session_id)
  om["scope"] = sc
  ovr, stored_ovr = _val_ovr(om, base_cfg, ts, True)
  existing = [o for o in raw.get("overrides", []) if not _is_expired_ovr(o, ts)]
  _req(all(not (_is(o, _Mp) and o.get("id") == ovr.id) for o in existing), f"duplicate override: {ovr.id}")
  _save_config(project_root, {**raw, "overrides": [*existing, stored_ovr]})
  return ovr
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
_dm = lambda m: {k: dict(v) for k, v in m.items()}
override_to_dict = lambda o: {"id": o.id, "scope": {**{k: v for k, v in o.scope.items() if k != "session"}, **({"session_sha256": o.session_sha256} if o.session_sha256 else {})}, "reason": o.reason, **({"apps": _dm(o.apps)} if o.apps else {}), **({"roles": _dm(o.roles)} if o.roles else {}), **({"pr_gate_required": o.pr_gate_required} if o.pr_gate_required is not None else {}), **({"expires_at": o.expires_at} if o.expires_at is not None else {}), **({"session_sha256": o.session_sha256} if o.session_sha256 else {})}
app_binding_to_dict = lambda b: {"id": b.id, "app": b.app, "enabled": b.enabled, "provides": list(b.provides), "priority": b.priority, "run_last": b.run_last, "evaluates_on_findings": b.evaluates_on_findings, "singleton": b.singleton, "options": dict(b.options), "hooks": [_dc(h) for h in b.hooks]}
def effective_roles_dict(cfg: ProjectConfig) -> dict[str, Any]:
  by_r: dict[str, list[str]] = {}
  for b in cfg.apps:
    if b.enabled:
      for r in b.provides: by_r.setdefault(r, []).append(b.id)
  out: dict[str, Any] = {}
  for r in sorted(set(by_r) | set(cfg.roles)):
    aids, ro = by_r.get(r, []), cfg.roles.get(r)
    en = bool(aids) if (ro is None or ro.enabled is None) else (bool(aids) if ro.enabled else False)
    out[r] = {"enabled": en, "apps": aids, **({"options": dict(ro.options)} if ro and ro.options else {})}
  return out
config_to_dict = lambda c: {"version": c.version, "kind": c.kind, "repo": c.repo, "default_branch": c.default_branch, "pr_gate_required": c.gates.pr_gate_required, "presets": [_dc(p) for p in c.presets], "roles": {k: {**({"enabled": v.enabled} if v.enabled is not None else {}), **({"options": dict(v.options)} if v.options else {})} for k, v in c.roles.items()}, "apps": {b.id: app_binding_to_dict(b) for b in c.apps}, "path_rules": [{"name": r.name, "when_all_files_match": list(r.when_all_files_match), **({"apps": _dm(r.apps)} if r.apps else {}), **({"roles": _dm(r.roles)} if r.roles else {})} for r in c.path_rules], "overrides": [override_to_dict(o) for o in c.overrides]}