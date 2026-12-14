"""Trusted host extension registry."""
from __future__ import annotations
import importlib.metadata as md, importlib.util as iu, json, os, re, stat
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from core.config import ConfigError

APP_ENTRY_GROUP, PRESET_ENTRY_GROUP, HARNESS_ENTRY_GROUP = "delivery_gate.apps", "delivery_gate.presets", "delivery_gate.harnesses"
BUILTIN_HARNESSES, _SAFE_RE = ("antigravity",), re.compile(r"^[A-Za-z0-9._-]+$")
_APP_KEYS = {"name", "workspace", "forge", "tracker", "reviewer", "actions", "protected_path_globs", "description"}

class RegistryError(ConfigError):
  def __init__(self, msg: str, *, code: str = "REGISTRY_ERROR") -> None: super().__init__(msg, code=code)

@dataclass(frozen=True)
class AppPlugin:
  name: str; source: str; workspace: Any = None; forge: Any = None; tracker: Any = None; reviewer: Any = None
  actions: Mapping[str, Any] = field(default_factory=dict); protected_path_globs: tuple[str, ...] = (); description: str = ""
  @property
  def roles(self) -> tuple[str, ...]:
    r = [k for k, v in (("workspace", self.workspace), ("forge", self.forge), ("tracker", self.tracker), ("reviewer", self.reviewer)) if v is not None]
    return (*r, "hooks") if self.actions else tuple(r)

def _fail(m: str) -> Any: raise RegistryError(m)
def _sid(v: Any, k: str) -> str: return v if isinstance(v, str) and v and v not in (".", "..") and _SAFE_RE.fullmatch(v) else _fail(f"bad {k}: {v!r}")
def _is_windows() -> bool: return os.name == "nt"
def _is_link(p: Path) -> bool: return p.is_symlink() or bool(getattr(p, "is_junction", lambda: False)())
def _no_sym(p: Path) -> None:
  c = p
  while True:
    if _is_link(c): _fail(f"symlink: {c}")
    if c == c.parent: break
    c = c.parent
def _trusted(p: Path, pr: Path | None = None, *, home_dir: Path | None = None) -> None:
  _no_sym(p); rp = p.resolve(strict=False); rhd = home_dir.resolve(strict=False) if home_dir is not None else None
  if pr is not None:
    _no_sym(pr); rpr = pr.resolve(strict=False)
    if rp == rpr or rpr in rp.parents: _fail(f"in project: {p}")
  for a in (rp, *rp.parents):
    if (a / ".git").exists() or _is_link(a / ".git"): _fail(f"in checkout: {p}")
    dg = a / ".delivery-gate"
    if (dg.exists() or _is_link(dg)) and ((dg / "config.json").exists() or _is_link(dg / "config.json") or rhd is None or dg.resolve(strict=False) != rhd): _fail(f"in checkout: {p}")
  st = os.lstat(p)
  if stat.S_ISLNK(st.st_mode) or (not _is_windows() and (stat.S_IMODE(st.st_mode) & 0o022)): _fail(f"bad mode: {p}")
def _coerce(raw: Any, dn: str, src: str) -> AppPlugin:
  if isinstance(raw, AppPlugin): return replace(raw, name=_sid(raw.name or dn, "app"), source=src)
  if not isinstance(raw, Mapping) or (set(raw) - _APP_KEYS): _fail(f"bad app: {dn}")
  nm, acts, gl = _sid(raw.get("name", dn), "app"), raw.get("actions") or {}, raw.get("protected_path_globs", ())
  if not isinstance(acts, Mapping) or any(not isinstance(k, str) or not k or not callable(v) for k, v in acts.items()) or any((fn := raw.get(r)) is not None and not callable(fn) for r in ("workspace", "forge", "tracker", "reviewer")) or not isinstance(gl, (list, tuple)) or any(not isinstance(g, str) for g in gl): _fail(f"bad app: {nm}")
  return AppPlugin(nm, src, raw.get("workspace"), raw.get("forge"), raw.get("tracker"), raw.get("reviewer"), dict(acts), tuple(gl), str(raw.get("description", "")))
def _py_app(p: Path) -> AppPlugin:
  sp = iu.spec_from_file_location(f"_dg_app_{p.stem}", p)
  if sp is None or sp.loader is None: _fail(f"cannot load {p}")
  mod = iu.module_from_spec(sp); sp.loader.exec_module(mod)
  return _coerce(mod.register() if callable(getattr(mod, "register", None)) else (mod.APP if hasattr(mod, "APP") else _fail(f"no register/APP: {p.name}")), p.stem, "local")

class ExtensionRegistry:
  def __init__(self, *, apps: Mapping[str, AppPlugin], ep_presets: Mapping[str, Any], harnesses: Mapping[str, str], presets_dir: Path, project_root: Path | None = None, home_dir: Path | None = None) -> None:
    self._apps, self._ep_presets, self._harnesses, self._presets_dir, self._pr, self._hd = dict(apps), dict(ep_presets), dict(harnesses), presets_dir, project_root, home_dir
  @classmethod
  def from_env(cls, env: Any, *, builtin_apps: Sequence[AppPlugin] | None = None, project_root: Path | None = None, entry_points_fn: Callable[..., Sequence[Any]] | None = None) -> ExtensionRegistry:
    if builtin_apps is None: from adapters.cli_env import builtin_app_plugins; builtin_apps = builtin_app_plugins()
    apps = {a.name: replace(a, source="builtin") for a in builtin_apps}
    if len(apps) != len(builtin_apps): _fail("dup builtin")
    hd, ad, pd = Path(env.home_dir), Path(env.apps_dir), Path(env.presets_dir)
    ep_fn = entry_points_fn or (lambda *, group: md.entry_points(group=group))
    seen_ep: set[str] = set()
    for ep in ep_fn(group=APP_ENTRY_GROUP):
      nm = _sid(ep.name, "ep")
      if nm in seen_ep or nm in apps or not callable(fn := ep.load()): _fail(f"app conflict: {nm}")
      seen_ep.add(nm); plug = _coerce(fn(), nm, "entry_point")
      if plug.name in apps: _fail(f"app collision: {plug.name}")
      apps[plug.name] = plug
    epp: dict[str, Any] = {}
    for ep in ep_fn(group=PRESET_ENTRY_GROUP):
      nm = _sid(ep.name, "preset_ep")
      if nm == "local" or nm in epp or not callable(fn := ep.load()): _fail(f"preset conflict: {nm}")
      val = fn()
      if isinstance(val, Path): _trusted(val, project_root, home_dir=hd)
      elif not isinstance(val, Mapping): _fail(f"bad preset ep: {nm}")
      epp[nm] = val
    har = {h: "builtin" for h in BUILTIN_HARNESSES}
    for ep in ep_fn(group=HARNESS_ENTRY_GROUP):
      nm = _sid(ep.name, "harness_ep")
      if nm in har: _fail(f"harness collision: {nm}")
      ep.load(); har[nm] = "entry_point"

    for d in (hd, ad, pd): _no_sym(d)
    if hd.exists() and (ad.parent == hd or pd.parent == hd): _trusted(hd, project_root, home_dir=hd)
    for base, is_app in ((ad, True), (pd, False)):
      if not base.exists(): continue
      if not base.is_dir(): _fail(f"not dir: {base}")
      _trusted(base, project_root, home_dir=hd)
      for it in sorted(base.iterdir()):
        if _is_link(it): _fail(f"symlink: {it}")
        if is_app and it.is_file() and it.suffix == ".py":
          _trusted(it, project_root, home_dir=hd); plug = _py_app(it)
          if plug.name in apps or plug.name == "local": _fail(f"app collision: {plug.name}")
          apps[plug.name] = plug
        elif not is_app and it.is_dir():
          if _sid(it.name, "preset_dir") in epp or it.name == "local": _fail(f"preset collision: {it.name}")
          _trusted(it, project_root, home_dir=hd)
          for jf in sorted(it.iterdir()):
            if _is_link(jf): _fail(f"symlink: {jf}")
            if jf.is_file() and jf.suffix == ".json": _trusted(jf, project_root, home_dir=hd)
        elif not is_app and it.is_file() and it.suffix == ".json": _trusted(it, project_root, home_dir=hd)
    return cls(apps=apps, ep_presets=epp, harnesses=har, presets_dir=pd, project_root=project_root, home_dir=hd)
  def has_app(self, n: str) -> bool: return n in self._apps
  def get_app(self, n: str) -> AppPlugin: return self._apps[n] if n in self._apps else _fail(f"unknown app: {n}")
  def list_apps(self) -> tuple[AppPlugin, ...]: return tuple(self._apps[k] for k in sorted(self._apps))
  def list_preset_providers(self) -> tuple[dict[str, str], ...]:
    out = {k: "entry_point" for k in self._ep_presets}
    if self._presets_dir.exists() and not _is_link(self._presets_dir) and self._presets_dir.is_dir():
      for d in sorted(self._presets_dir.iterdir()):
        if d.is_dir() and not _is_link(d): out.setdefault(d.name, "local")
      if any(f.is_file() and f.suffix == ".json" for f in self._presets_dir.iterdir()): out.setdefault("local", "local")
    return tuple({"name": k, "source": out[k]} for k in sorted(out))
  def list_harnesses(self) -> tuple[dict[str, str], ...]: return tuple({"name": k, "source": self._harnesses[k]} for k in sorted(self._harnesses))
  def resolve_action(self, app: str, action: str) -> Any: return self.get_app(app).actions.get(action) or _fail(f"unknown action {app}:{action}")
  def load_preset(self, app: str, name: str) -> Mapping[str, Any]:
    aid, pid = _sid(app, "app"), _sid(name, "name")
    if aid == "local": path = self._presets_dir / f"{pid}.json"
    elif aid in self._ep_presets:
      prov = self._ep_presets[aid]
      if not isinstance(prov, Path): return dict(prov[pid]) if pid in prov and isinstance(prov[pid], Mapping) else _fail(f"missing {aid}/{pid}")
      _trusted(prov, self._pr, home_dir=self._hd); path = prov / f"{pid}.json"
    else:
      adir = self._presets_dir / aid; _no_sym(adir)
      if not adir.is_dir(): _fail(f"missing {aid}/{pid}")
      _trusted(adir, self._pr, home_dir=self._hd); path = adir / f"{pid}.json"
    _no_sym(path)
    if not path.is_file(): _fail(f"missing {aid}/{pid}")
    _trusted(path, self._pr, home_dir=self._hd)
    try: data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err: _fail(f"bad JSON {aid}/{pid}: {err}")
    return dict(data) if isinstance(data, Mapping) else _fail(f"bad preset {aid}/{pid}")
