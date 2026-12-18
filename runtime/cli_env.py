"""Runtime env, preset verification, ordered startup, and stdio adapter wiring."""
from __future__ import annotations

from contextlib import suppress
from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
from typing import Any, Mapping, Sequence

from core import config as cfg_mod
from core.hook_engine import StageHookEvent
from runtime import app_host as ah, marketplace as mkt, trust

_D = Path.home() / ".delivery-gate"


@dataclass(frozen=True)
class CliEnv:
  state_dir: Path
  home_dir: Path = _D
  apps_dir: Path = _D / "apps"
  presets_dir: Path = _D / "presets"


@dataclass(frozen=True)
class RuntimeAdapters:
  workspace: Any = None
  forge: Any = None
  trackers: tuple[Any, ...] = ()
  reviewers: tuple[Any, ...] = ()
  protected_path_globs: tuple[str, ...] = ()
  action_resolver: Any = None
  app_host: Any = None
  guard_rules: tuple[Any, ...] = ()
  branch_validator: Any = None

  def collect_reviewer_health(self, cfg):
    return {
        k: v
        for r in self.reviewers
        if callable(f := getattr(r, "health", None)) and isinstance(d := f(cfg), Mapping)
        for k, v in d.items()
    }

  def collect_tracker_health(self, cfg):
    return {
        k: v
        for t in self.trackers
        if callable(f := getattr(t, "health", None)) and isinstance(d := f(cfg), Mapping)
        for k, v in d.items()
    }

  def close(self):
    if self.app_host:
      self.app_host.close()


_es = lambda e, ks: next((v for k in ks if (v := (os.environ if e is None else e).get(k, "").strip())), "")
_ep = lambda e, k, d: Path(v).expanduser() if (v := _es(e, k)) else d
resolve_home_dir = lambda env=None: _ep(env, ("DELIVERY_GATE_HOME",), _D)
resolve_state_dir = lambda env=None: _ep(env, ("PR_GATE_STATE_DIR",), resolve_home_dir(env) / "state")
resolve_cli_env = lambda env=None: CliEnv(resolve_state_dir(env), (h := resolve_home_dir(env)), h / "apps", h / "presets")


def load_preset(env, app, name):
  h = resolve_home_dir() if env is None else (env if isinstance(env, Path) else Path(env.home_dir))
  trust.verify_home_env_clean(h)
  trust.resolve_preset_path(h, app, name, sources=trust.load_sources(h))
  if not isinstance(d := json.loads(trust.verify_installed_preset(h, app, name).read_text("utf-8")), Mapping):
    raise trust.TrustError("bad preset", code="CONFIG_ERROR")
  if any(k in d for k in cfg_mod.PRESET_FORBIDDEN):
    raise cfg_mod.ConfigError("invalid preset keys", code="CONFIG_ERROR")
  ver = d.get("version")
  if ver is not None and (type(ver) is not int or ver not in cfg_mod.SUPPORTED_VERSIONS):
    raise cfg_mod.ConfigError("unsupported preset version", code="CONFIG_ERROR")
  if set(d) - cfg_mod.PRESET_KEYS:
    raise cfg_mod.ConfigError("invalid preset keys", code="CONFIG_ERROR")
  cfg_mod._walk_untrusted(d, "preset", "CONFIG_ERROR")
  cfg_mod._validate_untrusted_fields(d, "CONFIG_ERROR", lv=3)
  return dict(d)


def _aliases(h: Path, *, lock_data: Mapping[str, Any] | None = None, manifests: Mapping[str, Mapping[str, Any]] | None = None) -> dict[str, str]:
  lk = lock_data if lock_data is not None else trust.read_apps_lock(h)
  names = sorted(lk.get("apps") or {})
  am = {nm: nm for nm in names}
  for nm in names:
    if manifests and nm in manifests:
      for al in manifests[nm].get("aliases") or ():
        am.setdefault(str(al), nm)
      continue
    with suppress(OSError, json.JSONDecodeError):
      for al in json.loads((h / "apps" / nm / "app.json").read_text("utf-8")).get("aliases") or ():
        am.setdefault(str(al), nm)
  return am


def build_manifest_loader(home_dir: Path) -> cfg_mod.AppManifestLoader:
  def _load(app_name: str) -> Mapping[str, Any] | None:
    lock = trust.read_apps_lock(home_dir)
    am = _aliases(home_dir, lock_data=lock)
    canon = am.get(app_name, app_name)
    if canon not in lock["apps"]:
      return None
    return trust.load_verified_app_manifest(home_dir, canon, lock_data=lock)

  return _load


def _scan_raw_layer(
    raw: Mapping[str, Any],
    *,
    apps_out: list[str],
    presets_out: list[dict[str, str]],
    known_bindings: dict[str, str] | None = None,
) -> None:
  kb = known_bindings if known_bindings is not None else {}
  for pr in raw.get("presets") or ():
    if isinstance(pr, Mapping) and isinstance(pn := pr.get("name"), str) and pn.strip():
      pa = str(pr.get("app") or "local").strip() or "local"
      presets_out.append({"app": pa, "name": pn.strip()})
  if isinstance(amap := raw.get("apps"), Mapping):
    for aid, av in amap.items():
      if isinstance(av, Mapping):
        if isinstance(raw_an := av.get("app"), str) and raw_an.strip():
          kb[aid] = raw_an.strip()
          apps_out.append(raw_an.strip())
        elif aid not in kb and av.get("enabled", True) is not False:
          apps_out.append(str(aid).strip())
        for h in av.get("hooks") or ():
          if isinstance(h, Mapping) and isinstance(ha := h.get("app"), str) and ha.strip():
            apps_out.append(ha.strip())
  for key in ("path_rules", "overrides"):
    for item in raw.get(key) or ():
      if isinstance(item, Mapping) and isinstance(ia := item.get("apps"), Mapping):
        for aid, av in ia.items():
          if isinstance(av, Mapping):
            if isinstance(an := av.get("app"), str) and an.strip():
              apps_out.append(an.strip())
            for h in av.get("hooks") or ():
              if isinstance(h, Mapping) and isinstance(ha := h.get("app"), str) and ha.strip():
                apps_out.append(ha.strip())
  if raw.get("kind") == "workspace" and isinstance(repos := raw.get("repos"), Mapping):
    for rv in repos.values():
      if isinstance(rv, Mapping):
        _scan_raw_layer(rv, apps_out=apps_out, presets_out=presets_out, known_bindings=kb)


def _expand_raw_presets(
    env: CliEnv,
    seed_presets: Sequence[Mapping[str, str]],
    *,
    depth: int = 1,
    stack: tuple[tuple[str, str], ...] = (),
) -> list[dict[str, Any]]:
  out: list[dict[str, Any]] = []
  for pr in seed_presets:
    ap, nm = pr["app"], pr["name"]
    if depth > cfg_mod.MAX_PRESET_DEPTH or (ap, nm) in stack:
      continue
    try:
      pd = load_preset(env, ap, nm)
    except (trust.TrustError, OSError, json.JSONDecodeError):
      continue
    if isinstance(sub := pd.get("presets"), list):
      sub_refs = [
          {"app": str(x.get("app") or "local").strip() or "local", "name": str(x.get("name") or "").strip()}
          for x in sub
          if isinstance(x, Mapping) and isinstance(x.get("name"), str) and str(x.get("name")).strip()
      ]
      out.extend(_expand_raw_presets(env, sub_refs, depth=depth + 1, stack=(*stack, (ap, nm))))
    out.append(pd)
  return out


def _ensure_apps_payload(ce: CliEnv, apps: Sequence[str], presets: Sequence[Mapping[str, str]], *, offline: bool, official_index_url: str | None, http_get: Any, runner: Any) -> None:
  if not apps and not presets:
    return
  payload = {
      "presets": list(presets),
      "apps": {a: {"app": a} for a in dict.fromkeys(apps) if a},
  }
  mkt.ensure_apps_for_config(ce, payload, offline=offline, official_index_url=official_index_url, http_get=http_get, runner=runner)


def load_project_config(
    project_root: Path,
    env: CliEnv | None = None,
    *,
    ensure_apps: bool = True,
    offline: bool = False,
    official_index_url: str | None = None,
    http_get: Any = None,
    runner: Any = None,
    verified_manifests: Mapping[str, Mapping[str, Any]] | None = None,
) -> Any:
  ce = env or resolve_cli_env()
  trust.verify_home_env_clean(Path(ce.home_dir))
  raw = cfg_mod._validate_untrusted_raw(cfg_mod._read_json(cfg_mod._check_symlinks(project_root)))
  raw_layers: list[Mapping[str, Any]] = []
  parent: Mapping[str, Any] | None = None
  ent: Mapping[str, Any] | None = None
  if raw.get("inherit", False) is not False and raw.get("kind") != "workspace":
    depth = cfg_mod._parse_inherit_depth(raw.get("inherit", False))
    pr_root = cfg_mod._resolve_parent_root(project_root, depth)
    parent = cfg_mod._validate_untrusted_raw(cfg_mod._read_json(cfg_mod._check_symlinks(pr_root)))
    if isinstance(repos := parent.get("repos"), Mapping):
      _, raw_e = cfg_mod._lookup_workspace_repo(repos, project_root, pr_root)
      if isinstance(raw_e, Mapping):
        ent = raw_e
    raw_layers.extend(ly for ly in (parent, ent) if ly is not None)
  raw_layers.append(raw)

  direct_apps: list[str] = []
  seed_presets: list[dict[str, str]] = []
  known_bindings: dict[str, str] = {}
  for ly in raw_layers:
    _scan_raw_layer(ly, apps_out=direct_apps, presets_out=seed_presets, known_bindings=known_bindings)

  lock_data = trust.read_apps_lock(ce.home_dir)
  am = _aliases(ce.home_dir, lock_data=lock_data, manifests=verified_manifests)
  if ensure_apps:
    miss_apps = [a for a in dict.fromkeys(direct_apps) if am.get(a, a) not in lock_data["apps"]]
    miss_presets = [p for p in seed_presets if f"{p['app']}/{p['name']}" not in lock_data["presets"]]
    if miss_apps or miss_presets:
      _ensure_apps_payload(ce, direct_apps, seed_presets, offline=offline, official_index_url=official_index_url, http_get=http_get, runner=runner)
      lock_data = trust.read_apps_lock(ce.home_dir)
      am = _aliases(ce.home_dir, lock_data=lock_data, manifests=verified_manifests)

  preset_layers = _expand_raw_presets(ce, seed_presets)
  extra_apps: list[str] = []
  extra_presets: list[dict[str, str]] = []
  for ply in preset_layers:
    _scan_raw_layer(ply, apps_out=extra_apps, presets_out=extra_presets, known_bindings=known_bindings)

  new_apps = [a for a in dict.fromkeys(extra_apps) if a not in set(direct_apps)]
  if ensure_apps and any(am.get(a, a) not in lock_data["apps"] for a in new_apps):
    _ensure_apps_payload(ce, new_apps, (), offline=offline, official_index_url=official_index_url, http_get=http_get, runner=runner)
    lock_data = trust.read_apps_lock(ce.home_dir)
    am = _aliases(ce.home_dir, lock_data=lock_data, manifests=verified_manifests)

  mf_cache: dict[str, Mapping[str, Any]] = dict(verified_manifests) if verified_manifests else {}
  def _mf_load(app_name: str) -> Mapping[str, Any] | None:
    canon = am.get(app_name, app_name)
    if canon in mf_cache:
      return mf_cache[canon]
    if canon not in lock_data["apps"]:
      return None
    mf = trust.load_verified_app_manifest(ce.home_dir, canon, lock_data=lock_data)
    mf_cache[canon] = mf
    return mf
  for a in dict.fromkeys((*direct_apps, *extra_apps)):
    _mf_load(a)
  return cfg_mod.load_config(
      project_root,
      preset_loader=lambda a, n: load_preset(ce, a, n),
      app_manifest_loader=_mf_load,
  )


def _build_branch_validator(
    host: ah.AppHost,
    home_dir: Path,
    config: Any,
    active_bindings: Sequence[Any],
    aliases: Mapping[str, str],
    lock_data: Mapping[str, Any],
) -> Any:
  candidates: list[tuple[str, dict[str, Any]]] = []
  for b in active_bindings:
    an = aliases.get(b.app, b.app)
    if an not in lock_data.get("apps", {}):
      continue
    mf = trust.load_verified_app_manifest(home_dir, an, lock_data=lock_data)
    actions = mf.get("actions")
    if isinstance(actions, Mapping):
      if "validate_staging_branch" not in actions:
        continue
    elif "hooks" not in b.provides:
      continue
    candidates.append((an, dict(b.options)))
  if not candidates:
    return None

  def _validate(branch: str) -> str | None:
    for an, opts in candidates:
      try:
        fn = host.action_resolver(an, "validate_staging_branch")
      except ah.AppHostError as err:
        if err.code == "APP_ERROR" and "unknown action" in str(err):
          continue
        raise
      outcome = fn(
          StageHookEvent(
              stage="gate_evaluate",
              when="before",
              repo=config.repo,
              project_root=config.project_root,
              branch=branch,
              base_branch=config.default_branch,
              options=dict(opts),
          )
      )
      if outcome.decision == "tighten":
        if outcome.verdict is not None and outcome.verdict.reason:
          return outcome.verdict.reason
        return outcome.reason or f"disallowed '{branch}'"
      if outcome.verdict is not None and outcome.verdict.exit_code != 0:
        return outcome.verdict.reason or outcome.reason or f"disallowed '{branch}'"
    return None

  return _validate


def build_runtime_adapters(
    config,
    env=None,
    *,
    app_host=None,
    offline=False,
    official_index_url=None,
    http_get=None,
    runner=None,
    ensure_apps: bool = True,
    workspace_only: bool = False,
    guard_only: bool = False,
    verified_manifests: Mapping[str, Mapping[str, Any]] | None = None,
):
  c, ce = config, env or resolve_cli_env()
  trust.verify_home_env_clean(Path(ce.home_dir))
  if ensure_apps:
    if workspace_only:
      needed_apps = [b.app for b in c.apps if b.enabled and "workspace" in b.provides]
      needed_presets: list[dict[str, str]] = []
    elif guard_only:
      needed_apps = [b.app for b in c.apps if b.enabled and any(p in b.provides for p in ("workspace", "guard", "tracker"))]
      needed_presets = []
    else:
      needed_apps = [b.app for b in c.apps]
      needed_apps.extend(h.app for b in c.apps for h in b.hooks if h.enabled)
      needed_presets = [{"app": p.app, "name": p.name} for p in c.presets]
    _ensure_apps_payload(
        ce,
        needed_apps,
        needed_presets,
        offline=offline,
        official_index_url=official_index_url,
        http_get=http_get,
        runner=runner,
    )

  lock_data = trust.read_apps_lock(ce.home_dir)
  am = _aliases(ce.home_dir, lock_data=lock_data, manifests=verified_manifests)
  r = lambda k: am.get(k, k)
  h = app_host or ah.AppHost(ce.home_dir, project_root=c.project_root, repo=c.repo, default_branch=c.default_branch, state_dir=ce.state_dir)

  active = [b for b in c.apps if b.enabled]
  ws_b = next((b for b in active if "workspace" in b.provides and r(b.app) in am), None)
  ws = h.workspace_adapter(r(ws_b.app), ws_b.options) if ws_b else None
  if workspace_only or guard_only:
    return RuntimeAdapters(
        workspace=ws,
        forge=None,
        trackers=(),
        reviewers=(),
        protected_path_globs=(),
        action_resolver=lambda a, act, options=None: h.action_resolver(r(a), act, options),
        app_host=h,
        guard_rules=(),
        branch_validator=None,
    )

  fg_b = next((b for b in active if "forge" in b.provides and r(b.app) in am), None)
  fg = h.forge_adapter(r(fg_b.app), fg_b.options) if fg_b else None
  trs = tuple(h.tracker_adapter(r(b.app), b.options, binding_id=b.id) for b in active if "tracker" in b.provides and r(b.app) in am)

  raw_revs = [
      (idx, b, h.reviewer_adapter(r(b.app), b.options, forge=fg, binding_id=b.id))
      for idx, b in enumerate(active)
      if "reviewer" in b.provides and r(b.app) in am
  ]
  revs = tuple(
      rv
      for _, _, rv in sorted(
          raw_revs,
          key=lambda it: (1 if bool(getattr(it[2], "run_last", it[1].run_last)) else 0, int(getattr(it[2], "priority", it[1].priority)), it[0], it[1].id),
      )
  )
  gp = tuple(fg.protected_path_globs) if fg else ()
  guard_bindings = [replace(b, app=r(b.app)) for b in active if "guard" in b.provides and r(b.app) in am]
  guard_rules = h.collect_guard_rules(guard_bindings) if guard_bindings else ()
  branch_validator = _build_branch_validator(h, ce.home_dir, c, active, am, lock_data)
  app_opts: dict[str, dict[str, Any]] = {}
  for b in active:
    if b.options:
      app_opts.setdefault(r(b.app), dict(b.options))
      app_opts.setdefault(b.app, dict(b.options))

  return RuntimeAdapters(
      workspace=ws,
      forge=fg,
      trackers=trs,
      reviewers=revs,
      protected_path_globs=gp,
      action_resolver=lambda a, act, options=None: h.action_resolver(r(a), act, options if options is not None else app_opts.get(r(a), app_opts.get(a))),
      app_host=h,
      guard_rules=guard_rules,
      branch_validator=branch_validator,
  )
