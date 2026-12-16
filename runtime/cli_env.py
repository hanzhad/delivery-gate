"""Runtime env, preset verification, and stdio adapter wiring."""
from __future__ import annotations
import contextlib, json, os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping
from core.models import ProjectConfig
from core.ports import ForgePort, ReviewerPort, TrackerPort, WorkspacePort
from core.reviewers import CheckRunReviewer, HumanApprovalReviewer
from runtime import app_host as ah_mod, marketplace as mkt, trust

_PK, _D = ("PR_GATE_PROJECTS_ROOT", "DEV_CONTAINER_PROJECTS_ROOT"), Path.home() / ".delivery-gate"

@dataclass(frozen=True)
class CliEnv:
  state_dir: Path; projects_root: Path; home_dir: Path = _D; apps_dir: Path = _D / "apps"; presets_dir: Path = _D / "presets"; projects_root_override: str = ""

@dataclass(frozen=True)
class RuntimeAdapters:
  workspace: WorkspacePort | None = None; forge: ForgePort | None = None; trackers: tuple[TrackerPort, ...] = (); reviewers: tuple[ReviewerPort, ...] = ()
  protected_path_globs: tuple[str, ...] = (); action_resolver: Callable[[str, str], Any] | None = None; app_host: Any = None
  def collect_reviewer_health(self, cfg: ProjectConfig) -> dict[str, Any]:
    h = {k: v for r in self.reviewers if callable(f := getattr(r, "health", None)) and isinstance(d := f(cfg), Mapping) for k, v in d.items()}
    if any(r.kind == "auto-review" for r in cfg.gates.reviewers) and "auto_review" not in h: h["auto_review"] = {"registered": False, "enabled": False, "paused": False}
    return h
  def close(self) -> None:
    if self.app_host: self.app_host.close()

_es = lambda e, ks: next((v for k in ks if (v := (os.environ if e is None else e).get(k, "").strip())), "")
_ep = lambda e, k, d: Path(v).expanduser() if (v := _es(e, k)) else d
resolve_home_dir = lambda env=None: _ep(env, ("DELIVERY_GATE_HOME",), _D)
resolve_state_dir = lambda env=None: _ep(env, ("PR_GATE_STATE_DIR",), resolve_home_dir(env) / "state")
resolve_projects_root = lambda env=None: _ep(env, _PK, Path.home() / "Projects")
resolve_cli_env = lambda env=None: CliEnv(resolve_state_dir(env), resolve_projects_root(env), (h := resolve_home_dir(env)), h / "apps", h / "presets", _es(env, _PK))

def load_preset(env: Any, app: str, name: str) -> dict[str, Any]:
  h = resolve_home_dir() if env is None else (env if isinstance(env, Path) else Path(env.home_dir))
  trust.resolve_preset_path(h, app, name, sources=trust.load_sources(h))
  if not isinstance(d := json.loads(trust.verify_installed_preset(h, app, name).read_text("utf-8")), Mapping): raise trust.TrustError("bad preset", code="CONFIG_ERROR")
  return dict(d)

def _aliases(h: Path) -> dict[str, str]:
  am: dict[str, str] = {}
  for nm in trust.read_apps_lock(h)["apps"]:
    am[nm] = nm
    with contextlib.suppress(OSError, json.JSONDecodeError):
      for al in json.loads((h / "apps" / nm / "app.json").read_text("utf-8")).get("aliases") or (): am.setdefault(str(al), nm)
  return am

def build_runtime_adapters(config: ProjectConfig, env: CliEnv | None = None, *, app_host: Any = None, offline: bool = False, official_index_url: str | None = None, http_get: Any = None, runner: Any = None) -> RuntimeAdapters:
  ce = env or resolve_cli_env(); mkt.ensure_apps_for_config(ce, config, offline=offline, official_index_url=official_index_url, http_get=http_get, runner=runner)
  am, r = _aliases(ce.home_dir), (lambda k: am.get(k, k))
  h = app_host or ah_mod.AppHost(ce.home_dir, project_root=config.project_root, repo=config.forge.repo, default_branch=config.forge.default_branch, state_dir=ce.state_dir, projects_root=ce.projects_root)
  ws = h.workspace_adapter(w, config.workspace.options) if (w := r(config.workspace.kind)) in am else None
  fg = h.forge_adapter(f, config.forge.options) if (f := r(config.forge.kind)) in am else None
  trs = tuple(h.tracker_adapter(k, t.options) for t in config.trackers if (k := r(t.kind)) in am)
  revs = tuple(CheckRunReviewer(x) if x.kind == "check-run" else HumanApprovalReviewer(x) if x.kind == "human-approval" else h.reviewer_adapter(r(x.kind), x.options) for x in config.gates.reviewers if x.kind in ("check-run", "human-approval") or r(x.kind) in am)
  gp = tuple(g for g in (fg.protected_path_globs if fg else ()) if bool(config.forge.options.get("protect_workflows", True)) or g != ".github/workflows/**")
  return RuntimeAdapters(ws, fg, trs, revs, gp, lambda a, act: h.action_resolver(r(a), act), h)
