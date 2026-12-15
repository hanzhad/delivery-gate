"""CLI environment resolution and adapter factory scaffold."""
from __future__ import annotations
import os, shutil
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Mapping
from adapters.apps.self_review import run as self_review_run
from adapters.forges.github import GitHubForge
from adapters.reviewers.auto_review import AutoReviewReviewer
from adapters.reviewers.check_run import CheckRunReviewer
from adapters.reviewers.human_approval import HumanApprovalReviewer
from adapters.trackers.github_issues import GitHubIssuesTracker
from adapters.trackers.linear import LinearTracker
from core.models import ProjectConfig
from adapters.registry import AppPlugin, ExtensionRegistry
from core.ports import ForgePort, ReviewerPort, TrackerPort, WorkspacePort

from adapters.workspaces import AgentDevcontainersWorkspace, DevSlotsWorkspace, LocalWorktreeWorkspace

WORKSPACE_FACTORIES: dict[str, Any] = {"agent-devcontainers": AgentDevcontainersWorkspace.from_config, "dev-slots": DevSlotsWorkspace.from_config, "local-worktree": LocalWorktreeWorkspace.from_config}
FORGE_FACTORIES: dict[str, Any] = {"github": GitHubForge.from_config}
TRACKER_FACTORIES: dict[str, Any] = {"linear": LinearTracker, "github-issues": GitHubIssuesTracker}
REVIEWER_FACTORIES: dict[str, Any] = {"auto-review": AutoReviewReviewer, "check-run": CheckRunReviewer, "human-approval": HumanApprovalReviewer}
ACTION_APPS: dict[str, dict[str, Any]] = {"self-review": {"actions": {"run": self_review_run}, "description": "Read-only diff self-review action."}}
FORGE_PROTECTED_PATH_GLOBS: dict[str, tuple[str, ...]] = {"github": (".github/workflows/**",)}
@dataclass(frozen=True)
class CliEnv:
    state_dir: Path
    projects_root: Path
    home_dir: Path = Path.home() / ".delivery-gate"
    apps_dir: Path = Path.home() / ".delivery-gate" / "apps"
    presets_dir: Path = Path.home() / ".delivery-gate" / "presets"
    projects_root_override: str = ""
@dataclass(frozen=True)
class AdapterRegistry:
    workspace: WorkspacePort | None = None
    forge: ForgePort | None = None
    trackers: tuple[TrackerPort, ...] = ()
    reviewers: tuple[ReviewerPort, ...] = ()
    protected_path_globs: tuple[str, ...] = ()
    action_resolver: Callable[[str, str], Any] | None = None
    def collect_reviewer_health(self, config: ProjectConfig) -> dict[str, Any]:
        h: dict[str, Any] = {}
        for rev in self.reviewers:
            if callable(p := getattr(rev, "health", None)) and isinstance(d := p(config), Mapping): h.update(d)
        if any(r.kind == "auto-review" for r in config.gates.reviewers) and "auto_review" not in h:
            h["auto_review"] = {"registered": False, "enabled": False, "paused": False}
        return h

_PROJECTS_ROOT_KEYS = ("PR_GATE_PROJECTS_ROOT", "DEV_CONTAINER_PROJECTS_ROOT")
def _env_str(env: Mapping[str, str] | None, keys: tuple[str, ...]) -> str:
    src = os.environ if env is None else env
    return next((v for k in keys if (v := src.get(k, "").strip())), "")
def _env_path(env: Mapping[str, str] | None, keys: tuple[str, ...], default: Path) -> Path:
    return Path(v).expanduser() if (v := _env_str(env, keys)) else default
resolve_home_dir = lambda env=None: _env_path(env, ("DELIVERY_GATE_HOME",), Path.home() / ".delivery-gate")
resolve_state_dir = lambda env=None: _env_path(env, ("PR_GATE_STATE_DIR",), resolve_home_dir(env) / "state")
resolve_projects_root = lambda env=None: _env_path(env, _PROJECTS_ROOT_KEYS, Path.home() / "Projects")
def resolve_cli_env(env: Mapping[str, str] | None = None) -> CliEnv:
    hd = resolve_home_dir(env)
    return CliEnv(resolve_state_dir(env), resolve_projects_root(env), hd, hd / "apps", hd / "presets", _env_str(env, _PROJECTS_ROOT_KEYS))
def builtin_app_plugins() -> tuple[AppPlugin, ...]:
    names = sorted(set(WORKSPACE_FACTORIES) | set(FORGE_FACTORIES) | set(TRACKER_FACTORIES) | set(REVIEWER_FACTORIES) | set(ACTION_APPS))
    return tuple(AppPlugin(n, "builtin", WORKSPACE_FACTORIES.get(n), FORGE_FACTORIES.get(n), TRACKER_FACTORIES.get(n), REVIEWER_FACTORIES.get(n), actions=ACTION_APPS.get(n, {}).get("actions", {}), protected_path_globs=FORGE_PROTECTED_PATH_GLOBS.get(n, ()), description=ACTION_APPS.get(n, {}).get("description", "")) for n in names)

def build_adapters(config: ProjectConfig, env: CliEnv | None = None, *, registry: ExtensionRegistry | None = None) -> AdapterRegistry:
    ce = env or resolve_cli_env()
    reg = registry or ExtensionRegistry.from_env(ce, builtin_apps=builtin_app_plugins(), project_root=config.project_root)
    wa = reg.get_app(config.workspace.kind) if reg.has_app(config.workspace.kind) else None
    fa = reg.get_app(config.forge.kind) if reg.has_app(config.forge.kind) else None
    ws = wa.workspace(config, ce) if wa and wa.workspace else None
    fg = fa.forge(config, ce) if fa and fa.forge else None
    trs = tuple(a.tracker(t, ce) for t in config.trackers if reg.has_app(t.kind) and (a := reg.get_app(t.kind)).tracker)
    ar_ssh = (str(config.workspace.options.get("ssh_target") or getattr(ws, "ssh_target", "") or "").strip() if config.workspace.kind == "dev-slots" and shutil.which("auto-review") is None else "")
    revs = []
    for r in config.gates.reviewers:
        if reg.has_app(r.kind) and (a := reg.get_app(r.kind)).reviewer:
            rc = replace(r, options={**r.options, "ssh_target": ar_ssh}) if r.kind == "auto-review" and not r.options.get("ssh_target") and ar_ssh else r
            revs.append(a.reviewer(rc, ce))
    globs = fa.protected_path_globs if fa else ()
    if not bool(config.forge.options.get("protect_workflows", True)):
        globs = tuple(g for g in globs if g != ".github/workflows/**")
    return AdapterRegistry(ws, fg, trs, tuple(revs), globs, reg.resolve_action)
