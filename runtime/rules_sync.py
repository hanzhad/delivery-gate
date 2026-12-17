"""Tier 2 home config loading, multi-harness rule projection, and known-projects sync."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from core import config as cfg_mod
from core.state_store import StateStore, StateStoreError, _slug, is_path_link
from runtime import app_host, trust

MANAGED_MARKER_PREFIX = "<!-- delivery-gate:managed app="
MANAGED_MARKER_SUFFIX = " -->"
KNOWN_PROJECTS_FILENAME = "known-projects.json"

_now = lambda: datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
managed_marker = lambda app_name: f"{MANAGED_MARKER_PREFIX}{app_name}{MANAGED_MARKER_SUFFIX}"
known_projects_path = lambda state_dir: Path(state_dir) / KNOWN_PROJECTS_FILENAME


def _resolve_env(env: Any = None) -> tuple[Path, Path]:
  if env is None:
    from runtime import cli_env
    ce = cli_env.resolve_cli_env()
    return Path(ce.home_dir), Path(ce.state_dir)
  if isinstance(env, (Path, str)):
    home = Path(env).expanduser()
    raw_st = os.environ.get("PR_GATE_STATE_DIR", "").strip()
    return home, Path(raw_st).expanduser() if raw_st else (home / "state")
  home = Path(env.home_dir).expanduser()
  return home, Path(getattr(env, "state_dir", None) or (home / "state")).expanduser()


def _check_no_symlink(path: Path) -> None:
  if is_path_link(path):
    raise trust.TrustError(f"symlink:{path}", code="TAMPER_DETECTED")


def _check_ancestors_no_symlink(path: Path) -> None:
  cur = path
  while True:
    _check_no_symlink(cur)
    if cur == cur.parent:
      break
    cur = cur.parent


def load_home_config(home_dir: Path) -> dict[str, Any]:
  """Load and validate Tier 2 $DELIVERY_GATE_HOME/config.json safely."""
  hd = Path(home_dir).expanduser()
  trust._no_sym(hd)
  if hd.exists():
    trust.assert_trusted_path(hd, home_dir=hd)
  hc = hd / "config.json"
  trust._no_sym(hc)
  if not hc.exists():
    return {}
  trust.assert_trusted_path(hc, home_dir=hd)
  if not hc.is_file():
    raise trust.TrustError(f"bad config.json:{hc}", code="CONFIG_ERROR")
  try:
    raw = json.loads(hc.read_text(encoding="utf-8"))
  except (OSError, json.JSONDecodeError) as err:
    raise trust.TrustError(f"bad config.json:{err}", code="CONFIG_ERROR") from err
  if not isinstance(raw, Mapping):
    raise trust.TrustError(f"bad config.json:{hc}", code="CONFIG_ERROR")

  out: dict[str, Any] = {}
  if "rules_dir" in raw and raw["rules_dir"] is not None:
    rd = raw["rules_dir"]
    if not isinstance(rd, str) or not rd.strip():
      raise trust.TrustError("invalid rules_dir in config.json", code="CONFIG_ERROR")
    out["rules_dir"] = str(Path(rd.strip()).expanduser())
  if "harnesses" in raw and raw["harnesses"] is not None:
    hrs = raw["harnesses"]
    if isinstance(hrs, (str, bytes)) or not isinstance(hrs, Sequence):
      raise trust.TrustError("invalid harnesses in config.json", code="CONFIG_ERROR")
    cleaned: list[str] = []
    for item in hrs:
      hid = trust._id(item, "harness", code="CONFIG_ERROR")
      if hid not in cleaned:
        cleaned.append(hid)
    out["harnesses"] = cleaned
  return out


def resolve_rules_dir(home_dir: Path) -> Path | None:
  """Return the configured Tier 2 rules_dir Path, or None when unset."""
  raw = load_home_config(home_dir).get("rules_dir")
  return Path(raw) if isinstance(raw, str) and raw else None


def project_slug(project_root: Path, repo: str = "") -> str:
  """Compute a collision-resistant slug for a project root under rules_dir."""
  resolved = str(Path(project_root).expanduser().resolve(strict=False))
  digest = hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:8]
  try:
    base = _slug(repo.strip() or Path(project_root).name or "project")
  except StateStoreError:
    base = "project"
  return f"{base}--{digest}"


def _read_known_projects_raw(state_dir: Path) -> dict[str, dict[str, Any]]:
  raw = StateStore(state_dir)._r(known_projects_path(state_dir))
  if raw is None:
    return {}
  projects = raw.get("projects")
  if not isinstance(projects, Mapping):
    raise StateStoreError("bad known-projects.json")
  return {k: dict(v) for k, v in projects.items() if isinstance(k, str) and isinstance(v, Mapping)}


def _write_known_projects_raw(state_dir: Path, projects: Mapping[str, Mapping[str, Any]]) -> Path:
  payload = {"schema": 1, "projects": {k: dict(v) for k, v in sorted(projects.items())}}
  return StateStore(state_dir)._w(known_projects_path(state_dir), payload)


def load_known_projects(state_dir: Path) -> list[dict[str, Any]]:
  """Load recorded known project entries sorted by project_root."""
  raw = _read_known_projects_raw(state_dir)
  return [dict(raw[k]) for k in sorted(raw)]


def record_known_project(state_dir: Path, project_root: Path, *, repo: str = "") -> Path:
  """Record a synced project root in $PR_GATE_STATE_DIR/known-projects.json."""
  resolved = Path(project_root).expanduser().resolve(strict=False)
  key = str(resolved)
  projects = _read_known_projects_raw(state_dir)
  projects[key] = {
      "project_root": key,
      "repo": str(repo or "").strip(),
      "project_slug": project_slug(resolved, repo=repo),
      "updated_at": _now(),
  }
  return _write_known_projects_raw(state_dir, projects)


def _read_optional_doc(path: Path) -> str:
  _check_no_symlink(path)
  if not path.is_file():
    return ""
  txt = path.read_text(encoding="utf-8")
  return txt if txt.strip() else ""


def _resolve_git_exclude_path(project_root: Path, *, runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run) -> Path | None:
  try:
    proc = runner(
        ["git", "-C", str(project_root), "rev-parse", "--git-path", "info/exclude"],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace",
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}, timeout=10.0, check=False,
    )
  except OSError:
    return None
  if proc.returncode != 0 or not (rel := (proc.stdout or "").strip()):
    return None
  cand = Path(rel)
  return cand if cand.is_absolute() else (project_root / cand)


def _ensure_git_exclude(project_root: Path, patterns: Sequence[str], *, runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run) -> Path | None:
  clean = [norm for pat in patterns if (norm := str(pat or "").replace("\\", "/").strip())]
  clean = list(dict.fromkeys(clean))
  if not clean or (exclude_path := _resolve_git_exclude_path(project_root, runner=runner)) is None:
    return None
  _check_no_symlink(project_root)
  _check_no_symlink(project_root / ".git")
  _check_no_symlink(exclude_path)
  if exclude_path.is_relative_to(project_root):
    cur = exclude_path
    while cur != project_root and cur != cur.parent:
      _check_no_symlink(cur)
      cur = cur.parent
  else:
    _check_no_symlink(exclude_path.parent)
  exclude_path.parent.mkdir(parents=True, exist_ok=True)
  _check_no_symlink(exclude_path.parent)
  existing = exclude_path.read_text(encoding="utf-8") if exclude_path.is_file() else ""
  missing = [p for p in clean if p not in set(existing.splitlines())]
  if not missing:
    return exclude_path
  prefix = existing + ("\n" if existing and not existing.endswith("\n") else "")
  exclude_path.write_text(prefix + "\n".join(missing) + "\n", encoding="utf-8")
  return exclude_path


def _relative_exclude_pattern(project_root: Path, raw_path: str | Path) -> str | None:
  s = str(raw_path or "").strip()
  if not s:
    return None
  p = Path(s)
  if p.is_absolute():
    root_res, p_res = project_root.resolve(strict=False), p.resolve(strict=False)
    if p_res == root_res or not p_res.is_relative_to(root_res):
      return None
    rel = p_res.relative_to(root_res).as_posix()
  else:
    rel = re.sub(r"^(?:\./)+", "", s.replace("\\", "/"))
  return rel if rel and not rel.startswith("/") and ".." not in rel.split("/") else None


def _render_managed_rule(app_name: str, agents_md: str, skill_md: str | None) -> str:
  parts = [managed_marker(app_name), ""]
  if agents_md.strip():
    parts.append(agents_md.strip())
  if skill_md and skill_md.strip():
    if agents_md.strip():
      parts.extend(["", "---", ""])
    parts.append(skill_md.strip())
  return "\n".join(parts) + "\n"


def _prune_slug_dir(rules_dir: Path, slug: str, *, keep_apps: set[str] | None = None) -> list[Path]:
  slug_dir = rules_dir / slug
  _check_no_symlink(rules_dir)
  _check_no_symlink(slug_dir)
  if not slug_dir.is_dir():
    return []
  pruned: list[Path] = []
  keep = keep_apps or set()
  for entry in sorted(slug_dir.glob("dg-*.md")):
    _check_no_symlink(entry)
    if not entry.is_file():
      continue
    app_name = entry.stem[3:]
    if app_name in keep:
      continue
    if managed_marker(app_name) in entry.read_text(encoding="utf-8"):
      entry.unlink()
      pruned.append(entry)
  if keep_apps is None:
    with contextlib.suppress(OSError):
      if not any(slug_dir.iterdir()):
        slug_dir.rmdir()
  return pruned


def _sync_rules_dir_fallback(rules_dir: Path, slug: str, rules: Sequence[Mapping[str, Any]]) -> tuple[list[Path], list[Path]]:
  _check_ancestors_no_symlink(rules_dir)
  if rules_dir.exists() and not rules_dir.is_dir():
    raise trust.TrustError(f"bad rules_dir:{rules_dir}", code="CONFIG_ERROR")
  slug_dir = rules_dir / slug
  _check_no_symlink(slug_dir)
  slug_dir.mkdir(parents=True, exist_ok=True)
  _check_no_symlink(slug_dir)

  written: list[Path] = []
  active_rule_apps: set[str] = set()
  for rule in rules:
    app_name = str(rule["app"])
    agents_md, skill_md = str(rule.get("agents_md") or ""), rule.get("skill_md")
    if not agents_md.strip() and not (isinstance(skill_md, str) and skill_md.strip()):
      continue
    active_rule_apps.add(app_name)
    target = slug_dir / f"dg-{app_name}.md"
    _check_no_symlink(target)
    if target.exists():
      if not target.is_file() or managed_marker(app_name) not in target.read_text(encoding="utf-8"):
        raise trust.TrustError(f"refusing to overwrite unmanaged rule file:{target}", code="TAMPER_DETECTED")
    target.write_text(_render_managed_rule(app_name, agents_md, skill_md if isinstance(skill_md, str) else None), encoding="utf-8")
    written.append(target)

  return written, _prune_slug_dir(rules_dir, slug, keep_apps=active_rule_apps)


def _installed_harnesses(home_dir: Path, lock_data: Mapping[str, Any], allow_filter: Sequence[str] | None) -> list[str]:
  found: list[str] = []
  for app_name in sorted(lock_data.get("apps") or {}):
    mf = trust.load_verified_app_manifest(home_dir, app_name, lock_data=lock_data)
    provs = mf.get("provides") or ()
    if isinstance(provs, Sequence) and not isinstance(provs, (str, bytes)) and "harness" in provs:
      found.append(app_name)
  if allow_filter is None:
    return found
  allowed = set(allow_filter)
  return [h for h in allow_filter if h in found and h in allowed]


def _collect_harness_excludes(project_root: Path, res: Mapping[str, Any], manifest: Mapping[str, Any]) -> list[str]:
  patterns: list[str] = []
  def _add_seq(seq: Any) -> None:
    if isinstance(seq, Sequence) and not isinstance(seq, (str, bytes)):
      for item in seq:
        if (rel := _relative_exclude_pattern(project_root, str(item))) and rel not in patterns:
          patterns.append(rel)
  _add_seq(res.get("exclude_paths"))
  if not patterns:
    _add_seq(res.get("written"))
    _add_seq(res.get("paths"))
  if not patterns and isinstance(guard := manifest.get("guard"), Mapping):
    _add_seq([gp for gp in (guard.get("protected_paths") or ()) if isinstance(gp, str) and "dg-" in gp])
  return patterns


def sync_project_rules(
    project_root: Path | str,
    *,
    env: Any = None,
    ensure_apps: bool = False,
    record_known: bool = True,
    delivery_gate_bin: str = "delivery-gate",
    os_name: str | None = None,
    git_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
  """Project active app AGENTS.md and SKILL.md rules for a configured repository."""
  from runtime import cli_env

  home_dir, state_dir = _resolve_env(env)
  root = Path(project_root).expanduser()
  _check_no_symlink(root)
  dg_dir, cfg_path = root / ".delivery-gate", root / ".delivery-gate" / "config.json"

  if not root.is_dir() or (not is_path_link(dg_dir) and not cfg_path.exists() and not is_path_link(cfg_path)):
    return {
        "ok": True, "skipped": True, "reason": "no_project_config", "project_root": str(root),
        "harnesses": [], "written": [], "pruned": [], "excluded": [],
    }

  ce = cli_env.CliEnv(state_dir, home_dir, home_dir / "apps", home_dir / "presets")
  cfg = cli_env.load_project_config(root, ce, ensure_apps=ensure_apps)
  home_cfg = load_home_config(home_dir)
  lock_data = trust.read_apps_lock(home_dir)
  aliases = cli_env._aliases(home_dir, lock_data=lock_data)

  active_apps: list[str] = []
  for b in cfg.apps:
    if not b.enabled:
      continue
    if (canon := aliases.get(b.app, b.app)) not in active_apps:
      active_apps.append(canon)
    for hk in b.hooks:
      if hk.enabled and (h_canon := aliases.get(hk.app, hk.app)) not in active_apps:
        active_apps.append(h_canon)

  rules: list[dict[str, Any]] = []
  for app_name in active_apps:
    trust.verify_installed_app(home_dir, app_name, lock_data=lock_data)
    app_dir = home_dir / "apps" / app_name
    agents_md = _read_optional_doc(app_dir / "AGENTS.md")
    skill_md = _read_optional_doc(app_dir / "SKILL.md") or None
    if agents_md or skill_md:
      rules.append({"app": app_name, "agents_md": agents_md, "skill_md": skill_md})

  harnesses = _installed_harnesses(home_dir, lock_data, home_cfg.get("harnesses"))
  written_paths, pruned_paths, exclude_patterns, harness_results = [], [], [], {}

  if harnesses:
    with app_host.AppHost(
        home_dir, project_root=cfg.project_root, repo=cfg.repo, default_branch=cfg.default_branch, state_dir=state_dir,
    ) as host:
      for h_name in harnesses:
        mf = trust.load_verified_app_manifest(home_dir, h_name, lock_data=lock_data)
        h_res = host.harness_sync_rules(
            h_name, project_root=cfg.project_root, rules=rules, active_apps=active_apps,
            delivery_gate_bin=delivery_gate_bin, os_name=os_name,
        )
        harness_results[h_name] = dict(h_res)
        written_paths.extend(str(x) for x in (h_res.get("written") or ()))
        pruned_paths.extend(str(x) for x in (h_res.get("pruned") or h_res.get("removed") or ()))
        for pat in _collect_harness_excludes(cfg.project_root, h_res, mf):
          if pat not in exclude_patterns:
            exclude_patterns.append(pat)
    if isinstance(home_cfg.get("rules_dir"), str) and (rd := Path(home_cfg["rules_dir"])).is_dir():
      pruned_paths.extend(str(p) for p in _prune_slug_dir(rd, project_slug(cfg.project_root, repo=cfg.repo)))
  elif isinstance(home_cfg.get("rules_dir"), str):
    wr, pr = _sync_rules_dir_fallback(Path(home_cfg["rules_dir"]), project_slug(cfg.project_root, repo=cfg.repo), rules)
    written_paths.extend(str(p) for p in wr)
    pruned_paths.extend(str(p) for p in pr)
    for p in wr:
      if (rel := _relative_exclude_pattern(cfg.project_root, p)) and rel not in exclude_patterns:
        exclude_patterns.append(rel)

  excluded_file = _ensure_git_exclude(cfg.project_root, exclude_patterns, runner=git_runner)
  if record_known:
    record_known_project(state_dir, cfg.project_root, repo=cfg.repo)

  return {
      "ok": True, "skipped": False, "project_root": str(cfg.project_root), "repo": cfg.repo,
      "active_apps": active_apps, "rules_apps": [r["app"] for r in rules], "harnesses": harnesses,
      "harness_results": harness_results, "written": written_paths, "pruned": pruned_paths,
      "excluded": exclude_patterns if excluded_file is not None else [],
      "exclude_file": str(excluded_file) if excluded_file is not None else None,
  }


def sync_known_projects(
    env: Any = None,
    *,
    ensure_apps: bool = False,
    delivery_gate_bin: str = "delivery-gate",
    os_name: str | None = None,
    git_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
  """Sync rules across known projects and prune missing or unconfigured paths."""
  home_dir, state_dir = _resolve_env(env)
  projects = _read_known_projects_raw(state_dir)
  if not projects:
    return {"ok": True, "synced": [], "pruned": [], "warnings": [], "results": {}}

  home_cfg = load_home_config(home_dir)
  rules_dir = Path(home_cfg["rules_dir"]) if isinstance(home_cfg.get("rules_dir"), str) else None
  kept, synced, pruned, warnings, results = {}, [], [], [], {}

  for key in sorted(projects):
    entry = dict(projects[key])
    proj_path = Path(str(entry.get("project_root") or key))
    missing = (
        is_path_link(proj_path) or not proj_path.is_dir()
        or is_path_link(proj_path / ".delivery-gate") or not (proj_path / ".delivery-gate" / "config.json").is_file()
    )
    if missing:
      pruned.append(key)
      warnings.append(f"pruned missing project: {proj_path}")
      if rules_dir is not None and rules_dir.is_dir():
        slug = str(entry.get("project_slug") or project_slug(proj_path, repo=str(entry.get("repo") or "")))
        _prune_slug_dir(rules_dir, slug)
      continue

    kept[key] = entry
    try:
      results[key] = sync_project_rules(
          proj_path, env=env, ensure_apps=ensure_apps, record_known=False,
          delivery_gate_bin=delivery_gate_bin, os_name=os_name, git_runner=git_runner,
      )
      synced.append(key)
    except (cfg_mod.ConfigError, trust.TrustError, app_host.AppHostError, OSError) as err:
      if getattr(err, "code", None) == "TAMPER_DETECTED":
        raise
      warnings.append(f"skipped rules sync for {proj_path}: {err}")

  if len(kept) != len(projects):
    _write_known_projects_raw(state_dir, kept)

  return {"ok": True, "synced": synced, "pruned": pruned, "warnings": warnings, "results": results}
