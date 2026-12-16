"""JSON-over-stdio (api_version: 1) subprocess app host and port adapters."""
from __future__ import annotations

import json, os, queue, re, shutil, subprocess, sys, threading
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable, Mapping as Map, Sequence as Seq
from core.hook_engine import HookOutcome, StageHookEvent
from core.models import (
  ChangedFile, CheckResult, CommandGuardRule, CommentRecord, CommitInfo, ExecResult, GateVerdict,
  GuardDecision, MergeOutcome, PRSnapshot, PlanTicketMapping, ProjectConfig, ReviewEvalContext,
  ReviewRecord, ReviewerVerdict, TaskNode, TaskRef, TrackerValidation, WorkspaceLease,
)
from runtime import trust

_ENV_EXACT = frozenset({
  "PATH", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR",
  "DELIVERY_GATE_HOME", "PR_GATE_STATE_DIR", "PR_GATE_PROJECTS_ROOT",
  "GH_TOKEN", "GITHUB_TOKEN", "LINEAR_API_KEY", "SSH_AUTH_SOCK", "SYSTEMROOT", "COMSPEC",
})
_ENV_PREFIXES = ("AGENT_DEVCONTAINERS_", "DEVCONTAINER_ORCHESTRATOR_", "AUTO_REVIEW_", "GIT_")
_PY_RE = re.compile(r"^python(?:3(?:\.\d+)?)?(?:\.exe)?$", re.I)


class AppHostError(RuntimeError):
  def __init__(self, msg: str, *, code: str = "BLOCKED_INFRA") -> None:
    super().__init__(msg); self.code = code


def scrub_app_env(environ: Map[str, str] | None = None, *, is_python: bool = False) -> dict[str, str]:
  src = os.environ if environ is None else environ
  out = {k: v for k, v in src.items() if k.upper() in _ENV_EXACT or k.upper().startswith(_ENV_PREFIXES)}
  if is_python: out["PYTHONDONTWRITEBYTECODE"] = "1"
  return out


def _python_exe() -> str:
  if not getattr(sys, "frozen", False) and Path(sys.executable).stem.lower().startswith("python"):
    return sys.executable
  if py := (shutil.which("python3") or shutil.which("python")):
    return py
  raise AppHostError("python interpreter not found for script app", code="BLOCKED_INFRA")


def _build_command(home_dir: Path, app_name: str, le: Map[str, Any]) -> tuple[list[str], Path, bool]:
  app_dir, mp, mf = home_dir / "apps" / app_name, home_dir / "apps" / app_name / "app.json", {}
  if mp.is_file():
    try: mf = json.loads(mp.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err: raise AppHostError(f"bad app.json:{app_name}:{err}") from err
  rc = mf.get("command") if le.get("kind") == "script" else None
  if isinstance(rc, Seq) and not isinstance(rc, (str, bytes)) and rc:
    cmd = [str(x) for x in rc]
  else:
    ep = str(le.get("entrypoint") or "")
    if not ep: raise AppHostError(f"missing entrypoint:{app_name}")
    tgt = (app_dir / ep).resolve(strict=False)
    if not tgt.is_file() or app_dir.resolve(strict=False) not in tgt.parents:
      raise AppHostError(f"bad entrypoint:{app_name}:{ep}", code="TAMPER_DETECTED")
    cmd = [_python_exe(), str(tgt)] if tgt.suffix == ".py" else [str(tgt)]
  is_py = bool(cmd and _PY_RE.match(Path(cmd[0]).name))
  if is_py:
    cmd[0] = _python_exe()
    if "-B" not in cmd[1:]: cmd.insert(1, "-B")
  return cmd, app_dir, is_py


class AppProcess:
  def __init__(self, app_name: str, cmd: Seq[str], *, env: Map[str, str], cwd: Path, init_params: Map[str, Any], timeout: float = 30.0) -> None:
    self.app_name, self.cmd, self.env, self.cwd = app_name, list(cmd), dict(env), cwd
    self.init_params, self.timeout = dict(init_params), float(timeout)
    self._lock, self._proc, self._q, self._nid, self.metadata = threading.Lock(), None, queue.Queue(), 1, {}

  @staticmethod
  def _reader(pipe: Any, q: queue.Queue[str | None]) -> None:
    try:
      while line := pipe.readline(): q.put(line)
    finally: q.put(None)

  def _kill(self) -> None:
    proc, self._proc = self._proc, None
    if proc is None: return
    for fn in ("terminate", "kill"):
      if proc.poll() is not None: break
      try: getattr(proc, fn)(); proc.wait(timeout=0.5)
      except Exception: pass
    for p in (proc.stdin, proc.stdout, proc.stderr):
      if p is not None:
        try: p.close()
        except OSError: pass

  def _rpc(self, method: str, params: Map[str, Any], *, timeout: float | None = None) -> Any:
    proc = self._proc
    if proc is None or proc.stdin is None or proc.poll() is not None:
      self._kill(); raise AppHostError(f"{self.app_name} not running")
    rid = self._nid; self._nid += 1
    frame = json.dumps({"api_version": 1, "id": rid, "method": method, "params": params}, separators=(",", ":")) + "\n"
    try: proc.stdin.write(frame); proc.stdin.flush()
    except OSError as err: self._kill(); raise AppHostError(f"write failed:{self.app_name}:{err}") from err
    try: raw = self._q.get(timeout=self.timeout if timeout is None else float(timeout))
    except queue.Empty as err: self._kill(); raise AppHostError(f"timeout:{self.app_name}:{method}") from err
    if raw is None: self._kill(); raise AppHostError(f"EOF:{self.app_name}:{method}")
    try: resp = json.loads(raw)
    except ValueError as err: self._kill(); raise AppHostError(f"bad JSON:{self.app_name}:{err}") from err
    if not isinstance(resp, Map) or resp.get("api_version") != 1 or resp.get("id") != rid:
      self._kill(); raise AppHostError(f"protocol error:{self.app_name}:{method}")
    if not resp.get("ok"):
      eo = resp.get("error") if isinstance(resp.get("error"), Map) else {}
      raise AppHostError(str(eo.get("message") or f"{method} failed"), code=str(eo.get("code") or "APP_ERROR"))
    return resp.get("result")

  def start(self) -> dict:
    with self._lock: return self._ensure()

  def _ensure(self) -> dict:
    if self._proc is not None and self._proc.poll() is None: return self.metadata
    self._kill()
    q: queue.Queue[str | None] = queue.Queue()
    self._q, self._nid, self.metadata = q, 1, {}
    try:
      self._proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace", bufsize=1, env=self.env, cwd=str(self.cwd))
    except OSError as err: raise AppHostError(f"spawn failed:{self.app_name}:{err}") from err
    try:
      threading.Thread(target=self._reader, args=(self._proc.stdout, q), daemon=True).start()
      res = self._rpc("initialize", self.init_params)
      if not isinstance(res, Map): raise AppHostError(f"bad initialize:{self.app_name}")
    except BaseException:
      self._kill(); raise
    self.metadata = dict(res); return self.metadata

  def call(self, method: str, params: Map[str, Any] | None = None, *, timeout: float | None = None) -> Any:
    with self._lock:
      self._ensure(); return self._rpc(method, dict(params or {}), timeout=timeout)

  def close(self) -> None:
    with self._lock:
      if self._proc is not None and self._proc.poll() is None:
        try: self._rpc("shutdown", {}, timeout=1.0)
        except Exception: pass
      self._kill()


_s = lambda v, d="": str(v if v is not None else d)
_to_cf = lambda d: ChangedFile(_s(d["path"]), int(d.get("additions", 0)), int(d.get("deletions", 0)), int(d.get("added_bytes", 0)), _s(d.get("status"), "modified"), d.get("previous_path"), _s(d.get("patch")))
def _to_pr(d: Map[str, Any]) -> PRSnapshot:
  return PRSnapshot(
    _s(d["repo"]), int(d["number"]), _s(d.get("state"), "OPEN"), bool(d.get("is_draft", False)), _s(d.get("mergeable"), "UNKNOWN"),
    _s(d.get("head_ref")), _s(d.get("head_sha")), _s(d.get("base_ref")), _s(d.get("base_sha")), _s(d.get("title")), _s(d.get("body")), _s(d.get("author")),
    tuple(_s(x) for x in (d.get("labels") or ())), _s(d.get("files_status"), "ok"),  # type: ignore[arg-type]
    tuple(_to_cf(x) for x in (d.get("changed_files") or ())),
    tuple(CommitInfo(_s(c["sha"]), _s(c.get("message")), tuple(_s(p) for p in (c.get("parents") or ()))) for c in (d.get("commits") or ())),
    tuple(CheckResult(_s(c["name"]), _s(c.get("status")), c.get("conclusion"), tuple(c.get("steps") or ()), bool(c.get("is_commit_status", False))) for c in (d.get("checks") or ())),
    tuple(ReviewRecord(_s(r["author"]), _s(r["state"]), _s(r.get("commit_oid")), bool(r.get("is_bot", False)), _s(r.get("body")), _s(r.get("submitted_at"))) for r in (d.get("reviews") or ())),
    tuple(CommentRecord(_s(c["id"]), _s(c["author"]), _s(c.get("body")), _s(c.get("created_at"))) for c in (d.get("comments") or ())),
    _s(d.get("review_decision")),
  )
_to_lease = lambda d: WorkspaceLease(_s(d["workspace_id"]), Path(_s(d.get("project_root"), ".")), _s(d.get("holder")), _s(d.get("session_sha256")), _s(d.get("branch")), _s(d.get("state"), "active"), Path(_s(d["worktree_path"])) if d.get("worktree_path") else None)  # type: ignore[arg-type]
_ser_pr = asdict
def _ser_gctx(ctx: Any) -> dict:
  if ctx is None: return {}
  return {
    "session_id": getattr(ctx, "session_id", ""), "is_coordinator": bool(getattr(ctx, "is_coordinator", False)),
    **{k: (str(v) if (v := getattr(ctx, k, None)) else None) for k in ("project_root", "state_dir", "cwd", "home_dir")},
    "root_session_id": getattr(ctx, "root_session_id", ""),
    "staging_branches": list(getattr(ctx, "staging_branches", ())), "protected_paths": list(getattr(ctx, "protected_paths", ())),
  }
def _guard_rules(proc: AppProcess, app_name: str) -> tuple:
  if "guard" not in (proc.start().get("provides") or ()): return ()
  def _eval(tn: str, toks: Seq[str], args: Any, ctx: Any) -> GuardDecision | None:
    res = proc.call("guard.eval", {"tool_name": tn, "tokens": list(toks), "args": dict(args) if isinstance(args, Map) else args, "context": _ser_gctx(ctx)})
    dec = res.get("decision") if isinstance(res, Map) else None
    if not isinstance(dec, Map): return None
    return GuardDecision(dec["action"], str(dec.get("reason") or ""), dec.get("rewritten_command"), dict(dec["rewritten_args"]) if isinstance(dec.get("rewritten_args"), Map) else None)
  return (CommandGuardRule(f"{app_name}:guard", lambda tn, vs, ctx=None: _eval(tn, vs, None, ctx), lambda tn, a, ctx=None: _eval(tn, (), a, ctx)),)


class SubprocessWorkspaceAdapter:
  def __init__(self, proc: AppProcess, app_name: str) -> None: self._proc, self.kind = proc, app_name
  def _w(self, m: str, pr: Path, wid: str, *, _rpc_timeout: float | None = None, **kw: Any) -> Any:
    return self._proc.call(f"workspace.{m}", {"project_root": str(pr), "workspace_id": wid, **kw}, timeout=_rpc_timeout)
  def resolve_project_root(self, raw_path: str) -> Path:
    r = self._proc.call("workspace.resolve_project_root", {"raw_path": raw_path})
    return Path(str(r["project_root"] if isinstance(r, Map) else r))
  def acquire(self, project_root: Path, holder: str, session_id: str | None = None, **options: Any) -> WorkspaceLease:
    return _to_lease(self._proc.call("workspace.acquire", {"project_root": str(project_root), "holder": holder, "session_id": session_id, **options}))
  def resume(self, project_root: Path, workspace_id: str, holder: str, session_id: str | None = None) -> WorkspaceLease:
    return _to_lease(self._w("resume", project_root, workspace_id, holder=holder, session_id=session_id))
  def status(self, project_root: Path, workspace_id: str | None = None) -> list:
    r = self._proc.call("workspace.status", {"project_root": str(project_root), "workspace_id": workspace_id})
    return [_to_lease(x) for x in (r.get("workspaces") or r.get("leases") or [] if isinstance(r, Map) else r)]
  def verify_session_lease(self, project_root: Path, head_ref: str, session_id: str) -> bool:
    r = self._proc.call("workspace.verify_session_lease", {"project_root": str(project_root), "head_ref": head_ref, "session_id": session_id})
    return bool(r.get("valid") if isinstance(r, Map) else r)
  def exec(self, project_root: Path, workspace_id: str, command: Seq[str], *, cwd: str | None = None, timeout: int | None = None) -> ExecResult:
    r = self._w("exec", project_root, workspace_id, _rpc_timeout=(float(timeout) + 5.0) if timeout else None, command=list(command), cwd=cwd, timeout=timeout)
    return ExecResult(int(r["exit_code"]), str(r.get("stdout") or ""), str(r.get("stderr") or ""))
  def fs_read(self, pr: Path, wid: str, path: str, *, offset_line: int = 1, limit_lines: int = 400) -> dict: return dict(self._w("fs_read", pr, wid, path=path, offset_line=offset_line, limit_lines=limit_lines))
  def fs_grep(self, pr: Path, wid: str, pattern: str, *, path: str | None = None) -> dict: return dict(self._w("fs_grep", pr, wid, pattern=pattern, path=path))
  def fs_glob(self, pr: Path, wid: str, pattern: str) -> dict: return dict(self._w("fs_glob", pr, wid, pattern=pattern))
  def fs_diff(self, pr: Path, wid: str, *, base_ref: str | None = None) -> dict: return dict(self._w("fs_diff", pr, wid, base_ref=base_ref))
  def fs_write(self, pr: Path, wid: str, path: str, content: str, *, expected_sha256: str | None = None) -> dict: return dict(self._w("fs_write", pr, wid, path=path, content=content, expected_sha256=expected_sha256))
  def fs_edit(self, pr: Path, wid: str, path: str, edits: Seq[Map[str, str]], *, expected_sha256: str | None = None) -> dict: return dict(self._w("fs_edit", pr, wid, path=path, edits=[dict(e) for e in edits], expected_sha256=expected_sha256))
  def park(self, project_root: Path, workspace_id: str, holder: str, reason: str | None = None) -> WorkspaceLease: return _to_lease(self._w("park", project_root, workspace_id, holder=holder, reason=reason))
  def release(self, project_root: Path, workspace_id: str, holder: str, discard: bool = False) -> None: self._w("release", project_root, workspace_id, holder=holder, discard=discard)
  def guard_rules(self) -> tuple: return _guard_rules(self._proc, self.kind)


class SubprocessForgeAdapter:
  def __init__(self, proc: AppProcess, app_name: str) -> None: self._proc, self.kind = proc, app_name
  def _f(self, m: str, **kw: Any) -> Any: return self._proc.call(f"forge.{m}", kw)
  @property
  def protected_path_globs(self) -> tuple[str, ...]: return tuple(str(g) for g in (self._proc.start().get("protected_path_globs") or ()))
  def fetch_pr_snapshot(self, repo: str, pr_number: int) -> PRSnapshot: return _to_pr(self._f("fetch_pr_snapshot", repo=repo, pr_number=pr_number))
  def find_open_prs_by_head(self, repo: str, head_ref: str) -> tuple:
    r = self._f("find_open_prs_by_head", repo=repo, head_ref=head_ref)
    return tuple(_to_pr(x) for x in (r.get("prs") or [] if isinstance(r, Map) else r))
  def compare_commits(self, repo: str, base_oid: str, head_oid: str) -> tuple:
    r = self._f("compare_commits", repo=repo, base_oid=base_oid, head_oid=head_oid)
    return tuple(_to_cf(x) for x in (r.get("files") or [] if isinstance(r, Map) else r))
  def ensure_remote_branch(self, repo: str, branch: str, from_ref: str) -> str:
    r = self._f("ensure_remote_branch", repo=repo, branch=branch, from_ref=from_ref)
    return str(r.get("oid") or r.get("sha") or "" if isinstance(r, Map) else r)
  def create_pr(self, repo: str, head: str, base: str, title: str, body: str = "") -> int:
    r = self._f("create_pr", repo=repo, head=head, base=base, title=title, body=body); return int(r["number"] if isinstance(r, Map) else r)
  def post_comment(self, repo: str, pr_number: int, body: str) -> None: self._f("post_comment", repo=repo, pr_number=pr_number, body=body)
  def current_actor(self) -> str: r = self._f("current_actor"); return str(r.get("actor") or "" if isinstance(r, Map) else r)
  def approve_pr(self, repo: str, pr_number: int, head_sha: str, body: str = "") -> None: self._f("approve_pr", repo=repo, pr_number=pr_number, head_sha=head_sha, body=body)
  def squash_merge(self, repo: str, pr_number: int, expected_head_sha: str) -> MergeOutcome:
    r = self._f("squash_merge", repo=repo, pr_number=pr_number, expected_head_sha=expected_head_sha)
    return MergeOutcome(bool(r["merged"]), str(r.get("merge_commit_oid") or ""), bool(r.get("drifted", False)), r.get("error"))
  def guard_rules(self) -> tuple: return _guard_rules(self._proc, self.kind)


class SubprocessTrackerAdapter:
  def __init__(self, proc: AppProcess, app_name: str) -> None: self._proc, self.kind = proc, app_name
  def extract_refs(self, text: str) -> list:
    r = self._proc.call("tracker.extract_refs", {"text": text})
    return [TaskRef(str(x.get("tracker_kind") or self.kind), str(x["key"]), str(x.get("raw") or x["key"])) for x in (r.get("refs") or [] if isinstance(r, Map) else r)]
  def validate_open(self, ref: TaskRef) -> TrackerValidation:
    r = self._proc.call("tracker.validate_open", {"ref": asdict(ref)})
    return TrackerValidation(bool(r["valid"]), str(r.get("state") or ""), r.get("error"))
  def ensure_plan_tickets(self, plan: Seq[TaskNode], staging_branch: str) -> PlanTicketMapping:
    r = self._proc.call("tracker.ensure_plan_tickets", {"plan": [asdict(t) for t in plan], "staging_branch": staging_branch})
    return PlanTicketMapping(str(r["parent_id"]), dict(r.get("slice_tickets") or {}), r["mode"])


class SubprocessReviewerAdapter:
  def __init__(self, proc: AppProcess, app_name: str, options: Map[str, Any] = ()) -> None:
    self._proc, self.kind, self.options = proc, app_name, dict(options)
  def evaluate(self, pr: PRSnapshot, context: ReviewEvalContext) -> ReviewerVerdict:
    ctx_p = {
      "repo": context.repo, "pr_number": context.pr_number, "head_sha": context.head_sha,
      "docs_only": context.docs_only, "is_rollup": context.is_rollup, "options": dict(self.options),
      "workspace": {"kind": context.config.workspace.kind, "options": dict(context.config.workspace.options)},
      "gates": {"allow_commit_status": context.config.gates.allow_commit_status, "reviewers": [{"kind": r.kind, "options": dict(r.options)} for r in context.config.gates.reviewers]},
    }
    r = self._proc.call("reviewer.evaluate", {"pr": _ser_pr(pr), "context": ctx_p})
    return ReviewerVerdict(r["status"], str(r.get("reason") or ""), frozenset(str(x) for x in (r.get("finding_commits") or ())), dict(r.get("health") or {}))
  def health(self, config: ProjectConfig) -> dict:
    r = self._proc.call("reviewer.health", {
      "repo": config.forge.repo, "options": dict(self.options),
      "workspace": {"kind": config.workspace.kind, "options": dict(config.workspace.options)},
      "gates": {"allow_commit_status": config.gates.allow_commit_status},
    })
    return dict(r) if isinstance(r, Map) else {}
  def format_rollup_bypass_marker(self, head_sha: str, slice_count: int) -> str | None:
    r = self._proc.call("reviewer.format_rollup_bypass_marker", {"head_sha": head_sha, "slice_count": slice_count})
    return r.get("marker") if isinstance(r, Map) else r


class AppHost:
  def __init__(self, home_dir: Path, *, project_root: Path | None = None, repo: str = "", default_branch: str = "main", state_dir: Path | None = None, projects_root: Path | None = None, timeout: float = 30.0, environ: Map[str, str] | None = None) -> None:
    self.home_dir, self.project_root, self.repo, self.default_branch = Path(home_dir), project_root, repo, default_branch
    self.state_dir, self.projects_root = state_dir or (self.home_dir / "state"), projects_root or (Path.home() / "Projects")
    self.timeout, self.environ, self._procs, self._lock = float(timeout), environ, {}, threading.Lock()

  def process(self, app_name: str, options: Map[str, Any] = ()) -> AppProcess:
    opts = dict(options or {}); key = (app_name, json.dumps(opts, sort_keys=True))
    with self._lock:
      if key in self._procs: return self._procs[key]
      try: le = trust.verify_installed_app(self.home_dir, app_name)
      except trust.TrustError as e: raise AppHostError(str(e), code=e.code) from e
      cmd, cwd, is_py = _build_command(self.home_dir, app_name, le)
      init_p = {
        "app": app_name,
        "config": {"repo": self.repo, "default_branch": self.default_branch, "project_root": str(self.project_root) if self.project_root else "", "options": opts},
        "env": {"home_dir": str(self.home_dir), "state_dir": str(self.state_dir), "projects_root": str(self.projects_root)},
      }
      proc = AppProcess(app_name, cmd, env=scrub_app_env(self.environ, is_python=is_py), cwd=cwd, init_params=init_p, timeout=self.timeout)
      self._procs[key] = proc; return proc

  def workspace_adapter(self, app_name: str, options: Map[str, Any] = ()) -> SubprocessWorkspaceAdapter: return SubprocessWorkspaceAdapter(self.process(app_name, options), app_name)
  def forge_adapter(self, app_name: str, options: Map[str, Any] = ()) -> SubprocessForgeAdapter: return SubprocessForgeAdapter(self.process(app_name, options), app_name)
  def tracker_adapter(self, app_name: str, options: Map[str, Any] = ()) -> SubprocessTrackerAdapter: return SubprocessTrackerAdapter(self.process(app_name, options), app_name)
  def reviewer_adapter(self, app_name: str, options: Map[str, Any] = ()) -> SubprocessReviewerAdapter: return SubprocessReviewerAdapter(self.process(app_name, options), app_name, options)

  def action_resolver(self, app_name: str, action: str) -> Callable[[StageHookEvent], HookOutcome]:
    proc = self.process(app_name)
    actions = proc.start().get("actions") or {}
    if action not in actions: actions = (proc.call("action.describe", {}) or {}).get("actions") or {}
    if action not in actions: raise AppHostError(f"unknown action {app_name}:{action}", code="APP_ERROR")
    meta = actions[action] if isinstance(actions[action], Map) else {}
    def _run(ev: StageHookEvent) -> HookOutcome:
      diff_text: str | None = None
      if ev.workspace is not None and ev.workspace_id:
        rd = ev.workspace.fs_diff(ev.project_root, ev.workspace_id, base_ref=f"origin/{ev.base_branch}" if ev.base_branch else None)
        if isinstance(rd, Map) and rd.get("diff") is not None: diff_text = str(rd["diff"])
      ev_p = {k: getattr(ev, k) for k in ("stage", "when", "repo", "workspace_id", "branch", "base_branch", "pr_number", "head_sha", "task_id", "session_id", "read_only")} | {"project_root": str(ev.project_root) if ev.project_root else None, "options": dict(ev.options), "verdict": asdict(ev.verdict) if ev.verdict is not None else None, "pr": _ser_pr(ev.pr) if isinstance(ev.pr, PRSnapshot) else None}
      r = proc.call("action.run", {"action": action, "event": ev_p, "diff_text": diff_text})
      vd = r.get("verdict") if isinstance(r, Map) else None
      gv = GateVerdict(int(vd["exit_code"]), str(vd["status"]), bool(vd.get("allow_admin", False)), str(vd.get("reason") or ""), dict(vd.get("details") or {})) if isinstance(vd, Map) else None
      return HookOutcome(str(r.get("decision") or "continue"), gv, str(r.get("reason") or ""))  # type: ignore[arg-type]
    _run.read_only = bool(meta.get("read_only", True))  # type: ignore[attr-defined]
    _run.mutating = bool(meta.get("mutating", False))  # type: ignore[attr-defined]
    return _run

  def harness_call(self, app_name: str, op: str, *, target_dir: Path | None = None, delivery_gate_bin: str = "delivery-gate", os_name: str | None = None) -> dict:
    r = self.process(app_name).call(f"harness.{op}", {"target_dir": str(target_dir) if target_dir else None, "delivery_gate_bin": delivery_gate_bin, "os_name": os_name or os.name})
    return dict(r) if isinstance(r, Map) else {"result": r}
  def harness_install(self, app_name: str, **kw: Any) -> dict: return self.harness_call(app_name, "install", **kw)
  def harness_check(self, app_name: str, **kw: Any) -> dict: return self.harness_call(app_name, "check", **kw)
  def harness_uninstall(self, app_name: str, **kw: Any) -> dict: return self.harness_call(app_name, "uninstall", **kw)

  def close(self) -> None:
    with self._lock: procs = list(self._procs.values()); self._procs.clear()
    for p in procs: p.close()
  def __enter__(self) -> AppHost: return self
  def __exit__(self, *_a: Any) -> None: self.close()
