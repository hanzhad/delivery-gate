"""JSON-over-stdio (api_version: 1) subprocess app host and port adapters."""
from __future__ import annotations

import json, os, queue, re, secrets, shutil, subprocess, sys, threading, time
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

_OS_BASE_ENV = frozenset({
  "PATH", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR",
  "DELIVERY_GATE_HOME", "PR_GATE_STATE_DIR",
  "SSH_AUTH_SOCK", "SYSTEMROOT", "COMSPEC",
})
_OS_BASE_PREFIXES = ("GIT_",)
_ALLOWED_CALLBACKS = frozenset({"host.forge_compare", "host.workspace_compare", "host.workspace_commit_log", "host.run_subagent"})
_PENDING = object()
_RPC_TL = threading.local()
_PY_RE = re.compile(r"^python(?:3(?:\.\d+)?)?(?:\.exe)?$", re.I)


def _format_infra_error(msg: str, *, code: str, app_name: str = "", source: str = "") -> str:
  if code not in ("TAMPER_DETECTED", "BLOCKED_INFRA") or "delivery-gate " in msg:
    return msg
  hint = trust.recovery_hint_for_app(app_name, source=source) if app_name else "Run 'delivery-gate setup'."
  return msg if msg.endswith(hint) else f"{msg}. {hint}"


class AppHostError(RuntimeError):
  def __init__(self, msg: str, *, code: str = "BLOCKED_INFRA", app_name: str = "", source: str = "") -> None:
    super().__init__(_format_infra_error(msg, code=code, app_name=app_name, source=source)); self.code = code


def _val_env(raw: Any, lbl: str) -> tuple[str, ...]:
  if isinstance(raw, (str, bytes)) or not isinstance(raw, Seq):
    raise AppHostError(f"bad {lbl}", code="TRUST_ERROR")
  out = []
  for x in raw:
    if not isinstance(x, str) or not x.strip(): raise AppHostError(f"bad {lbl}:{x!r}", code="TRUST_ERROR")
    out.append(x.strip().upper())
  return tuple(out)


def scrub_app_env(environ: Map[str, str] | None = None, *, is_python: bool = False, env_allowlist: Seq[str] | None = None, env_prefixes: Seq[str] | None = None) -> dict[str, str]:
  src = os.environ if environ is None else environ
  exact = _OS_BASE_ENV | (frozenset(_val_env(env_allowlist, "env_allowlist")) if env_allowlist is not None else frozenset())
  pfxs = _OS_BASE_PREFIXES + (_val_env(env_prefixes, "env_prefixes") if env_prefixes is not None else ())
  out = {k: v for k, v in src.items() if k.upper() in exact or (pfxs and k.upper().startswith(pfxs))}
  out["PYTHONUTF8"] = "1"
  out["PYTHONIOENCODING"] = "utf-8"
  if is_python: out["PYTHONDONTWRITEBYTECODE"] = "1"
  return out


def _read_app_manifest(home_dir: Path, app_name: str) -> dict[str, Any]:
  mp = home_dir / "apps" / app_name / "app.json"
  if not mp.is_file(): return {}
  try: mf = json.loads(mp.read_text(encoding="utf-8"))
  except (OSError, json.JSONDecodeError) as err: raise AppHostError(f"bad app.json:{app_name}:{err}") from err
  if not isinstance(mf, Map): raise AppHostError(f"bad app.json:{app_name}", code="TRUST_ERROR")
  return dict(mf)


def _python_exe() -> str:
  if not getattr(sys, "frozen", False) and Path(sys.executable).stem.lower().startswith("python"):
    return sys.executable
  if py := (shutil.which("python3") or shutil.which("python")): return py
  raise AppHostError("python interpreter not found for script app. Run 'delivery-gate doctor' or install Python 3.", code="BLOCKED_INFRA")


def _build_command(home_dir: Path, app_name: str, le: Map[str, Any]) -> tuple[list[str], Path, bool]:
  app_dir, mf, src = home_dir / "apps" / app_name, _read_app_manifest(home_dir, app_name), str(le.get("source") or "")
  rc = mf.get("command") if le.get("kind") == "script" else None
  if isinstance(rc, Seq) and not isinstance(rc, (str, bytes)) and rc:
    cmd = [str(x) for x in rc]
  else:
    ep = str(le.get("entrypoint") or "")
    if not ep: raise AppHostError(f"missing entrypoint:{app_name}", app_name=app_name, source=src)
    tgt = (app_dir / ep).resolve(strict=False)
    if not tgt.is_file() or app_dir.resolve(strict=False) not in tgt.parents:
      raise AppHostError(f"bad entrypoint:{app_name}:{ep}", code="TAMPER_DETECTED", app_name=app_name, source=src)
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
    self._lifecycle_lock, self._lock, self._rx_cond = threading.RLock(), threading.Lock(), threading.Condition()
    self._proc, self._q, self._nid, self._gen, self.metadata = None, queue.Queue(), 1, 0, {}
    self._pending: dict[int, dict[str, Any]] = {}
    self._pumping = False

  @staticmethod
  def _reader(pipe: Any, q: queue.Queue[str | None]) -> None:
    try:
      while line := pipe.readline(): q.put(line)
    finally: q.put(None)

  def _kill(self, *, expected_gen: int | None = None, err: AppHostError | None = None) -> None:
    with self._lifecycle_lock:
      if expected_gen is not None and self._gen != expected_gen: return
      proc, self._proc = self._proc, None
      if proc is not None:
        for fn in ("terminate", "kill"):
          if proc.poll() is not None: break
          try: getattr(proc, fn)(); proc.wait(timeout=0.5)
          except Exception: pass
        for p in (proc.stdin, proc.stdout, proc.stderr):
          if p is not None:
            try: p.close()
            except OSError: pass
      with self._rx_cond:
        fail = err or AppHostError(f"{self.app_name} terminated", app_name=self.app_name)
        for st in self._pending.values():
          if st["resp"] is _PENDING: st["resp"] = (False, fail)
        self._rx_cond.notify_all()

  def _abort_rpc(self, msg: str, *, code: str = "BLOCKED_INFRA", expected_gen: int | None = None) -> AppHostError:
    err = AppHostError(msg, code=code, app_name=self.app_name)
    with self._lifecycle_lock:
      self._kill(expected_gen=expected_gen, err=err)
    return err

  def _write_frame(self, payload: Map[str, Any]) -> None:
    frame = json.dumps(payload, separators=(",", ":")) + "\n"
    with self._lock:
      proc = self._proc
      if proc is None or proc.stdin is None or proc.poll() is not None:
        raise AppHostError(f"{self.app_name} not running", app_name=self.app_name)
      try: proc.stdin.write(frame); proc.stdin.flush()
      except OSError as err: raise AppHostError(f"write failed:{self.app_name}:{err}", app_name=self.app_name) from err

  def _match_cb_owner(self, cb_p: Map[str, Any], raw: Map[str, Any]) -> dict[str, Any] | None:
    pid = raw.get("parent_id") if "parent_id" in raw else cb_p.get("parent_id")
    if pid is not None:
      st = self._pending.get(pid)
      return st if (st is not None and st["handler"] is not None) else None
    cands = [st for st in self._pending.values() if st["handler"] is not None]
    if not cands: return None
    cb_wid = cb_p.get("workspace_id") or (cb_p["context"].get("workspace_id") if isinstance(cb_p.get("context"), Map) else None)
    if cb_wid:
      if wm := [st for st in cands if st["match_wid"] == cb_wid]: return wm[-1]
      if unscoped := [st for st in cands if not st["match_wid"]]: return unscoped[-1]
      return cands[-1] if len(cands) == 1 else None
    if cb_repo := cb_p.get("repo"):
      if rm := [st for st in cands if st["match_repo"] == cb_repo]: return rm[-1]
    return cands[-1] if len(cands) == 1 else None

  def _rpc(self, method: str, params: Map[str, Any], *, timeout: float | None = None, callback_handler: Callable[[str, Map[str, Any], float], Any] | None = None, max_callbacks: int = 16, callback_scope: Map[str, Any] | None = None) -> Any:
    eff, tl_dl, now = (self.timeout if timeout is None else float(timeout)), getattr(_RPC_TL, "deadline", None), time.monotonic()
    if tl_dl is not None:
      if tl_dl <= now: raise AppHostError(f"timeout:{self.app_name}:{method}")
      eff = min(eff, tl_dl - now)
    dl = now + max(0.0, eff)
    ev_m = params.get("event") if isinstance(params.get("event"), Map) else {}
    ctx_m = params.get("context") if isinstance(params.get("context"), Map) else {}
    sc_m = callback_scope if isinstance(callback_scope, Map) else {}
    state: dict[str, Any] = {
      "resp": _PENDING, "handler": callback_handler, "max_callbacks": max_callbacks, "cb_count": 0, "deadline": dl,
      "cb_q": queue.Queue(), "match_wid": sc_m.get("workspace_id") or params.get("workspace_id") or ev_m.get("workspace_id"),
      "match_repo": sc_m.get("repo") or params.get("repo") or ev_m.get("repo") or ctx_m.get("repo"),
    }

    need_kill, write_err = False, None
    with self._lock:
      proc, gen = self._proc, self._gen
      if proc is None or proc.stdin is None or proc.poll() is not None: need_kill, rid, q, pending = True, -1, self._q, self._pending
      else:
        rid = self._nid; self._nid += 1; q, pending = self._q, self._pending
        with self._rx_cond: pending[rid] = state
        frame = json.dumps({"api_version": 1, "id": rid, "method": method, "params": params}, separators=(",", ":")) + "\n"
        try: proc.stdin.write(frame); proc.stdin.flush()
        except OSError as err:
          with self._rx_cond: pending.pop(rid, None)
          write_err = err
    if need_kill: self._kill(expected_gen=gen); raise AppHostError(f"{self.app_name} not running")
    if write_err is not None: self._kill(expected_gen=gen); raise AppHostError(f"write failed:{self.app_name}:{write_err}") from write_err

    val: dict[str, Any] = {}
    try:
      while True:
        cb_item, timed_out = None, False
        with self._rx_cond:
          slot = state["resp"]
          if slot is not _PENDING:
            ok, out = slot
            if ok: val = out; break
            raise out
          if self._gen != gen: raise AppHostError(f"{self.app_name} terminated")
          try: cb_item = state["cb_q"].get_nowait()
          except queue.Empty:
            rem = dl - time.monotonic()
            if rem <= 0: timed_out = True
            elif self._pumping: self._rx_cond.wait(timeout=rem); continue
            else: self._pumping = True
        if timed_out: raise self._abort_rpc(f"timeout:{self.app_name}:{method}", expected_gen=gen)

        if cb_item is not None:
          cb_id, cb_m, cb_p = cb_item; state["cb_count"] += 1
          if state["cb_count"] > state["max_callbacks"]: raise self._abort_rpc(f"cb budget:{self.app_name}:{method}", code="CALLBACK_BUDGET_EXCEEDED", expected_gen=gen)
          if (rem_cb := dl - time.monotonic()) <= 0: raise self._abort_rpc(f"timeout:{self.app_name}:{method}", expected_gen=gen)
          if cb_m not in _ALLOWED_CALLBACKS: cb_frame: dict[str, Any] = {"api_version": 1, "id": cb_id, "ok": False, "error": {"code": "FORBIDDEN_CALLBACK", "message": f"forbidden:{cb_m}"}}
          else:
            prev_dl = getattr(_RPC_TL, "deadline", None)
            _RPC_TL.deadline = dl if prev_dl is None else min(prev_dl, dl)
            try: cb_frame = {"api_version": 1, "id": cb_id, "ok": True, "result": state["handler"](cb_m, cb_p, rem_cb)}
            except AppHostError as exc: cb_frame = {"api_version": 1, "id": cb_id, "ok": False, "error": {"code": exc.code, "message": str(exc)}}
            except Exception as exc: cb_frame = {"api_version": 1, "id": cb_id, "ok": False, "error": {"code": "CALLBACK_ERROR", "message": str(exc)}}
            finally: _RPC_TL.deadline = prev_dl
          if time.monotonic() > dl: raise self._abort_rpc(f"timeout:{self.app_name}:{method}", expected_gen=gen)
          try: self._write_frame(cb_frame)
          except AppHostError: self._kill(expected_gen=gen); raise
          continue

        unhandled_cb, bad_id = None, False
        try:
          try: raw = q.get(timeout=rem)
          except queue.Empty as err: raise self._abort_rpc(f"timeout:{self.app_name}:{method}", expected_gen=gen) from err
          if raw is None: raise self._abort_rpc(f"EOF:{self.app_name}:{method}", expected_gen=gen)
          try: resp = json.loads(raw)
          except ValueError as err: raise self._abort_rpc(f"bad JSON:{self.app_name}:{err}", expected_gen=gen) from err
          if not isinstance(resp, Map) or resp.get("api_version") != 1: raise self._abort_rpc(f"protocol error:{self.app_name}:{method}", expected_gen=gen)
          if "method" in resp:
            if "id" not in resp: raise self._abort_rpc(f"protocol error:{self.app_name}:{method}", expected_gen=gen)
            cb_m, cb_p = resp.get("method"), resp.get("params")
            cb_m_s, cb_p_m = (cb_m if isinstance(cb_m, str) else ""), (cb_p if isinstance(cb_p, Map) else {})
            with self._rx_cond:
              if self._gen != gen: raise AppHostError(f"{self.app_name} terminated")
              if (owner := self._match_cb_owner(cb_p_m, resp)) is not None: owner["cb_q"].put((resp["id"], cb_m_s, cb_p_m)); self._rx_cond.notify_all()
              else: unhandled_cb = (resp["id"], cb_m_s)
          else:
            resp_id = resp.get("id")
            with self._rx_cond:
              if self._gen != gen: raise AppHostError(f"{self.app_name} terminated")
              target = pending.get(resp_id)
              if target is None or target["resp"] is not _PENDING: bad_id = True
              else: target["resp"] = (True, resp); self._rx_cond.notify_all()
        finally:
          with self._rx_cond:
            if self._gen == gen: self._pumping = False; self._rx_cond.notify_all()
        if bad_id: raise self._abort_rpc(f"protocol error:{self.app_name}:{method}", expected_gen=gen)
        if unhandled_cb is not None:
          cb_id, cb_m = unhandled_cb
          try: self._write_frame({"api_version": 1, "id": cb_id, "ok": False, "error": {"code": "FORBIDDEN_CALLBACK", "message": f"forbidden:{cb_m}"}})
          except AppHostError: self._kill(expected_gen=gen); raise
    finally:
      with self._rx_cond: pending.pop(rid, None)

    if not val.get("ok"):
      eo = val.get("error") if isinstance(val.get("error"), Map) else {}
      raise AppHostError(str(eo.get("message") or f"{method} failed"), code=str(eo.get("code") or "APP_ERROR"), app_name=self.app_name)
    return val.get("result")

  def start(self) -> dict:
    with self._lifecycle_lock: return self._ensure()

  def _ensure(self) -> dict:
    with self._lifecycle_lock:
      if self._proc is not None and self._proc.poll() is None: return self.metadata
      self._kill()
      q: queue.Queue[str | None] = queue.Queue()
      self._q, self._nid, self.metadata = q, 1, {}
      with self._rx_cond:
        self._gen += 1
        self._pending, self._pumping = {}, False
      try:
        self._proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace", bufsize=1, env=self.env, cwd=str(self.cwd))
      except OSError as err: raise AppHostError(f"spawn failed:{self.app_name}:{err}", app_name=self.app_name) from err
      try:
        threading.Thread(target=self._reader, args=(self._proc.stdout, q), daemon=True).start()
        res = self._rpc("initialize", self.init_params)
        if not isinstance(res, Map): raise AppHostError(f"bad initialize:{self.app_name}", app_name=self.app_name)
      except BaseException:
        self._kill(); raise
      self.metadata = dict(res); return self.metadata

  def call(
    self,
    method: str,
    params: Map[str, Any] | None = None,
    *,
    timeout: float | None = None,
    callback_handler: Callable[[str, Map[str, Any], float], Any] | None = None,
    max_callbacks: int = 16,
    callback_scope: Map[str, Any] | None = None,
  ) -> Any:
    self._ensure()
    return self._rpc(method, dict(params or {}), timeout=timeout, callback_handler=callback_handler, max_callbacks=max_callbacks, callback_scope=callback_scope)

  def close(self) -> None:
    with self._lifecycle_lock:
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
_to_lease = lambda d: WorkspaceLease(_s(d["workspace_id"]), Path(_s(d.get("project_root"), ".")), _s(d.get("holder")), _s(d.get("session_sha256")), _s(d.get("branch")), _s(d.get("state"), "active"), Path(_s(d["workspace_path"])) if d.get("workspace_path") else None)  # type: ignore[arg-type]
_ser_pr = asdict
def _ser_gctx(ctx: Any) -> dict:
  if ctx is None: return {}
  return {
    "session_id": getattr(ctx, "session_id", ""), "is_coordinator": bool(getattr(ctx, "is_coordinator", False)),
    **{k: (str(v) if (v := getattr(ctx, k, None)) else None) for k in ("project_root", "state_dir", "cwd", "home_dir")},
    "root_session_id": getattr(ctx, "root_session_id", ""),
    "staging_branches": list(getattr(ctx, "staging_branches", ())), "protected_paths": list(getattr(ctx, "protected_paths", ())),
    "writable_roots": list(getattr(ctx, "writable_roots", ())), "read_only_tools": list(getattr(ctx, "read_only_tools", ())),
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
  def commit_log(self, pr: Path, wid: str, *, base_ref: str | None = None) -> tuple[CommitInfo, ...]:
    r = self._w("commit_log", pr, wid, base_ref=base_ref)
    return tuple(CommitInfo(_s(c["sha"]), _s(c.get("message")), tuple(_s(p) for p in (c.get("parents") or ()))) for c in (r.get("commits") or [] if isinstance(r, Map) else r))
  def compare_commits(self, pr: Path, wid: str, base_oid: str, head_oid: str) -> tuple[ChangedFile, ...]:
    r = self._w("compare_commits", pr, wid, base_oid=base_oid, head_oid=head_oid)
    return tuple(_to_cf(x) for x in (r.get("files") or [] if isinstance(r, Map) else r))
  def fetch(self, pr: Path, wid: str, ref: str, *, remote: str = "origin") -> None: self._w("fetch", pr, wid, ref=ref, remote=remote)
  def checkout(self, pr: Path, wid: str, branch: str, *, start_point: str | None = None, create: bool = False) -> None: self._w("checkout", pr, wid, branch=branch, start_point=start_point, create=create)
  def is_ancestor(self, pr: Path, wid: str, ancestor_ref: str, descendant_ref: str = "HEAD") -> bool:
    r = self._w("is_ancestor", pr, wid, ancestor_ref=ancestor_ref, descendant_ref=descendant_ref)
    return bool(r["is_ancestor"] if "is_ancestor" in r else r.get("ancestor", False)) if isinstance(r, Map) else bool(r)
  def rebase(self, pr: Path, wid: str, onto_ref: str) -> ExecResult:
    r = self._w("rebase", pr, wid, onto_ref=onto_ref); return ExecResult(int(r["exit_code"]), str(r.get("stdout") or ""), str(r.get("stderr") or ""))
  def push(self, pr: Path, wid: str, branch: str, *, remote: str = "origin", force_with_lease: bool = False) -> None: self._w("push", pr, wid, branch=branch, remote=remote, force_with_lease=force_with_lease)
  def park(self, project_root: Path, workspace_id: str, holder: str, reason: str | None = None) -> WorkspaceLease: return _to_lease(self._w("park", project_root, workspace_id, holder=holder, reason=reason))
  def release(self, project_root: Path, workspace_id: str, holder: str, discard: bool = False) -> None: self._w("release", project_root, workspace_id, holder=holder, discard=discard)
  def guard_rules(self) -> tuple: return _guard_rules(self._proc, self.kind)
  def writable_roots(self, project_root: Path) -> tuple[Path, ...]:
    try:
      r = self._proc.call("workspace.writable_roots", {"project_root": str(project_root)})
    except AppHostError as err:
      if err.code in ("UNKNOWN_METHOD", "METHOD_NOT_FOUND", "NOT_IMPLEMENTED") or (
        err.code == "APP_ERROR" and "unknown method" in str(err).lower()
      ):
        return ()
      raise
    raw = (r.get("writable_roots") if "writable_roots" in r else r.get("roots")) if isinstance(r, Map) else r
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Seq):
      return ()
    return tuple(Path(str(x)) for x in raw if str(x or "").strip())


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


def _ser_task(task: Any) -> dict[str, Any] | None:
  if task is None: return None
  g = task.get if isinstance(task, Map) else (lambda k, d=None: getattr(task, k, d))
  return {
    "task_id": str(g("task_id", "") or ""), "title": str(g("title", "") or ""), "problem": str(g("problem", "") or ""),
    "boundaries": [str(x) for x in (g("boundaries", ()) or ())],
    "acceptance_criteria": [str(x) for x in (g("acceptance_criteria", ()) or ())],
    "test_command": str(g("test_command", "") or ""),
  }


def _forge_compare_cb(forge: Any, default_repo: str) -> Callable[[str, Map[str, Any], float], Any]:
  def _cb(method: str, params: Map[str, Any], _rem: float) -> Any:
    if method != "host.forge_compare": raise AppHostError(f"forbidden:{method}", code="FORBIDDEN_CALLBACK")
    repo, bo, ho = str(params.get("repo") or default_repo), str(params.get("base_oid") or ""), str(params.get("head_oid") or "")
    if not (repo and bo and ho): raise AppHostError("missing repo/base_oid/head_oid", code="INVALID_PARAMS")
    return {"files": [asdict(f) for f in forge.compare_commits(repo, bo, ho)]}
  return _cb


def _hook_cb(ev: StageHookEvent, default_forge: Any) -> Callable[[str, Map[str, Any], float], Any]:
  def _cb(method: str, params: Map[str, Any], _rem: float) -> Any:
    if method == "host.forge_compare":
      fg = ev.forge if ev.forge is not None else default_forge
      if fg is None: raise AppHostError("forge unavailable", code="FORBIDDEN_CALLBACK")
      return _forge_compare_cb(fg, ev.repo)(method, params, _rem)
    if method in ("host.workspace_compare", "host.workspace_commit_log"):
      if ev.workspace is None or not ev.workspace_id: raise AppHostError("workspace unavailable", code="FORBIDDEN_CALLBACK")
      wid = str(params.get("workspace_id") or ev.workspace_id)
      if wid != ev.workspace_id: raise AppHostError("workspace_id mismatch", code="FORBIDDEN_CALLBACK")
      if method == "host.workspace_compare":
        b, h = str(params.get("base_oid") or ""), str(params.get("head_oid") or "")
        if not (b and h): raise AppHostError("missing base_oid/head_oid", code="INVALID_PARAMS")
        return {"files": [asdict(f) for f in ev.workspace.compare_commits(ev.project_root, wid, b, h)]}
      br = params["base_ref"] if "base_ref" in params else (ev.base_branch or None)
      return {"commits": [asdict(c) for c in ev.workspace.commit_log(ev.project_root, wid, base_ref=br)]}
    if method == "host.run_subagent":
      if (runner := getattr(ev, "subagent_runner", None)) is None: raise AppHostError("subagent_runner unavailable", code="FORBIDDEN_CALLBACK")
      if (ro_raw := params.get("read_only")) is not None and not isinstance(ro_raw, bool): raise AppHostError("read_only must be bool", code="INVALID_PARAMS")
      if ev.read_only and ro_raw is not True: raise AppHostError("read_only violation", code="FORBIDDEN_CALLBACK")
      ro, role, prompt = bool(ro_raw) if ro_raw is not None else False, str(params.get("role") or "").strip(), str(params.get("prompt") or "")
      if not (role and prompt): raise AppHostError("missing role/prompt", code="INVALID_PARAMS")
      ctx = dict(params.get("context") or {}) if isinstance(params.get("context"), Map) else {}
      imp_s = str(getattr(ev, "implementer_session", "") or "")
      hs = str(params.get("hook_session") or params.get("session_id") or ctx.get("session_id") or "").strip() or f"hook-{secrets.token_hex(6)}"
      if (imp_s and hs == imp_s) or (ev.session_id and hs == ev.session_id): raise AppHostError("session collision", code="SESSION_ISOLATION_ERROR")
      ctx["session_id"] = hs
      return {"output": str(runner.run_agent(role, prompt, read_only=ro, context=ctx)), "hook_session": hs}
    raise AppHostError(f"forbidden:{method}", code="FORBIDDEN_CALLBACK")
  return _cb


class SubprocessReviewerAdapter:
  def __init__(self, proc: AppProcess, app_name: str, options: Map[str, Any] = (), *, forge: Any = None, forge_provider: Callable[[], Any] | None = None, manifest: Map[str, Any] | None = None, binding_id: str | None = None) -> None:
    self._proc, self.kind, self.options = proc, app_name, dict(options)
    self._forge, self._forge_provider = forge, forge_provider
    self._manifest = dict(manifest or {})
    self.id = binding_id or app_name
  def _meta_val(self, key: str, default: Any) -> Any:
    if key in self.options: return self.options[key]
    if key in self._manifest: return self._manifest[key]
    meta = self._proc.start()
    if isinstance(meta, Map) and key in meta: return meta[key]
    return default
  @property
  def priority(self) -> int: return int(self._meta_val("priority", 100))
  @property
  def run_last(self) -> bool: return bool(self._meta_val("run_last", False))
  @property
  def evaluates_on_findings(self) -> bool: return bool(self._meta_val("evaluates_on_findings", False))
  @property
  def counts_toward_breaker(self) -> bool: return bool(self._meta_val("counts_toward_breaker", False))
  def evaluate(self, pr: PRSnapshot, context: ReviewEvalContext) -> ReviewerVerdict:
    base_sha = getattr(context, "base_sha", "") or pr.base_sha
    ctx_p = {
      "repo": context.repo,
      "pr_number": context.pr_number,
      "head_sha": context.head_sha,
      "base_sha": base_sha,
      "is_rollup": context.is_rollup,
      "finding_commits": list(getattr(context, "finding_commits", ()) or ()),
      "active_apps": list(getattr(context, "active_apps", ()) or ()),
      "options": dict(self.options),
    }
    fg = self._forge if self._forge is not None else (self._forge_provider() if self._forge_provider else None)
    r = self._proc.call("reviewer.evaluate", {"pr": _ser_pr(pr), "context": ctx_p}, callback_handler=_forge_compare_cb(fg, context.repo) if fg is not None else None)
    rm = r if isinstance(r, Map) else {}
    vs_raw = rm.get("verdict_status")
    verdict_status = str(vs_raw).strip() if vs_raw is not None and str(vs_raw).strip() else None
    owner_causes = tuple(str(x).strip() for x in (rm.get("owner_causes") or ()) if str(x).strip())
    receipt_eligible = bool(rm.get("receipt_eligible", True))
    details = dict(rm["details"]) if isinstance(rm.get("details"), Map) else {}
    return ReviewerVerdict(
      rm["status"],
      str(rm.get("reason") or ""),
      frozenset(str(x) for x in (rm.get("finding_commits") or ())),
      dict(rm.get("health") or {}),
      verdict_status=verdict_status,
      owner_causes=owner_causes,
      receipt_eligible=receipt_eligible,
      details=details,
    )
  def health(self, config: ProjectConfig) -> dict:
    r = self._proc.call("reviewer.health", {
      "repo": config.repo,
      "default_branch": config.default_branch,
      "pr_gate_required": config.gates.pr_gate_required,
      "options": dict(self.options),
      "active_apps": [b.app for b in config.apps if b.enabled],
    })
    return dict(r) if isinstance(r, Map) else {}
  def format_rollup_bypass_marker(self, head_sha: str, slice_count: int) -> str | None:
    r = self._proc.call("reviewer.format_rollup_bypass_marker", {"head_sha": head_sha, "slice_count": slice_count})
    return r.get("marker") if isinstance(r, Map) else r


class AppHost:
  def __init__(self, home_dir: Path, *, project_root: Path | None = None, repo: str = "", default_branch: str = "main", state_dir: Path | None = None, timeout: float = 30.0, environ: Map[str, str] | None = None) -> None:
    self.home_dir, self.project_root, self.repo, self.default_branch = Path(home_dir), project_root, repo, default_branch
    self.state_dir = state_dir or (self.home_dir / "state")
    self.timeout, self.environ, self._procs, self._lock, self._forge = float(timeout), environ, {}, threading.Lock(), None

  def process(self, app_name: str, options: Map[str, Any] = ()) -> AppProcess:
    opts = dict(options or {}); key = (app_name, json.dumps(opts, sort_keys=True))
    with self._lock:
      if key in self._procs: return self._procs[key]
      try: le = trust.verify_installed_app(self.home_dir, app_name)
      except trust.TrustError as e: raise AppHostError(str(e), code=e.code, app_name=app_name) from e
      mf = _read_app_manifest(self.home_dir, app_name)
      cmd, cwd, is_py = _build_command(self.home_dir, app_name, le)
      env = scrub_app_env(self.environ, is_python=is_py, env_allowlist=mf.get("env_allowlist"), env_prefixes=mf.get("env_prefixes"))
      init_p = {
        "app": app_name,
        "config": {"repo": self.repo, "default_branch": self.default_branch, "project_root": str(self.project_root) if self.project_root else "", "options": opts},
        "env": {"home_dir": str(self.home_dir), "state_dir": str(self.state_dir)},
      }
      proc = AppProcess(app_name, cmd, env=env, cwd=cwd, init_params=init_p, timeout=self.timeout)
      self._procs[key] = proc; return proc

  def workspace_adapter(self, app_name: str, options: Map[str, Any] = ()) -> SubprocessWorkspaceAdapter: return SubprocessWorkspaceAdapter(self.process(app_name, options), app_name)
  def forge_adapter(self, app_name: str, options: Map[str, Any] = ()) -> SubprocessForgeAdapter:
    fg = SubprocessForgeAdapter(self.process(app_name, options), app_name); self._forge = fg; return fg
  def tracker_adapter(self, app_name: str, options: Map[str, Any] = ()) -> SubprocessTrackerAdapter: return SubprocessTrackerAdapter(self.process(app_name, options), app_name)
  def reviewer_adapter(self, app_name: str, options: Map[str, Any] = (), *, forge: Any = None, binding_id: str | None = None) -> SubprocessReviewerAdapter:
    proc = self.process(app_name, options)
    mf = _read_app_manifest(self.home_dir, app_name)
    return SubprocessReviewerAdapter(proc, app_name, options, forge=forge, forge_provider=lambda: self._forge, manifest=mf, binding_id=binding_id)
  def guard_rules(self, app_name: str, options: Map[str, Any] = ()) -> tuple[CommandGuardRule, ...]:
    return _guard_rules(self.process(app_name, options), app_name)
  def collect_guard_rules(self, apps: Seq[Any]) -> tuple[CommandGuardRule, ...]:
    out: list[CommandGuardRule] = []
    for item in apps:
      if isinstance(item, str):
        app_name, opts = item, ()
      elif isinstance(item, tuple) and len(item) == 2:
        app_name, opts = item[0], item[1]
      else:
        if not getattr(item, "enabled", True): continue
        prov = getattr(item, "provides", ())
        if prov and "guard" not in prov: continue
        app_name, opts = item.app, item.options
      out.extend(self.guard_rules(app_name, opts))
    return tuple(out)

  def action_resolver(self, app_name: str, action: str) -> Callable[[StageHookEvent], HookOutcome]:
    proc = self.process(app_name)
    actions = proc.start().get("actions") or {}
    if action not in actions: actions = (proc.call("action.describe", {}) or {}).get("actions") or {}
    if action not in actions: raise AppHostError(f"unknown action {app_name}:{action}", code="APP_ERROR")
    meta = actions[action] if isinstance(actions[action], Map) else {}
    def _run(ev: StageHookEvent) -> HookOutcome:
      diff_text: str | None = None
      if ev.workspace is not None and ev.workspace_id:
        rd = ev.workspace.fs_diff(ev.project_root, ev.workspace_id, base_ref=ev.base_branch or None)
        if isinstance(rd, Map) and rd.get("diff") is not None: diff_text = str(rd["diff"])
      ev_p = {k: getattr(ev, k) for k in ("stage", "when", "repo", "workspace_id", "branch", "base_branch", "pr_number", "head_sha", "task_id", "session_id", "read_only")} | {"project_root": str(ev.project_root) if ev.project_root else None, "options": dict(ev.options), "verdict": asdict(ev.verdict) if ev.verdict is not None else None, "pr": _ser_pr(ev.pr) if isinstance(ev.pr, PRSnapshot) else None, "task": _ser_task(getattr(ev, "task", None))}
      r = proc.call("action.run", {"action": action, "event": ev_p, "diff_text": diff_text}, callback_handler=_hook_cb(ev, self._forge))
      vd = r.get("verdict") if isinstance(r, Map) else None
      gv = GateVerdict(int(vd["exit_code"]), str(vd["status"]), bool(vd.get("allow_admin", False)), str(vd.get("reason") or ""), dict(vd.get("details") or {})) if isinstance(vd, Map) else None
      return HookOutcome(str(r.get("decision") or "continue"), gv, str(r.get("reason") or ""))  # type: ignore[arg-type]
    _run.read_only = bool(meta.get("read_only", True))  # type: ignore[attr-defined]
    _run.mutating = bool(meta.get("mutating", False))  # type: ignore[attr-defined]
    return _run

  def run_mcp_action(
    self,
    app_name: str,
    action: str,
    arguments: Map[str, Any],
    *,
    mode: str = "ro",
    session_id: str | None = None,
    tool_name: str = "",
  ) -> dict[str, Any]:
    if mode not in ("ro", "rw"): raise AppHostError(f"bad mode:{mode!r}", code="INVALID_ARGS")
    proc = self.process(app_name)
    actions = proc.start().get("actions") or {}
    if action not in actions: actions = (proc.call("action.describe", {}) or {}).get("actions") or {}
    if action not in actions: raise AppHostError(f"unknown action {app_name}:{action}", code="APP_ERROR")
    meta = actions[action] if isinstance(actions[action], Map) else {}
    if mode == "ro" and (meta.get("mutating") is True or meta.get("read_only") is False):
      raise AppHostError(f"mutating action forbidden in ro mode: {app_name}:{action}", code="FORBIDDEN_TOOL_MODE")
    wid = str(arguments.get("workspace_id") or "")
    ev_p = {
      "stage": "mcp_tool", "when": "before", "repo": self.repo,
      "project_root": str(self.project_root) if self.project_root else None,
      "workspace_id": wid, "session_id": session_id, "read_only": mode == "ro",
      "options": {"tool": tool_name or action, "arguments": dict(arguments)},
    }
    cb = _hook_cb(StageHookEvent("mcp_tool", "before", project_root=self.project_root, repo=self.repo, workspace_id=wid, session_id=session_id, read_only=(mode == "ro")), self._forge) if self._forge is not None else None
    r = proc.call("action.run", {"action": action, "event": ev_p, "arguments": dict(arguments)}, callback_handler=cb)
    out = dict(r) if isinstance(r, Map) else {"ok": True, "result": r}
    out.setdefault("ok", True)
    return out

  def harness_call(self, app_name: str, op: str, *, target_dir: Path | None = None, delivery_gate_bin: str = "delivery-gate", os_name: str | None = None) -> dict:
    r = self.process(app_name).call(f"harness.{op}", {"target_dir": str(target_dir) if target_dir else None, "delivery_gate_bin": delivery_gate_bin, "os_name": os_name or os.name})
    return dict(r) if isinstance(r, Map) else {"result": r}
  def harness_install(self, app_name: str, **kw: Any) -> dict: return self.harness_call(app_name, "install", **kw)
  def harness_check(self, app_name: str, **kw: Any) -> dict: return self.harness_call(app_name, "check", **kw)
  def harness_uninstall(self, app_name: str, **kw: Any) -> dict: return self.harness_call(app_name, "uninstall", **kw)
  def harness_sync_rules(
    self,
    app_name: str,
    *,
    project_root: Path,
    rules: Seq[Map[str, Any]] = (),
    active_apps: Seq[str] = (),
    delivery_gate_bin: str = "delivery-gate",
    os_name: str | None = None,
  ) -> dict:
    r = self.process(app_name).call(
      "harness.sync_rules",
      {
        "project_root": str(project_root),
        "rules": [dict(x) for x in rules],
        "active_apps": [str(x) for x in active_apps],
        "delivery_gate_bin": delivery_gate_bin,
        "os_name": os_name or os.name,
      },
    )
    return dict(r) if isinstance(r, Map) else {"result": r}

  def close(self) -> None:
    with self._lock: procs = list(self._procs.values()); self._procs.clear()
    for p in procs: p.close()
  def __enter__(self) -> AppHost: return self
  def __exit__(self, *_a: Any) -> None: self.close()
