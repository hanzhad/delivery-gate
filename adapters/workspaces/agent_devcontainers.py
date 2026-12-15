"""WorkspacePort adapter for agent-devcontainers-orchestrator Operator JSON API."""
from __future__ import annotations

import json, os, re, secrets, shlex, shutil
from pathlib import Path, PurePath, PurePosixPath
from typing import Any, Mapping, Sequence

from adapters.workspaces import CGR, ER, GD, WL, _BP, _cr, _es, _mw, _ne, _nl, _nm, _rp, _ss
from core.state_store import is_path_link

_DE = "devcontainer-orchestrator"
_MK = ("/ideaprojects/", "/projects/", "/repos/", "/workspace/", "/workspaces/")
_WD, _OR, _CN = re.compile(r"^[a-zA-Z]:"), re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$"), re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_H64, _LT = re.compile(r"\b[0-9a-fA-F]{64}\b"), re.compile(r'(["\']?lease_token["\']?\s*[:=]\s*["\']?)([0-9a-fA-F]{64}|[^\s"\',}]+)(["\']?)', re.I)
_SAFE_TOK, _TR = re.compile(r"[^A-Za-z0-9._-]+"), frozenset({"local", "docker", "wsl", "ssh"})
_WSL_ERR = ("dockerdesktoplinuxengine", "cannot connect to the docker daemon", "the system cannot find the file specified")
_ST = {"active": "active", "creating": "active", "parked": "parked", "releasing": "released", "evicting": "released", "removed": "released", "failed": "released"}


def _red(text: str, sec: str | None = None) -> str:
  out = text.replace(sec, "[REDACTED]") if sec else text
  return _H64.sub("[REDACTED]", _LT.sub(r"\1[REDACTED]\3", out))


def _sm(sid: str, wid: str | None) -> bool:
  return not wid or sid == wid or sid.endswith(f"-{wid}") or f"-{wid}-" in sid


def _is_posix_root(v: str) -> bool:
  return bool(v) and "\\" not in v and not _WD.match(v) and not v.startswith("//") and (v == "~" or v.startswith(("~/", "/")))


def _parse_remote_root(raw: Any) -> PurePosixPath | None:
  if raw is None: return None
  if not isinstance(raw, (str, PurePosixPath)): raise ValueError(f"bad remote_project_root:{raw!r}")
  v = str(raw).strip()
  if not _is_posix_root(v) or ".." in v.split("/") or _BP.match(v): raise ValueError(f"bad remote_project_root:{raw!r}")
  return PurePosixPath(v)


def _remote_quote(arg: str) -> str:
  if arg == "~": return '"$HOME"'
  if arg.startswith("~/"): return '"$HOME"/' + shlex.quote(arg[2:]) if arg[2:] else '"$HOME"/'
  return shlex.quote(arg)


def _grep_item(item: Any) -> dict[str, Any]:
  if isinstance(item, Mapping): return {"path": str(item.get("path") or ""), "line": int(item.get("line", 0)), "text": str(item.get("text") or "")}
  p = str(item).split(":", 2)
  return {"path": p[0], "line": int(p[1]), "text": p[2]} if len(p) == 3 and p[1].isdigit() else {"path": "", "line": 0, "text": str(item)}


def _slot_branch(slot: Mapping[str, Any]) -> str:
  if br := str(slot.get("branch") or "").strip(): return br
  bs = slot.get("branches")
  if isinstance(bs, Mapping): return next((str(v) for v in bs.values() if isinstance(v, str) and v.strip()), "")
  return next((str(r["branch"]).strip() for r in (slot.get("repos") or ()) if isinstance(r, Mapping) and str(r.get("branch") or "").strip()), "")


def _resolve_tr(tr_in: str | None, ssh_in: str | None) -> tuple[str, str]:
  tr = (tr_in or os.getenv("AGENT_DEVCONTAINERS_TRANSPORT") or "").strip().lower()
  ssh = (ssh_in or os.getenv("AGENT_DEVCONTAINERS_SSH_TARGET") or "").strip()
  if tr:
    if tr not in _TR: raise ValueError(f"unsupported transport:{tr_in!r}")
    if tr == "ssh":
      if not ssh: raise ValueError("ssh_target is required for ssh transport")
      return tr, ssh
    return tr, ("local" if tr == "local" else "")
  low = ssh.lower()
  if low == "local": return "local", "local"
  if low == "wsl": return "wsl", ""
  if low == "docker" or not ssh: return "docker", ""
  return "ssh", ssh


def _fchmod(fd: int, mode: int) -> None:
  if (fn := getattr(os, "fchmod", None)) is not None: fn(fd, mode)


class AgentDevcontainersWorkspace:
  """WorkspacePort adapter over devcontainer-orchestrator operator JSON API (local | docker | wsl | ssh)."""

  def __init__(self, *, transport: str | None = None, ssh_target: str | None = None, engine_container: str | None = None, engine_bin: str = _DE, projects_root: str | Path | None = None, remote_project_root: str | PurePosixPath | None = None, state_dir: str | Path | None = None, config: Any = None, runner: Any = None) -> None:
    self.transport, self.ssh_target = _resolve_tr(transport, ssh_target)
    ec = (engine_container or os.getenv("DEVCONTAINER_ORCHESTRATOR_CONTAINER") or _DE).strip()
    if not _CN.fullmatch(ec): raise ValueError(f"bad engine_container:{engine_container!r}")
    eb = str(engine_bin or _DE).strip()
    if not eb or any(c.isspace() or c == "\x00" for c in eb): raise ValueError(f"bad engine_bin:{engine_bin!r}")
    if self.transport == "ssh" and (not self.ssh_target or self.ssh_target.startswith("-") or any(c.isspace() or c == "\x00" for c in self.ssh_target)):
      raise ValueError(f"bad ssh_target:{ssh_target!r}")
    self.engine_container, self.engine_bin, self._runner, self._cfg = ec, eb, runner, config
    self.remote_project_root = _parse_remote_root(remote_project_root)
    raw = str(projects_root).strip() if projects_root is not None else ""
    if self.transport == "local": self.projects_root: PurePath = Path(raw or "~/Projects").expanduser()
    else:
      norm = raw.replace("\\", "/") if raw else "/projects"
      self.projects_root = PurePosixPath("/projects" if (not norm or _WD.match(norm) or norm.startswith("//")) else norm)
    self._state_dir = Path(state_dir).expanduser() if state_dir is not None else None
    self._tokens_dir = (self._state_dir / "agent-devcontainers-tokens") if self._state_dir is not None else None
    self._lease_tokens: dict[str, str] = {}

  @classmethod
  def from_config(cls, config: Any, env: Any) -> AgentDevcontainersWorkspace:
    o = config.workspace.options
    for k in ("transport", "ssh_target", "engine_container", "engine_bin", "remote_project_root"):
      if o.get(k) is not None and not isinstance(o.get(k), str): raise ValueError(f"bad {k}:{o.get(k)!r}")
    tr_val, _ = _resolve_tr(o.get("transport"), o.get("ssh_target"))
    pr = str(o.get("projects_root") or "").strip()
    if not pr:
      ov = str(getattr(env, "projects_root_override", "") or "").strip()
      pr = str(env.projects_root) if tr_val == "local" else (ov if _is_posix_root(ov) else "/projects")
    return cls(transport=o.get("transport"), ssh_target=o.get("ssh_target"), engine_container=o.get("engine_container"), engine_bin=o.get("engine_bin") or _DE, projects_root=pr, remote_project_root=o.get("remote_project_root"), state_dir=getattr(env, "state_dir", None), config=config)

  def resolve_project_root(self, raw_path: str) -> Path:
    if "\x00" in raw_path: raise ValueError(f"disallowed:{raw_path!r}")
    n = _cr(raw_path)
    if self.transport != "local" and self.remote_project_root is not None: return self.remote_project_root  # type: ignore[return-value]
    lo, b = n.lower().rstrip("/"), _nl(self.projects_root)
    if lo == b: return self.projects_root  # type: ignore[return-value]
    if lo.startswith(b + "/"): return self.projects_root / n[len(b) + 1 :].strip("/")  # type: ignore[return-value]
    best = max(((idx, len(mk)) for mk in _MK if (idx := lo.rfind(mk)) >= 0), default=(-1, 0))
    if best[0] >= 0 and (tail := n[best[0] + best[1] :].strip("/")): return self.projects_root / tail  # type: ignore[return-value]
    if _OR.fullmatch(n): return (Path(n) if self.transport == "local" else PurePosixPath(n))  # type: ignore[return-value]
    if self.transport == "local": return ((self.projects_root / n.strip("/")) if not n.startswith(("/", "~")) and not _WD.match(n) else Path(n).expanduser())  # type: ignore[return-value]
    if _WD.match(n):
      if not (t := n.split(":", 1)[1].strip("/")): raise ValueError(f"disallowed:{raw_path!r}")
      return self.projects_root / PurePosixPath(t).name  # type: ignore[return-value]
    return (PurePosixPath(n) if n.startswith(("/", "~")) else (self.projects_root / n.strip("/")))  # type: ignore[return-value]

  def _r(self, p: Path | str) -> PurePath: return self.resolve_project_root(str(p))

  def _parg(self, p: Path | str) -> str:
    root = self._r(p)
    return root.as_posix() if isinstance(root, PurePosixPath) or (isinstance(root, Path) and not root.is_absolute()) else str(root)

  def _token_file(self, wid: str) -> Path | None:
    if self._tokens_dir is None: return None
    if not (slug := _SAFE_TOK.sub("__", wid.strip()).replace("..", "_").strip("._")): raise ValueError(f"bad workspace_id:{wid!r}")
    return self._tokens_dir / f"{slug}.token"

  def _save_token(self, wid: str, tok: str) -> None:
    if not tok: return
    self._lease_tokens[wid] = tok
    if (tf := self._token_file(wid)) is None: return
    assert self._tokens_dir is not None and self._state_dir is not None
    if is_path_link(self._state_dir) or is_path_link(self._tokens_dir) or is_path_link(tf): raise PermissionError(f"symlink:{tf}")
    self._tokens_dir.mkdir(parents=True, exist_ok=True); os.chmod(self._tokens_dir, 0o700)
    tmp = self._tokens_dir / f".tok-{os.getpid()}-{secrets.token_hex(6)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
      with os.fdopen(fd, "w", encoding="utf-8") as fh: _fchmod(fh.fileno(), 0o600); fh.write(tok + "\n"); fh.flush()
      os.replace(tmp, tf)
    except BaseException:
      if tmp.exists(): tmp.unlink()
      raise

  def _load_token(self, wid: str) -> str:
    if tok := self._lease_tokens.get(wid): return tok
    if (tf := self._token_file(wid)) is not None and not is_path_link(tf) and tf.is_file():
      if tok := tf.read_text(encoding="utf-8").strip(): self._lease_tokens[wid] = tok; return tok
    return ""

  def _drop_token(self, wid: str) -> None:
    self._lease_tokens.pop(wid, None)
    if (tf := self._token_file(wid)) is not None and not is_path_link(tf) and tf.is_file(): tf.unlink()

  def _ex(self, dev_args: Sequence[Any], *, stdin: str | None = None, timeout: int | None = None, secret: str | None = None) -> Any:
    arg_s = lambda a: a.as_posix() if isinstance(a, PurePosixPath) or (isinstance(a, Path) and not a.is_absolute()) else str(a)
    dargs = [arg_s(a) for a in dev_args]
    if self.transport == "local": cmd = [self.engine_bin, *dargs]
    elif self.transport == "docker": cmd = ["docker", "exec", "-i", self.engine_container, self.engine_bin, *dargs]
    elif self.transport == "wsl": cmd = ["wsl.exe", "-e", "docker", "exec", "-i", self.engine_container, self.engine_bin, *dargs]
    else:
      quoted = " ".join(_remote_quote(arg_s(a)) if isinstance(a, PurePath) else shlex.quote(str(a)) for a in (self.engine_bin, *dev_args))
      cmd = ["ssh", "-T", "-o", "BatchMode=yes", self.ssh_target, f"docker exec -i {shlex.quote(self.engine_container)} {quoted}"]
    _wsl_fb = lambda: self.transport == "docker" and self._runner is None and os.name == "nt" and bool(shutil.which("wsl.exe"))
    try:
      if self._runner: return self._runner(cmd, cwd=None, input=stdin, capture_output=True, text=True, timeout=timeout, check=False)
      try: res = _rp(cmd, None, stdin, timeout)
      except FileNotFoundError:
        if not _wsl_fb(): raise
        return _rp(["wsl.exe", "-e", *cmd], None, stdin, timeout)
      if getattr(res, "returncode", 0) != 0 and any(k in (getattr(res, "stderr", "") or "").lower() for k in _WSL_ERR) and _wsl_fb():
        return _rp(["wsl.exe", "-e", *cmd], None, stdin, timeout)
      return res
    except Exception as err: raise RuntimeError(_red(str(err), secret)) from err

  def _op(self, args: Sequence[Any], *, stdin: str | None = None, timeout: int | None = None, secret: str | None = None) -> dict[str, Any]:
    p = self._ex(["operator", *args], stdin=stdin, timeout=timeout, secret=secret)
    raw, data = (p.stdout or "").strip(), {}
    if raw.startswith("{"):
      try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict): data = parsed
      except ValueError: pass
    if p.returncode or data.get("ok") is False:
      msg = _red(str(data.get("error") or p.stderr or raw or f"operator {args[0]} failed").strip(), secret)
      if "ERR_READONLY_REPO" in msg or "ERR_PATH_ESCAPE" in msg: raise PermissionError(msg)
      raise RuntimeError(msg)
    return data

  def acquire(self, project_root: Path, holder: str, session_id: str | None = None, **options: Any) -> WL:
    root = self._r(project_root)
    args: list[Any] = ["acquire", "--project", root, "--holder", holder, *(["--session", session_id] if session_id else ())]
    if slot := (options.get("slot_id") or options.get("slot")): args += ["--slot", str(slot)]
    for opt, fl in (("ephemeral", "--ephemeral"), ("wait", "--wait"), ("fresh_db", "--fresh-db"), ("refresh", "--refresh")):
      if options.get(opt): args.append(fl)
    if options.get("timeout") is not None: args += ["--timeout", str(options["timeout"])]
    for h in options.get("allow_hosts") or (): args += ["--allow-host", str(h)]
    d = self._op([*args, "--json"], timeout=options.get("cmd_timeout"))
    sid = str(d.get("slot_id") or d.get("slot") or d.get("id") or "").strip()
    if not sid: raise RuntimeError("operator acquire returned no slot_id")
    if tok := str(d.pop("lease_token", "") or "").strip(): self._save_token(sid, tok)
    return WL(sid, root, str(d.get("holder") or holder), _ss(session_id or ""), _slot_branch(d), _ST.get(str(d.get("state") or "active").lower(), "active"))  # type: ignore[arg-type]

  def resume(self, project_root: Path, workspace_id: str, holder: str, session_id: str | None = None) -> WL:
    root = self._r(project_root)
    d = self._op(["resume", workspace_id, "--project", root, "--holder", holder, *(["--session", session_id] if session_id else ()), "--json"])
    sid = str(d.get("slot_id") or workspace_id).strip()
    if tok := str(d.pop("lease_token", "") or "").strip(): self._save_token(sid, tok)
    return WL(sid, root, str(d.get("holder") or holder), _ss(session_id or "") or str(d.get("session_sha256") or ""), _slot_branch(d), _ST.get(str(d.get("state") or "active").lower(), "active"))  # type: ignore[arg-type]

  def status(self, project_root: Path, workspace_id: str | None = None) -> Sequence[WL]:
    root = self._r(project_root)
    d, mkp = self._op(["status", "--project", root, "--json"]), (Path if self.transport == "local" else PurePosixPath)
    return tuple(WL(sid, mkp(rr) if (rr := str(s.get("repo_root") or "").strip()) else root, str(s.get("holder") or ""), str(s.get("session_sha256") or ""), _slot_branch(s), _ST.get(str(s.get("state") or "active").lower(), "active")) for s in (d.get("slots") or ()) if isinstance(s, Mapping) and (sid := str(s.get("slot_id") or s.get("slot") or s.get("id") or "").strip()) and _sm(sid, workspace_id))  # type: ignore[arg-type]

  def verify_session_lease(self, project_root: Path, head_ref: str, session_id: str) -> bool:
    if not session_id or not session_id.strip(): return False
    root = self._r(project_root)
    p = self._ex(["operator", "status", "--project", root, "--json"])
    if p.returncode: return False
    try: slots = json.loads(p.stdout or "{}").get("slots") or ()
    except ValueError: return False
    want, tags = _ss(session_id), (f"[{session_id}]", f"[local_{session_id}]")
    for s in slots:
      if not isinstance(s, Mapping) or str(s.get("state") or "active").lower() != "active": continue
      if head_ref:
        sbr, sbrs = str(s.get("branch") or ""), s.get("branches")
        vals = list(sbrs.values()) if isinstance(sbrs, Mapping) else (list(sbrs) if isinstance(sbrs, (list, tuple)) else [])
        if (sbr and sbr != head_ref and head_ref not in vals) or (not sbr and vals and head_ref not in vals): continue
      if ssha := str(s.get("session_sha256") or "").strip().lower():
        if ssha == want: return True
        continue
      if any(t in f"{s.get('holder', '')} {s.get('owner', '')}" for t in tags): return True
      if sid := str(s.get("slot_id") or s.get("slot") or "").strip():
        chk = self._ex(["operator", "lease-check", sid, "--project", root, "--session", session_id, "--json"])
        if chk.returncode == 0:
          raw = (chk.stdout or "").strip()
          if not raw.startswith("{"): return True
          try:
            if bool(json.loads(raw).get("valid")): return True
          except ValueError: pass
    return False

  def exec(self, project_root: Path, workspace_id: str, command: Sequence[str], *, cwd: str | None = None, timeout: int | None = None) -> ER:
    self._r(project_root)
    if not (tok := self._load_token(workspace_id)): raise RuntimeError(f"missing lease token for workspace {workspace_id!r}")
    args = ["operator", "exec", workspace_id, "--lease-token", tok, *(["--cwd", cwd] if cwd else ()), *(["--timeout", str(int(timeout))] if timeout is not None else ()), "--json", "--", *[str(c) for c in command]]
    p = self._ex(args, timeout=timeout, secret=tok)
    raw = (p.stdout or "").strip()
    if raw.startswith("{"):
      try:
        d = json.loads(raw)
        if isinstance(d, dict) and "exit_code" in d: return ER(int(d["exit_code"]), str(d.get("stdout") or "").replace(tok, "[REDACTED]"), _red(str(d.get("stderr") or ""), tok))
      except ValueError: pass
    if p.returncode: raise RuntimeError(_red((p.stderr or raw or f"exec {workspace_id} failed").strip(), tok))
    return ER(0, (p.stdout or "").replace(tok, "[REDACTED]"), _red(p.stderr or "", tok))

  def _fs(self, pr: Path | str, op: str, wid: str, pl: Mapping[str, Any], mut: bool = False) -> dict[str, Any]:
    root, parg, sl = self._r(pr), self._parg(pr), ("@main" if _mw(wid) else wid)
    if mut: _nm(sl, op)
    body = {**{k: v for k, v in pl.items() if k != "lease_token"}, "op": op, "target": sl, "project": parg}
    d = self._op(["fs", op, sl, "--project", root, "--stdin-json"], stdin=json.dumps(body))
    d.pop("lease_token", None)
    return d

  def fs_read(self, project_root: Path, workspace_id: str, path: str, *, offset_line: int = 1, limit_lines: int = 400) -> dict[str, Any]:
    st = max(1, int(offset_line))
    end = st + int(limit_lines) - 1 if limit_lines and limit_lines > 0 else 0
    d = self._fs(project_root, "read", workspace_id, {"path": path, "start_line": st, **({"end_line": end} if end > 0 else {})})
    c = str(d.get("content") or "")
    return {"ok": True, "path": d.get("path") or path, "content": c, "sha256": str(d.get("sha256") or ""), "total_lines": int(d["total_lines"]) if d.get("total_lines") is not None else len(c.splitlines())}

  def fs_grep(self, project_root: Path, workspace_id: str, pattern: str, *, path: str | None = None) -> dict[str, Any]:
    d = self._fs(project_root, "grep", workspace_id, {"pattern": pattern, **({"path": path} if path else {})})
    return {"ok": True, "matches": [_grep_item(m) for m in (d.get("matches") or ())], "truncated": bool(d.get("truncated"))}

  def fs_glob(self, project_root: Path, workspace_id: str, pattern: str) -> dict[str, Any]:
    d = self._fs(project_root, "glob", workspace_id, {"pattern": pattern})
    raw = d.get("paths") if "paths" in d else d.get("matches")
    return {"ok": True, "paths": [str(x) for x in (raw or ())], "truncated": bool(d.get("truncated"))}

  def fs_diff(self, project_root: Path, workspace_id: str, *, base_ref: str | None = None) -> dict[str, Any]:
    d = self._fs(project_root, "diff", workspace_id, {"base_ref": base_ref} if base_ref else {})
    return {"ok": True, "diff": str(d.get("diff") or ""), "truncated": bool(d.get("truncated"))}

  def fs_write(self, project_root: Path, workspace_id: str, path: str, content: str, *, expected_sha256: str | None = None) -> dict[str, Any]:
    d = self._fs(project_root, "write", workspace_id, {"path": path, "content": content, **_es(expected_sha256)}, mut=True)
    nb = d["bytes"] if d.get("bytes") is not None else (d["size_bytes"] if d.get("size_bytes") is not None else len(content.encode("utf-8")))
    return {"ok": True, "path": d.get("path") or path, "sha256": str(d.get("sha256") or ""), "bytes": int(nb)}

  def fs_edit(self, project_root: Path, workspace_id: str, path: str, edits: Sequence[Mapping[str, str]], *, expected_sha256: str | None = None) -> dict[str, Any]:
    _nm(workspace_id, "edit")
    if not edits: raise ValueError("empty edits")
    sha = expected_sha256 or str(self.fs_read(project_root, workspace_id, path, offset_line=1, limit_lines=1).get("sha256") or "")
    tot = 0
    for it in edits:
      ne = _ne(it)
      d = self._fs(project_root, "edit", workspace_id, {"path": path, "old_text": ne["old_string"], "new_text": ne["new_string"], **_es(sha)}, mut=True)
      tot += int(d["replacements"]) if d.get("replacements") is not None else 1
      sha = str(d.get("sha256") or "")
    return {"ok": True, "path": path, "sha256": sha or "", "replacements": tot}

  def park(self, project_root: Path, workspace_id: str, holder: str, reason: str | None = None) -> WL:
    root = self._r(project_root)
    d = self._op(["park", workspace_id, "--holder", holder, *(["--reason", reason] if reason else ()), "--json"])
    return WL(str(d.get("slot_id") or workspace_id), root, holder, state="parked")

  def release(self, project_root: Path, workspace_id: str, holder: str, discard: bool = False) -> None:
    self._r(project_root)
    self._op(["release", workspace_id, "--holder", holder, *(["--discard"] if discard else ()), "--json"])
    self._drop_token(workspace_id)

  def guard_rules(self) -> Sequence[CGR]:
    td = _nl(self._tokens_dir) if self._tokens_dir is not None else ""

    def _perim(_t: str, args: Sequence[str]) -> GD | None:
      for raw in args:
        lo = raw.replace("\\", "/").lower()
        if any(k in lo for k in ("/run/devcontainer-orchestrator", "orchestrator.sock", "/agent-devcontainers-tokens", "/state/leases/", "/state/signing/", "/state/auth/", "/.devcontainer/agent-devcontainer/agent.env", "container_signing")):
          return GD("deny", "protected engine state")
        if td and td in lo: return GD("deny", "protected lease token")
      return None

    def _cmd(_t: str, args: Sequence[str], ctx: Any = None) -> GD | None:
      di = next((i for i, a in enumerate(args) if a.rsplit("/", 1)[-1] == _DE), -1)
      if di >= 0 and di + 1 < len(args) and args[di + 1].rsplit("/", 1)[-1] == _DE: di += 1
      if di < 0 or di + 1 >= len(args): return None
      sub, rest = (args[di + 2], args[di + 3:]) if args[di + 1] == "operator" and di + 2 < len(args) else (args[di + 1], args[di + 2:])
      if sub == "acquire":
        eff = ((ctx.root_session_id or ctx.session_id) if ctx else "").strip()
        sv, j = [], 0
        while j < len(rest):
          tk = rest[j]
          if tk == "--session": sv.append(rest[j + 1] if j + 1 < len(rest) else ""); j += 2; continue
          if tk.startswith("--session="): sv.append(tk[10:])
          j += 1
        if not eff: return GD("deny", "missing root_session_id for devcontainer-orchestrator acquire")
        if len(sv) > 1: return GD("deny", "duplicate --session in devcontainer-orchestrator acquire")
        if len(sv) == 1 and sv[0].strip() != eff: return GD("deny", f"spoofed --session (expected {eff!r})")
        if "--ephemeral" in rest and not sv: return GD("deny", f"devcontainer-orchestrator acquire --ephemeral requires --session {eff!r}")
        if "--ephemeral" in rest: return GD("ask", "ephemeral")
        if not sv: return GD("rewrite", "inject --session", shlex.join([*args, "--session", eff]))
      if (sub == "release" and "--discard" in rest) or (sub == "rescue" and "purge" in rest) or sub in ("auth-unlock", "pause", "quota"): return GD("ask", sub)
      if sub == "park" and not any(x == "--reason" or x.startswith("--reason=") for x in rest): return GD("ask", "park")
      if sub == "exec" and any(x == "--lease-token" or x.startswith("--lease-token=") for x in rest): return GD("ask", "direct devcontainer-orchestrator exec")
      return None

    return (CGR("agent-devcontainers-perimeter", _perim), CGR("agent-devcontainers-commands", _cmd))
