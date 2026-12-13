"""MCP engine."""
from __future__ import annotations
import copy, difflib, json, re, sys
from dataclasses import asdict
from pathlib import Path
from typing import Any, BinaryIO, Callable, Literal, Mapping, Sequence, TextIO
from core import __version__, config as _cg, gate_engine as _ge
from core.diff_policy import _norm_path as _np, classify_path as _cp, evaluate_diff_budget as _eb, parse_unified_diff as _pd
from core.models import ChangedFile, ProjectConfig, SizePolicy
from core.ports import ForgePort, WorkspacePort
from core.state_store import StateStore
_H64, _MAIN = re.compile(r"\b[0-9a-fA-F]{64}\b"), ("@main", "main", "")
_LT = re.compile(r'(["\']?lease_token["\']?\s*[:=]\s*["\']?)([^\s"\',}]+)(["\']?)', re.I)
_S, _I, _B, _O = ({"type": x} for x in ("string", "integer", "boolean", "object"))
_SM, _SH, _A = {**_S, "default": "@main"}, {"expected_sha256": _S}, lambda i: {"type": "array", "items": i}
_t = lambda n, p, r=(): {"name": n, "description": n, "inputSchema": {**_O, "properties": {**p, "project_root": _S}, "required": list(r), "additionalProperties": False}}
RO_TOOLS: tuple[dict[str, Any], ...] = (
 _t("slot_read", {"slot": _SM, "path": _S, "offset_line": {**_I, "default": 1}, "limit_lines": {**_I, "default": 400}}, ("path",)),
 _t("slot_grep", {"slot": _SM, "pattern": _S, "path": _S}, ("pattern",)), _t("slot_glob", {"slot": _SM, "pattern": _S}, ("pattern",)),
 _t("slot_diff", {"slot": _SM, "base_ref": _S}), _t("slot_status", {"slot": _S}),
 _t("pr_gate_status", {"pr": _I, "repo": _S, "staging_base": _S, "session": _S, "slot": _S}, ("pr",)),
 _t("gate_config_get", {"repo": _S, "pr": _I, "task": _S, "session": _S, "files": _A(_S)}))
RW_TOOLS: tuple[dict[str, Any], ...] = (
 _t("slot_write", {"slot": _S, "path": _S, "content": _S, **_SH}, ("slot", "path", "content")),
 _t("slot_edit", {"slot": _S, "path": _S, "edits": _A({**_O, "properties": {"old_string": _S, "new_string": _S, "replace_all": _B}, "required": ["old_string", "new_string"], "additionalProperties": True}), **_SH}, ("slot", "path", "edits")),
 _t("gate_config_set", {"config": _O}, ("config",)), _t("gate_override_set", {"override": _O, "session": _S}, ("override",)))
_MAPS = {"ro": {t["name"]: t for t in RO_TOOLS}, "rw": {t["name"]: t for t in RW_TOOLS}}
_red, _ga, _er = lambda t: _H64.sub("[REDACTED]", _LT.sub(r"\1[REDACTED]\3", t)), lambda o, k, d=None: getattr(o, k, d) if o else d, lambda c, m: {"ok": False, "code": c, "error": m}
_cout = lambda c: {"ok": True, "project_root": str(c.project_root), "config": _cg.config_to_dict(c)}
def _lt(o):
 if isinstance(o, Mapping): return any(str(k).lower() == "lease_token" or _lt(v) for k, v in o.items())
 return isinstance(o, Sequence) and not isinstance(o, (str, bytes)) and any(_lt(v) for v in o)
def _edits(txt, es):
 if not es: return None
 for e in es:
  o, n = e.get("old_string", e.get("old", e.get("target", ""))), e.get("new_string", e.get("new", e.get("replacement", "")))
  ra, c = bool(e.get("replace_all", False)), (txt.count(o) if o else 0)
  if not o or c == 0 or (c > 1 and not ra): return None
  txt = txt.replace(o, n) if ra else txt.replace(o, n, 1)
 return txt
def _ucf(old, new, nm):
 ls = [l if l.endswith("\n") else l + "\n" for l in difflib.unified_diff(old.splitlines(True), new.splitlines(True), fromfile=f"a/{nm}", tofile=f"b/{nm}")]
 return p[0] if ls and (p := _pd("".join(ls))) else ChangedFile(nm, 0, 0, 0)
_bv = lambda s, p, b: (getattr(s, f"{b}_lines"), getattr(s, f"{b}_bytes"), getattr(p, f"max_{b}_lines", 0), getattr(p, "max_zero_bucket_bytes" if b == "zero" else f"max_{b}_bytes"))
class McpServer:
 def __init__(self, mode: Literal["ro", "rw"] = "ro", *, project_root: Path | None = None, config: ProjectConfig | None = None, workspace: WorkspacePort | None = None, forge: ForgePort | None = None, state: StateStore | None = None, config_loader: Callable[[Path], ProjectConfig] | None = None, adapter_factory: Callable[[ProjectConfig], Any] | None = None, projects_root: Path | None = None, session_id: str | None = None, preset_loader: Callable[[str, str], Mapping[str, Any]] | None = None, action_resolver: Callable[[str, str], Any] | None = None) -> None:
  if mode not in _MAPS: raise ValueError(mode)
  self.mode, self._cfg, self._ws, self._fg, self._st, self._pl = mode, config, workspace, forge, state, preset_loader
  self._root, self._ldr = Path(project_root) if project_root else (config and config.project_root), config_loader or ((lambda _r: config) if config else (lambda r: _cg.load_config(r, preset_loader=preset_loader)))
  self._fac, self._proot, self.session_id, self._ar = adapter_factory, projects_root, session_id, action_resolver
 def list_tools(self) -> list[dict[str, Any]]: return [copy.deepcopy(t) for t in _MAPS[self.mode].values()]
 def _ctx(self, a, rw=False):
  rt = (Path(a["project_root"]) if a.get("project_root") else (_cg.discover_project_root_by_repo(self._proot, str(a["repo"])) if a.get("repo") and self._proot else self._root)) or Path.cwd()
  if (c := self._cfg if self._cfg and self._cfg.project_root == rt else None) is None:
   try: c = self._ldr(rt)
   except _cg.ConfigError:
    if not rw: raise
  return rt, c, (self._fac(c) if (c and self._fac) else None)
 def _pre(self, ws, rt, sl, c, p, m, ct="", es=(), sha=None):
  pl, nm, rd = (c.gates.size if c else SizePolicy()), _np(p), lambda s: ws.fs_read(rt, s, p, offset_line=1, limit_lines=10**6)
  cf0, bk = list(_pd(str(ws.fs_diff(rt, sl).get("diff") or ""))), _cp(nm, pl)
  cur, os_ = next((x for x in cf0 if _np(x.path) == nm), None), ""
  if m == "edit":
   r = rd(sl); os_ = str(r.get("content") or "")
   if (sha and r.get("sha256") and str(r["sha256"]).lower() != sha.lower()) or (nt := _edits(os_, es)) is None: return None
  else: nt = ct
  try:
   bt = str(rd("@main").get("content") or "")
   if m == "edit" and cur and bt == os_ and (cur.additions or cur.deletions): raise RuntimeError("stub")
   ncf = _ucf(bt, nt, nm)
  except FileNotFoundError: ncf = _ucf("", nt, nm)
  except Exception: ncf = ChangedFile(nm, max(0, (cur.additions if cur else 0) + (d := _ucf(os_, nt, nm)).additions - d.deletions), 0, max(0, (cur.added_bytes if cur else 0) + d.added_bytes)) if m == "edit" else _ucf("", nt, nm)
  s0, s1 = _eb(cf0, pl), _eb([x for x in cf0 if _np(x.path) != nm] + [ncf], pl)
  cl, cb, ll, lb = _bv(s0, pl, bk); nl, nb = _bv(s1, pl, bk)[:2]; dl, db = nl - cl, nb - cb
  if (nb > lb if bk == "zero" else nl > ll or nb > lb) and (dl > 0 or db > 0):
   return {"ok": False, "code": "SLICE_TOO_LARGE", "bucket": bk, "current_lines": cl, "current_bytes": cb, "attempted_delta_lines": dl, "attempted_delta_bytes": db, "limit_lines": ll, "limit_bytes": lb, "top_files": list(s1.top_files)}
 def call_tool(self, name: str, arguments: Mapping[str, Any] | None = None) -> dict[str, Any]:
  a = dict(arguments or {}); g = a.get
  if _lt(a): return _er("FORBIDDEN_ARG", "lease_token forbidden")
  if name not in _MAPS[self.mode]: return _er("UNKNOWN_TOOL", f"unknown tool '{name}'")
  sess = g("session") or self.session_id
  try:
   if name.startswith("slot_"):
    rt, c, rg = self._ctx(a, 1); ws, sl = self._ws or _ga(rg, "workspace"), str(g("slot") or ("" if name in ("slot_write", "slot_edit") else "@main"))
    if ws is None: raise RuntimeError("no workspace")
    if name in ("slot_write", "slot_edit"):
     p, exp, w, ct, es = str(a["path"]), g("expected_sha256"), name == "slot_write", str(g("content", "")), g("edits", ())
     if sl in _MAIN: raise PermissionError(f"{name} @main read-only")
     if blk := self._pre(ws, rt, sl, c, p, "write" if w else "edit", ct, es, exp): return blk
     return ws.fs_write(rt, sl, p, ct, expected_sha256=exp) if w else ws.fs_edit(rt, sl, p, es, expected_sha256=exp)
    if name == "slot_read": return ws.fs_read(rt, sl, str(a["path"]), offset_line=int(g("offset_line", 1)), limit_lines=int(g("limit_lines", 400)))
    if name == "slot_grep": return ws.fs_grep(rt, sl, str(a["pattern"]), path=g("path"))
    if name == "slot_glob": return ws.fs_glob(rt, sl, str(a["pattern"]))
    if name == "slot_diff": return ws.fs_diff(rt, sl, base_ref=g("base_ref"))
    return {"ok": True, "workspaces": [{**asdict(x), "project_root": str(x.project_root), "worktree_path": str(w) if (w := x.worktree_path) else None} for x in ws.status(rt, g("slot") or None)]}
   if name in ("gate_config_get", "pr_gate_status"):
    _, c, rg = self._ctx(a); assert c is not None
    if name == "gate_config_get":
     eff, meta = _cg.resolve_effective_gates(c, changed_files=g("files"), pr_number=g("pr"), task_id=g("task"), session_id=sess)
     h = rg.collect_reviewer_health(c) if callable(_ga(rg, "collect_reviewer_health")) else {}
     return {**_cout(c), "resolved": True, "effective_gates": _cg.gate_policy_to_dict(eff), **meta, "reviewer_health": h, **h}
    if (fg := self._fg or _ga(rg, "forge")) is None: raise RuntimeError("no forge")
    pn = int(a["pr"] if g("pr") is not None else a["pr_number"])
    v = _ge.decide_pr_gate(fg.fetch_pr_snapshot(str(g("repo") or c.forge.repo), pn), c, forge=fg, trackers=_ga(rg, "trackers", ()), reviewers=_ga(rg, "reviewers", ()), workspace=self._ws or _ga(rg, "workspace"), state=self._st, read_only=True, staging_base=g("staging_base"), session_id=sess, workspace_id=str(g("slot") or ""), action_resolver=self._ar or _ga(rg, "action_resolver"))
    return {"ok": not v.exit_code, "exit_code": v.exit_code, "status": v.status, "allow_admin": v.allow_admin, "reason": v.reason, "details": dict(v.details)}
   rt = Path(a["project_root"]) if g("project_root") else (self._root or Path.cwd())
   if name == "gate_config_set": return _cout(_cg.write_config(rt, a["config"], preset_loader=self._pl))
   return {"ok": True, "override": _cg.override_to_dict(_cg.add_override(rt, a["override"], session_id=sess, preset_loader=self._pl))}
  except Exception as err: return _er(getattr(err, "code", "ERROR"), _red(str(err)))
def _rmsg(st):
 dec = lambda x: (x.decode(errors="replace") if isinstance(x, bytes) else x).strip()
 while raw := st.readline():
  if not (s := dec(raw)): continue
  if s.startswith("{"): return s, False
  hdr: dict[str, str] = {}
  while s:
   if ":" in s: k, v = s.split(":", 1); hdr[k.strip().lower()] = v.strip()
   s = dec(raw) if (raw := st.readline()) else ""
  if (n := int(hdr.get("content-length", "0"))) <= 0: return "", True
  if isinstance(raw, bytes): return st.read(n).decode(errors="replace"), True
  buf, got = [], 0
  while got < n and (ch := st.read(1)): buf.append(ch); got += len(ch.encode())
  return "".join(buf), True
 return None, False
def _wmsg(st, rid, fr, res=None, err=None):
 d = json.dumps({"jsonrpc": "2.0", "id": rid, **({"error": err} if err else {"result": res})}, sort_keys=True)
 out = f"Content-Length: {len(d.encode())}\r\n\r\n{d}" if fr else f"{d}\n"
 try: st.write(out.encode())
 except TypeError: st.write(out)
 st.flush()
def serve_stdio(mode: Literal["ro", "rw"], *, server: McpServer | None = None, stdin: BinaryIO | TextIO | None = None, stdout: BinaryIO | TextIO | None = None) -> int:
 if server is None:
  from adapters.cli_env import build_adapters, resolve_cli_env
  from adapters.registry import ExtensionRegistry
  env = resolve_cli_env(); reg = ExtensionRegistry.from_env(env)
  server = McpServer(mode=mode, projects_root=env.projects_root, state=StateStore(env.state_dir), preset_loader=reg.load_preset, adapter_factory=lambda c: build_adapters(c, env, registry=reg))
 inp, out = stdin or sys.stdin.buffer, stdout or sys.stdout.buffer
 je = lambda i, fr, c, m: _wmsg(out, i, fr, err={"code": c, "message": m})
 while (rf := _rmsg(inp))[0] is not None:
  raw, fr = rf
  try: req = json.loads(raw)
  except json.JSONDecodeError: je(None, fr, -32700, "Parse error"); continue
  if not isinstance(req, Mapping) or "id" not in req: continue
  rid, m, p = req["id"], req.get("method"), req.get("params") or {}
  if m == "initialize": res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": f"delivery-gate-{server.mode}", "version": __version__}}
  elif m == "ping": res = {}
  elif m == "tools/list": res = {"tools": server.list_tools()}
  elif m == "tools/call": r = server.call_tool(str(p.get("name") or ""), p.get("arguments") or {}); res = {"content": [{"type": "text", "text": json.dumps(r, sort_keys=True)}], "structuredContent": r, "isError": not r.get("ok", True)}
  else: je(rid, fr, -32601, f"Method not found: {m}"); continue
  _wmsg(out, rid, fr, res=res)
 return 0
