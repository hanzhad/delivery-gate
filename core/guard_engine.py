"""Guard engine."""
from __future__ import annotations
import json, os, re, shlex, time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, MutableMapping, Sequence
from core import config as _cg
from core.diff_policy import match_glob
from core.models import CommandGuardRule, GuardDecision, ProjectConfig
_s = lambda s: set(s.split())
_EXT = ".exe .cmd .bat .ps1 .sh .py".split()
_SH, _PW, _PY, _RD = _s("bash sh dash zsh"), _s("pwsh powershell"), re.compile(r"^python(?:3(?:\.\d+)?)?$"), re.compile(r"^(?:[12]?>>?|&>)\S")
_HB = re.compile(r"(?:^|[/\\'\"(\s=])\.handbook(?:[/\\'\"\s)]|$)")
_WT = _s("write_file edit_file write_to_file replace_file_content multi_replace_file_content")
_MT = _WT | _s("delete_file move_file create_file notebook_edit slot_write slot_edit")
_MC = _s("rm mv cp tee chmod chown ln touch mkdir rmdir truncate dd install patch mktemp")
_MG = _s("add commit apply checkout switch restore reset clean rebase merge cherry-pick revert rm mv push")
_PG = _s("config diff-check override breaker staging receipt workspace")
_SS = {("config", "get"), ("override", "add"), ("workspace", "acquire"), ("workspace", "resume")}
_TS = _s("CIRCUIT_BREAKER PR_TOO_LARGE SLICE_TOO_LARGE NEEDS_META BLOCKED_INFRA NEEDS_OWNER READY_NO_MERGE MERGED")
_OPS, _RK = {"&&", "||", ";", "|", "&", "\n"}, {"allow": 0, "rewrite": 1, "ask": 2, "deny": 3}
_CC: dict[tuple[str, int], tuple[float, ProjectConfig | None]] = {}
@dataclass(frozen=True)
class SessionLeaseEvent: workspace_id: str; action: str; stop_status: str = ""
@dataclass(frozen=True)
class GuardContext:
 session_id: str = ""; is_coordinator: bool = False; project_root: Path | None = None; state_dir: Path | None = None
 cwd: Path | None = None; staging_branches: tuple[str, ...] = (); protected_paths: tuple[str, ...] = (); config_cache_ttl: float = 15.0
_gd, _is, _pr = GuardDecision, isinstance, lambda s: GuardDecision("deny", f"protected: {s}")
_seq, _sx = lambda v: _is(v, Sequence) and not _is(v, (str, bytes)), lambda t: next((t[:-len(e)] for e in _EXT if t.lower().endswith(e)), t)
_cmd, _pk = lambda t: _sx(t.replace("\\", "/").rsplit("/", 1)[-1].lower()), lambda c, x: x if x is not None and _RK[x.action] > _RK[c.action] else c
_np, _in = lambda p: re.sub(r"^(?:\./)+", "", p.replace("\\", "/").strip()).rstrip("/"), lambda p, r: p == r or p.startswith(r + "/")
_ap = lambda w, b: os.path.normpath(str(b / p if not (p := Path(w).expanduser()).is_absolute() and b is not None else p)).replace("\\", "/").rstrip("/")
_rp, _base = lambda w, b: _ap(w, b).lower(), lambda c: Path(c.cwd or c.project_root) if (c.cwd or c.project_root) else None
def _sp(t, posix=True, sh=False):
 try:
  if not sh: return shlex.split(t, posix=posix)
  lx = shlex.shlex(t, posix=True, punctuation_chars=";&|"); lx.whitespace_split, lx.commenters = True, ""; return list(lx)
 except ValueError: return t.split()
def _st(tk):
 s, c = [], []
 for t in tk:
  if t in _OPS:
   if c: s.append(c); c = []
  else: c.append(t)
 return [*s, c] if c else s
def _uk(argv):
 tk = _sp(argv) if _is(argv, str) else [str(a) for a in argv]
 for _ in range(16):
  if not tk: break
  ex, i, inl, n = _cmd(tk[0]), 1, None, len(tk)
  if ex == "env":
   rem = []
   while i < n and ((t := tk[i]).startswith("-") or "=" in t and not t.startswith("=")):
    if t in ("-u", "--unset", "-C", "--chdir"): i += 2
    elif t in ("-S", "--split-string") and i + 1 < n: rem = _sp(tk[i + 1]); i += 2; break
    else: i += 1
   tk = rem + tk[i:]; continue
  if ex in _SH:
   while i < n and (t := tk[i]) != "--":
    if t in ("-o", "+o"): i += 2
    elif t[:1] == "-" and not t.startswith("--") and "c" in t[1:] and i + 1 < n: inl = _sp(tk[i + 1], sh=True); break
    elif t[:1] in ("-", "+") and len(t) > 1: i += 1
    else: break
  elif ex in _PW:
   while i < n and (lo := tk[i].lower()).startswith("-"):
    if lo in ("-command", "-c") and i + 1 < n: inl = _sp(tk[i + 1]) if i + 2 == n else tk[i + 1:]; break
    if lo in ("-file", "-f"): i += 1; break
    i += 2 if lo in ("-executionpolicy", "-ep") else 1
  elif ex == "cmd":
   while i < n and (lo := tk[i].lower()).startswith("/"):
    if lo in ("/c", "/k") and i + 1 < n: inl = _sp(tk[i + 1], posix=False) if i + 2 == n and any(c in tk[i + 1] for c in " \t") else tk[i + 1:]; break
    i += 1
  elif _PY.match(ex):
   while i < n and (t := tk[i]) != "--":
    if t in ("-W", "-X"): i += 2
    elif t == "-m" and i + 1 < n and tk[i + 1] == "core.cli": inl = ["pr-gate", *tk[i + 2:]]; break
    elif t in ("-c", "-m"): return tk
    elif t.startswith("-"): i += 1
    else: break
  else: break
  if inl is None:
   if i < n and tk[i] == "--" and ex not in _PW and ex != "cmd": i += 1
   if i >= n: break
  tk = inl or tk[i:]
 return tk
def unwrap_command_tokens(argv: Sequence[str] | str) -> tuple[str, ...]: return (_sx(tk[0]), *tk[1:]) if (tk := _uk(argv)) else ()
def _gsub(tk):
 i = 1
 while i < len(tk):
  if tk[i] in "-C -c --git-dir --work-tree --namespace --super-prefix --exec-path".split(): i += 2
  elif tk[i].startswith("-"): i += 1
  else: return tk[i].lower(), list(tk[i + 1:])
 return "", []
def _mut(tk):
 if not tk: return False
 if any(t in "> >> >| &> 1> 2>".split() or _RD.match(t) for t in tk): return True
 c = _cmd(tk[0])
 if c in _MC or (c in ("sed", "perl", "awk") and any(a.startswith("-i") for a in tk[1:])): return True
 if c == "git": return _gsub(tk)[0] in _MG
 if _PY.match(c) and "-c" in tk[1:]: return any(k in " ".join(tk[1:]) for k in "write open( unlink rmdir mkdir replace( rename( rmtree chmod".split())
 return c in ("node", "ruby", "perl") and any(f in tk[1:] for f in ("-e", "-p"))
def _cpush(tk, c):
 if not tk or _cmd(tk[0]) != "git" or (gs := _gsub(tk))[0] != "push": return None
 st = {b.strip() for b in c.staging_branches if b.strip()}
 if c.state_dir and (gd := Path(c.state_dir) / "gate-receipts").is_dir():
  for p in gd.glob("staging-*.json"):
   try:
    if _is(d := json.loads(p.read_text("utf-8")), dict) and _is(d.get("staging_branch"), str): st.add(d["staging_branch"].strip())
   except (OSError, json.JSONDecodeError): pass
 if not st: return None
 i, pos, r = 0, [], gs[1]
 while i < len(r):
  if r[i] in "--repo --receive-pack --exec -o --push-option".split(): i += 2
  else:
   if not r[i].startswith("-"): pos.append(r[i])
   i += 1
 return next((_gd("deny", f"push staging '{dst}'") for ref in pos[1:] if (dst := (ref.split(":", 1)[1] if ":" in ref else ref).lstrip("+").removeprefix("refs/heads/")) in st), None)
def _cperim(ps, m, c):
 if not m: return None
 b, sd, xd = _base(c), (_rp(c.state_dir, None) if c.state_dir else None), _rp("~/.ssh", None)
 wt, rts = sd and f"{sd}/worktrees", [_ap(r, None) for r in (c.project_root, c.cwd) if r]
 for raw in ps:
  if not raw or raw.startswith("-"): continue
  lo = raw.replace("\\", "/").lower()
  if _HB.search(lo): return _pr(".handbook")
  ap, np = _ap(raw, b), _np(raw); rp = ap.lower()
  if not (".." not in lo and ((wt and rp.startswith(wt + "/")) or ("pr_gate_state_dir" in lo and "/worktrees/" in lo))) and ("pr_gate_state_dir" in lo or (sd and (_in(rp, sd) or len(sd) > 3 and sd in lo))): return _pr("state_dir")
  if "/.ssh" in lo or _in(rp, xd): return _pr("~/.ssh")
  if c.protected_paths:
   cands = [np, ap, *(ap[len(r) + 1:] for r in rts if rp.startswith(r.lower() + "/")), *([t.split("/", 1)[1]] if "/worktrees/" in ap and "/" in (t := ap.split("/worktrees/", 1)[1]) else [])]
   if not rts and ap.startswith("/"): pts = ap.lstrip("/").split("/"); cands += ["/".join(pts[i:]) for i in range(len(pts))]
   for prt in c.protected_paths:
    pn = _np(prt)
    if _in(rp, _rp(prt, b)) or any(match_glob(k, pn) or _in(k, pn) for k in cands): return _pr(prt)
 return None
def _lcfg(c, ldr):
 if c.project_root is None: return None
 rt, fn, now = Path(c.project_root), ldr or _cg.load_config, time.monotonic()
 if c.config_cache_ttl > 0 and (k := (str(rt), id(fn))) in _CC and now - _CC[k][0] < c.config_cache_ttl: return _CC[k][1]
 try: g = fn(rt)
 except (_cg.ConfigError, OSError): g = None
 if len(_CC) >= 128: _CC.pop(next(iter(_CC)))
 _CC[(str(rt), id(fn))] = (now, g); return g
def _cblk(c, g):
 if g is None or (g.gates.pr_gate_required and not c.session_id): return True
 if not g.gates.pr_gate_required: return False
 ss, now = _cg.hash_session_id(c.session_id), datetime.now(timezone.utc)
 return not any(o.session_sha256 == ss and o.gates.get("pr_gate_required") is False and (not o.expires_at or _cg.parse_utc_timestamp(o.expires_at) > now) and ("repo" not in o.scope or o.scope["repo"] == g.forge.repo) for o in g.overrides)
def _in_rw(ps, c, g):
 b, rts = _base(c), [_rp(x, None) for x in (c.project_root, c.state_dir and Path(c.state_dir) / "worktrees", g and g.workspace.options.get("worktrees_dir")) if x]
 return any(any(_in(rp := _rp(raw, b), r) for r in rts) or "/worktrees/" in rp for raw in ps) or (not ps and c.project_root is not None)
def _cpg(tk, c):
 if not tk or _cmd(tk[0]) != "pr-gate": return None, None
 r, pos, sess, i = tk[1:], [], None, 0
 while i < len(r) and (t := r[i]) != "--":
  if t == "--format": i += 2; continue
  if t == "--session" and i + 1 < len(r): sess = r[i + 1]; i += 2; continue
  if t.startswith("--session="): sess = t.split("=", 1)[1]
  elif not t.startswith("-"): pos.append(t)
  i += 1
 if sess is not None and c.session_id and sess != c.session_id: return _gd("deny", f"foreign --session '{sess}'"), None
 sub, act = (pos[0].lower() if pos else ""), (pos[1].lower() if len(pos) > 1 else "")
 wr = list(tk[tk.index("--") + 1:]) if (sub, act) == ("workspace", "run") and "--" in tk else None
 if sub == "override" or f"{sub}:{act}" in ("config:set", "breaker:clear"): return _gd("ask", f"pr-gate {sub} {act}".strip()), wr
 if sess is None and c.session_id and pos and (sub not in _PG or (sub, act) in _SS): return _gd("rewrite", "inject --session", shlex.join([*tk, "--session", c.session_id])), wr
 return None, wr
def evaluate_pre_tool(tool_name: str, args: Mapping[str, Any] | Sequence[str], ctx: GuardContext, *, adapter_rules: Sequence[CommandGuardRule] = (), config_loader: Callable[[Path], ProjectConfig] | None = None) -> GuardDecision:
 if tool_name == "call_mcp_tool" and _is(args, Mapping):
  g = args.get; tool_name, args = str(g("ToolName") or g("tool_name") or g("name") or tool_name), g("Arguments") or g("arguments") or {}
 ts, dec, rc, rt, ps = tool_name.rsplit(":", 1)[-1].rsplit("__", 1)[-1], _gd("allow", ""), "", [], []
 if ts in ("gate_config_set", "gate_override_set"): dec = _pk(dec, _gd("ask", ts))
 if _seq(args): rt = [str(a) for a in args]; ps = [a for a in rt if not a.startswith("-")]
 elif _is(args, Mapping):
  g = args.get; rt = [str(a) for a in g("argv")] if _seq(g("argv")) else []
  rc = "" if rt else next((v for k in "CommandLine commandLine command cmd".split() if _is(v := g(k), str) and v.strip()), "")
  ps = [v for k in "TargetFile target_file AbsolutePath path file_path DirectoryPath SearchPath target_path destination dest".split() if _is(v := g(k), str) and v.strip()]
  if _seq(pa := g("paths")): ps.extend(str(p) for p in pa if p)
 segs, views, wrs = (_st(_sp(rc, sh=True)) if rc else (_st(rt) if rt else [])), ([rt] if rt else ([ps] if ps else [])), []
 def _ev(seg):
  nonlocal dec
  if not _OPS.isdisjoint(ke := _uk(seg)):
   for sub in _st(ke): _ev(sub)
   return
  if not ke: views.append(seg); return
  un = (_sx(ke[0]), *ke[1:]); views.extend((seg, ke, un))
  pg, wc = _cpg(un, ctx); dec = _pk(_pk(_pk(dec, pg), _cpush(un, ctx)), _cperim(un[1:], _mut(un), ctx))
  if wc: wrs.append(wc)
  if un != ke: dec = _pk(dec, _cperim(ke[1:], _mut(ke), ctx))
 for seg in segs: _ev(seg)
 for wc in wrs: _ev(wc)
 if ps: dec = _pk(dec, _cperim(ps, ts in _MT, ctx))
 for d in (r.matcher(ts, v) for r in adapter_rules for v in views): dec = _pk(dec, d)
 if ctx.is_coordinator and ((mw := ts in ("slot_write", "slot_edit") or any(_mut(unwrap_command_tokens(w)) for w in wrs)) or ts in _WT):
  g = _lcfg(ctx, config_loader)
  if (mw or _in_rw(ps, ctx, g)) and _cblk(ctx, g): dec = _pk(dec, _gd("deny", "coordinator barrier"))
 return dec
def evaluate_stop(session_id: str, events: Sequence[SessionLeaseEvent], *, retry_counts: MutableMapping[tuple[str, str], int] | Mapping[tuple[str, str], int], head_sha: str = "", max_retries: int = 3) -> GuardDecision:
 op, ar = {}, ("acquire", "resume")
 for ev in events:
  if not (wid := ev.workspace_id.strip()): continue
  act, st = ev.action.strip().lower(), ev.stop_status.strip().upper()
  if act in ar and st not in _TS: op[wid] = ev
  elif act in (*ar, "release", "park") or st in _TS: op.pop(wid, None)
 for wid in op:
  if (cnt := int(retry_counts.get(key := (wid, head_sha), 0))) < max_retries:
   if _is(retry_counts, MutableMapping): retry_counts[key] = cnt + 1
   return _gd("deny", f"open lease '{wid}' ({cnt + 1}/{max_retries})")
 return _gd("allow", "retry limit reached" if op else "no open leases")
