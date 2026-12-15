from __future__ import annotations
import inspect, json, os, re, shlex, subprocess, time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence
from core import config as _cg
from core.diff_policy import match_glob
from core.models import GuardDecision
_s = lambda s: set(s.split()); _EXT = ".exe .cmd .bat .ps1 .sh .py".split()
_SH, _PW, _PY, _RD = _s("bash sh dash zsh ksh ash fish"), _s("pwsh powershell"), re.compile(r"^python(?:3(?:\.\d+)?)?$"), re.compile(r"^(?:[12]?(?:>\||>>|>)(?!&)|&>>?|&>\|)\S")
_WR_ARGS = {
 "sudo": _s("-u -g -h -p -r -t -U -C -T -D --user --group --host --prompt --role --type --other-user --close-from --command-timeout --chdir"),
 "doas": _s("-u -C"), "pkexec": _s("--user"), "time": _s("-f -o --format --output"),
 "nice": _s("-n --adjustment"), "timeout": _s("-k -s --kill-after --signal"),
 "exec": _s("-a"), "stdbuf": _s("-i -o -e --input --output --error"),
 "strace": _s("-e -o -p -u -s -S -E -P -I -a -O"), "ltrace": _s("-e -o -p -u -s -S -E -P -I -a -O"),
 "xargs": _s("-a --arg-file -d --delimiter -E --eof -I --replace -L -l --max-lines -n --max-args -P --max-procs -s --max-chars --process-slot-var"),
}
_ENV_ASSN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_WR_NOARG = _s("nohup setsid . source")
_SCR_INT = _s("node ruby perl php")
_HB, _DG = re.compile(r"(?:^|[/\\'\"(\s=])\.handbook(?:[/\\'\"\s)]|$)"), re.compile(r"(?:^|[/\\'\"(\s=])\.delivery-gate(?:[/\\'\"\s)]|$)")
_WT = _s("write_file edit_file write_to_file replace_file_content multi_replace_file_content"); _MT = _WT | _s("delete_file move_file create_file notebook_edit slot_write slot_edit")
_MC, _MG = _s("rm mv cp tee chmod chown ln touch mkdir rmdir truncate dd install patch mktemp del erase ren rename move copy xcopy robocopy"), _s("add commit apply checkout switch restore reset clean rebase merge cherry-pick revert rm mv push")
_PG, _SS = _s("config diff-check override breaker staging receipt workspace"), {("config", "get"), ("override", "add"), ("workspace", "acquire"), ("workspace", "resume")}
_TS = _s("CIRCUIT_BREAKER PR_TOO_LARGE SLICE_TOO_LARGE NEEDS_META BLOCKED_INFRA NEEDS_OWNER READY_NO_MERGE MERGED")
_OPS, _RK, _CC = {"&&", "||", "|&", ";", "|", "&", "\n", "(", ")"}, {"allow": 0, "rewrite": 1, "ask": 2, "deny": 3}, {}
_dc = dataclass(frozen=True)
@_dc
class SessionLeaseEvent: workspace_id: str; action: str; stop_status: str = ""
@_dc
class GuardContext:
 session_id: str = ""; is_coordinator: bool = False; project_root: Path | None = None; state_dir: Path | None = None; cwd: Path | None = None; staging_branches: tuple[str, ...] = (); protected_paths: tuple[str, ...] = (); config_cache_ttl: float = 15.0; home_dir: Path | None = None; root_session_id: str = ""
_gd, _is, _pr = GuardDecision, isinstance, lambda s: GuardDecision("deny", f"protected: {s}")
_er = lambda c: (c.root_session_id or "").strip() or c.session_id
def _takes_ctx(fn) -> bool:
 try: ps = inspect.signature(fn).parameters.values()
 except (ValueError, TypeError): return False
 return any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in ps) or sum(1 for p in ps if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)) >= 3
_seq, _sx = lambda v: _is(v, Sequence) and not _is(v, (str, bytes)), lambda t: next((t[:-len(e)] for e in _EXT if t.lower().endswith(e)), t)
_cmd, _pk = lambda t: _sx(t.replace("\\", "/").rsplit("/", 1)[-1].lower()), lambda c, x: x if x is not None and _RK[x.action] > _RK[c.action] else c
_np, _in = lambda p: re.sub(r"^(?:\./)+", "", p.replace("\\", "/").strip()).rstrip("/"), lambda p, r: p == r or p.startswith(r + "/")
_ap = lambda w, b=None: os.path.normpath(str(b / p if not (p := Path(w).expanduser()).is_absolute() and b else p)).replace("\\", "/").rstrip("/")
_rp, _base = lambda w, b=None: _ap(w, b).lower(), lambda c: Path(c.cwd or c.project_root) if (c.cwd or c.project_root) else None
_tl = lambda s, rg=None: (p := s.split("/")) and ["/".join(p[i:]) for i in (rg or range(len(p))) if i < len(p)]
class _Lit(str): pass
_SH_OPS = ("&&", "||", "|&", "&>>", "&>|", "&>", ">>", ">|", ">&", "<<<", "<<", ";", "&", "|", "\n", ">", "<", "(", ")")
def _split_sh(t: str, posix: bool = True) -> list[str]:
 out, buf, lit, i, n, q = [], None, False, 0, len(t), ""
 while i < n:
  c = t[i]
  if q == "'":
   if c == "'": q = ""
   else: buf.append(c)
   i += 1
  elif q == '"':
   if c == '"': q = ""; i += 1
   elif posix and c == "\\" and i + 1 < n and t[i + 1] in ('"', "\\", "$", "`", "\n"):
    if t[i + 1] != "\n": buf.append(t[i + 1])
    i += 2
   else: buf.append(c); i += 1
  elif c == '"' or (posix and c == "'"):
   if buf is None: buf = []
   lit = True; q, i = c, i + 1
  elif posix and c == "\\":
   if i + 1 >= n: raise ValueError("unterminated escape")
   if t[i + 1] != "\n":
    if buf is None: buf = []
    buf.append(t[i + 1]); lit = True
   i += 2
  elif op := next((o for o in _SH_OPS if t.startswith(o, i)), None):
   if buf is not None: s = "".join(buf); out.append(_Lit(s) if lit else s); buf, lit = None, False
   out.append(op); i += len(op)
  elif c.isspace():
   if buf is not None: s = "".join(buf); out.append(_Lit(s) if lit else s); buf, lit = None, False
   i += 1
  else:
   if buf is None: buf = []
   buf.append(c); i += 1
 if q: raise ValueError("unclosed quote")
 if buf is not None: s = "".join(buf); out.append(_Lit(s) if lit else s)
 return out
def _sp(t, posix=True, sh=False):
 try: return _split_sh(t, posix=posix) if sh else shlex.split(t, posix=posix)
 except ValueError: return t.split()
def _st(tk):
 s, c = [], []
 for t in tk:
  if t in _OPS and not _is(t, _Lit):
   if c: s.append(c); c = []
  else: c.append(t)
 return [*s, c] if c else s
def _peel_wrap(tk):
 if tk[0] in ("{", "("): return (tk[1:-1] if len(tk) > 1 and tk[-1] in ("}", ")") else tk[1:]), True
 if _ENV_ASSN.match(tk[0]):
  i = 1
  while i < len(tk) and _ENV_ASSN.match(tk[i]): i += 1
  return tk[i:], True
 ex, i, n = _cmd(tk[0]), 1, len(tk)
 if ex == "eval" and n > 1: return _sp(" ".join(tk[1:]), sh=True), True
 if ex == "env":
  rem = []
  while i < n and (t := tk[i]) != "--" and (t[:1] == "-" or _ENV_ASSN.match(t)):
   if t in ("-u", "--unset", "-C", "--chdir"): i += 2
   elif t in ("-S", "--split-string") and i + 1 < n: rem = _sp(tk[i + 1], sh=True); i += 2; break
   elif t.startswith("--split-string="): rem = _sp(t[15:], sh=True); i += 1; break
   elif t.startswith("-S") and len(t) > 2: rem = _sp(t[2:], sh=True); i += 1; break
   else: i += 1
  if not rem and i < n and tk[i] == "--": i += 1
  return rem + tk[i:], True
 if ex == "command":
  while i < n and (t := tk[i]) != "--" and t[:1] == "-":
   if any(c in t[1:] for c in ("v", "V")) and not t.startswith("--"): return tk, False
   i += 1
  if i < n and tk[i] == "--": i += 1
  return tk[i:], True
 if ex in _WR_ARGS or ex in _WR_NOARG:
  va = _WR_ARGS.get(ex, set())
  while i < n and (t := tk[i]) != "--" and (t[:1] == "-" or (ex == "sudo" and "=" in t and t[:1] != "=")):
   if t in va and "=" not in t: i += 2
   else: i += 1
  if i < n and tk[i] == "--": i += 1
  if ex == "timeout" and i < n: i += 1
  return tk[i:], True
 return tk, False
def _scr_skip(ex, tk):
 i, n = 1, len(tk)
 while i < n and (t := tk[i]) != "--":
  if ex == "node":
   if t in ("-r", "--require", "--loader", "--import"): i += 2; continue
   if t in ("-e", "--eval", "-p", "--print") and i + 1 < n: return None, tk[i + 1]
  elif ex in ("ruby", "perl"):
   if t in ("-I", "-C", "-F") and i + 1 < n: i += 2; continue
   if (t in ("-e", "-E") or (t[:1] == "-" and not t.startswith("--") and any(c in t[1:] for c in ("e", "E")))) and i + 1 < n: return None, tk[i + 1]
  elif ex == "php":
   if t == "-r" and i + 1 < n: return None, tk[i + 1]
   if t == "-f" and i + 1 < n: return i + 1, None
  if t[:1] == "-": i += 1
  else: return i, None
 return (i + 1 if i < n and tk[i] == "--" else i), None
def _uk(argv):
 tk = _sp(argv) if _is(argv, str) else [a if _is(a, str) else str(a) for a in argv]
 for _ in range(16):
  if not tk: break
  nxt, peeled = _peel_wrap(tk)
  if peeled: tk = nxt; continue
  ex, i, inl, n = _cmd(tk[0]), 1, None, len(tk)
  if ex in _SH:
   while i < n and (t := tk[i]) != "--":
    if t in ("-o", "+o", "-O", "+O"): i += 2
    elif t[:1] == "-" and t[:2] != "--" and "c" in t[1:] and i + 1 < n: inl = _sp(tk[i + 1], sh=True); break
    elif len(t) > 1 and t[0] in "-+": i += 1
    else: break
  elif ex in _PW:
   while i < n and (lo := tk[i].lower())[:1] == "-":
    if lo in ("-command", "-c") and i + 1 < n: inl = _sp(tk[i + 1] if i + 2 == n else " ".join(shlex.quote(x) if " " in x or "\t" in x else x for x in tk[i + 1:]), sh=True); break
    if lo in ("-file", "-f"): i += 1; break
    i += 2 if lo in ("-executionpolicy", "-ep") else 1
  elif ex == "cmd":
   while i < n and (lo := tk[i].lower())[:1] == "/":
    if lo in ("/c", "/k") and i + 1 < n:
     raw = tk[i + 1] if i + 2 == n else " ".join(f'"{x}"' if any(ch.isspace() for ch in x) else x for x in tk[i + 1:])
     inl = _sp(raw, posix=False, sh=True); break
    i += 1
  elif _PY.match(ex):
   while i < n and (t := tk[i]) != "--":
    if t in ("-W", "-X"): i += 2
    elif t == "-m" and tk[i + 1:i + 2] == ["core.cli"]: inl = ["pr-gate", *tk[i + 2:]]; break
    elif t in ("-c", "-m"): return tk
    elif t[:1] == "-": i += 1
    else: break
  elif ex in _SCR_INT:
   idx, code = _scr_skip(ex, tk)
   if code is not None or idx is None or idx >= n: return tk
   tk = tk[idx:]; continue
  else: break
  if inl is None and (i := i + (i < n and tk[i] == "--" and ex not in _PW and ex != "cmd")) >= n: break
  tk = inl or tk[i:]
 return tk
_FD_OP = _s("> >> >| >& < << <<<")
_RD_OP_RE = re.compile(r"^(?:[012]?(?:>\||>>&?|>&?\|?|<+)|&>>?|&>\|)$")
_ATT_RD = re.compile(r"^(?:[012]?(?:>\||>>&?|>&?\|?|<+)|&>>?|&>\|)\S")
def _strip_rds(tk):
 out, i, n, prot = [], 0, len(tk), False
 while i < n:
  t = tk[i]
  if prot: out.append(t); prot = False; i += 1; continue
  if not _is(t, _Lit):
   if t in ("0", "1", "2") and i + 2 < n and tk[i + 1] in _FD_OP and not _is(tk[i + 1], _Lit): i += 3; continue
   if _RD_OP_RE.match(t): i += 2; continue
   if _ATT_RD.match(t): i += 1; continue
  out.append(t)
  if t.lower() in ("-c", "-e", "-m", "-r", "-p", "/c", "/k", "-command", "--eval", "--print") or (t[:1] == "-" and t[:2] != "--" and any(ch in t[1:] for ch in ("c", "e", "E"))):
   prot = True
  i += 1
 return out
_sp_cmd = lambda s: _sp(s, posix=_cmd((s.lstrip().split(None, 1) or [""])[0]) != "cmd", sh=True)
def iter_exec_targets(argv, _d=0):
 if _d > 8: return
 tk = _sp_cmd(argv) if _is(argv, str) else [a if _is(a, str) else str(a) for a in argv]
 if not tk: return
 if any(t in _OPS and not _is(t, _Lit) for t in tk):
  for seg in _st(tk): yield from iter_exec_targets(seg, _d + 1)
  return
 tk = _strip_rds(tk)
 for _ in range(16):
  if not tk: return
  nxt, peeled = _peel_wrap(tk)
  if peeled: tk = nxt; continue
  ex, i, n = _cmd(tk[0]), 1, len(tk)
  if ex in _SH:
   while i < n and (t := tk[i]) != "--":
    if t in ("-o", "+o", "-O", "+O"): i += 2
    elif t[:1] == "-" and t[:2] != "--" and "c" in t[1:] and i + 1 < n:
     yield from iter_exec_targets(_sp(tk[i + 1], sh=True), _d + 1); return
    elif len(t) > 1 and t[0] in "-+": i += 1
    else: break
   if i < n and tk[i] == "--": i += 1
   if i >= n: return
   tk = tk[i:]; continue
  if ex in _PW:
   while i < n and (lo := tk[i].lower())[:1] == "-":
    if lo in ("-command", "-c") and i + 1 < n:
     code = tk[i + 1] if i + 2 == n else " ".join(tk[i + 1:])
     yield ("inline", code); yield from iter_exec_targets(_sp(code, sh=True), _d + 1); return
    if lo in ("-file", "-f"): i += 1; break
    i += 2 if lo in ("-executionpolicy", "-ep") else 1
   if i >= n: return
   tk = tk[i:]; continue
  if ex == "cmd":
   while i < n and (lo := tk[i].lower())[:1] == "/":
    if lo in ("/c", "/k") and i + 1 < n:
     raw = tk[i + 1] if i + 2 == n else " ".join(f'"{x}"' if any(ch.isspace() for ch in x) else x for x in tk[i + 1:])
     yield from iter_exec_targets(_sp(raw, posix=False, sh=True), _d + 1); return
    i += 1
   if i >= n: return
   tk = tk[i:]; continue
  if _PY.match(ex):
   while i < n and (t := tk[i]) != "--":
    if t in ("-W", "-X"): i += 2
    elif t in ("-c", "-m") and i + 1 < n: yield ("inline", tk[i + 1]); return
    elif t[:1] == "-": i += 1
    else: break
   if i < n and tk[i] == "--": i += 1
   if i >= n: return
   tk = tk[i:]; continue
  if ex in _SCR_INT:
   idx, code = _scr_skip(ex, tk)
   if code is not None: yield ("inline", code); return
   if idx is None or idx >= n: return
   tk = tk[idx:]; continue
  yield ("target", tk[0]); return
def unwrap_command_tokens(argv: Any) -> tuple[str, ...]: return (_sx(tk[0]), *tk[1:]) if (tk := _uk(argv)) else ()
def _gsub(tk):
 i, d = 1, None
 while i < len(tk):
  if (t := tk[i]) == "-C" and i + 1 < len(tk): d = tk[i + 1]; i += 2
  elif t[:2] == "-C" and len(t) > 2: d = t[2:]; i += 1
  elif t in "-c --git-dir --work-tree --namespace --super-prefix --exec-path".split(): i += 2
  elif t[:1] == "-": i += 1
  else: return t.lower(), list(tk[i + 1:]), d
 return "", [], d
_FD_TGT, _GT_AMP = re.compile(r"^(?:\d+|-)$"), re.compile(r"^(?:[12]?>&)(\S*)$")
def _mut(tk):
 if not tk: return False
 for i, t in enumerate(tk):
  if not _is(t, _Lit):
   if t in "> >> >| &> &>> 1> 2> 1>> 2>> 1>| 2>| &>|".split() or _RD.match(t): return True
   if m := _GT_AMP.match(t):
    nxt = m.group(1) or (tk[i + 1] if i + 1 < len(tk) else "")
    if nxt and not _FD_TGT.match(nxt): return True
 c = _cmd(tk[0])
 if c in _MC or (c in ("sed", "perl", "awk") and any(a[:2] == "-i" for a in tk[1:])): return True
 if c == "git": return _gsub(tk)[0] in _MG
 if _PY.match(c) and "-c" in tk[1:]: return any(k in " ".join(tk) for k in "write open( unlink rmdir mkdir replace( rename( rmtree chmod".split())
 return c in ("node", "ruby", "perl") and any(f in tk[1:] for f in ("-e", "-p"))
def _cpush(tk, c):
 if not tk or _cmd(tk[0]) != "git" or (gs := _gsub(tk))[0] != "push": return None
 st = {b.strip() for b in c.staging_branches if b.strip()}
 if c.state_dir:
  for p in Path(c.state_dir, "gate-receipts").glob("staging-*.json"):
   try:
    if _is(b := json.loads(p.read_text()).get("staging_branch"), str): st.add(b.strip())
   except Exception: pass
 if not st: return None
 pos, sk = [], False
 for x in gs[1]:
  if sk: sk = False
  elif x in ("--all", "--mirror", "--tags"): return _gd("deny", x)
  elif x in "--repo --receive-pack --exec -o --push-option".split(): sk = True
  elif x[:1] != "-": pos.append(x)
 dsts = [r.split(":")[-1].lstrip("+").removeprefix("refs/heads/") for r in pos[1:]]
 if hit := next((d or ":" for d in dsts if not d or any(q in d for q in "*?[") or d in st), 0): return _gd("deny", f"push staging '{hit}'")
 if dsts and "HEAD" not in dsts: return None
 gd_, br = (Path(_ap(gs[2], c.cwd)) if gs[2] else c.cwd), ""
 if gd_:
  try: s = subprocess.check_output(["git", "-C", str(gd_), "rev-parse", "--abbrev-ref", "HEAD"], text=True, timeout=2, stderr=-3).strip(); br = "" if s == "HEAD" else s
  except Exception: pass
 return _gd("deny", f"push staging '{br}'") if br in st else (_gd("ask", "unverified push") if not br else None)
def _cperim(ps, m, c):
 if not m: return None
 b, sd, hd, xd = _base(c), (c.state_dir and _rp(c.state_dir)), (c.home_dir and _rp(c.home_dir)), _rp("~/.ssh")
 wt, rts = sd and f"{sd}/worktrees", [_ap(r) for r in (c.project_root, c.cwd) if r]
 for raw in ps:
  if not _is(raw, _Lit): raw = re.sub(r"^(?:[12]?(?:>\||>>|>)(?!&)|[12]?>&|&>>?|&>\||<)", "", raw)
  if not raw or raw[:1] == "-": continue
  lo = raw.replace("\\", "/").lower()
  ap, np = _ap(raw, b), _np(raw); rp = ap.lower()
  psd, dgh = "pr_gate_state_dir" in lo, "delivery_gate_home" in lo
  in_wt = ".." not in lo and bool((wt and rp.startswith(wt + "/")) or ((psd or dgh) and "/worktrees/" in lo))
  chk = (rp[len(wt) + 1:] if wt and rp.startswith(wt + "/") else lo.split("/worktrees/", 1)[1]) if in_wt else lo
  if _HB.search(chk): return _pr(".handbook")
  if _DG.search(chk): return _pr(".delivery-gate")
  if not in_wt and (psd or sd and (_in(rp, sd) or len(sd) > 3 and sd in lo)): return _pr("state_dir")
  if not in_wt and (dgh or hd and (_in(rp, hd) or len(hd) > 3 and hd in lo)): return _pr("home_dir")
  if "/.ssh" in lo or _in(rp, xd): return _pr("~/.ssh")
  if c.protected_paths:
   rel = [ap[len(r) + 1:] for r in rts if _in(rp, r.lower())]
   cands = [np, ap, *rel, *(_tl(ap.split("/worktrees/", 1)[1], (1, 2)) if "/worktrees/" in ap else (_tl(ap.lstrip("/")) if not rel and ap[:1] == "/" else []))]
   for prt in c.protected_paths:
    if _in(rp, _rp(prt, b)) or ((pn := _np(prt)) and any(match_glob(k, pn) or _in(k, pn) for k in cands)): return _pr(prt)
 return None
def _dlcfg(rt):
 from adapters.cli_env import resolve_cli_env
 from adapters.registry import ExtensionRegistry
 return _cg.load_config(rt, preset_loader=ExtensionRegistry.from_env(resolve_cli_env(), project_root=rt).load_preset)
def _lcfg(c, ldr):
 if not c.project_root: return None
 rt, fn, now = Path(c.project_root), ldr or _dlcfg, time.monotonic(); k = (str(rt), id(fn))
 if c.config_cache_ttl > 0 and k in _CC and _CC[k][2] is fn and now - _CC[k][0] < c.config_cache_ttl: return _CC[k][1]
 try: g = fn(rt)
 except Exception: g = None
 if len(_CC) >= 128: _CC.pop(next(iter(_CC)))
 _CC[k] = (now, g, fn); return g
def _cblk(c, g):
 eff = _er(c)
 if not g or (g.gates.pr_gate_required and not eff): return True
 if not g.gates.pr_gate_required: return False
 ss, now = _cg.hash_session_id(eff), datetime.now(timezone.utc)
 return not any(o.session_sha256 == ss and o.gates.get("pr_gate_required") is False and (not o.expires_at or _cg.parse_utc_timestamp(o.expires_at) > now) and o.scope.get("repo", g.forge.repo) == g.forge.repo for o in g.overrides)
def _in_rw(ps, c, g):
 b, rts = _base(c), [_rp(x) for x in (c.project_root, c.state_dir and f"{c.state_dir}/worktrees", g and g.workspace.options.get("worktrees_dir")) if x]
 return any(any(_in(rp := _rp(raw, b), r) for r in rts) or "/worktrees/" in rp for raw in ps) or (not ps and bool(c.project_root))
def _cpg(tk, c):
 if not tk or _cmd(tk[0]) not in ("pr-gate", "delivery-gate"): return None, None
 r, pos, sess, i = tk[1:], [], None, 0
 while i < len(r) and (t := r[i]) != "--":
  if t == "--format": i += 2; continue
  if t == "--session" and i + 1 < len(r): sess = r[i + 1]; i += 2; continue
  if t[:10] == "--session=": sess = t[10:]
  elif t[:1] != "-": pos.append(t)
  i += 1
 eff = _er(c)
 if sess is not None and eff and sess != eff: return _gd("deny", f"foreign --session '{sess}'"), None
 sub, act = (pos[0].lower() if pos else ""), (pos[1].lower() if len(pos) > 1 else "")
 wr = list(tk[tk.index("--") + 1:]) if (sub, act) == ("workspace", "run") and "--" in tk else None
 if sub == "override" or f"{sub}:{act}" in ("config:set", "breaker:clear"): return _gd("ask", f"{_cmd(tk[0])} {sub}"), wr
 if sess is None and eff and pos and (sub not in _PG or (sub, act) in _SS): return _gd("rewrite", "--session", shlex.join([*tk, "--session", eff])), wr
 return None, wr
_MCP_TOOLS = tuple(sorted(("pr_gate_status", "pr_gate_merge", "diff_check", "gate_config_get", "gate_config_set", "gate_override_set", "gate_app_list", "slot_acquire", "slot_release", "slot_park", "slot_resume", "slot_evict", "slot_limit_get", "slot_limit_set", "slot_exec", "slot_read", "slot_write", "slot_edit", "slot_grep", "slot_glob", "slot_diff", "slot_status", "slot_doctor"), key=len, reverse=True))
def _norm_tool(name: str) -> str:
 s = name.rsplit(":", 1)[-1]
 if s.startswith("mcp_"):
  if hit := next((t for t in _MCP_TOOLS if s.endswith("_" + t) or s.endswith("__" + t)), ""): return hit
  if "__" in s: return s.rsplit("__", 1)[-1]
  if "_" in s[4:]: return s[4:].split("_", 1)[1]
 return s.rsplit("__", 1)[-1] if "__" in s else s
def evaluate_pre_tool(tool_name: str, args: Any, ctx: GuardContext, *, adapter_rules: Sequence[Any] = (), config_loader: Any = None) -> GuardDecision:
 if tool_name == "call_mcp_tool" and _is(args, Mapping):
  g = args.get; tool_name = str(g("ToolName") or g("tool_name") or g("name") or tool_name)
  ra = g("Arguments") if g("Arguments") is not None else g("arguments")
  if _is(ra, str):
   try: pa = json.loads(ra)
   except ValueError: return _gd("deny", "invalid call_mcp_tool Arguments JSON")
   if not _is(pa, Mapping): return _gd("deny", "invalid call_mcp_tool Arguments JSON")
   args = pa
  elif _is(ra, Mapping): args = ra
  elif ra is None: args = {}
  else: return _gd("deny", "invalid call_mcp_tool Arguments JSON")
 ts, mcp_args = _norm_tool(tool_name), (args if _is(args, Mapping) else None)
 dec, rc, rt, ps = (_gd("ask", ts) if ts in ("gate_config_set", "gate_override_set") else _gd("allow", "")), "", [], []
 if _seq(args): rt = [str(a) for a in args]; ps = [a for a in rt if a[:1] != "-"]
 elif _is(args, Mapping):
  g = args.get; fv = lambda ks: [v for k in ks.split() if _is(v := g(k), str) and v.strip()]
  rt = [str(a) for a in g("argv")] if _seq(g("argv")) else []
  rc = "" if rt else next(iter(fv("CommandLine commandLine command cmd")), "")
  ps = fv("TargetFile target_file AbsolutePath Path path file_path DirectoryPath SearchPath target_path destination dest")
  if _seq(pa := g("paths")): ps.extend(str(p) for p in pa if p)
 segs, views, wrs = (_st(_sp_cmd(rc)) if rc else (_st(rt) if rt else [])), ([rt] if rt else ([ps] if ps else [])), []
 def _ev(seg):
  nonlocal dec
  ke = _uk(seg)
  if any(t in _OPS and not _is(t, _Lit) for t in ke): views.append(seg); return [_ev(s) for s in _st(ke)]
  if not ke: views.append(seg); return
  un = (_sx(ke[0]), *ke[1:]); views.extend((seg, ke, un))
  pg, wc = _cpg(un, ctx); dec = _pk(_pk(_pk(dec, pg), _cpush(un, ctx)), _cperim(un[1:], _mut(un), ctx))
  if wc: wrs.append(wc)
  if un != ke: dec = _pk(dec, _cperim(ke[1:], _mut(ke), ctx))
 [_ev(x) for x in segs]; [_ev(x) for x in wrs]
 if ps: dec = _pk(dec, _cperim(ps, ts in _MT, ctx))
 for r in adapter_rules:
  tc = _takes_ctx(r.matcher)
  for v in views: dec = _pk(dec, r.matcher(ts, v, ctx) if tc else r.matcher(ts, v))
  if mcp_args is not None and (mm := getattr(r, "mcp_matcher", None)) is not None:
   dec = _pk(dec, mm(ts, mcp_args, ctx) if _takes_ctx(mm) else mm(ts, mcp_args))
 if ctx.is_coordinator and ((mw := ts in ("slot_write", "slot_edit") or any(_mut(_uk(w)) for w in wrs)) or ts in _WT):
  g = _lcfg(ctx, config_loader)
  if (mw or _in_rw(ps, ctx, g)) and _cblk(ctx, g): dec = _pk(dec, _gd("deny", "coordinator barrier"))
 return dec
def evaluate_stop(session_id: str, events: Sequence[Any], *, retry_counts: Mapping, head_sha: str = "", max_retries: int = 3) -> GuardDecision:
 op, ar = {}, ("acquire", "resume")
 for ev in events:
  if wid := ev.workspace_id.strip():
   act, st = ev.action.strip().lower(), ev.stop_status.strip().upper()
   if act in ar and st not in _TS: op[wid] = ev
   elif act in (*ar, "release", "park") or st in _TS: op.pop(wid, None)
 for wid in op:
  if (cnt := int(retry_counts.get(key := (wid, head_sha), 0))) < max_retries:
   try: retry_counts[key] = cnt + 1
   except TypeError: pass
   return _gd("deny", f"open lease '{wid}' ({cnt + 1}/{max_retries})")
 return _gd("allow", "retry limit reached" if op else "no open leases")
