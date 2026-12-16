from __future__ import annotations
import inspect, json, os, re, shlex, subprocess, time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from core import config as _cg
from core.diff_policy import match_glob
from core.models import GuardAction, GuardDecision
_s = lambda s: set(s.split()); _EXT = ".exe .cmd .bat .ps1 .sh .py".split()
_SH, _PW, _PY, _RD = _s("bash sh dash zsh"), _s("pwsh powershell"), re.compile(r"^python(?:3(?:\.\d+)?)?$"), re.compile(r"^(?:[12]?>>?|&>)\S")
_HB, _DG = re.compile(r"(?:^|[/\\'\"(\s=])\.handbook(?:[/\\'\"\s)]|$)"), re.compile(r"(?:^|[/\\'\"(\s=])\.delivery-gate(?:[/\\'\"\s)]|$)")
_WT = _s("write_file edit_file write_to_file replace_file_content multi_replace_file_content"); _MT = _WT | _s("delete_file move_file create_file notebook_edit slot_write slot_edit slot_put")
_MCP_SFX = tuple(sorted("gate_override_set gate_config_set gate_config_get pr_gate_status gate_app_list gate_merge diff_check slot_acquire slot_release slot_status slot_resume slot_write slot_edit slot_exec slot_read slot_grep slot_glob slot_diff slot_park slot_put acquire release resume park".split(), key=len, reverse=True))
_REDIR_OPS, _FD_DUP = frozenset((">", ">>", ">|", "&>", "1>", "2>", "1>>", "2>>")), re.compile(r"^[12]?>&\d+$")
_MC, _MG = _s("rm mv cp tee chmod chown ln touch mkdir rmdir truncate dd install patch mktemp"), _s("add commit apply checkout switch restore reset clean rebase merge cherry-pick revert rm mv push")
_PG, _SS = _s("config diff-check override breaker staging receipt workspace app setup doctor upgrade preset init guard mcp catalog"), {("config", "get"), ("override", "add"), ("workspace", "acquire"), ("workspace", "resume")}
_VF = _s("--format --source --name --ref --version --project-root --repo -o --output --harness --apps --mode --slot --workspace-id --port --kind --tag")
_TS = _s("CIRCUIT_BREAKER PR_TOO_LARGE SLICE_TOO_LARGE NEEDS_META BLOCKED_INFRA NEEDS_OWNER READY_NO_MERGE MERGED")
_OPS, _RK, _CC = {"&&", "||", ";", "|", "&", "\n"}, {"allow": 0, "rewrite": 1, "ask": 2, "deny": 3}, {}
_dc = dataclass(frozen=True)
@_dc
class SessionLeaseEvent: workspace_id: str; action: str; stop_status: str = ""
@_dc
class GuardContext:
 session_id: str = ""; is_coordinator: bool = False; project_root: Path | None = None; state_dir: Path | None = None; cwd: Path | None = None; staging_branches: tuple[str, ...] = (); protected_paths: tuple[str, ...] = (); config_cache_ttl: float = 15.0; home_dir: Path | None = None; root_session_id: str = ""
 mcp_tool_suffixes: tuple[str, ...] = (); mutating_tools: tuple[str, ...] = (); coordinator_blocked_tools: tuple[str, ...] = (); exec_tools: tuple[str, ...] = (); cli_module_aliases: tuple[str, ...] = (); cli_subcommands: tuple[str, ...] = (); writable_roots: tuple[str, ...] = (); resolve_head_branch: Callable[[Path | None], str] | None = None; sensitive_keys: tuple[str, ...] = ()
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
_s3 = lambda sq: {str(x).strip() for x in sq if str(x).strip()}
def normalize_mcp_tool_name(name: str, *, mcp_tool_suffixes: Sequence[str] = ()) -> str:
  c = str(name or "").strip().rsplit(":", 1)[-1].rsplit("__", 1)[-1]
  if not c.startswith("mcp_"): return c
  sfx = tuple(sorted({*_MCP_SFX, *_s3(mcp_tool_suffixes)}, key=len, reverse=True)) if mcp_tool_suffixes else _MCP_SFX
  return next((s for s in sfx if c.endswith("_" + s)), c.split("_", 2)[2] if c.count("_") >= 2 and c.split("_", 2)[2] else c)
def unwrap_mcp_call(tool_name: str, args: Any, *, mcp_tool_suffixes: Sequence[str] = ()) -> tuple[str, Any, str | None, GuardDecision | None]:
  c = str(tool_name or "").strip()
  if c != "call_mcp_tool": return normalize_mcp_tool_name(c, mcp_tool_suffixes=mcp_tool_suffixes), args, None, None
  if not _is(args, Mapping): return c, {}, None, _gd("deny", "invalid call_mcp_tool")
  if not (rn := str(args.get("ToolName") or args.get("tool_name") or args.get("name") or "").strip()): return c, {}, None, _gd("deny", "missing ToolName")
  ak = "arguments" if ("arguments" in args and "Arguments" not in args) else "Arguments"
  ra = args.get("Arguments") if "Arguments" in args else args.get("arguments")
  if _is(ra, str):
    try: ra = json.loads(ra)
    except ValueError: return rn, {}, ak, _gd("deny", "malformed call_mcp_tool JSON")
  if ra is not None and not _is(ra, Mapping): return rn, {}, ak, _gd("deny", "non-dict call_mcp_tool Arguments")
  return normalize_mcp_tool_name(rn, mcp_tool_suffixes=mcp_tool_suffixes), dict(ra or {}), ak, None

def _tokenize_shell(text: str, *, posix: bool = True) -> list[tuple[str, bool]]:
  out, buf, q, wp, i, n = [], [], False, False, 0, len(text)
  def flush():
    nonlocal q, wp
    if buf or q: out.append(("".join(buf), q)); buf.clear(); q = wp = False
  while i < n:
    ch = text[i]
    if ch in " \t\r": flush(); i += 1
    elif ch in "'\"":
      q, qc, i = True, ch, i + 1
      while i < n and text[i] != qc:
        if qc == '"' and posix and text[i] == "\\" and i + 1 < n and text[i + 1] in '"\\$`\n': buf.append(text[i + 1]); i += 2
        else: buf.append(text[i]); i += 1
      i += i < n
    elif ch == "\\" and posix and i + 1 < n:
      if wp or (not q and len(buf) == 2 and buf[0].isalpha() and buf[1] == ":"): wp = True; buf.append(ch); i += 1
      else: q = True; buf.append(text[i + 1]); i += 2
    elif ch in "\n;": flush(); out.append((ch, False)); i += 1
    elif ch in "&|":
      flush(); op = "&>" if ch == "&" and text[i + 1:i + 2] == ">" else (ch * 2 if text[i + 1:i + 2] == ch else ch)
      out.append((op, False)); i += len(op)
    elif ch == ">":
      fd = "".join(buf) if (not q and "".join(buf) in ("1", "2")) else ""
      buf.clear() if fd else flush()
      if text[i + 1:i + 2] == "&":
        j = i + 2
        while j < n and text[j].isdigit(): j += 1
        out.append((fd + text[i:j], False)); i = j
      else:
        op = ch + text[i + 1] if text[i + 1:i + 2] in (">", "|") else ch
        out.append((fd + op, False)); i += len(op)
    else: buf.append(ch); i += 1
  flush(); return out

def _split_segs(pairs: Sequence[tuple[str, bool]]) -> list[list[tuple[str, bool]]]:
  segs, cur = [], []
  for t, q in pairs:
    if not q and t in _OPS:
      if cur: segs.append(cur); cur = []
    else: cur.append((t, q))
  return [*segs, cur] if cur else segs

_has_redir = lambda pairs: any((not q) and not _FD_DUP.match(t) and (t in _REDIR_OPS or bool(_RD.match(t))) for t, q in pairs)

def _sp(t, posix=True, sh=False):
 if sh: return [tok for tok, _ in _tokenize_shell(t, posix=posix)]
 try: return shlex.split(t, posix=posix)
 except ValueError: return t.split()
def _st(tk):
 s, c = [], []
 for t in tk:
  if t in _OPS:
   if c: s.append(c); c = []
  else: c.append(t)
 return [*s, c] if c else s
def _uk_pairs(argv: Any, *, cli_module_aliases: Sequence[str] = ()) -> list[tuple[str, bool]]:
 ps = _tokenize_shell(argv) if _is(argv, str) else (list(argv) if argv and _is(argv[0], tuple) else [(str(a), True) for a in argv])
 aliases = {"core.cli", "runtime.cli", *(str(x).strip() for x in cli_module_aliases if str(x).strip())}
 for _ in range(16):
  if not ps: break
  tk = [t for t, _ in ps]
  ex, i, inl, n = _cmd(tk[0]), 1, None, len(tk)
  if ex == "env":
   rem: list[tuple[str, bool]] = []
   while i < n and ((t := tk[i])[:1] == "-" or "=" in t and t[:1] != "="):
    if t in ("-u", "--unset", "-C", "--chdir"): i += 2
    elif t in ("-S", "--split-string") and i + 1 < n: rem = _tokenize_shell(tk[i + 1]); i += 2; break
    else: i += 1
   ps = rem + ps[i:]; continue
  if ex in _SH:
   while i < n and (t := tk[i]) != "--":
    if t in ("-o", "+o"): i += 2
    elif t[:1] == "-" and t[:2] != "--" and "c" in t[1:] and i + 1 < n: inl = _tokenize_shell(tk[i + 1]); break
    elif len(t) > 1 and t[0] in "-+": i += 1
    else: break
  elif ex in _PW:
   while i < n and (lo := tk[i].lower())[:1] == "-":
    if lo in ("-command", "-c") and i + 1 < n: inl = _tokenize_shell(tk[i + 1] if i + 2 == n else " ".join(shlex.quote(x) if " " in x or "\t" in x else x for x in tk[i + 1:])); break
    if lo in ("-file", "-f"): i += 1; break
    i += 2 if lo in ("-executionpolicy", "-ep") else 1
  elif ex == "cmd":
   while i < n and (lo := tk[i].lower())[:1] == "/":
    if lo in ("/c", "/k") and i + 1 < n: inl = _tokenize_shell(tk[i + 1], posix=False) if i + 2 == n else ps[i + 1:]; break
    i += 1
  elif _PY.match(ex):
   while i < n and (t := tk[i]) != "--":
    if t in ("-W", "-X"): i += 2
    elif t == "-m" and i + 1 < n and tk[i + 1] in aliases: inl = [("pr-gate", False), *ps[i + 2:]]; break
    elif t in ("-c", "-m"): return ps
    elif t[:1] == "-": i += 1
    else: break
  else: break
  if inl is None and (i := i + (i < n and tk[i] == "--" and ex not in _PW and ex != "cmd")) >= n: break
  ps = inl if inl is not None else ps[i:]
 return ps
def _uk(argv, *, cli_module_aliases: Sequence[str] = ()): return [t for t, _ in _uk_pairs(argv, cli_module_aliases=cli_module_aliases)]
def unwrap_command_tokens(argv: Any, *, cli_module_aliases: Sequence[str] = ()) -> tuple[str, ...]: return (_sx(tk[0]), *tk[1:]) if (tk := _uk(argv, cli_module_aliases=cli_module_aliases)) else ()
def _gsub(tk):
 i, d = 1, None
 while i < len(tk):
  if (t := tk[i]) == "-C" and i + 1 < len(tk): d = tk[i + 1]; i += 2
  elif t[:2] == "-C" and len(t) > 2: d = t[2:]; i += 1
  elif t in "-c --git-dir --work-tree --namespace --super-prefix --exec-path".split(): i += 2
  elif t[:1] == "-": i += 1
  else: return t.lower(), list(tk[i + 1:]), d
 return "", [], d
class _Seg(tuple):
 def __new__(cls, items, has_redirect=False): s = super().__new__(cls, items); s.has_redirect = has_redirect; return s
def _mut(tk, *, has_redirect=None):
 if not tk: return False
 hr = getattr(tk, "has_redirect", None) if has_redirect is None else has_redirect
 if hr is True: return True
 if hr is None and any(not _FD_DUP.match(t) and (t in _REDIR_OPS or _RD.match(t)) for t in tk): return True
 c = _cmd(tk[0])
 if c in _MC or (c in ("sed", "perl", "awk") and any(a[:2] == "-i" for a in tk[1:])): return True
 if c == "git": return _gsub(tk)[0] in _MG
 if _PY.match(c) and "-c" in tk[1:]: return any(k in " ".join(tk) for k in "write open( unlink rmdir mkdir replace( rename( rmtree chmod".split())
 return c in ("node", "ruby", "perl") and any(f in tk[1:] for f in ("-e", "-p"))
def _cpush(tk, c, *, allow_host_git=True):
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
 gd_, br = (Path(_ap(gs[2], c.cwd)) if gs[2] else (c.cwd if allow_host_git else None)), ""
 if gd_:
  try: s = str(c.resolve_head_branch(gd_) or "").strip() if c.resolve_head_branch else subprocess.check_output(["git", "-C", str(gd_), "rev-parse", "--abbrev-ref", "HEAD"], text=True, timeout=2, stderr=-3).strip(); br = "" if s == "HEAD" else s
  except Exception: pass
 return _gd("deny", f"push staging '{br}'") if br in st else (_gd("ask", "unverified push") if not br else None)
def _chome(ps, m, c):
 if not m or not c.home_dir: return None
 b, hd, sd = _base(c), _rp(c.home_dir), (c.state_dir and _rp(c.state_dir))
 hw, wt, wrs = f"{hd}/state/worktrees", sd and f"{sd}/worktrees", tuple(_rp(w, b) for w in c.writable_roots if str(w).strip())
 for raw in ps:
  if not raw or raw[:1] == "-": continue
  lo = raw.replace("\\", "/").lower(); rp = _rp(raw, b); dgh = "delivery_gate_home" in lo
  in_wt = ".." not in lo and bool(rp.startswith(hw + "/") or (wt and rp.startswith(wt + "/")) or any(_in(rp, w) for w in wrs) or (dgh and "/state/worktrees/" in lo))
  if not in_wt and (dgh or _in(rp, hd) or len(hd) > 3 and hd in lo): return _pr("home_dir")
 return None
def _cperim(ps, m, c, *, dg_action: GuardAction = "deny"):
 if not m: return None
 b, sd, hd, xd = _base(c), (c.state_dir and _rp(c.state_dir)), (c.home_dir and _rp(c.home_dir)), _rp("~/.ssh")
 wt, hw, rts = sd and f"{sd}/worktrees", hd and f"{hd}/state/worktrees", [_ap(r, b) for r in (c.project_root, c.cwd, *c.writable_roots) if r and str(r).strip()]
 wrs = tuple(_rp(w, b) for w in c.writable_roots if str(w).strip())
 for raw in ps:
  if not raw or raw[:1] == "-": continue
  lo = raw.replace("\\", "/").lower()
  ap, np = _ap(raw, b), _np(raw); rp = ap.lower()
  psd, dgh = "pr_gate_state_dir" in lo, "delivery_gate_home" in lo
  wr_hit = next((w for w in (wt, hw, *wrs) if w and _in(rp, w)), None)
  in_wt = ".." not in lo and bool(wr_hit or (psd and "/worktrees/" in lo) or (dgh and "/state/worktrees/" in lo))
  chk = (rp[len(wr_hit) + 1:] if wr_hit else lo.split("/worktrees/", 1)[1]) if in_wt else lo
  if _HB.search(chk): return _pr(".handbook")
  if _DG.search(chk): return None if dg_action == "allow" else _gd(dg_action, "protected: .delivery-gate")
  if not in_wt and (psd or sd and (_in(rp, sd) or len(sd) > 3 and sd in lo)): return _pr("state_dir")
  if not in_wt and (dgh or hd and (_in(rp, hd) or len(hd) > 3 and hd in lo)): return _pr("home_dir")
  if "/.ssh" in lo or _in(rp, xd): return _pr("~/.ssh")
  if c.protected_paths:
   rel = [ap[len(r) + 1:] for r in rts if _in(rp, r.lower())]
   cands = [np, ap, *rel, *(_tl(ap.split("/worktrees/", 1)[1], (1, 2)) if "/worktrees/" in ap else (_tl(aps) if not rel and (aps := re.sub(r"^[A-Za-z]:/", "", ap).lstrip("/")) != ap else []))]
   for prt in c.protected_paths:
    if _in(rp, _rp(prt, b)) or ((pn := _np(prt)) and any(match_glob(k, pn) or _in(k, pn) for k in cands)): return _pr(prt)
 return None
def _lcfg(c, ldr):
 if not c.project_root: return None
 rt, fn, now = Path(c.project_root), ldr or _cg.load_config, time.monotonic(); k = (str(rt), id(fn))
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
 b = _base(c)
 rts = [_rp(x, b) for x in (c.project_root, c.state_dir and f"{c.state_dir}/worktrees", g and g.workspace.options.get("worktrees_dir"), *c.writable_roots) if x]
 return any(any(_in(rp := _rp(raw, b), r) for r in rts) or "/worktrees/" in rp for raw in ps) or (not ps and bool(c.project_root))
def _cpg(tk, c):
 if not tk or _cmd(tk[0]) not in ("pr-gate", "delivery-gate"): return None, None
 r, pos, sess, has_src, i = tk[1:], [], None, False, 0
 while i < len(r) and (t := r[i]) != "--":
  if t == "--session" and i + 1 < len(r): sess = r[i + 1]; i += 2; continue
  if t == "--source" and i + 1 < len(r): has_src = True; i += 2; continue
  if t in _VF and i + 1 < len(r): i += 2; continue
  if t[:10] == "--session=": sess = t[10:]
  elif t[:9] == "--source=": has_src = True
  elif t[:1] != "-": pos.append(t)
  i += 1
 eff = _er(c)
 if sess is not None and eff and sess != eff: return _gd("deny", f"foreign --session '{sess}'"), None
 sub, act, arg2 = (pos[0].lower() if pos else ""), (pos[1].lower() if len(pos) > 1 else ""), (pos[2].lower() if len(pos) > 2 else "")
 wr = list(tk[tk.index("--") + 1:]) if (sub, act) == ("workspace", "run") and "--" in tk else None
 trust_ask = (sub == "setup" and has_src) or (sub == "app" and ((act == "source" and arg2 in ("add", "remove")) or act in ("install", "register", "update", "remove"))) or (sub == "preset" and act in ("import", "update")) or sub == "upgrade"
 if sub == "override" or f"{sub}:{act}" in ("config:set", "breaker:clear") or trust_ask: return _gd("ask", f"{_cmd(tk[0])} {sub}"), wr
 pgs = (_PG | {x.lower() for x in _s3(c.cli_subcommands)}) if c.cli_subcommands else _PG
 if sess is None and eff and pos and (sub not in pgs or (sub, act) in _SS): return _gd("rewrite", "--session", shlex.join([*tk, "--session", eff])), wr
 return None, wr
def _md(cur, nxt, rwa):
 if nxt is None: return cur
 if nxt.rewritten_args: rwa.update(nxt.rewritten_args)
 return _pk(cur, nxt)
def _find_sensitive(v: Any, ks: set[str]) -> str | None:
 return next((h for x in (v.values() if _is(v, Mapping) else v) if (h := _find_sensitive(x, ks))), next((str(k) for k in v if str(k).strip().lower() in ks), None) if _is(v, Mapping) else None) if (_is(v, Mapping) or _seq(v)) else None
def evaluate_pre_tool(tool_name: str, args: Any, ctx: GuardContext, *, adapter_rules: Sequence[Any] = (), config_loader: Any = None, enforce_layer_b: bool = True, delivery_gate_action: GuardAction = "deny") -> GuardDecision:
 raw_args = args; ts, args, _ak, err = unwrap_mcp_call(tool_name, args, mcp_tool_suffixes=ctx.mcp_tool_suffixes)
 if err is not None: return err
 if (sk := {x.lower() for x in _s3(ctx.sensitive_keys)}) and (hit := (_find_sensitive(args, sk) or (raw_args is not args and _find_sensitive(raw_args, sk)))):
  return _gd("deny", f"forbidden argument: {hit}")
 mt, et, cbt = _MT | _s3(ctx.mutating_tools), {"slot_exec"} | _s3(ctx.exec_tools), {"slot_write", "slot_edit", "slot_put"} | _s3(ctx.coordinator_blocked_tools)
 dec, rwa, rc, rt, ps = (_gd("ask", ts) if (enforce_layer_b and ts in ("gate_config_set", "gate_override_set")) else _gd("allow", "")), {}, "", [], []
 if _seq(args): rt = [str(a) for a in args]; ps = [a for a in rt if a[:1] != "-"]
 elif _is(args, Mapping):
  g = args.get
  rt = next(([str(a) for a in v] for k in ("argv", "command", "cmd") if _seq(v := g(k))), [])
  rc = "" if rt else next((v for k in ("CommandLine", "commandLine", "command", "cmd") if _is(v := g(k), str) and v.strip()), "")
  ps = [v for k in "TargetFile target_file AbsolutePath Path path file_path DirectoryPath SearchPath target_path destination dest source src".split() if _is(v := g(k), str) and v.strip()]
  if _seq(pa := g("paths")): ps.extend(str(p) for p in pa if p)
 segs, views, wrs = (_split_segs(_tokenize_shell(rc)) if rc else ([[(a, True) for a in rt]] if rt else [])), ([_Seg(rt, False)] if rt else ([ps] if ps else [])), []
 def _ev(sp):
  nonlocal dec
  kp = _uk_pairs(sp, cli_module_aliases=ctx.cli_module_aliases)
  if any((not q) and t in _OPS for t, q in kp): return [_ev(s) for s in _split_segs(kp)]
  if not kp: views.append(_Seg([t for t, _ in sp], False)); return
  ke, hr = [t for t, _ in kp], _has_redir(kp); un = (_sx(ke[0]), *ke[1:]); views.extend((_Seg([t for t, _ in sp], _has_redir(sp)), _Seg(ke, hr), _Seg(un, hr)))
  pg, wc = _cpg(un, ctx); dec = _pk(dec, pg)
  if enforce_layer_b:
   dec = _pk(_pk(dec, _cpush(un, ctx, allow_host_git=(ts not in et))), _cperim(un[1:], _mut(un, has_redirect=hr), ctx, dg_action=delivery_gate_action))
   if un != ke: dec = _pk(dec, _cperim(ke[1:], _mut(ke, has_redirect=hr), ctx, dg_action=delivery_gate_action))
  elif ctx.home_dir is not None:
   dec = _pk(dec, _chome(un[1:], _mut(un, has_redirect=hr), ctx))
   if un != ke: dec = _pk(dec, _chome(ke[1:], _mut(ke, has_redirect=hr), ctx))
  if wc: wrs.append([(w, True) for w in wc])
 [_ev(x) for x in segs]; [_ev(x) for x in wrs]
 if ps:
  if enforce_layer_b: dec = _pk(dec, _cperim(ps, ts in mt, ctx, dg_action=delivery_gate_action))
  elif ctx.home_dir is not None: dec = _pk(dec, _chome(ps, ts in mt, ctx))
 for r in adapter_rules:
  if r.matcher is not None:
   tc = _takes_ctx(r.matcher)
   for v in views: dec = _md(dec, r.matcher(ts, v, ctx) if tc else r.matcher(ts, v), rwa)
  if (mf := getattr(r, "mcp_matcher", None)) is not None and _is(args, Mapping):
   dec = _md(dec, mf(ts, args, ctx) if _takes_ctx(mf) else mf(ts, args), rwa)
 if enforce_layer_b and ctx.is_coordinator and ((mw := ts in cbt or any(_mut(_uk(w, cli_module_aliases=ctx.cli_module_aliases), has_redirect=_has_redir(_uk_pairs(w, cli_module_aliases=ctx.cli_module_aliases))) for w in wrs)) or ts in _WT):
  g = _lcfg(ctx, config_loader)
  if (mw or _in_rw(ps, ctx, g)) and _cblk(ctx, g): dec = _pk(dec, _gd("deny", "coordinator barrier"))
 return _gd(dec.action, dec.reason, dec.rewritten_command, rwa) if dec.action != "deny" and rwa else dec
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
