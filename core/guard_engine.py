from __future__ import annotations
import inspect, json, os, posixpath, re, shlex, time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from core import config as _cg
from core.diff_policy import match_glob
from core.models import GuardAction, GuardDecision
_s = lambda s: set(s.split()); _EXT = ".exe .cmd .bat .ps1 .sh .py".split()
_SH, _PW, _PY, _RD = _s("bash sh dash zsh"), _s("pwsh powershell"), re.compile(r"^python(?:3(?:\.\d+)?)?$"), re.compile(r"^(?:[12]?>>?|&>)\S")
_DG_SUB = re.compile(r"(?:^|[/\\'\"(\s=:])\.delivery-gate(?:[/\\]+([^'\"\s),;]+)|(?=[/\\'\"\s),;]|$))")
_QSTR = re.compile(r"""(['"])([^'"]+)\1""")
_PKEYS = "TargetFile target_file AbsolutePath Path path file_path DirectoryPath SearchPath SearchDirectory subdir target_path destination dest source src".split()
_H64 = re.compile(r"\b[0-9a-fA-F]{64}\b")
_RO_TOOLS = _s("read_file grep_search find_by_name list_dir view_file view_file_outline view_code_item")
_SENS_FILES = frozenset({"agent.env", "lease_token", "signing_key", "signing.key", "auth_token", "auth.json", "lease.json", "signing.json"})
_ENV_TPL = frozenset({".env.example", ".env.sample", ".env.template"})
_CODE_EXTS = (".py", ".pyi", ".md", ".rst", ".txt", ".ts", ".tsx", ".js", ".jsx", ".go", ".rs", ".toml", ".yaml", ".yml", ".html", ".css")
_MCP_SFX = ("gate_override_set", "gate_config_set", "gate_config_get", "pr_gate_status", "gate_merge")
_REDIR_OPS, _FD_DUP, _RD_PFX = frozenset((">", ">>", ">|", "&>", "1>", "2>", "1>>", "2>>")), re.compile(r"^[12]?&?>&\d+$|^[12]?>&\d+$"), re.compile(r"^(?:[12]?>>?|&>)")
_PS_MUT = _s("set-content out-file add-content new-item remove-item move-item copy-item")
_PS_VAL_FLAGS = _s("-value -inputobject -encoding -itemtype -filter -include -exclude -delimiter -stream -width -credential -newline -separator")
_MC, _MG = _s("rm mv cp tee chmod chown ln touch mkdir rmdir truncate dd install patch mktemp") | _PS_MUT, _s("add commit apply checkout switch restore reset clean rebase merge cherry-pick revert rm mv push")
_TS = _s("CIRCUIT_BREAKER PR_TOO_LARGE SLICE_TOO_LARGE BLOCKED_INFRA NEEDS_OWNER READY_NO_MERGE MERGED")
_OPS, _RK, _CC = {"&&", "||", ";", "|", "&", "\n"}, {"allow": 0, "rewrite": 1, "ask": 2, "deny": 3}, {}
_dc = dataclass(frozen=True)
@_dc
class SessionLeaseEvent: workspace_id: str; action: str; stop_status: str = ""
@_dc
class GuardContext:
 session_id: str = ""; is_coordinator: bool = False; project_root: Path | None = None; state_dir: Path | None = None; cwd: Path | None = None; staging_branches: tuple[str, ...] = (); protected_paths: tuple[str, ...] = (); config_cache_ttl: float = 15.0; home_dir: Path | None = None; root_session_id: str = ""
 mcp_tool_suffixes: tuple[str, ...] = (); mutating_tools: tuple[str, ...] = (); coordinator_blocked_tools: tuple[str, ...] = (); exec_tools: tuple[str, ...] = (); cli_module_aliases: tuple[str, ...] = (); writable_roots: tuple[str, ...] = (); protected_env_vars: tuple[str, ...] = (); resolve_head_branch: Callable[[Path | None], str] | None = None; sensitive_keys: tuple[str, ...] = (); read_only_tools: tuple[str, ...] = (); workspace_rule_hint: str = ""
 workspace_id: str = ""; branch: str = ""; task_id: str = ""; active_roles: Mapping[str, Mapping[str, Any]] = field(default_factory=dict); tickets: tuple[Mapping[str, Any], ...] = ()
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
 aliases = _s3(cli_module_aliases)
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
 if gd_ and c.resolve_head_branch:
  try: s = str(c.resolve_head_branch(gd_) or "").strip(); br = "" if s == "HEAD" else s
  except Exception: pass
 return _gd("deny", f"push staging '{br}'") if br in st else (_gd("ask", "unverified push") if not br else None)
def _flag_val(raw: str) -> str | None:
 if not raw: return None
 if raw[:1] != "-": return raw
 idxs = [i for sep in ("=", ":") if (i := raw.find(sep, 1)) != -1]
 if not idxs: return None
 return raw[min(idxs) + 1:].strip() or None
def _cmd_sens_args(tk: Sequence[str]) -> list[str]:
 if len(tk) < 2: return []
 if _cmd(tk[0]) != "git": return list(tk[1:])
 out, i, n, sub, seen_dd = [], 1, len(tk), "", False
 msg_subs = ("commit", "tag", "notes", "merge", "revert", "am", "cherry-pick")
 grep_subs = ("log", "rev-list", "show", "diff", "grep")
 while i < n:
  t = tk[i]
  if seen_dd: out.append(t); i += 1; continue
  if t == "--": seen_dd = True; i += 1; continue
  if not sub:
   if t in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--exec-path"):
    out.append(t)
    if i + 1 < n: out.append(tk[i + 1]); i += 2
    else: i += 1
   elif t[:1] == "-": out.append(t); i += 1
   else: sub = t.lower(); out.append(t); i += 1
   continue
  if sub in msg_subs:
   if t.startswith("--message=") or (t.startswith("-") and not t.startswith("--") and "m" in t[1:-1]):
    i += 1; continue
   if t == "--message" or (t.startswith("-") and not t.startswith("--") and len(t) >= 2 and t[-1] == "m"):
    i += 2 if i + 1 < n else 1; continue
  if sub in grep_subs:
   if t.startswith("--grep=") or (t[:2] in ("-S", "-G") and len(t) > 2):
    i += 1; continue
   if t in ("--grep", "-S", "-G"):
    i += 2 if i + 1 < n else 1; continue
  out.append(t); i += 1
 return out
def _chome(ps, m, c):
 if not m or not c.home_dir: return None
 b, hd, sd = _base(c), _rp(c.home_dir), (c.state_dir and _rp(c.state_dir))
 wrs = tuple(_rp(w, b) for w in c.writable_roots if str(w).strip())
 pevs = tuple(x.lower() for x in _s3(c.protected_env_vars))
 env_wrs = tuple(w[len(rb) + 1:] for w in wrs for rb in (hd, sd) if rb and _in(w, rb) and len(w) > len(rb) + 1)
 for raw in ps:
  if not (val := _flag_val(raw)): continue
  lo = val.replace("\\", "/").lower(); rp = _rp(val, b)
  env_hit = next((ev for ev in pevs if re.search(rf"(?<![a-z0-9_]){re.escape(ev)}(?![a-z0-9_])", lo)), None)
  ew_hit = next((ew for ew in env_wrs if f"/{ew}/" in lo or lo.endswith(f"/{ew}")), None)
  in_wt = ".." not in lo and bool(any(_in(rp, w) for w in wrs) or (env_hit and ew_hit))
  if not in_wt and (env_hit or _in(rp, hd) or (len(hd) > 3 and hd in lo)): return _pr(env_hit or "home_dir")
 return None
def _dg_decision(chk: str, dg_action: GuardAction) -> GuardDecision | None:
 best: GuardDecision | None = None
 for m in _DG_SUB.finditer(chk):
  raw_sub = m.group(1)
  if raw_sub is None: return _gd("deny", "protected: .delivery-gate")
  sub = posixpath.normpath(raw_sub.replace("\\", "/").strip("/").lower())
  if sub in ("", ".", "*", "**"): return _gd("deny", "protected: .delivery-gate")
  if sub == ".." or sub.startswith("../"): continue
  if sub == ".gitignore" or sub == "rules" or sub.startswith("rules/") or (sub.startswith(".env") and sub not in _ENV_TPL):
   return _gd("deny", f"protected: .delivery-gate/{sub}")
  if sub == "config.json" and dg_action != "allow":
   cand = _gd(dg_action, "protected: .delivery-gate/config.json (use gate_config_set or delivery-gate config set)")
   best = cand if best is None else _pk(best, cand)
 return best
def _is_test_cmd(tk: Sequence[str]) -> bool:
 if not tk: return False
 c = _cmd(tk[0])
 if c == "pytest": return True
 if _PY.match(c):
  for i, t in enumerate(tk[1:-1], 1):
   if t == "-m" and tk[i + 1] in ("unittest", "pytest"): return True
 return False
def _sens_path(ps: Sequence[str], c: GuardContext, *, is_test: bool = False) -> GuardDecision | None:
 b, sd, hd = _base(c), (c.state_dir and _rp(c.state_dir)), (c.home_dir and _rp(c.home_dir))
 wrs = tuple(_rp(w, b) for w in c.writable_roots if str(w).strip())
 for raw in ps:
  if not (val := _flag_val(raw)): continue
  cands = [val]
  if "'" in val or '"' in val:
   cands.extend(m.group(2) for m in _QSTR.finditer(val) if m.group(2).strip())
  for cand in cands:
   lo = cand.replace("\\", "/").strip().rstrip("/").lower()
   rp = _rp(cand, b)
   bn = rp.rsplit("/", 1)[-1] if cand not in (".", "..") else lo
   wr_hit = next((w for w in wrs if _in(rp, w)), None)
   in_wt = ".." not in lo and bool(wr_hit)
   chk = rp[len(wr_hit) + 1:] if wr_hit else rp
   if d := _dg_decision(chk, "allow"): return d
   if bn == "agent.env" or bn == ".env" or (bn.startswith(".env.") and bn not in _ENV_TPL) or (bn.endswith(".sock") and len(bn) > 5): return _pr(bn)
   if is_test and "/" not in lo: continue
   if bn in _SENS_FILES: return _pr(bn)
   if any(t in bn for t in ("lease", "signing", "auth")) and bn.endswith((".key", ".pem", ".token", ".env")): return _pr(bn)
   if not in_wt and ((sd and _in(rp, sd)) or (hd and _in(rp, hd)) or rp.startswith(("/run/", "/var/run/"))):
    if bn not in ("apps.lock.json", "sources.json", "config.json") and not bn.endswith(_CODE_EXTS) and any(t in bn for t in ("lease", "signing", "auth", "token", "secret")):
     return _pr(bn)
 return None
def _redact_reason(reason: str, sk: set[str]) -> str:
 out = _H64.sub("[REDACTED]", reason)
 if sk:
  rx = re.compile(r'(["\']?(?:' + "|".join(re.escape(k) for k in sorted(sk)) + r')["\']?\s*[:=]\s*["\']?)([^\s"\',}]+)(["\']?)', re.I)
  out = rx.sub(r"\1[REDACTED]\3", out)
 return out
def _cperim(ps, m, c, *, dg_action: GuardAction = "ask"):
 if not m: return None
 b, sd, hd = _base(c), (c.state_dir and _rp(c.state_dir)), (c.home_dir and _rp(c.home_dir))
 rts = [_ap(r, b) for r in (c.project_root, c.cwd, *c.writable_roots) if r and str(r).strip()]
 wrs = tuple(_rp(w, b) for w in c.writable_roots if str(w).strip())
 pevs = tuple(x.lower() for x in _s3(c.protected_env_vars))
 env_wrs = tuple(w[len(rb) + 1:] for w in wrs for rb in (hd, sd) if rb and _in(w, rb) and len(w) > len(rb) + 1)
 for raw in ps:
  if not (val := _flag_val(raw)): continue
  lo = val.replace("\\", "/").lower()
  ap, np = _ap(val, b), _np(val); rp = ap.lower()
  env_hit = next((ev for ev in pevs if re.search(rf"(?<![a-z0-9_]){re.escape(ev)}(?![a-z0-9_])", lo)), None)
  ew_hit = next((ew for ew in env_wrs if f"/{ew}/" in lo or lo.endswith(f"/{ew}")), None)
  wr_hit = next((w for w in wrs if _in(rp, w)), None)
  in_wt = ".." not in lo and bool(wr_hit or (env_hit and ew_hit))
  if not in_wt and c.home_dir is not None and (lo == "~/.delivery-gate" or lo.startswith("~/.delivery-gate/")): return _pr("home_dir")
  chk = rp[len(wr_hit) + 1:] if wr_hit else (posixpath.normpath(lo.split(f"/{ew_hit}/", 1)[1]) if in_wt and ew_hit and f"/{ew_hit}/" in lo else rp)
  if d := _dg_decision(chk, dg_action): return d
  if not in_wt and sd and (_in(rp, sd) or (len(sd) > 3 and sd in lo)): return _pr("state_dir")
  if not in_wt and hd and (_in(rp, hd) or (len(hd) > 3 and hd in lo)): return _pr("home_dir")
  if not in_wt and env_hit: return _pr(env_hit)
  if c.protected_paths:
   rel = [ap[len(r) + 1:] for r in rts if _in(rp, r.lower())]
   rel_wr = [ap[len(w) + 1:] for w in wrs if _in(rp, w) and len(ap) > len(w) + 1]
   cands = [np, ap, *rel, *(x for rw in rel_wr for x in _tl(rw, (1, 2))), *(_tl(aps) if not rel and (aps := re.sub(r"^[A-Za-z]:/", "", ap).lstrip("/")) != ap else [])]
   for prt in c.protected_paths:
    pn = _np(os.path.expanduser(prt) if prt.startswith("~") else prt)
    if _in(rp, _rp(prt, b)) or (pn and any(match_glob(k, pn) or _in(k, pn) for k in cands)): return _pr(prt)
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
 return not any(o.session_sha256 == ss and o.pr_gate_required is False and (not o.expires_at or _cg.parse_utc_timestamp(o.expires_at) > now) and o.scope.get("repo", g.repo) == g.repo for o in g.overrides)
def _in_rw(ps, c, g):
 b = _base(c)
 rts = [_rp(x, b) for x in (c.project_root, *c.writable_roots) if x]
 return any(any(_in(rp := _rp(raw, b), r) for r in rts) for raw in ps) or (not ps and bool(c.project_root))
def _split_redirs(pairs: Sequence[tuple[str, bool]]) -> tuple[list[str], list[str]]:
 cmd_toks, redirs, i, n = [], [], 0, len(pairs)
 while i < n:
  t, q = pairs[i]
  if not q and _FD_DUP.match(t): i += 1
  elif not q and t in _REDIR_OPS:
   if i + 1 < n: redirs.append(pairs[i + 1][0]); i += 2
   else: i += 1
  elif not q and _RD.match(t): redirs.append(_RD_PFX.sub("", t)); i += 1
  else: cmd_toks.append(t); i += 1
 return cmd_toks, redirs
def _seg_write_targets(tk: Sequence[str]) -> list[str]:
 if not tk: return []
 c, args = _cmd(tk[0]), list(tk[1:])
 if c == "git":
  _, _, gdir = _gsub(tk)
  return [gdir] if gdir else []
 if c in _PS_MUT:
  dst, pos, i = [], [], 0
  while i < len(args):
   a, lo = args[i], args[i].lower()
   if lo in ("-destination", "-filepath") or (lo in ("-path", "-literalpath") and c != "copy-item"):
    if i + 1 < len(args): dst.append(args[i + 1]); i += 2
    else: i += 1
   elif lo in ("-path", "-literalpath") and c == "copy-item": i += 2
   elif lo == "-name" and c == "new-item":
    if i + 1 < len(args): pos.append(args[i + 1]); i += 2
    else: i += 1
   elif lo in _PS_VAL_FLAGS: i += 2
   elif a[:1] == "-": i += 1
   else: pos.append(a); i += 1
  if dst: return dst
  if c in ("set-content", "add-content", "out-file"): return pos[:1]
  if c == "copy-item": return pos[-1:] if len(pos) >= 2 else pos
  return pos
 if (_PY.match(c) and "-c" in args) or (c in ("node", "ruby", "perl") and any(f in args for f in ("-e", "-p"))): return []
 pos = [a[3:] if c == "dd" and a.startswith("of=") else a for a in args if a and a[:1] != "-"]
 if c in ("cp", "ln", "install"): return pos[-1:] if len(pos) >= 2 else pos
 if c in ("chmod", "chown", "sed", "awk"): return pos[1:] if len(pos) >= 2 else []
 return pos
def _in_host_checkout(targets: Sequence[str], c: GuardContext) -> bool:
 if not c.project_root: return False
 b, pr, wb = _base(c), _rp(c.project_root), Path(c.project_root)
 wrs = tuple(_rp(w, wb) for w in c.writable_roots if str(w).strip())
 def _hit(raw: str) -> bool:
  rp = _rp(raw, b)
  return _in(rp, pr) and not any(_in(rp, w) for w in wrs)
 filt = [raw for raw in targets if raw and raw[:1] != "-"]
 return any(_hit(raw) for raw in filt) if filt else (_hit(str(b)) if b else False)
def _host_deny_reason(c: GuardContext) -> str:
 hint = (c.workspace_rule_hint or "").strip()
 if hint: return f"host-checkout write blocked: read {hint} and use an isolated workspace; if isolated workspace tools are unavailable, stop and report."
 return "host-checkout write blocked: use an isolated workspace; if isolated workspace tools are unavailable, stop and report."
def _md(cur, nxt, rwa):
 if nxt is None: return cur
 if nxt.rewritten_args: rwa.update(nxt.rewritten_args)
 return _pk(cur, nxt)
def _find_sensitive(v: Any, ks: set[str]) -> str | None:
 return next((h for x in (v.values() if _is(v, Mapping) else v) if (h := _find_sensitive(x, ks))), next((str(k) for k in v if str(k).strip().lower() in ks), None) if _is(v, Mapping) else None) if (_is(v, Mapping) or _seq(v)) else None
def _bind_dg_mcp(ts: str, args: Any, ctx: GuardContext) -> GuardDecision | None:
 eff = _er(ctx).strip()
 if ts not in ("gate_override_set", "gate_merge") or not eff or not _is(args, Mapping): return None
 if (rs := args.get("session")) is not None and str(rs).strip():
  if str(rs).strip() != eff: return _gd("deny", f"foreign session '{str(rs).strip()}'")
 if ts == "gate_override_set" and _is(ov := args.get("override"), Mapping) and _is(sc := ov.get("scope"), Mapping):
  if (os_ := sc.get("session")) is not None and str(os_).strip() and str(os_).strip() != eff: return _gd("deny", f"foreign session '{str(os_).strip()}'")
  if (oh := sc.get("session_sha256")) is not None and str(oh).strip() and str(oh).strip().lower() != _cg.hash_session_id(eff): return _gd("deny", "foreign session_sha256")
 return _gd("rewrite", "bind session", rewritten_args={"session": eff}) if not (rs is not None and str(rs).strip()) else None
def evaluate_pre_tool(tool_name: str, args: Any, ctx: GuardContext, *, adapter_rules: Sequence[Any] = (), config_loader: Any = None, enforce_layer_b: bool = True, delivery_gate_action: GuardAction = "ask") -> GuardDecision:
 raw_args = args; ts, args, _ak, err = unwrap_mcp_call(tool_name, args, mcp_tool_suffixes=ctx.mcp_tool_suffixes)
 if err is not None: return err
 sk = {x.lower() for x in _s3(ctx.sensitive_keys)}
 if sk and (hit := (_find_sensitive(args, sk) or (raw_args is not args and _find_sensitive(raw_args, sk)))):
  return _gd("deny", f"forbidden argument: {hit}")
 mt, et, cbt, msfx = _s3(ctx.mutating_tools), _s3(ctx.exec_tools), _s3(ctx.coordinator_blocked_tools), _s3(ctx.mcp_tool_suffixes)
 is_mcp = ts in msfx
 _cfg_loaded, _cfg_val = False, None
 def _get_cfg():
  nonlocal _cfg_loaded, _cfg_val
  if not _cfg_loaded: _cfg_val = _lcfg(ctx, config_loader); _cfg_loaded = True
  return _cfg_val
 def _host_barrier(targets: Sequence[str]) -> GuardDecision | None:
  if not enforce_layer_b or is_mcp or not ctx.project_root or not _in_host_checkout(targets, ctx): return None
  g = _get_cfg()
  return _gd("deny", _host_deny_reason(ctx)) if (g is not None and _cblk(ctx, g)) else None
 dec, rwa, rc, rt, ps = (_gd("ask", ts) if (enforce_layer_b and ts in ("gate_config_set", "gate_override_set")) else _gd("allow", "")), {}, "", [], []
 if enforce_layer_b: dec = _md(dec, _bind_dg_mcp(ts, args, ctx), rwa)
 if _seq(args): rt = [str(a) for a in args]; ps = _cmd_sens_args(rt) if (ts in et or (rt and _cmd(rt[0]) == "git")) else list(rt)
 elif _is(args, Mapping):
  g = args.get
  rt = next(([str(a) for a in v] for k in ("argv", "command", "cmd") if _seq(v := g(k))), [])
  rc = "" if rt else next((v for k in ("CommandLine", "commandLine", "command", "cmd") if _is(v := g(k), str) and v.strip()), "")
  ps = [v for k in _PKEYS if _is(v := g(k), str) and v.strip()]
  if "grep" not in ts.lower():
   for pk in ("Pattern", "pattern"):
    if _is(v := g(pk), str) and v.strip(): ps.append(v)
  for lk in ("paths", "Includes", "includes"):
   if _seq(pa := g(lk)): ps.extend(str(p) for p in pa if p)
   elif _is(pa, str) and pa.strip(): ps.append(pa)
 segs, views = (_split_segs(_tokenize_shell(rc)) if rc else ([[(a, True) for a in rt]] if rt else [])), ([_Seg(rt, False)] if rt else ([ps] if ps else []))
 def _ev(sp):
  nonlocal dec
  kp = _uk_pairs(sp, cli_module_aliases=ctx.cli_module_aliases)
  if any((not q) and t in _OPS for t, q in kp): return [_ev(s) for s in _split_segs(kp)]
  if not kp: views.append(_Seg([t for t, _ in sp], False)); return
  ke, hr = [t for t, _ in kp], _has_redir(kp); un = (_sx(ke[0]), *ke[1:]); views.extend((_Seg([t for t, _ in sp], _has_redir(sp)), _Seg(ke, hr), _Seg(un, hr)))
  cmd_toks, redirs = _split_redirs(kp)
  cmd_un = (_sx(cmd_toks[0]), *cmd_toks[1:]) if cmd_toks else ()
  cmd_mut = _mut(cmd_un, has_redirect=False)
  is_mut = cmd_mut or bool(redirs)
  mut_ps = (*_cmd_sens_args(cmd_un), *redirs) if cmd_mut else tuple(redirs)
  mut_ke = (*_cmd_sens_args(cmd_toks), *redirs) if cmd_mut else tuple(redirs)
  dec = _pk(dec, _sens_path(_cmd_sens_args(un), ctx, is_test=_is_test_cmd(un)))
  if enforce_layer_b:
   dec = _pk(_pk(dec, _cpush(un, ctx, allow_host_git=(ts not in et))), _cperim(mut_ps, is_mut, ctx, dg_action=delivery_gate_action))
   if un != ke: dec = _pk(dec, _cperim(mut_ke, is_mut, ctx, dg_action=delivery_gate_action))
   if cmd_mut: dec = _pk(dec, _host_barrier(_seg_write_targets(cmd_un)))
   if redirs: dec = _pk(dec, _host_barrier(redirs))
  elif ctx.home_dir is not None:
   dec = _pk(dec, _chome(mut_ps, is_mut, ctx))
   if un != ke: dec = _pk(dec, _chome(mut_ke, is_mut, ctx))
 [_ev(x) for x in segs]
 if ps:
  dec = _pk(dec, _sens_path(ps, ctx))
  if enforce_layer_b: dec = _pk(dec, _cperim(ps, ts in mt, ctx, dg_action=delivery_gate_action))
  elif ctx.home_dir is not None: dec = _pk(dec, _chome(ps, ts in mt, ctx))
 for r in adapter_rules:
  if r.matcher is not None:
   tc = _takes_ctx(r.matcher)
   for v in views: dec = _md(dec, r.matcher(ts, v, ctx) if tc else r.matcher(ts, v), rwa)
  if (mf := getattr(r, "mcp_matcher", None)) is not None and _is(args, Mapping):
   dec = _md(dec, mf(ts, args, ctx) if _takes_ctx(mf) else mf(ts, args), rwa)
 if enforce_layer_b and ctx.is_coordinator and ((mw := ts in cbt) or ts in mt):
  g = _get_cfg()
  if (mw or _in_rw(ps, ctx, g)) and _cblk(ctx, g): dec = _pk(dec, _gd("deny", "coordinator barrier"))
 if enforce_layer_b and not is_mcp and ts in mt:
  dec = _pk(dec, _host_barrier(ps))
 safe_reason = _redact_reason(dec.reason, sk) if dec.reason else dec.reason
 return _gd(dec.action, safe_reason, dec.rewritten_command, rwa if (dec.action != "deny" and rwa) else None)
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
