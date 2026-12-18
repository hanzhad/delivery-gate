from __future__ import annotations
import inspect, json, os, posixpath, re, shlex, tempfile, time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from core import config as _cg
from core.diff_policy import match_glob
from core.models import GuardAction, GuardDecision
from core.state_store import is_path_link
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
_rc=re.compile
_UR,_WA,_WQ=_rc(r"(?i)(?:https?|ssh|git|file)://"),_rc(r"^[A-Za-z]:[\\/]"),_rc(r"^(?:[A-Za-z]:[\\/]|\.\.?[\\/])")
_EV=r"\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%"
_EP,_EO,_SD,_AR=_rc(f"(?:{_EV})[/\\\\]"),_rc(f"^(?:{_EV})$"),_rc(r"^s[^A-Za-z0-9\s].*"),_rc(r"^(?:[12]?>>?|&>|<(?!<|&))(.+)$")
_PK=(*_PKEYS,"notebook_path","project_root")
_GR,_G1=_s("grep rg egrep fgrep"),_s("-m --message -o --push-option --repo --head --base")
_DC,_CF,_FR,_PC=_s("cd pushd popd set-location sl push-location pop-location"),_s("-l -p -e -@ /d -path -literalpath -passthru"),_GR|_s("rm cp chmod chown ls"),_GR|_s("sed awk perl")
_FP,_NPF=_MC|_s("cat head tail ls stat readlink realpath pytest bash sh dash zsh"),_G1|_s("-e --expression --regexp -k --branch --tag --title --body --format --remote --ref --version --name --holder --session --workspace-id")
_GGS,_GPC=_s("-c --git-dir --namespace --super-prefix --exec-path"),_s("apply add rm mv restore")
_GCS,_PW_VF=_GGS|_G1|_s("--receive-pack --exec -b -B"),_s("-executionpolicy -ep -windowstyle -w -workingdirectory -wd -outputformat -of -inputformat -if -configurationname -settingsfile -custompipename")
_dc = dataclass(frozen=True)
@_dc
class SessionLeaseEvent: workspace_id: str; action: str; stop_status: str = ""
@_dc
class GuardContext:
 session_id: str = ""; is_coordinator: bool = False; project_root: Path | None = None; state_dir: Path | None = None; cwd: Path | None = None; staging_branches: tuple[str, ...] = (); protected_paths: tuple[str, ...] = (); config_cache_ttl: float = 15.0; home_dir: Path | None = None; root_session_id: str = ""
 mcp_tool_suffixes: tuple[str, ...] = (); mutating_tools: tuple[str, ...] = (); coordinator_blocked_tools: tuple[str, ...] = (); exec_tools: tuple[str, ...] = (); cli_module_aliases: tuple[str, ...] = (); writable_roots: tuple[str, ...] = (); protected_env_vars: tuple[str, ...] = (); resolve_head_branch: Callable[[Path | None], str] | None = None; sensitive_keys: tuple[str, ...] = (); read_only_tools: tuple[str, ...] = (); workspace_rule_hint: str = ""
 workspace_id: str = ""; branch: str = ""; task_id: str = ""; active_roles: Mapping[str, Mapping[str, Any]] = field(default_factory=dict); tickets: tuple[Mapping[str, Any], ...] = ()
@_dc
class ExtractedCommandSegment:
 raw_pairs:tuple;unwrapped_pairs:tuple;has_redirect:bool;seg_dir:Path|None;explicit_paths:tuple;dir_changed:bool=False;joiner_after:str=""
 tokens=property(lambda s:tuple(t for t,_ in s.unwrapped_pairs));raw_tokens=property(lambda s:tuple(t for t,_ in s.raw_pairs))
@_dc
class GuardTargetPlan:
 cwd_root:Path|None;has_explicit_paths:bool;target_roots:tuple;has_ungated_paths:bool;enforce_layer_b:bool;resolved_paths:tuple;path_roots:tuple;segments:tuple
_gd, _is, _pr = GuardDecision, isinstance, lambda s: GuardDecision("deny", f"protected: {s}")
_er = lambda c: (c.root_session_id or "").strip() or c.session_id
def _takes_ctx(fn) -> bool:
 try: ps = inspect.signature(fn).parameters.values()
 except (ValueError, TypeError): return False
 return any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in ps) or sum(1 for p in ps if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)) >= 3
_seq, _sx = lambda v: _is(v, Sequence) and not _is(v, (str, bytes)), lambda t: next((t[:-len(e)] for e in _EXT if t.lower().endswith(e)), t)
_cmd, _pk = lambda t: _sx(t.replace("\\", "/").rsplit("/", 1)[-1].lower()), lambda c, x: x if x is not None and _RK[x.action] > _RK[c.action] else c
_strip_trailing_sep=_sts=lambda s:re.sub(r"^([A-Za-z]:[/\\]|[/\\])[/\\]*\Z|[/\\]+\Z",lambda m:m[1]or"",s)
_in=lambda p,r:(pn:=p.replace("\\","/"))==(rn:=r.replace("\\","/"))or pn.startswith(rn if rn.endswith("/")else rn+"/")
_rm,_rs=re.match,re.search
_np,_xu,_nm,_pn,_PX=lambda p:_sts(re.sub(r"^(?:\./)+","",p.replace("\\","/").strip())),os.path.expanduser,os.path.normpath,posixpath.normpath,os.name!="nt"
def _rk(p):s=_xu(str(p));return _sts(_pn(s.replace("\\","/")).lower()if _PX and _WA.match(s)else os.path.normcase(_nm(s)))
_root_key=_rk
def _jn(s,b,px=0):
 ia=lambda x:_WA.match(x)or x[:1]=="/"or Path(x).is_absolute()
 try:
  if not(se:=_xu(s)):return
  if not ia(se):
   if not b or not(be:=_xu(str(b)))or not ia(be):return
   se=f"{be}{''if be[-1]in'/\\'else('/'if _PX or'/'in be and'\\'not in be else os.sep)}{se}"
  return _sts(_pn(se.replace("\\","/"))if _PX and(_WA.match(se)or"\\"in se)else(_nm(se).replace("\\","/")if px else _nm(se)))
 except RuntimeError:return
_ap=lambda w,b=None:_jn(str(w),b,1)or _sts(_nm(str(w)).replace("\\","/"))
_na=lambda r,b=None:Path(nm)if(s:=str(r).strip())and not _UR.search(s)and(nm:=_jn(s,b))else None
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
        if qc == '"' and posix and text[i] == "\\" and i + 1 < n and text[i + 1] in '"\\$`\n':
          s="".join(buf);d=not(text[i+1]=='"'and(_WQ.match(s)and"\\"in s or s[:1]=="/"and(i+2>=n or text[i+2]in" \t\r\n;|&")and'"'not in text[i+2:]));buf.append(text[i+d]);i+=1+d
        else: buf.append(text[i]); i += 1
      i += i < n
    elif ch == "\\" and posix and i + 1 < n:
      if not(q or wp or buf)and text[i+1]=="\\"and i+2<n and text[i+2]not in" \t\r\n\"';&|><$`\\":wp=True;buf.append("\\\\");i+=2
      elif wp or(not q and len(buf)==2 and buf[0].isalpha()and buf[1]==":"):wp=True;buf.append(ch);i+=1
      elif text[i+1]in" \t\"';&|><$`\n\\":q=True;buf.append(text[i+1]);i+=2
      else:buf.append(ch);i+=1
    elif ch in "\n;": flush(); out.append((ch, False)); i += 1
    elif ch in "&|":
      flush(); op = "&>" if ch == "&" and text[i + 1:i + 2] == ">" else (ch * 2 if text[i + 1:i + 2] == ch else ch)
      out.append((op, False)); i += len(op)
    elif ch in "<>":
      fd="".join(buf)if ch==">"and not q and"".join(buf)in("1","2")else""
      buf.clear() if fd else flush()
      if text[i + 1:i + 2] == "&":
        j = i + 2
        while j < n and text[j].isdigit(): j += 1
        out.append((fd + text[i:j], False)); i = j
      else:
        op=("<<<"if text[i+1:i+3]=="<<"else"<<"if text[i+1:i+2]=="<"else"<")if ch=="<"else(ch+text[i+1]if text[i+1:i+2]in(">","|")else ch)
        out.append((fd+op,False));i+=len(op)
    else: buf.append(ch); i += 1
  flush(); return out

def _sj(pairs):
  segs,cur=[],[]
  for t,q in pairs:
    if not q and t in _OPS:
      if cur:segs.append((cur,t));cur=[]
    else:cur.append((t,q))
  return [*segs,(cur,"")]if cur else segs
_split_segs=lambda pairs:[s for s,_ in _sj(pairs)]

_WIN_NULL_SINKS = frozenset({"nul", "nul:", "$null"})
def _is_win() -> bool:
  return os.name == "nt"
def _is_null_sink(t: str, *, quoted: bool = False) -> bool:
  if quoted or not t or "'" in t or '"' in t: return False
  s = t.strip().replace("\\", "/").lower()
  if s == "/dev/null": return True
  return _is_win() and s in _WIN_NULL_SINKS

_has_redir = lambda pairs: bool(_split_redirs(pairs)[1])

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
def _uk_x(argv,cli_module_aliases=(),bd=None):
 ps = _tokenize_shell(argv) if _is(argv, str) else (list(argv) if argv and _is(argv[0], tuple) else [(str(a), True) for a in argv])
 aliases,cd,dc,wp,ep=_s3(cli_module_aliases),bd,0,None,[]
 for _ in range(16):
  if not ps: break
  tk = [t for t, _ in ps]
  ex, i, inl, n = _cmd(tk[0]), 1, None, len(tk)
  if ex == "env":
   rem: list[tuple[str, bool]] = []
   while i < n and ((t := tk[i])[:1] == "-" or "=" in t and t[:1] != "="):
    if(m:=_rm(r"^(?:-C|--chdir=)(.+)\Z",t))or t in("-C","--chdir")and i+1<n:cd=_na(m[1]if m else tk[i+1],cd)or cd;dc=1;i+=1+(not m)
    elif t in("-u","--unset"):i+=2
    elif t in("-S","--split-string")and i+1<n:rem=_tokenize_shell(tk[i+1]);wp=()if wp is None else wp;i+=2;break
    else: i += 1
   ep+=tk[:i];ps=rem+ps[i:];continue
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
    if m:=_rm(r"(?i)^-(?:workingdirectory|wd)(?:[:=](.*)|\Z)",tk[i]):
     if(v:=m[1])is not None or i+1<n:cd=_na(tk[i+1]if v is None else v,cd)or cd;dc=1;i+=1+(v is None)
     else:i+=1
    else:i+=2 if(lo in _PW_VF and":"not in lo and"="not in lo and i+1<n)else 1
  elif ex == "cmd":
   while i < n and (lo := tk[i].lower())[:1] == "/":
    if lo in ("/c", "/k") and i + 1 < n: inl = _tokenize_shell(tk[i + 1], posix=False) if i + 2 == n else ps[i + 1:]; break
    i += 1
  elif _PY.match(ex):
   while i < n and (t := tk[i]) != "--":
    if t in ("-W", "-X"): i += 2
    elif t == "-m" and i + 1 < n and tk[i + 1] in aliases: inl = [("pr-gate", False), *ps[i + 2:]]; break
    elif t in("-c","-m"):return ps,cd,bool(dc),wp or None
    elif t[:1] == "-": i += 1
    else: break
  else: break
  if inl is not None and wp is None and not _PY.match(ex):wp=[*ep,*tk[:i+1]]
  if inl is None and (i := i + (i < n and tk[i] == "--" and ex not in _PW and ex != "cmd")) >= n: break
  ps = inl if inl is not None else ps[i:]
 return ps,cd,bool(dc),wp or None
_uk_pairs=lambda argv,*,cli_module_aliases=():_uk_x(argv,cli_module_aliases)[0]
def _uk(argv, *, cli_module_aliases: Sequence[str] = ()): return [t for t, _ in _uk_pairs(argv, cli_module_aliases=cli_module_aliases)]
def unwrap_command_tokens(argv: Any, *, cli_module_aliases: Sequence[str] = ()) -> tuple[str, ...]: return (_sx(tk[0]), *tk[1:]) if (tk := _uk(argv, cli_module_aliases=cli_module_aliases)) else ()
def _gsub(tk):
 i,dirs=1,[]
 while i<len(tk):
  if(t:=tk[i])=="-C"and i+1<len(tk):dirs.append(tk[i+1]);i+=2
  elif t[:2]=="-C"and len(t)>2:dirs.append(t[2:]);i+=1
  elif t in "-c --git-dir --work-tree --namespace --super-prefix --exec-path".split(): i += 2
  elif t[:1] == "-": i += 1
  else:return t.lower(),list(tk[i+1:]),tuple(dirs)
 return"",[],tuple(dirs)
class _Seg(tuple):
 def __new__(cls, items, has_redirect=False): s = super().__new__(cls, items); s.has_redirect = has_redirect; return s
def _mut(tk, *, has_redirect=None):
 if not tk: return False
 hr = getattr(tk, "has_redirect", None) if has_redirect is None else has_redirect
 if hr is True: return True
 if hr is None and _split_redirs([(t, False) for t in tk])[1]: return True
 c = _cmd(tk[0])
 if c in _MC or (c in ("sed", "perl", "awk") and any(a[:2] == "-i" for a in tk[1:])): return True
 if c == "git":
  sub, sargs, _ = _gsub(tk)
  if sub not in _MG: return False
  flags = []
  for a in sargs:
   if a == "--": break
   if a.startswith("-"): flags.append(a)
  if "--dry-run" in flags: return False
  if sub in ("clean", "add", "push") and any(f.startswith("-") and not f.startswith("--") and "n" in f[1:] for f in flags): return False
  if sub == "apply" and "--apply" not in flags and any(f in ("--check", "--stat", "--summary") for f in flags): return False
  return True
 if _PY.match(c) and "-c" in tk[1:]: return any(k in " ".join(tk) for k in "write open( unlink rmdir mkdir replace( rename( rmtree chmod".split())
 return c in ("node", "ruby", "perl") and any(f in tk[1:] for f in ("-e", "-p"))
def _cpush(tk,c,*,allow_host_git=True,git_c_resolved=False):
 if not tk or _cmd(tk[0]) != "git" or (gs := _gsub(tk))[0] != "push": return None
 st = {b.strip() for b in c.staging_branches if b.strip()}
 if not st: return None
 pos, sk, has_tags = [], False, False
 for x in gs[1]:
  if sk: sk = False
  elif x in ("--all", "--mirror"): return _gd("deny", x)
  elif x == "--tags": has_tags = True
  elif x in "--repo --receive-pack --exec -o --push-option".split(): sk = True
  elif x[:1] != "-": pos.append(x)
 dsts = [r.split(":")[-1].lstrip("+").removeprefix("refs/heads/") for r in pos[1:]]
 if hit := next((d or ":" for d in dsts if not d or any(q in d for q in "*?[") or d in st), 0): return _gd("deny", f"push staging '{hit}'")
 if has_tags and not dsts: return None
 if dsts and "HEAD" not in dsts: return None
 gd_=c.cwd if(gs[2]or allow_host_git)else None
 if gs[2]and not(git_c_resolved and gd_ is not None):
  for d in gs[2]:gd_=Path(_ap(d,gd_))
 br=""
 if gd_ and c.resolve_head_branch:
  try: s = str(c.resolve_head_branch(gd_) or "").strip(); br = "" if s == "HEAD" else s
  except Exception: pass
 if not br and not gs[2] and (cb := (c.branch or "").strip()) and cb != "HEAD":
  br = cb
 return _gd("deny", f"push staging '{br}'") if br in st else (_gd("ask", "unverified push") if not br else None)
def _flag_val(raw: str) -> str | None:
 if not raw: return None
 if raw[:1] != "-": return raw
 idxs = [i for sep in ("=", ":") if (i := raw.find(sep, 1)) != -1]
 if not idxs: return None
 return raw[min(idxs) + 1:].strip() or None
_GR_SKIP_VAL = _s("-g --glob --iglob -t --type -T --type-not -A -B -C -m --max-count -d --max-depth --color --colors --context --after-context --before-context --label -j --threads --encoding -E --sort --sortr --replace")
_TEXT_VAL_FLAGS = _s("--title --body --message --comment")
def _is_nonrec_ls(tk: Sequence[str]) -> bool:
 if not tk: return False
 c = _cmd(tk[0])
 if c not in ("ls", "dir", "get-childitem", "gci"): return False
 for a in tk[1:]:
  if a == "--": break
  lo = a.lower()
  if lo in ("-r", "--recursive", "-recurse", "/s") and (c != "ls" or a == "-R" or lo == "--recursive"): return False
  if c == "ls" and a.startswith("-") and not a.startswith("--") and "R" in a[1:]: return False
 return True
def _cmd_sens_args(tk: Sequence[str]) -> list[str]:
 if len(tk) < 2: return []
 c = _cmd(tk[0])
 if c in _GR:
  out, i, n, has_pat, skipped_pat, seen_dd = [], 1, len(tk), False, False, False
  while i < n:
   t = tk[i]
   if seen_dd:
    if not has_pat and not skipped_pat: skipped_pat = True
    else: out.append(t)
    i += 1; continue
   if t == "--": seen_dd = True; i += 1; continue
   if t in ("-e", "--regexp", "--regex"):
    has_pat = True; i += 2 if i + 1 < n else 1; continue
   if t.startswith(("--regexp=", "--regex=")) or (t.startswith("-e") and len(t) > 2):
    has_pat = True; i += 1; continue
   if t in ("-f", "--file"):
    has_pat = True
    if i + 1 < n: out.append(tk[i + 1]); i += 2
    else: i += 1
    continue
   if t.startswith("--file="):
    has_pat = True; out.append(t); i += 1; continue
   if t in _GR_SKIP_VAL or (c == "rg" and t == "-r"):
    i += 2 if i + 1 < n else 1; continue
   if t.startswith("-") and any(t.startswith(f + "=") for f in _GR_SKIP_VAL if f.startswith("--")):
    i += 1; continue
   if t.startswith("-"): i += 1; continue
   if not has_pat and not skipped_pat: skipped_pat = True
   else: out.append(t)
   i += 1
  return out
 if c in ("sed", "awk"):
  out, i, n, has_pat, skipped_pat, seen_dd = [], 1, len(tk), False, False, False
  while i < n:
   t = tk[i]
   if seen_dd:
    if not has_pat and not skipped_pat: skipped_pat = True
    else: out.append(t)
    i += 1; continue
   if t == "--": seen_dd = True; i += 1; continue
   if t in ("-e", "--expression"):
    has_pat = True; i += 2 if i + 1 < n else 1; continue
   if t.startswith("--expression="):
    has_pat = True; i += 1; continue
   if t in ("-f", "--file"):
    has_pat = True
    if i + 1 < n: out.append(tk[i + 1]); i += 2
    else: i += 1
    continue
   if t.startswith("-"): i += 1; continue
   if not has_pat and not skipped_pat: skipped_pat = True
   else: out.append(t)
   i += 1
  return out
 if c != "git":
  if _PY.match(c): return list(tk[1:])
  out, i, n = [], 1, len(tk)
  while i < n:
   t = tk[i]
   if t in _TEXT_VAL_FLAGS: i += 2 if i + 1 < n else 1; continue
   if any(t.startswith(f + "=") for f in _TEXT_VAL_FLAGS): i += 1; continue
   out.append(t); i += 1
  return out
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
def _chome(ps,m,c,*,cs=0):
 if not m or not c.home_dir and not(cs and c.state_dir):return
 b,hd,sd=_base(c),c.home_dir and _rp(c.home_dir)or"",c.state_dir and _rp(c.state_dir)or""
 wrs = tuple(_rp(w, b) for w in c.writable_roots if str(w).strip())
 pevs = tuple(x.lower() for x in _s3(c.protected_env_vars))
 env_wrs = tuple(w[len(rb) + 1:] for w in wrs for rb in (hd, sd) if rb and _in(w, rb) and len(w) > len(rb) + 1)
 for raw in ps:
  if not (val := _flag_val(raw)): continue
  lo = val.replace("\\", "/").lower(); rp = _rp(val, b)
  env_hit = next((ev for ev in pevs if re.search(rf"(?<![a-z0-9_]){re.escape(ev)}(?![a-z0-9_])", lo)), None)
  ew_hit = next((ew for ew in env_wrs if f"/{ew}/" in lo or lo.endswith(f"/{ew}")), None)
  in_wt = ".." not in lo and bool(any(_in(rp, w) for w in wrs) or (env_hit and ew_hit))
  if not in_wt:
   if c.home_dir and(lo=="~/.delivery-gate"or lo[:17]=="~/.delivery-gate/"):return _pr("home_dir")
   if cs and sd and(_in(rp,sd)or len(sd)>3 and sd in lo):return _pr("state_dir")
   if env_hit or hd and(_in(rp,hd)or len(hd)>3 and hd in lo):return _pr(env_hit or"home_dir")
 return None
def _dg_decision(chk: str, dg_action: GuardAction, *, is_read: bool = False, allow_dir: bool = False) -> GuardDecision | None:
 best: GuardDecision | None = None
 for m in _DG_SUB.finditer(chk):
  raw_sub = m.group(1)
  if raw_sub is None:
   if is_read and allow_dir: continue
   return _gd("deny", "protected: .delivery-gate")
  sub = posixpath.normpath(raw_sub.replace("\\", "/").strip("/").lower())
  if sub in ("", "."):
   if is_read and allow_dir: continue
   return _gd("deny", "protected: .delivery-gate")
  if sub in ("*", "**"): return _gd("deny", "protected: .delivery-gate")
  if sub == ".." or sub.startswith("../"): continue
  if sub == ".gitignore" or (not is_read and (sub == "rules" or sub.startswith("rules/"))) or (sub.startswith(".env") and sub not in _ENV_TPL):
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
def _sens_path(ps: Sequence[str], c: GuardContext, *, is_test: bool = False, allow_dir: bool = False) -> GuardDecision | None:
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
   if d := _dg_decision(chk, "allow", is_read=True, allow_dir=allow_dir): return d
   if bn == "agent.env" or bn == ".env" or (bn.startswith(".env.") and bn not in _ENV_TPL) or (bn.endswith(".sock") and len(bn) > 5): return _pr(bn)
   if is_test and "/" not in lo: continue
   if bn in _SENS_FILES: return _pr(bn)
   if any(t in bn for t in ("lease", "signing", "auth")) and bn.endswith((".key", ".pem", ".token", ".env")): return _pr(bn)
   if not in_wt and ((sd and _in(rp, sd)) or (hd and _in(rp, hd)) or rp.startswith(("/run/", "/var/run/"))):
    if bn not in ("apps.lock.json", "sources.json", "config.json") and not bn.endswith(_CODE_EXTS) and any(t in bn for t in ("lease", "signing", "auth", "token", "secret")):
     return _pr(bn)
 return None
def _redact_reason(reason: str, sk: set[str] | None = None) -> str:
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
def _real_rps(raw: str, b: Path | None) -> tuple[str, ...]:
 ap = _ap(raw, b)
 out = [ap.lower()]
 try:
  rr = _sts(os.path.realpath(ap).replace("\\", "/").lower())
  if rr and rr != out[0]: out.append(rr)
 except OSError:
  pass
 return tuple(out)
def _in_rw(ps, c, g):
 b = _base(c)
 rts = tuple(r for x in (c.project_root, *c.writable_roots) if x for r in _real_rps(str(x), b))
 return any(any(_in(rp, r) for rp in _real_rps(raw, b) for r in rts) for raw in ps) or (not ps and bool(c.project_root))
def _split_redirs(pairs: Sequence[tuple[str, bool]]) -> tuple[list[str], list[str]]:
 cmd_toks, redirs, i, n = [], [], 0, len(pairs)
 while i < n:
  t, q = pairs[i]
  if not q and _FD_DUP.match(t): i += 1
  elif not q and t in _REDIR_OPS:
   if i + 1 < n:
    nt, nq = pairs[i + 1]
    if not _is_null_sink(nt, quoted=nq): redirs.append(nt)
    i += 2
   else: redirs.append(""); i += 1
  elif not q and _RD.match(t):
   tgt = _RD_PFX.sub("", t)
   if not _is_null_sink(tgt, quoted=False): redirs.append(tgt)
   i += 1
  else: cmd_toks.append(t); i += 1
 return cmd_toks, redirs
def _seg_write_targets(tk: Sequence[str]) -> list[str]:
 if not tk: return []
 c, args = _cmd(tk[0]), list(tk[1:])
 if c == "git":
  _, _, gdir = _gsub(tk)
  return list(gdir) if isinstance(gdir, (list, tuple)) else ([gdir] if gdir else [])
 if c in _PS_MUT:
  dst, pos, i = [], [], 0
  while i < len(args):
   a, lo = args[i], args[i].lower()
   m_pv = _rm(r"^(-(?:destination|filepath|path|literalpath|name))[:=](.+)\Z", a, re.I)
   if m_pv:
    fk, fv = m_pv[1].lower(), m_pv[2]
    if fk in ("-destination", "-filepath") or (fk in ("-path", "-literalpath") and c != "copy-item"): dst.append(fv)
    elif fk == "-name" and c == "new-item": pos.append(fv)
    i += 1
   elif lo in ("-destination", "-filepath") or (lo in ("-path", "-literalpath") and c != "copy-item"):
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
 if c == "dd":
  return [a[3:] for a in args if a.startswith("of=") and a[3:]]
 if c == "mktemp":
  tdirs, pos, i = [], [], 0
  while i < len(args):
   a = args[i]
   if a == "--": pos.extend(args[i + 1:]); break
   if a in ("-p", "--tmpdir"):
    if i + 1 < len(args): tdirs.append(args[i + 1]); i += 2
    else: i += 1
   elif a.startswith("--tmpdir="):
    if v := a.split("=", 1)[1]: tdirs.append(v)
    i += 1
   elif a.startswith("-p") and len(a) > 2: tdirs.append(a[2:]); i += 1
   elif a == "--suffix": i += 2
   elif a.startswith("-"): i += 1
   else: pos.append(a); i += 1
  if tdirs: return tdirs
  if any("/" in p or "\\" in p for p in pos): return pos
  return [tempfile.gettempdir()]
 if c in ("cp", "ln", "install"):
  tdirs, pos, i = [], [], 0
  vf = ("-S", "--suffix", "--backup", "-m", "--mode", "-o", "--owner", "-g", "--group")
  while i < len(args):
   a = args[i]
   if a == "--": pos.extend(args[i + 1:]); break
   if a in ("-t", "--target-directory"):
    if i + 1 < len(args): tdirs.append(args[i + 1]); i += 2
    else: i += 1
   elif a.startswith("--target-directory="): tdirs.append(a.split("=", 1)[1]); i += 1
   elif a in vf: i += 2
   elif a.startswith("-"): i += 1
   else: pos.append(a); i += 1
  if tdirs: return tdirs
  return pos[-1:] if len(pos) >= 2 else pos
 pos = [a for a in args if a and a[:1] != "-"]
 if c in ("chmod", "chown", "sed", "awk"): return pos[1:] if len(pos) >= 2 else []
 return pos
def _mut_write_args(tk: Sequence[str]) -> list[str]:
 if not tk: return []
 c = _cmd(tk[0])
 if c == "git" or (_PY.match(c) and "-c" in tk[1:]) or (c in ("node", "ruby", "perl") and any(f in tk[1:] for f in ("-e", "-p"))):
  return _cmd_sens_args(tk)
 return _seg_write_targets(tk)
def _in_host_checkout(targets: Sequence[str], c: GuardContext) -> bool:
 if not c.project_root: return False
 b, wb = _base(c), Path(c.project_root)
 prs = _real_rps(str(c.project_root), b)
 wrs = tuple(r for w in c.writable_roots if str(w).strip() for r in _real_rps(w, wb))
 def _hit(raw: str) -> bool:
  rps = _real_rps(raw, b)
  return any(_in(rp, pr) for rp in rps for pr in prs) and not any(_in(rp, w) for rp in rps for w in wrs)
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
 own = (ctx.session_id or "").strip()
 rwa_d: dict[str, Any] = {}
 rs_s = str(rs).strip() if (rs := args.get("session")) is not None else ""
 if rs_s:
  if own and rs_s == own and rs_s != eff: rwa_d["session"] = eff
  elif rs_s != eff: return _gd("deny", f"foreign session '{rs_s}'")
 else:
  rwa_d["session"] = eff
 if ts == "gate_override_set" and _is(ov := args.get("override"), Mapping) and _is(sc := ov.get("scope"), Mapping):
  os_s = str(os_).strip() if (os_ := sc.get("session")) is not None else ""
  if os_s and os_s != eff:
   if own and os_s == own: rwa_d["override"] = {**ov, "scope": {**sc, "session": eff}}
   else: return _gd("deny", f"foreign session '{os_s}'")
  oh_s = str(oh).strip().lower() if (oh := sc.get("session_sha256")) is not None else ""
  if oh_s and oh_s != _cg.hash_session_id(eff):
   if own and oh_s == _cg.hash_session_id(own):
    ov_cur = rwa_d.get("override", ov)
    rwa_d["override"] = {**ov_cur, "scope": {**ov_cur["scope"], "session_sha256": _cg.hash_session_id(eff)}}
   else: return _gd("deny", "foreign session_sha256")
 return _gd("rewrite", "bind session", rewritten_args=rwa_d) if rwa_d else None
_rcw=lambda c,d:replace(c,cwd=d)if d!=c.cwd else c
_hop=lambda ps:any(not q and t in _OPS for t,q in ps)
_ECS=ExtractedCommandSegment
def find_target_root(path,*,cwd=None,writable_roots=(),fallback_root=None):
 if not(np:=_na(path,cwd)):return
 def _walk(cand):
  try:
   c=cand
   while c and not c.exists():c=c.parent if c.parent!=c else None
   for d in((x:=c if c.is_dir()else c.parent),*x.parents)if c else():
    if is_path_link(dg:=d/".delivery-gate")or(cf:=dg/"config.json").exists()or is_path_link(cf):return d
  except(OSError,ValueError):return None
  return None
 if hit:=_walk(np):return hit
 try:
  rp=Path(os.path.realpath(str(np)))
  if rp!=np and(hit:=_walk(rp)):return hit
 except(OSError,ValueError):pass
 return vfb if writable_roots and fallback_root and(vfb:=_ftr(fallback_root))and".."not in np.parts and any(_in(_rk(np),_rk(wn))for wr in writable_roots if str(wr).strip()and(wn:=_na(wr,cwd)))else None
_ftr=find_target_root
def _pp(v):
 if v[:1]in"/~."or _WA.match(v)or"\\"in v or len(ps:=v.split("/"))!=2 or not all(p and p not in(".","..")and re.fullmatch(r"[A-Za-z0-9._-]+",p)for p in ps):return 1
 try:return Path(v).exists()
 except OSError:return 0
_nr=lambda t:not _UR.search(t)and not _rm(r"^(?:(?:FETCH_|ORIG_|MERGE_)?HEAD\Z|\+?(?:refs/|HEAD:))",t)
def _xs(rp,kp,cd,sk,bd,dc,jn):
 rp,kp,hr=tuple(rp),tuple(kp),_has_redir(kp)
 if not kp:return _ECS(rp,(),hr,cd,(),dc,jn),cd
 c0,n,ep,sd,nd=kp[0][0],len(kp),[],cd,cd;c,ap=_cmd(c0),lambda x:(p:=_na(x,sd))and ep.append(p)
 if c in _DC:
  if c[:3]=="pop":
   if sk:nd=sd=sk.pop();ep+=[sd];dc=1
  else:
   dt,i=None,1
   while i<n:
    t,q=kp[i];l=t.lower()
    if not q:
     if t=="--":dt=kp[i+1][0]if i+1<n else None;break
     if l=="-stackname":i+=2;continue
     if l[:11]in("-stackname:","-stackname=")or l in _CF:i+=1;continue
     if _rm(r"-(?:literal)?path:",l):dt=t.split(":",1)[1];break
    dt=t;break
   if dt and dt!="-"and(nw:=_na(dt,cd)):sk+=[cd]if c[:4]=="push"and cd else[];nd=sd=nw;ep+=[nw];dc=1
  return _ECS(rp,kp,hr,sd,tuple(ep),bool(dc),jn),nd
 nr,rt,i=[],[],0
 while i<n:
  t,q=kp[i]
  if not q and not _FD_DUP.match(t):
   if t in _REDIR_OPS or t=="<":
    if i+1<n and((nx:=kp[i+1])[1]or nx[0]not in _OPS):
     if not _is_null_sink(nx[0],quoted=nx[1]):rt+=[nx[0]]
     i+=1
    i+=1;continue
   if m:=_AR.match(t):
    if not _is_null_sink(m[1],quoted=False):rt+=[m[1]]
    i+=1;continue
  nr+=[kp[i]]if i else[];i+=1
 if c=="git":
  gd,wr,hg,sub,i,m,si=cd,None,0,"",0,len(nr),len(nr)
  while i<m:
   t,q=nr[i]
   if not q:
    if(m2:=_rm(r"^(?:-C(.+)|--work-tree=(.*))\Z",t))or t in("-C","--work-tree")and i+1<m:v=nr[i+1][0]if not m2 else m2[1]or m2[2]or"";gd,wr=(_na(v,gd)or gd,wr)if t[:2]=="-C"else(gd,v);hg=1;i+=1+(not m2);continue
    if t[:1]=="-":i+=1+(t in _GGS and i+1<m);continue
   sub,si=t.lower(),i;break
  sd=(wr and _na(wr,gd))or gd;ep+=[sd]if hg and sd else[];dc=dc or bool(hg and sd);ad=skp=0
  for t,q in nr[si+1:]:
   if skp:skp=0
   elif not q and t=="--":ad=1
   elif not ad and not q and t[:1]=="-":skp=t in _GCS
   elif(sub in _GPC or ad)and _nr(t):ap(t)
 else:
  _rs(r"^[~.]|[/\\]",c0)and ap(c0)
  ipy,ip,ir,ish=bool(_PY.match(c)),c in _PC,c in _FR,c in _SH;ifl=c in _FP or ipy;hx=any(not q and(t in("-e","-f")or t.split("=",1)[0]in("--expression","--file","--regexp"))for t,q in nr);fp=ad=i=0;m=len(nr)
  while i<m:
   t,q=nr[i]
   if not q:
    if t=="--":ad=1;i+=1;continue
    if not ad:
     if t in("--project-root","--cwd")and i+1<m or t.startswith(("--project-root=","--cwd=")):d="="not in t;ap(nr[i+1][0]if d else t.split("=",1)[1]);i+=1+d;continue
     if t[:1]=="-"or ish and t=="+o":i+=1+((t=="-R"and not ir or t in _NPF or ipy and t in("-c","-m","-W","-X","-Q")or ish and t in("-o","+o","-c"))and i+1<m);continue
   if not _UR.search(t):
    if ip and(_SD.match(t)or _rs(r"[ \t\n\r]",t)or not hx and not fp):fp=1
    elif ifl or t[:1]in"/~."or _WA.match(t)or _EP.search(t)or _EO.match(t)or("/"in t or"\\"in t)and _nr(t):ap(t)
   i+=1
 for x in rt:ap(x)
 if(dc or sd and(not bd or _rk(sd)!=_rk(bd)))and not ep and sd:ep+=[sd];dc=1
 return _ECS(rp,kp,hr,sd,tuple(ep),bool(dc),jn),nd
def _mp(u):
 if not _is(u,Mapping):return[]
 o=[v.strip()for k in _PK if _is(v:=u.get(k),str)and v.strip()]
 if _seq(pa:=u.get("paths")):o+=[p.strip()for p in pa if _is(p,str)and p.strip()]
 if _is(pv:=u.get("project"),str)and(ps:=pv.strip())and _pp(ps):o+=[ps]
 return o
def _pq(u):
 rt=list(u)if _seq(u)else(next((v for k in("argv","command","cmd")if _seq(v:=u.get(k))),None)if _is(u,Mapping)else None)
 if rt is not None:return[((s:=str(a)),not _AR.match(s))for a in rt]
 return _tokenize_shell(rc)if _is(u,Mapping)and(rc:=next((v for k in("CommandLine","commandLine","command","cmd")if _is(v:=u.get(k),str)and v.strip()),""))else[]
def extract_guard_targets(tool_name,args,*,cwd=None,project_root=None,mcp_tool_suffixes=(),cli_module_aliases=(),writable_roots=(),fallback_root=None):
 _,u,_,_=unwrap_mcp_call(tool_name,args,mcp_tool_suffixes=mcp_tool_suffixes)
 cp,ma,wr=(Path(cwd)if cwd else None),cli_module_aliases,writable_roots
 bd,cr=cp or(Path(project_root)if project_root else None),cp and _ftr(cp);fb=cr if cp else(fallback_root and _ftr(fallback_root))
 ep,sg=[np for rp in _mp(u)if(np:=_na(rp,bd))],[]
 if rp:=_pq(u):
  def _pr(sp,jn,cd,sk,sub=0,pdc=0):
   kp,ud,dc=_uk_x(sp,ma,cd)[:3]
   if _hop(kp):
    sd,ss,sbs=ud,list(sk),_sj(kp)
    for si,(sr,sj)in enumerate(sbs):sd=_pr(sr,jn if si==len(sbs)-1 else sj,sd,ss,sj=="|",dc or pdc)
    return cd
   s,nd=_xs(sp,kp,ud,list(sk)if sub else sk,bd,bool(dc or pdc),jn);sg.append(s);ep.extend(s.explicit_paths)
   return nd if not sub and jn!="|"and kp and _cmd(kp[0][0])in _DC else cd
  cd,sk=bd,[]
  for sp,jn in _sj(rp):cd=_pr(sp,jn,cd,sk,jn=="|")
 pr,ur,hug={},{},0
 for p in ep:
  if(pk:=_rk(p))not in pr:rt=_ftr(p,cwd=bd,writable_roots=wr,fallback_root=fb);pr[pk]=(p,rt);(ur.setdefault(_rk(rt),rt)if rt else(hug:=1))
 dp=tuple(p for p,_ in pr.values());tr=tuple(ur.values())or((fb,)if not dp and fb else())
 return GuardTargetPlan(cr,bool(dp),tr,bool(hug),bool(tr),dp,tuple(pr.values()),tuple(sg))
def format_external_target_reason(reason,action,target_root,*,cwd=None,cwd_root=None):
 if action not in("deny","ask")or cwd_root and _rk(cwd_root)==_rk(target_root)or cwd and _in(_rk(cwd),_rk(target_root)):return reason
 n=f"Target repository '{target_root.name}' ({target_root}) is governed by delivery-gate. Open a workspace slot in that repository, inspect policy with gate_config_get, or merge via gate_merge."
 return _redact_reason(f"{reason}. {n}"if reason else n)
_fer=format_external_target_reason
def _fp(raws,pl,tr,bd=None):
 if not tr:return[]
 rm,tk,o={_rk(p):r for p,r in pl.path_roots},_rk(tr),[]
 for raw in raws:
  if not raw or raw[:1]=="-":continue
  ca=m[1]if(m:=_AR.match(raw))else raw
  if not(nm:=_na(ca,bd))or(pk:=_rk(nm))not in rm:
   if not pl.has_explicit_paths:o+=[ca]
  elif(r:=rm[pk])and _rk(r)==tk:o+=[ca]
 return o
_fs=lambda ps:" ".join(shlex.quote(t)if q or t not in _OPS and t not in _REDIR_OPS and t!="<"and not _FD_DUP.match(t)and _rs(r"[ \t\n\r'\";&|><$`]",t)else t for t,q in ps)
def _hb_chk(elb,imcp,c,tg,gf):
 if not elb or imcp or not c.project_root or not _in_host_checkout(tg,c):return
 return _gd("deny",_host_deny_reason(c))if(g:=gf())and _cblk(c,g)else None
def _add_view(lst, item):
 k = (tuple(item), getattr(item, "has_redirect", None))
 if all((tuple(x), getattr(x, "has_redirect", None)) != k for x in lst): lst.append(item)
def _should_run_mcp_matcher(tool_name: str, ts: str, c: GuardContext, has_seg: bool) -> bool:
 rn = str(tool_name or "").strip()
 if rn == "call_mcp_tool" or rn.startswith("mcp_") or "__" in rn or ":" in rn or ts in _MCP_SFX or ts in _s3(c.mcp_tool_suffixes):
  return True
 if has_seg: return False
 return ts not in (_s3(c.exec_tools) | _s3(c.mutating_tools) | _s3(c.read_only_tools) | _RO_TOOLS)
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
 segs,views=(_sj(_tokenize_shell(rc))if rc else([([(a,True)for a in rt],"")]if rt else[])),([_Seg(rt,False)]if rt else([ps]if ps else[]))
 cdir,dstk=ctx.cwd,[]
 def _ev(sp,ctx,jn=""):
  nonlocal dec
  kp,uwd,_=_uk_x(sp,ctx.cli_module_aliases,ctx.cwd or ctx.project_root)[:3]
  if _hop(kp):
   sd=uwd
   for p2,j2 in _sj(kp):sd=_ev(p2,_rcw(ctx,sd),j2)
   return ctx.cwd
  if not kp:_add_view(views,_Seg([t for t,_ in sp],False));return ctx.cwd
  bc=ctx.cwd;ctx=_rcw(ctx,uwd)
  ke, hr = [t for t, _ in kp], _has_redir(kp); un = (_sx(ke[0]), *ke[1:])
  for v_ in (_Seg([t for t, _ in sp], _has_redir(sp)), _Seg(ke, hr), _Seg(un, hr)): _add_view(views, v_)
  cmd_toks, redirs = _split_redirs(kp)
  cmd_un = (_sx(cmd_toks[0]), *cmd_toks[1:]) if cmd_toks else ()
  cmd_mut = _mut(cmd_un, has_redirect=False)
  is_mut = cmd_mut or bool(redirs)
  mut_ps = (*_mut_write_args(cmd_un), *redirs) if cmd_mut else tuple(redirs)
  mut_ke = (*_mut_write_args(cmd_toks), *redirs) if cmd_mut else tuple(redirs)
  dec = _pk(dec, _sens_path((*_cmd_sens_args(cmd_un), *redirs), ctx, is_test=_is_test_cmd(cmd_un), allow_dir=_is_nonrec_ls(cmd_un)))
  if enforce_layer_b:
   dec = _pk(_pk(dec, _cpush(un, ctx, allow_host_git=(ts not in et))), _cperim(mut_ps, is_mut, ctx, dg_action=delivery_gate_action))
   if tuple(cmd_un) != tuple(cmd_toks): dec = _pk(dec, _cperim(mut_ke, is_mut, ctx, dg_action=delivery_gate_action))
   if cmd_mut: dec = _pk(dec, _host_barrier(_seg_write_targets(cmd_un)))
   if redirs: dec = _pk(dec, _host_barrier(redirs))
  elif ctx.home_dir is not None:
   dec = _pk(dec, _chome(mut_ps, is_mut, ctx))
   if tuple(cmd_un) != tuple(cmd_toks): dec = _pk(dec, _chome(mut_ke, is_mut, ctx))
  return _xs(sp,kp,uwd,dstk,bc or ctx.project_root,0,jn)[1]if jn!="|"and _cmd(ke[0])in _DC else bc
 for sp,jn in segs:c2=_ev(sp,_rcw(ctx,cdir),jn);cdir=cdir if jn=="|"else c2
 if ps:
  dec = _pk(dec, _sens_path(ps, ctx, allow_dir=(ts == "list_dir")))
  if enforce_layer_b: dec = _pk(dec, _cperim(ps, ts in mt, ctx, dg_action=delivery_gate_action))
  elif ctx.home_dir is not None: dec = _pk(dec, _chome(ps, ts in mt, ctx))
 run_mcp = _should_run_mcp_matcher(tool_name, ts, ctx, bool(segs))
 for r in adapter_rules:
  if r.matcher is not None:
   tc = _takes_ctx(r.matcher)
   for v in views: dec = _md(dec, r.matcher(ts, v, ctx) if tc else r.matcher(ts, v), rwa)
  if run_mcp and (mf := getattr(r, "mcp_matcher", None)) is not None and _is(args, Mapping):
   dec = _md(dec, mf(ts, args, ctx) if _takes_ctx(mf) else mf(ts, args), rwa)
 if enforce_layer_b and ctx.is_coordinator and ((mw := ts in cbt) or ts in mt):
  g = _get_cfg()
  if (mw or _in_rw(ps, ctx, g)) and _cblk(ctx, g): dec = _pk(dec, _gd("deny", "coordinator barrier"))
 if enforce_layer_b and not is_mcp and ts in mt:
  dec = _pk(dec, _host_barrier(ps))
 safe_reason = _redact_reason(dec.reason, sk) if dec.reason else dec.reason
 return _gd(dec.action, safe_reason, dec.rewritten_command, rwa if (dec.action != "deny" and rwa) else None)
def evaluate_pre_tool_by_targets(tool_name,args,plan,context_factory,*,cwd=None):
 cc,pl={},plan;_gc=lambda rt:cc.get(k:=rt and _rk(rt))or cc.setdefault(k,context_factory(rt))
 bc=_gc((pl.target_roots or(None,))[0])[0];ts,ua,_,err=unwrap_mcp_call(tool_name,args,mcp_tool_suffixes=bc.mcp_tool_suffixes)
 if err:return err
 sk=set()
 def _sk(c):return _gd("deny",f"forbidden argument: {h}")if(sk.update(x.lower()for x in _s3(c.sensitive_keys))or sk)and(h:=_find_sensitive(ua,sk)or args is not ua and _find_sensitive(args,sk))else None
 if d:=_sk(bc):return d
 ps=_mp(ua)or([str(a)for a in ua if str(a)[:1]!="-"]if _seq(ua)and not pl.segments else[])
 if _is(ua,Mapping):
  if"grep"not in ts.lower():ps+=[v for k in("Pattern","pattern")if _is(v:=ua.get(k),str)and v.strip()]
  for k in("Includes","includes"):ps+=[str(p)for p in pa if p]if _seq(pa:=ua.get(k))else([pa]if _is(pa,str)and pa.strip()else[])
 rm,_al,rwa,ga={_rk(p):r for p,r in pl.path_roots},_gd("allow",""),{},ts in("gate_config_set","gate_override_set")
 dec,_rw,_jf=_al,(lambda sd:sd.action=="rewrite"and sd.rewritten_command),(lambda j:"\n"if j=="\n"else f" {j} ")
 def _one(r,seg,si,eok):
  c,rls,ldr,fb=_gc(r)
  if d:=_sk(c):return d
  elb,im,imcp=bool(fb and eok and r),ts in _s3(c.mutating_tools),ts in _s3(c.mcp_tool_suffixes);ec=replace(c,cwd=seg.seg_dir)if seg and seg.seg_dir else c
  la,lb,rd=_al,(_gd("ask",ts)if elb and ga else _al),_al;lb=_md(lb,_bind_dg_mcp(ts,ua,ec),rwa)if elb else lb;vs,cbp=[],[]
  _hb=lambda tg:_hb_chk(elb,imcp,ec,tg,lambda:_lcfg(ec,ldr))
  def _lc(xs,mut,bd,ist=0,ad=False):
   nonlocal la,lb;la=_pk(_pk(la,_sens_path(xs,ec,is_test=ist,allow_dir=ad)),_chome(xs,mut,ec,cs=1))
   if sc:=elb and _fp(xs,pl,r,bd)or[]:lb=_pk(lb,_cperim(sc,mut,ec,dg_action="ask"))
   return sc
  if seg:
   _add_view(vs,_Seg(seg.raw_tokens,_has_redir(seg.raw_pairs)))
   if ke:=seg.tokens:
    hr=seg.has_redirect;un=(_sx(ke[0]),*ke[1:])
    _add_view(vs,_Seg(ke,hr));_add_view(vs,_Seg(un,hr))
    ct,rds=_split_redirs(seg.unwrapped_pairs);cu=(_sx(ct[0]),*ct[1:])if ct else()
    cm=_mut(cu,has_redirect=False);im_=cm or bool(rds)
    la=_pk(la,_sens_path((*_cmd_sens_args(cu),*rds),ec,is_test=_is_test_cmd(cu),allow_dir=_is_nonrec_ls(cu)))
    if im_:
     mps=(*_mut_write_args(cu),*rds)if cm else tuple(rds)
     la=_pk(la,_chome(mps,True,ec,cs=1))
     if sc:=elb and _fp(mps,pl,r,seg.seg_dir)or[]:lb=_pk(lb,_cperim(sc,True,ec,dg_action="ask"))
     if tuple(cu)!=tuple(ct):
      mke=(*_mut_write_args(ct),*rds)if cm else tuple(rds)
      la=_pk(la,_chome(mke,True,ec,cs=1))
      if sc2:=elb and _fp(mke,pl,r,seg.seg_dir)or[]:lb=_pk(lb,_cperim(sc2,True,ec,dg_action="ask"))
    if elb:
     lb=_pk(lb,_cpush(un,ec,allow_host_git=ts not in _s3(ec.exec_tools),git_c_resolved=bool(seg.seg_dir)))
     if cm:lb=_pk(lb,_hb(_seg_write_targets(cu)))
     if rds:lb=_pk(lb,_hb(rds))
   if elb and r:cbp=[str(p)for p in seg.explicit_paths if(rp_:=rm.get(_rk(p)))and _rk(rp_)==_rk(r)]
  elif si:vs+=[si]
  if si:cbp=_lc(si,im,cwd or ec.cwd or ec.project_root,ad=(ts=="list_dir"))
  _cl=lambda f,x:f(ts,x,ec)if _takes_ctx(f)else f(ts,x)
  run_mcp=_should_run_mcp_matcher(tool_name,ts,c,bool(seg))
  for rl in rls:
   for v in(vs if rl.matcher else()):rd=_md(rd,_cl(rl.matcher,v),rwa)
   if run_mcp and(mf:=getattr(rl,"mcp_matcher",0))and _is(ua,Mapping):rd=_md(rd,_cl(mf,ua),rwa)
  if elb and r and ec.is_coordinator and((mw:=ts in _s3(c.coordinator_blocked_tools))or im):
   g=_lcfg(ec,ldr)
   if(mw or(cbp or not pl.has_explicit_paths)and _in_rw(cbp,ec,g))and _cblk(ec,g):lb=_pk(lb,_gd("deny","coordinator barrier"))
  if elb and not imcp and im:lb=_pk(lb,_hb(cbp))
  d=_pk(lb,rd);return _pk(la,replace(d,reason=_fer(d.reason,d.action,r,cwd=cwd,cwd_root=pl.cwd_root))if elb and r and d.action in("deny","ask")else d)
 if len(pl.segments)>1:
  sdl,elb_=[],pl.enforce_layer_b
  for si,seg in enumerate(pl.segments):
   sr=[*{rr:1 for ep in seg.explicit_paths if(rr:=rm.get(_rk(ep)))}];er,sb=(sr,1)if sr else((None,),0)if seg.explicit_paths else((s_r,),elb_)if seg.seg_dir and(s_r:=_ftr(seg.seg_dir))else(pl.target_roots,elb_)if pl.target_roots and not pl.has_explicit_paths else((None,),0);sd=_al
   for r in er:sd=_pk(sd,_one(r,seg,()if si else ps,sb))
   sdl+=[(seg,sd)];dec=_md(dec,sd,rwa)
  if dec.action=="rewrite"and any(_rw(d)for _,d in sdl):
   pos,oc,ma=0,[],bc.cli_module_aliases
   _cos=lambda p:sum(_cos(sr)for sr,_ in _sj(kp))if(kp:=_uk_x(p,ma)[0])and _hop(kp)else 1
   for op,oj in _sj(_pq(ua)):
    k=_cos(op);grp=sdl[pos:pos+k];pos+=k
    if any(_rw(d)for _,d in grp):it="".join((_rw(sd)or _fs(so.raw_pairs))+(_jf(so.joiner_after)if gi+1<len(grp)else"")for gi,(so,sd)in enumerate(grp));ot=shlex.join([*px,it])if(px:=_uk_x(op,ma)[3])else it
    else:ot=_fs(op)
    oc+=[ot+(_jf(oj)if oj else"")]
   dec=_gd("rewrite",dec.reason,"".join(oc),dec.rewritten_args)
 else:
  for r in(pl.target_roots or(None,)):dec=_md(dec,_one(r,pl.segments[0]if pl.segments else None,ps,pl.enforce_layer_b),rwa)
 return _gd(dec.action,_redact_reason(dec.reason,sk)if dec.reason else dec.reason,dec.rewritten_command,rwa if dec.action!="deny"and rwa else None)
def evaluate_stop(session_id: str, events: Sequence[Any], *, retry_counts: Mapping, head_sha: str = "", max_retries: int = 3) -> GuardDecision:
 op, ar = {}, ("acquire", "resume")
 for ev in events:
  if wid := ev.workspace_id.strip():
   act, st = ev.action.strip().lower(), ev.stop_status.strip().upper()
   if act in ar and st not in _TS: op[wid] = ev
   elif act in (*ar, "release", "park") or st in _TS: op.pop(wid, None)
 pending = []
 for wid in op:
  if (cnt := int(retry_counts.get(key := (wid, head_sha), 0))) < max_retries:
   try: retry_counts[key] = cnt + 1
   except TypeError: pass
   pending.append(f"'{wid}' ({cnt + 1}/{max_retries})")
 if pending:
  if len(pending) == 1: return _gd("deny", f"open lease {pending[0]}")
  return _gd("deny", f"open leases {', '.join(pending)}")
 return _gd("allow", "retry limit reached" if op else "no open leases")
