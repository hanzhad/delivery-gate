import json,os,re,shlex
from pathlib import Path,PurePath,PurePosixPath
from adapters.workspaces import CGR,ER,GD,WL,_BP,_cr,_es,_mc,_mw,_ne,_nl,_nm,_rp,_ss
from core.guard_engine import _MT as _GE_MT,_mut as _ge_mut

_H64,_SR=re.compile(r"\b[0-9a-fA-F]{64}\b"),re.compile(r"slot\s+'([^']+)'\s+leased")
_LT=re.compile(r'(["\']?lease_token["\']?\s*[:=]\s*["\']?)([0-9a-fA-F]{64}|[^\s"\',}]+)(["\']?)',re.I)
_IR=re.compile(r"(?:^|/)(?:scripts/engine|install-cli\.[^/\s]+$)")
_INT_SH,_INT_PW,_INT_PY=frozenset(("sh","bash","dash","zsh")),frozenset(("pwsh","powershell")),re.compile(r"^python(?:3(?:\.\d+)?)?$")
_RO_NO_PATH=frozenset(("echo","printf","true","false",":"))
_GREP_CMD=frozenset(("grep","egrep","fgrep","rg","ag","ack"))
_GREP_VAL=frozenset(("-m","--max-count","-A","-B","-C","--after-context","--before-context","--context","-g","--glob","-t","--type","--include","--exclude","--exclude-dir"))
_RD_OPS=(">",">>","&>","&>>",">|","1>","2>","1>>","2>>","1>|","2>|","&>|")
_RD_TOK=re.compile(r"^(?:[12]?(?:>\||>>|>)|&>>?|&>\||<)(\S*)$")
def _exe_base(tok):
 b=tok.replace("\\","/").rsplit("/",1)[-1].lower()
 for e in (".exe",".cmd",".bat",".ps1",".sh",".py"):
  if b.endswith(e):return b[:-len(e)]
 return b
def _script_target(args):
 if not args:return ""
 ex=_exe_base(args[0])
 if ex in _INT_SH:
  i=1
  while i<len(args):
   t=args[i]
   if t=="--":return args[i+1] if i+1<len(args) else ""
   if t in ("-o","+o"):i+=2;continue
   if t.startswith("-") and not t.startswith("--") and "c" in t[1:]:return ""
   if len(t)>1 and t[0] in "-+":i+=1;continue
   return t
  return ""
 if ex in _INT_PW:
  i=1
  while i<len(args):
   lo=args[i].lower()
   if lo in ("-file","-f"):return args[i+1] if i+1<len(args) else ""
   if lo in ("-command","-c"):return ""
   if lo in ("-executionpolicy","-ep"):i+=2;continue
   if lo.startswith("-"):i+=1;continue
   return args[i]
  return ""
 if _INT_PY.match(ex):
  i=1
  while i<len(args):
   t=args[i]
   if t=="--":return args[i+1] if i+1<len(args) else ""
   if t in ("-W","-X"):i+=2;continue
   if t in ("-c","-m"):return ""
   if t.startswith("-"):i+=1;continue
   return t
  return ""
 return args[0]
def _cmd_paths(args):
 if not args:return ()
 out,non_rd,j,n=[],[],1,len(args);c=_exe_base(args[0])
 while j<n:
  tk=args[j]
  if tk in _RD_OPS:
   if j+1<n:out.append(args[j+1]);j+=2;continue
  elif m:=_RD_TOK.match(tk):
   if m.group(1):out.append(m.group(1));j+=1;continue
  non_rd.append(tk);j+=1
 if c in _RO_NO_PATH:return out
 if c=="git":
  k=0
  while k<len(non_rd):
   tk=non_rd[k]
   if tk in ("-m","--message") or (tk.startswith("-") and not tk.startswith("--") and tk.endswith("m")):k+=2;continue
   if tk.startswith("--message="):k+=1;continue
   out.append(tk);k+=1
  return out
 if c in _GREP_CMD:
  k,saw_pat=0,False
  while k<len(non_rd):
   tk=non_rd[k]
   if tk=="--":
    if not saw_pat and k+1<len(non_rd):k+=1
    out.extend(non_rd[k+1:]);break
   if tk in ("-e","--regexp"):saw_pat=True;k+=2;continue
   if tk.startswith(("--regexp=","-e")) and len(tk)>2:saw_pat=True;k+=1;continue
   if tk in ("-f","--file"):
    saw_pat=True
    if k+1<len(non_rd):out.append(non_rd[k+1])
    k+=2;continue
   if tk in _GREP_VAL:k+=2;continue
   if tk.startswith("-"):k+=1;continue
   if not saw_pat:saw_pat=True
   else:out.append(tk)
   k+=1
  return out
 out.extend(non_rd);return out
_AS=re.compile(r"^[^\[\]]*\[([^\[\]\s]+)\]\s*$")
_MK,_DC=("/ideaprojects/","/projects/"),"dev-container"
_HLP=(
 "import glob,json,os,re,subprocess,sys;o,s=sys.argv[1:3];q=json.load(sys.stdin);"
 "d=os.path.expanduser(os.getenv('DEV_CONTAINER_HOME','~/.dev-containers'))+'/lease-tokens';"
 "t=next((open(p).read().strip() for p in [f'{d}/{s}.token',*sorted(glob.glob(f'{d}/*-{s}-*.token')),*sorted(glob.glob(f'{d}/*-{s}.token'))] if os.path.isfile(p)),'');"
 "q['lease_token']=t;p=subprocess.run(['dev-container','fs',o,s,'--stdin-json'],input=json.dumps(q),capture_output=True,text=True);"
 "r=lambda x:re.sub(r'\\b[0-9a-fA-F]{64}\\b','[REDACTED]',x.replace(t,'[REDACTED]') if t else x);"
 "u=p.stdout.strip();sys.stderr.write(r(p.stderr));j=json.loads(u) if u[:1]=='{' else None;"
 "isinstance(j,dict) and (j.pop('lease_token',0),not j.get('ok') and isinstance(j.get('error'),str) and j.__setitem__('error',r(j['error'])));"
 "print(json.dumps(j) if j!=None else r(u));sys.exit(p.returncode)"
)
_red=lambda t,s=None:_H64.sub("[REDACTED]",_LT.sub(r"\1[REDACTED]\3",t.replace(s,"[REDACTED]") if s else t))
_sm=lambda sl,w:not w or sl==w or sl.endswith(f"-{w}") or f"-{w}-" in sl
_tg=lambda s=None:(s or os.getenv("DEV_CONTAINER_SSH_TARGET","dev-engine")).strip() or "dev-engine"
_WD=re.compile(r"^[a-zA-Z]:")
def _is_remote_posix_root(v):
 return bool(v) and "\\" not in v and not _WD.match(v) and not v.startswith("//") and (v=="~" or v.startswith(("~/","/")))
def _parse_remote_project_root(raw):
 if raw is None:return None
 if not isinstance(raw,(str,PurePosixPath)):raise ValueError(f"bad remote_project_root:{raw!r}")
 v=str(raw).strip()
 if not _is_remote_posix_root(v) or ".." in v.split("/") or _BP.match(v):raise ValueError(f"bad remote_project_root:{raw!r}")
 return PurePosixPath(v)
def _remote_shell_quote(arg):
 if arg=="~":return '"$HOME"'
 if arg.startswith("~/"):
  tail=arg[2:]
  return '"$HOME"/'+shlex.quote(tail) if tail else '"$HOME"/'
 return shlex.quote(arg)

class DevSlotsWorkspace:
 def __init__(self,*,ssh_target=None,projects_root=None,remote_project_root=None,runner=None):
  self.ssh_target,self._runner=_tg(ssh_target),runner
  self.remote_project_root=_parse_remote_project_root(remote_project_root)
  raw=str(projects_root).strip() if projects_root is not None else ""
  if self.ssh_target=="local":self.projects_root=Path(raw or "~/Projects").expanduser()
  else:
   norm=raw.replace("\\","/") if raw else "~/Projects"
   self.projects_root=PurePosixPath("~/Projects" if (not norm or _WD.match(norm) or norm.startswith("//")) else norm)
 @classmethod
 def from_config(cls,config,env):
  o=config.workspace.options;tg=_tg(str(o.get("ssh_target") or ""))
  pr=str(o.get("projects_root") or "").strip()
  if not pr:
   if tg=="local":pr=str(env.projects_root)
   else:
    ov=str(getattr(env,"projects_root_override","") or "").strip()
    pr=ov if _is_remote_posix_root(ov) else "~/Projects"
  rpr=o.get("remote_project_root")
  if rpr is not None and not isinstance(rpr,str):raise ValueError(f"bad remote_project_root:{rpr!r}")
  return cls(ssh_target=tg,projects_root=pr,remote_project_root=rpr)
 def resolve_project_root(self,raw_path):
  n=_cr(raw_path)
  if self.ssh_target!="local" and self.remote_project_root is not None:return self.remote_project_root
  lo,b=n.lower().rstrip("/"),_nl(self.projects_root)
  if lo==b:return self.projects_root
  if lo.startswith(b+"/"):return self.projects_root/n[len(b)+1:].strip("/")
  for mk in _MK:
   if (i:=lo.find(mk))>=0 and (t:=n[i+len(mk):].strip("/")):return self.projects_root/t
  if self.ssh_target=="local":
   return (self.projects_root/n.strip("/")) if not n.startswith(("/","~")) and not _WD.match(n) else Path(n).expanduser()
  if _WD.match(n):
   if not (t:=n.split(":",1)[1].strip("/")):raise ValueError(f"disallowed:{raw_path!r}")
   return self.projects_root/PurePosixPath(t).name
  return PurePosixPath(n) if n.startswith(("/","~")) else (self.projects_root/n.strip("/"))
 def _r(self,p):return self.resolve_project_root(str(p))
 def _ex(self,argv,*,root=None,stdin=None,timeout=None):
  if self.ssh_target=="local":cmd,cwd=[str(a) for a in argv],(str(root) if root else None)
  else:
   j=" ".join(_remote_shell_quote(str(a)) if isinstance(a,PurePath) else shlex.quote(str(a)) for a in argv)
   cmd,cwd=["ssh","-T","-o","BatchMode=yes",self.ssh_target,f"cd {_remote_shell_quote(str(root))} && {j}" if root else j],None
  return self._runner(cmd,cwd=cwd,input=stdin,capture_output=True,text=True,timeout=timeout,check=False) if self._runner else _rp(cmd,cwd,stdin,timeout)
 def _dc(self,args,*,root=None,timeout=None):
  p=self._ex([_DC,*args],root=root,timeout=timeout)
  if p.returncode:raise RuntimeError(_red(p.stderr.strip() or p.stdout.strip() or f"dc {args[0]} failed"))
  return p.stdout
 def acquire(self,project_root,holder,session_id=None,**options):
  root=self._r(project_root)
  args=["acquire","--for",holder,*(["--as",f"{holder} [{session_id}]"] if session_id else ()),*(f"--{f}" for f in ("ephemeral","wait") if options.get(f))]
  if options.get("timeout") is not None:args+=["--timeout",str(options["timeout"])]
  out,sid=self._dc(args,root=root,timeout=options.get("cmd_timeout")),""
  for ln in reversed(out.splitlines()):
   if ln.strip()[:1]=="{":
    try:
     if sid:=str((d:=json.loads(ln)).get("id") or d.get("slot") or ""):break
    except ValueError:pass
  if not sid and (m:=_SR.search(out)):sid=m.group(1)
  if not sid:raise RuntimeError(f"no slot:{_red(out)}")
  return WL(sid,root,holder,_ss(session_id or ""),state="active")
 def resume(self,project_root,workspace_id,holder,session_id=None):
  root,ss=self._r(project_root),_ss(session_id or "")
  if ex:=self.status(root,workspace_id):c=ex[0];return WL(c.workspace_id,root,holder or c.holder,ss or c.session_sha256,c.branch,"active")
  self._dc(["resume",workspace_id],root=root);return WL(workspace_id,root,holder,ss,state="active")
 def status(self,project_root,workspace_id=None):
  root=self._r(project_root);data=json.loads(self._dc(["status","--json","--project",root],root=root) or "{}")
  mkp=Path if self.ssh_target=="local" else PurePosixPath
  return tuple(WL(sid,mkp(s.get("repo_root") or root),s.get("holder") or "",s.get("session_sha256") or "",s.get("branch") or "",s.get("state") or "active") for s in data.get("slots",()) if _sm(sid:=str(s.get("slot") or s.get("id") or ""),workspace_id))
 def verify_session_lease(self,project_root,head_ref,session_id):
  if not session_id:return False
  root=self._r(project_root);p=self._ex([_DC,"status","--json","--project",root],root=root)
  if p.returncode:return False
  try:slots=json.loads(p.stdout or "{}").get("slots",())
  except ValueError:return False
  tags=(f"[{session_id}]",f"[local_{session_id}]")
  for s in slots:
   if head_ref and ((s.get("branch") and s["branch"]!=head_ref) or (s.get("branches") and head_ref not in s["branches"])):continue
   if any(t in f"{s.get('holder','')} {s.get('owner','')}" for t in tags):return True
   if (sid:=s.get("slot") or "") and self._ex([_DC,"lease-check",sid,"--project-root",root,"--session",session_id],root=root).returncode==0:return True
  return False
 def exec(self,project_root,workspace_id,command,*,cwd=None,timeout=None):
  cmd=["sh","-lc",f"cd {shlex.quote(cwd)} && "+" ".join(shlex.quote(c) for c in command)] if cwd else list(command)
  p=self._ex([_DC,"run",workspace_id,"--",*cmd],root=self._r(project_root),timeout=timeout);return ER(p.returncode,p.stdout,_red(p.stderr))
 def _fs(self,pr,op,wid,pl,mut=0):
  root,sl=self._r(pr),("@main" if _mw(wid) else wid)
  if mut:_nm(sl,op)
  p=self._ex(["python3","-c",_HLP,op,sl] if mut else [_DC,"fs",op,sl,"--stdin-json"],root=root,stdin=json.dumps({k:v for k,v in pl.items() if k!="lease_token"}))
  try:d=json.loads(p.stdout or "{}")
  except ValueError:d={}
  if isinstance(d,dict):d.pop("lease_token",None)
  if p.returncode or not d.get("ok"):raise RuntimeError(_red(str((d.get("error") if isinstance(d,dict) else "") or p.stderr or f"fs {op} failed")))
  return d
 def _t(self,pr,op,w,pl,k,df):d=self._fs(pr,op,w,pl);return {"ok":True,k:d.get(k) or df,"truncated":bool(d.get("truncated"))}
 def fs_read(self,project_root,workspace_id,path,*,offset_line=1,limit_lines=400):
  d=self._fs(project_root,"read",workspace_id,{"path":path,"offset_line":offset_line,"limit_lines":limit_lines})
  return {"ok":True,"path":d.get("path") or path,"content":d.get("content",""),"sha256":d.get("sha256",""),"total_lines":int(d.get("total_lines",0))}
 def fs_grep(self,project_root,workspace_id,pattern,*,path=None):return self._t(project_root,"grep",workspace_id,{"pattern":pattern,**({"path":path} if path else {})},"matches",[])
 def fs_glob(self,project_root,workspace_id,pattern):return self._t(project_root,"glob",workspace_id,{"pattern":pattern},"paths",[])
 def fs_diff(self,project_root,workspace_id,*,base_ref=None):return self._t(project_root,"diff",workspace_id,{"base_ref":base_ref} if base_ref else {},"diff","")
 def fs_write(self,project_root,workspace_id,path,content,*,expected_sha256=None):
  d=self._fs(project_root,"write",workspace_id,{"path":path,"content":content,**_es(expected_sha256)},1)
  return {"ok":True,"path":d.get("path") or path,"sha256":d.get("sha256",""),"bytes":int(d.get("bytes",len(content.encode())))}
 def fs_edit(self,project_root,workspace_id,path,edits,*,expected_sha256=None):
  if not edits:raise ValueError("empty edits")
  sha,tot=expected_sha256,0
  for it in edits:d=self._fs(project_root,"edit",workspace_id,{"path":path,**_ne(it),**_es(sha)},1);tot,sha=tot+int(d.get("replacements",0)),d.get("sha256","")
  return {"ok":True,"path":path,"sha256":sha or "","replacements":tot}
 def park(self,project_root,workspace_id,holder,reason=None):
  root=self._r(project_root);self._dc(["park",workspace_id,"--for",holder],root=root);return WL(workspace_id,root,holder,state="parked")
 def release(self,project_root,workspace_id,holder,discard=False):self._dc(["release",workspace_id,"--for",holder,*(["--discard"] if discard else ())],root=self._r(project_root))
 def guard_rules(self):
  pr=_nl(self.projects_root)
  def _perim(t,args):
   mut=(t in _GE_MT) or _ge_mut(list(args));chk=_cmd_paths(args) if t in ("run_command","slot_exec") else args
   for raw in chk:
    lo=_RD_TOK.sub(r"\1",raw.replace("\\","/").lower(),count=1)
    if "$dev_container_home" in lo or "/.dev-containers/" in lo:return GD("ask","limits.json") if lo.endswith("/limits.json") else GD("deny","$DEV_CONTAINER_HOME")
    if "/run/dev-container" in lo or ".dev-container-adopted" in lo:return GD("deny","protected")
    if mut and ((len(pr)>1 and (lo.startswith(pr+"/") or pr+"/" in lo)) or any(m in lo for m in _MK)):return GD("deny","read-only")
  def _cmd(_t,args,ctx=None):
   st=_script_target(args).replace("\\","/")
   if st and _IR.search(st):return GD("ask","installer")
   di=next((i for i,a in enumerate(args) if a.rsplit("/",1)[-1]==_DC),-1)
   if di<0 or di+1>=len(args):return None
   s,r=args[di+1],args[di+2:]
   if s=="acquire":
    eff=((ctx.root_session_id or ctx.session_id) if ctx else "").strip()
    hld,asv,j="agent",[],0
    while j<len(r):
     tk=r[j]
     if tk=="--for" and j+1<len(r):hld=r[j+1].strip() or hld;j+=2;continue
     if tk.startswith("--for="):hld=tk[6:].strip() or hld
     elif tk=="--as":asv.append(r[j+1] if j+1<len(r) else "");j+=2;continue
     elif tk.startswith("--as="):asv.append(tk[5:])
     j+=1
    if not eff:return GD("deny","missing root_session_id for dev-container acquire")
    if len(asv)>1:return GD("deny","duplicate --as in dev-container acquire")
    if len(asv)==1 and (not (m:=_AS.match(asv[0].strip())) or m.group(1) not in (eff,f"local_{eff}")):
     return GD("deny",f"spoofed or missing session ref in --as (expected '[{eff}]')")
    if "--ephemeral" in r and not asv:return GD("deny",f"dev-container acquire --ephemeral requires --as '{hld} [{eff}]'")
    if "--ephemeral" in r:return GD("ask","ephemeral")
    if not asv:return GD("rewrite","inject --as",shlex.join([*args,"--as",f"{hld} [{eff}]"]))
   if (s=="release" and "--discard" in r) or s in ("evict","clean") or (s=="down" and "--force" in r):return GD("ask",s)
   if s=="up" and not ("--toolbox" in r or "--secrets" in r):return GD("ask","bare up")
   if s=="park" and not any(x in r for x in ("--reason","--status","--stop-status")):return GD("ask","park")
  def _mcp(t,args,ctx=None):
   if t=="slot_acquire":
    eff=((ctx.root_session_id or ctx.session_id) if ctx else "").strip()
    if not eff:return GD("deny","missing root_session_id for slot_acquire")
    valid,has_ref=(eff,f"local_{eff}"),False
    if "session" in args and args.get("session") is not None:
     if str(args.get("session") or "").strip() not in valid:return GD("deny",f"spoofed or invalid session (expected '{eff}')")
     has_ref=True
    if "as_owner" in args and args.get("as_owner") is not None:
     ao=str(args.get("as_owner") or "").strip()
     if not (m:=_AS.match(ao)) or m.group(1) not in valid:return GD("deny",f"spoofed or missing session ref in as_owner (expected '[{eff}]')")
     has_ref=True
    eph=args.get("ephemeral")
    if eph is True or (isinstance(eph,str) and eph.strip().lower() in ("true","1")):return GD("ask","ephemeral")
    if not has_ref:na={**args,"session":eff};return GD("rewrite","inject session",json.dumps(na),na)
    return None
   if t in ("slot_limit_set","slot_evict"):return GD("ask",t)
   if t=="slot_release":
    dsc=args.get("discard")
    if dsc is True or (isinstance(dsc,str) and dsc.strip().lower() in ("true","1")):return GD("ask","slot_release --discard")
   return None
  return (CGR("dev-slots-perimeter",_perim),CGR("dev-slots-commands",_cmd),CGR("dev-slots-mcp",lambda _t,_v:None,mcp_matcher=_mcp))
