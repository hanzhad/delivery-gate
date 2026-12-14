import os,re,secrets,shutil,stat
from pathlib import Path
from adapters.workspaces import CGR,ER,GD,WL,_cr,_mc,_mg,_mw,_ne,_nl,_nm,_rp,_sb,_ss,_tr
from core import config as cfg_mod,gate_engine as ge
from core.state_store import StateStore, is_path_link

_BLK=(".git",".handbook",".delivery-gate")
def _git(cwd,*args,check=1):
 p=_rp(["git","-C",str(cwd),*args])
 if check and p.returncode:raise RuntimeError(p.stderr.strip() or p.stdout.strip() or "git err")
 return p
_br=lambda wt:p.stdout.strip() if (p:=_git(wt,"symbolic-ref","--short","HEAD",check=0)).returncode==0 else ""
_anc=lambda r,a,b:_git(r,"merge-base","--is-ancestor",a,b,check=0).returncode==0
_ls=lambda wt:_git(wt,"ls-files","-co","--exclude-standard").stdout.splitlines()
_nb=lambda p:p and p.split("/",1)[0] not in _BLK
_base=lambda r,df:next((c for c in (f"origin/{df}",df,"HEAD") if _git(r,"rev-parse","--verify","--quiet",c,check=0).returncode==0),df)
_dec=lambda b:b.decode(errors="replace")
def _parts(rel):
 ps=[p for p in rel.strip().replace("\\","/").split("/") if p not in ("",".")]
 if not ps or rel.lstrip().startswith("/") or ".." in ps or ps[0] in _BLK:raise PermissionError(f"blk:{rel!r}")
 return ps
def _safe(base,rel,allow_dir=0):
 ps,br,cur=_parts(rel),os.path.realpath(base),base
 for pt in ps:
  cur=cur/pt
  if is_path_link(cur):raise PermissionError(f"sym:{cur}")
 tr=os.path.realpath(cur)
 if not (tr.startswith(br+os.sep) or (allow_dir and tr==br)):raise PermissionError(f"esc:{rel!r}")
 return cur
def _cas(tgt,exp):
 cur=tgt.read_bytes() if tgt.is_file() else None
 if exp and (cur is None or _sb(cur)!=exp.lower()):raise RuntimeError("CAS")
 return cur
def _aw(path,data):
 path.parent.mkdir(parents=1,exist_ok=1);tmp=path.parent/f".wt-{os.getpid()}-{secrets.token_hex(6)}"
 try:tmp.write_bytes(data);path.exists() and os.chmod(tmp,stat.S_IMODE(path.stat().st_mode));os.replace(tmp,path)
 except BaseException:
  if tmp.exists():tmp.unlink()
  raise

class LocalWorktreeWorkspace:
 def __init__(self,*,state_dir,worktrees_dir=None,default_branch="main",config=None):
  self._st,self.worktrees_dir=StateStore(Path(state_dir).expanduser()),Path(worktrees_dir).expanduser() if worktrees_dir else None
  self.default_branch,self._cfg=default_branch,config
 @classmethod
 def from_config(cls,config,env):return cls(state_dir=env.state_dir,worktrees_dir=config.workspace.options.get("worktrees_dir"),default_branch=config.forge.default_branch,config=config)
 def resolve_project_root(self,raw_path):return Path(_cr(raw_path)).expanduser().resolve(0)
 def _r(self,p):return self.resolve_project_root(str(p))
 def _l(self,pr,wid,active=0,holder=None):
  root,l=self._r(pr),self._st.read_local_lease(wid)
  if not l or Path(l["project_root"]).resolve()!=root.resolve():raise RuntimeError(f"unknown:{wid}")
  if active and l.get("state")!="active":raise RuntimeError(f"inactive:{wid}")
  if holder is not None and l.get("holder")!=holder:raise PermissionError(f"holder:{holder!r}")
  wt=Path(l["worktree_path"])
  if not wt.is_dir():raise RuntimeError(f"missing:{wt}")
  return root,l,wt
 def _w(self,pr,wid):return self._l(pr,wid,1)[2]
 def acquire(self,project_root,holder,session_id=None,**options):
  root,wid=self._r(project_root),f"wt-{secrets.token_hex(4)}";rk=self._cfg.forge.repo if self._cfg else root.name
  wt=(self.worktrees_dir/re.sub(r"[^A-Za-z0-9._-]+","__",rk)/wid) if self.worktrees_dir else self._st.worktree_path(rk,wid)
  wt.parent.mkdir(parents=1,exist_ok=1);_git(root,"worktree","add","--detach",str(wt),_base(root,self.default_branch))
  ss=_ss(session_id or "")
  self._st.save_local_lease(wid,{"workspace_id":wid,"holder":holder,"session_sha256":ss,"project_root":str(root),"worktree_path":str(wt),"default_branch":self.default_branch,"lease_branches":[],"state":"active"})
  return WL(wid,root,holder,ss,"","active",wt)
 def resume(self,project_root,workspace_id,holder,session_id=None):
  root,l,wt=self._l(project_root,workspace_id);ss=_ss(session_id or "") or l.get("session_sha256","")
  l.update({"holder":holder,"session_sha256":ss,"state":"active"});self._st.save_local_lease(workspace_id,l)
  return WL(workspace_id,root,holder,ss,_br(wt),"active",wt)
 def status(self,project_root,workspace_id=None):
  root,d=self._r(project_root),self._st.local_leases_dir
  out=[]
  for p in sorted(d.glob("*.json")):
   if not (l:=self._st.read_local_lease(p.stem)) or Path(l["project_root"]).resolve()!=root.resolve() or (workspace_id and l.get("workspace_id")!=workspace_id):continue
   wt=Path(l["worktree_path"]);out.append(WL(l["workspace_id"],root,l.get("holder",""),l.get("session_sha256",""),_br(wt) if wt.is_dir() else "",l.get("state","active"),wt))
  return tuple(out)
 def verify_session_lease(self,project_root,head_ref,session_id):
  return bool(session_id) and any(l.state=="active" and l.session_sha256==_ss(session_id) and l.branch==head_ref for l in self.status(project_root))
 def exec(self,project_root,workspace_id,command,*,cwd=None,timeout=None):
  _,l,wt=self._l(project_root,workspace_id,1);p=_rp(list(command),cwd=str(_safe(wt,cwd,1) if cwd else wt),to=timeout)
  if (br:=_br(wt)) and br not in (l.get("default_branch",self.default_branch),*(bs:=l.get("lease_branches",[]))):
   l["lease_branches"]=[*bs,br];self._st.save_local_lease(workspace_id,l)
  return ER(p.returncode,p.stdout,p.stderr)
 def fs_read(self,project_root,workspace_id,path,*,offset_line=1,limit_lines=400):
  root=self._r(project_root)
  if _mw(workspace_id):
   raw=_rp(["git","-C",str(root),"show",f"{_base(root,self.default_branch)}:{'/'.join(_parts(path))}"],txt=0)
   if raw.returncode:raise FileNotFoundError(_dec(raw.stderr).strip() or path)
   data=raw.stdout
  else:data=_safe(self._w(root,workspace_id),path).read_bytes()
  lns,s=_dec(data).splitlines(1),max(0,offset_line-1)
  return {"ok":True,"path":path,"content":"".join(lns[s:s+limit_lines]),"sha256":_sb(data),"total_lines":len(lns)}
 def fs_grep(self,project_root,workspace_id,pattern,*,path=None):
  root,ms=self._r(project_root),[]
  if _mw(workspace_id):
   p=_git(root,"grep","-nI","-E","-e",pattern,_base(root,self.default_branch),*(["--","/".join(_parts(path))] if path else ()),check=0)
   if p.returncode>1:raise RuntimeError(p.stderr.strip() or "grep err")
   ms=[{"path":a[1],"line":int(a[2]),"text":a[3]} for ln in p.stdout.splitlines() if ln.count(":")>=3 and _nb((a:=ln.split(":",3))[1])]
  else:
   wt,rx=self._w(root,workspace_id),re.compile(pattern)
   for fp in ([_safe(wt,path)] if path else [wt/r for r in _ls(wt) if _nb(r)]):
    if fp.is_file() and not is_path_link(fp) and b"\0" not in (raw:=fp.read_bytes())[:8000]:
     rel=fp.relative_to(wt).as_posix();ms.extend({"path":rel,"line":n,"text":ln} for n,ln in enumerate(_dec(raw).splitlines(),1) if rx.search(ln))
  return _tr("matches",ms,200)
 def fs_glob(self,project_root,workspace_id,pattern):
  root=self._r(project_root)
  raw=_git(root,"ls-tree","-r","--name-only",_base(root,self.default_branch)).stdout.splitlines() if _mw(workspace_id) else _ls(self._w(root,workspace_id))
  return _tr("paths",[p for p in raw if _nb(p) and _mg(p,pattern)],500)
 def fs_diff(self,project_root,workspace_id,*,base_ref=None):
  root=self._r(project_root)
  if _mw(workspace_id):return {"ok":True,"diff":"","truncated":False}
  _,l,wt=self._l(root,workspace_id,1)
  return {"ok":True,"diff":_git(wt,"diff","-M",base_ref or _base(root,l.get("default_branch",self.default_branch))).stdout,"truncated":False}
 def fs_write(self,project_root,workspace_id,path,content,*,expected_sha256=None):
  _nm(workspace_id,"write");tgt=_safe(self._w(project_root,workspace_id),path);_cas(tgt,expected_sha256)
  raw=content.encode();_aw(tgt,raw);return {"ok":True,"path":path,"sha256":_sb(raw),"bytes":len(raw)}
 def fs_edit(self,project_root,workspace_id,path,edits,*,expected_sha256=None):
  _nm(workspace_id,"edit")
  if not edits:raise ValueError("empty")
  tgt=_safe(self._w(project_root,workspace_id),path);cur=_cas(tgt,expected_sha256)
  if cur is None:raise FileNotFoundError(path)
  txt,tot=cur.decode(),0
  for e in edits:
   o,n,ra=_ne(e).values();c=txt.count(o)
   if not o or c==0 or (c>1 and not ra):raise RuntimeError(f"cnt={c}")
   txt,tot=(txt.replace(o,n) if ra else txt.replace(o,n,1)),tot+(c if ra else 1)
  raw=txt.encode();_aw(tgt,raw);return {"ok":True,"path":path,"sha256":_sb(raw),"replacements":tot}
 def park(self,project_root,workspace_id,holder,reason=None):
  root,l,wt=self._l(project_root,workspace_id,0,holder)
  l.update({"state":"parked",**({"park_reason":reason} if reason else {})});self._st.save_local_lease(workspace_id,l)
  return WL(workspace_id,root,holder,l.get("session_sha256",""),_br(wt),"parked",wt)
 def release(self,project_root,workspace_id,holder,discard=False):
  root,l,wt=self._l(project_root,workspace_id,0,holder)
  if not discard:
   if _git(wt,"status","--porcelain").stdout:raise RuntimeError("dirty worktree")
   from adapters.cli_env import resolve_cli_env
   from adapters.registry import ExtensionRegistry
   cfg,hsha=self._cfg or cfg_mod.load_config(root,preset_loader=ExtensionRegistry.from_env(resolve_cli_env(),project_root=root).load_preset),l.get("session_sha256") or None
   def _chk(br=None,sha=None):
    if (v:=ge.verify_receipt(cfg,state=self._st,workspace_id=workspace_id,branch=br,head_sha=sha,holder_session_sha256=hsha if br else None)).exit_code:raise RuntimeError(ge.format_verdict(v))
   _chk();df=l.get("default_branch",self.default_branch);base=_base(root,df);hg,cur=_git(wt,"rev-parse","HEAD").stdout.strip(),_br(wt)
   if not _anc(wt,hg,base) or (cur and cur!=df):_chk(cur or "HEAD",hg)
   for br in l.get("lease_branches",()):
    if br not in ("",cur,df) and (p:=_git(root,"rev-parse","--verify","--quiet",br,check=0)).returncode==0:
     if not _anc(root,bs:=p.stdout.strip(),base):_chk(br,bs)
   _git(root,"worktree","remove",str(wt))
  elif _git(root,"worktree","remove","--force",str(wt),check=0).returncode and wt.exists():shutil.rmtree(wt)
  _git(root,"worktree","prune",check=0);self._st.delete_local_lease(workspace_id)
 def guard_rules(self):
  ld,rd=_nl(self._st.local_leases_dir),(_nl(self._cfg.project_root) if self._cfg else "")
  wd=_nl(self.worktrees_dir or self._st.worktrees_dir)
  def _rule(t,args):
   mut=_mc(t,args)
   for raw in args:
    lo=raw.replace("\\","/").lower()
    if ld in lo or "/local-leases/" in lo:return GD("deny","protected")
    if mut and rd and (lo==rd or lo.startswith(rd+"/")) and not lo.startswith(wd+"/"):return GD("deny","read-only")
  return (CGR("local-worktree-perimeter",_rule),)
