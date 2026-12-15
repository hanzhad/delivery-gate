import hashlib,re,subprocess
from core.diff_policy import match_glob as _mg
from core.models import CommandGuardRule as CGR,ExecResult as ER,GuardDecision as GD,WorkspaceLease as WL
_BP=re.compile(r"^(?://wsl(?:\.localhost|\$)|/mnt/[a-zA-Z]/)",re.I)
_MT=frozenset("write_file edit_file write_to_file replace_file_content multi_replace_file_content".split())
_MC_S=frozenset("rm mv cp tee chmod chown ln touch mkdir rmdir truncate".split())
_sb=lambda b:hashlib.sha256(b).hexdigest()
_ss=lambda s:_sb(s.encode()) if s else ""
_mw=lambda w:w in ("@main","main","")
_mc=lambda t,a:t in _MT or any(x.rsplit("/",1)[-1] in _MC_S or x in (">",">>") for x in a)
_rp=lambda c,cwd=None,inp=None,to=None,txt=True:subprocess.run(c,cwd=cwd,input=inp,capture_output=True,text=txt,**({"encoding":"utf-8","errors":"replace"} if txt else {}),timeout=to,check=False)
_nl=lambda p:str(p).replace("\\","/").rstrip("/").lower()
_es=lambda s:{"expected_sha256":s} if s else {}
_tr=lambda k,v,m:{"ok":True,k:v[:m],"truncated":len(v)>m}
def _nm(w,op="fs"):
 if _mw(w):raise PermissionError(f"{op} read-only @main")
def _cr(raw):
 n=raw.strip().replace("\\","/")
 if not n or _BP.match(n) or ".." in n.split("/"):raise ValueError(f"disallowed:{raw!r}")
 return n
def _ne(e):return {"old_string":e["old_string"] if "old_string" in e else e.get("old",e.get("target","")),"new_string":e["new_string"] if "new_string" in e else e.get("new",e.get("replacement","")),"replace_all":bool(e.get("replace_all",False))}
from adapters.workspaces.agent_devcontainers import AgentDevcontainersWorkspace
from adapters.workspaces.dev_slots import DevSlotsWorkspace
from adapters.workspaces.local_worktree import LocalWorktreeWorkspace
__all__=["AgentDevcontainersWorkspace","DevSlotsWorkspace","LocalWorktreeWorkspace"]
