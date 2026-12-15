#!/usr/bin/env python3
"""Antigravity PreToolUse and Stop hook adapter for delivery-gate."""
from __future__ import annotations
import contextlib, hashlib, json, os, re, subprocess, sys, urllib.request
from pathlib import Path
from typing import Any, Mapping, Sequence
sys.dont_write_bytecode = True
if (_r := next((p for p in Path(__file__).resolve().parents if (p / "core").is_dir()), None)) and str(_r) not in sys.path: sys.path.insert(0, str(_r))
from adapters.cli_env import build_adapters, resolve_cli_env
from adapters.registry import ExtensionRegistry
from adapters.workspaces.agent_devcontainers import AgentDevcontainersWorkspace
from core import config as cfg_mod, guard_engine as ge
from core.models import CommandGuardRule as CGR, GuardDecision as GD
from core.state_store import StateStore, StateStoreError, _slug, is_path_link

_GC = re.compile(r"(?:^|[/\\'\"(\s=])\.gemini/config(?:[/\\'\"\s)]|$)")
_SN = re.compile(r"^\s*(?:(?:(?!\[Message\])[\s\S]){0,512}<SYSTEM_MESSAGE>\s*)?\[Message\]\s+(?:[a-zA-Z_]+=\S+\s+)*sender=([A-Za-z0-9][A-Za-z0-9_-]{0,127})\b")
_SID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_ENG = re.compile(r"(?:^|[@:/\s'\"=])(?:devcontainer-orchestrator|dev-engine)(?:$|[:/\s'\".,])", re.I)
_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$")
_HMUT = frozenset("write_file edit_file write_to_file replace_file_content multi_replace_file_content delete_file move_file create_file".split())
_SLOTS = frozenset("slot_write slot_edit slot_put slot_read slot_grep slot_glob slot_diff slot_exec slot_status".split())
_RO = frozenset("read_file view_file grep_search find_by_name list_dir slot_read slot_grep slot_glob slot_diff slot_status pr_gate_status gate_config_get diff_check gate_app_list".split())
_PK = "TargetFile target_file Path path file_path AbsolutePath DirectoryPath SearchPath target_path destination dest source src".split()
_REP, _EOK = frozenset(("sudo", "winget", "choco")), frozenset((".env.example", ".env.sample", ".env.template"))
_SECS = ("orchestrator.sock", "/run/devcontainer-orchestrator", "agent-devcontainers-tokens", "container_signing", "lease_token")
_LC, _LCS, _DGS = frozenset(("acquire", "resume", "park", "release")), frozenset(("acquire", "resume")), frozenset(("gate_override_set", "gate_merge"))
_n, _s = (lambda s: str(s).replace("\\", "/").lower()), (lambda v: str(v or "").strip())

def _msg_sender(d: dict[str, Any]) -> str:
    if str(d.get("source") or "").upper() != "SYSTEM": return ""
    if isinstance(sv := d.get("sender"), str) and _SID_RE.fullmatch(sv.strip()): return sv.strip()
    m = _SN.match(str(d.get("content") or d.get("text") or ""))
    return m.group(1) if m else ""

def _step0(p: Path) -> dict[str, Any] | None:
    if is_path_link(p): return None
    try:
        with open(p, encoding="utf-8", errors="replace") as f: raw = f.readline().strip()
        d = json.loads(raw) if raw else None
        return d if isinstance(d, dict) and d and d.get("step_index", 0) == 0 else None
    except (OSError, ValueError): return None

def _line0(tp: Any) -> dict[str, Any] | None:
    if not isinstance(tp, (str, Path)) or not str(tp).strip(): return None
    p = Path(tp)
    return d if (d := _step0(p)) is not None else (_step0(p.with_name("transcript_full.jsonl")) if p.name == "transcript.jsonl" else None)

_is_coord = lambda tp: bool((d := _line0(tp)) and str(d.get("source") or "").upper() == "USER_EXPLICIT")

def _extract_root(obj: Any) -> str:
    if not isinstance(obj, dict): return ""
    for k in ("response", "conversationMetadata", "conversation", "metadata"):
        if isinstance(sub := obj.get(k), dict) and (r := _extract_root(sub)): return r
    return str(obj.get("rootConversationId") or "").strip()

def resolve_session_lineage(transcript_path: str | Path | None, session_id: str, *, state_dir: Path | None, ls_address: str | None = None, opener: Any = None) -> tuple[str, bool]:
    sid = str(session_id or "").strip()
    d0 = _line0(transcript_path)
    is_ue = bool(d0 and str(d0.get("source") or "").upper() == "USER_EXPLICIT")
    anc, miss = "", False
    if not is_ue and d0 and isinstance(transcript_path, (str, Path)):
        tp = Path(transcript_path)
        brain = tp.parents[3] if len(tp.parts) >= 4 and tp.parent.name == "logs" and tp.parents[1].name == ".system_generated" and not any(is_path_link(x) for x in (tp, tp.parent, tp.parents[1], tp.parents[2])) and (not sid or tp.parents[2].name == sid) else None
        seen, cur = {x for x in (sid, tp.parents[2].name if brain else "") if x}, d0
        for _ in range(8):
            if brain is None: break
            if not (pid := _msg_sender(cur)): miss = bool(anc); break
            if pid in seen: anc, miss = "", False; break
            seen.add(pid)
            sib = brain / pid / ".system_generated" / "logs" / "transcript.jsonl"
            if any(is_path_link(x) for x in (sib, sib.parent, sib.parents[1], sib.parents[2])) or not (nd := _line0(sib)): miss = bool(anc); break
            if str(nd.get("source") or "").upper() == "USER_EXPLICIT": return pid, False
            anc, cur = pid, nd
    if not sid: return (anc, False) if (miss and anc) else ("", is_ue)
    st = StateStore(Path(state_dir)) if state_dir is not None else None
    if st is not None:
        try:
            if cached := st.read_session_root(sid): return cached, (is_ue and cached == sid)
        except StateStoreError as exc:
            if "symlink:" in str(exc): raise
    if addr := (ls_address if ls_address is not None else os.environ.get("ANTIGRAVITY_LS_ADDRESS", "")).strip():
        base = addr if addr.startswith(("http://", "https://")) else f"http://{addr}"
        hdrs = {"Content-Type": "application/json", "Connect-Protocol-Version": "1"}
        if csrf := os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip(): hdrs["x-antigravity-csrf-token"] = csrf
        req = urllib.request.Request(f"{base.rstrip('/')}/product.v1.ConversationService/GetConversation", data=json.dumps({"conversationId": sid}).encode("utf-8"), headers=hdrs, method="POST")
        try:
            res = (opener or urllib.request.urlopen)(req, timeout=0.3)
            with (res if hasattr(res, "__enter__") else contextlib.closing(res)) as resp:
                parsed = json.loads(resp.read().decode("utf-8", errors="replace") or "{}")
            if root_id := _extract_root(parsed):
                if st is not None:
                    try: st.save_session_root(sid, root_id)
                    except StateStoreError as exc:
                        if "symlink:" in str(exc): raise
                return root_id, (is_ue and root_id == sid)
        except StateStoreError: raise
        except Exception: pass
    return (anc, False) if (miss and anc) else (sid, is_ue)

def _has_lt(o: Any) -> bool:
  if isinstance(o, Mapping): return any(str(k).lower() == "lease_token" or _has_lt(v) for k, v in o.items())
  return isinstance(o, Sequence) and not isinstance(o, (str, bytes)) and any(_has_lt(v) for v in o)

def _sec_hit(raw, sh):
  s = raw.strip().strip("\"'")
  for it in ([s, s.split("=", 1)[1].strip().strip("\"'")] if "=" in s and not s.startswith("/") else [s]):
    if not it: continue
    lo = _n(it)
    if p := next((x for x in _SECS if x in lo), ""): return p
    if lo in ("~/.ssh", ".ssh") or lo.startswith(("~/.ssh/", ".ssh/")) or "/.ssh/" in lo or lo.endswith("/.ssh") or (sh and (lo == sh or lo.startswith(sh + "/"))): return "~/.ssh/**"
    b = lo.rstrip("/").rsplit("/", 1)[-1]
    if b in ("agent.env", ".env") or (b.startswith(".env.") and b not in _EOK): return "agent.env" if b == "agent.env" else ".env"
    if len(b) > 4 and b.endswith((".pem", ".key")): return "*" + b[-4:]
  return None

_dc_gi = lambda raw: (lo := _n(raw).strip().strip("\"'").rstrip("/")) == ".devcontainer/agent-devcontainer/.gitignore" or lo.endswith("/.devcontainer/agent-devcontainer/.gitignore")
_abs = lambda raw, cwd: Path(os.path.normpath(str(Path(cwd) / p if not (p := Path(raw).expanduser()).is_absolute() and cwd else p)))
_paths = lambda a: [str(a[k]) for k in _PK if isinstance(a.get(k), str) and a[k].strip()] + ([str(p) for p in a["paths"] if isinstance(p, str) and p.strip()] if isinstance(a.get("paths"), Sequence) and not isinstance(a.get("paths"), (str, bytes)) else [])

def _walk(start, *, git_only=False):
  d = start if start.is_dir() else start.parent
  while True:
    if not git_only and (is_path_link(d / ".delivery-gate") or (d / ".delivery-gate" / "config.json").exists() or is_path_link(d / ".delivery-gate" / "config.json")): return d
    if (d / ".git").exists() or is_path_link(d / ".git"): return d
    if d.parent == d: return None
    d = d.parent

def _disc(env, repo):
  try: return cfg_mod.discover_project_root_by_repo(env.projects_root, repo)
  except Exception: return None

def _target_root(ts, a, cwd, env):
  for k in ("project_root", "project"):
    if isinstance(v := a.get(k), str) and (s := v.strip()):
      return _disc(env, s) if k == "project" and _REPO.fullmatch(s) and not Path(s).exists() else _walk(_abs(s, cwd))
  if ps := [p for p in _paths(a) if ts not in _SLOTS or Path(p).expanduser().is_absolute()]:
    return next((r for p in ps if (r := _walk(_abs(p, cwd)))), None)
  toks = next(([str(x) for x in v] for k in ("argv", "command", "cmd") if isinstance(v := a.get(k), Sequence) and not isinstance(v, (str, bytes))), [])
  if not toks and (raw := next((v for k in ("CommandLine", "commandLine", "command", "cmd") if isinstance(v := a.get(k), str) and v.strip()), "")): toks = [t for t, _ in ge._tokenize_shell(raw)]
  rp, gd = _s(a.get("repo")), ""
  for i, t in enumerate(toks):
    if not rp and t == "--repo" and i + 1 < len(toks): rp = toks[i + 1].strip()
    elif not rp and t.startswith("--repo="): rp = t[7:].strip()
    elif t == "-C" and i > 0 and ge._cmd(toks[i - 1]) == "git" and i + 1 < len(toks): gd = toks[i + 1].strip()
  return _disc(env, rp) if rp else (_walk(_abs(gd, cwd)) if gd and ts != "slot_exec" else (_walk(Path(cwd)) if cwd else None))

def _layer_a(cwd):
  sh, gh = _n(Path.home() / ".ssh").rstrip("/"), _n(Path.home() / ".gemini" / "config").rstrip("/")
  _is_mut = lambda t, vs: t in ge._MT or (t in ("run_command", "slot_exec") and ge._mut(vs))
  def _eng(t, vs):
    if t != "run_command" or not vs: return None
    ex = ge._cmd(str(vs[0]))
    if ex == "ssh" and any(_ENG.search(str(a)) for a in vs[1:]): return GD("deny", "direct ssh denied; use agent-mcp")
    if ex == "docker" and "exec" in (lo := [str(a).lower() for a in vs[1:]]) and any(_ENG.search(str(a)) for a in vs[lo.index("exec") + 2:]): return GD("deny", "direct docker exec denied; use agent-mcp")
    return None
  def _trk(t, a):
    if t not in _HMUT: return None
    for raw in _paths(a):
      if _dc_gi(raw): continue
      ap = _abs(raw, cwd)
      if (gr := _walk(ap, git_only=True)) is None or not (gr / ".devcontainer" / "agent-devcontainer").is_dir(): continue
      try: rel = os.path.relpath(ap, gr).replace("\\", "/")
      except ValueError: continue
      if rel.startswith("..") or rel == ".devcontainer/agent-devcontainer/.gitignore": continue
      try:
        if subprocess.run(["git", "-C", str(gr), "ls-files", "--error-unmatch", "--", rel], capture_output=True, text=True, timeout=2, check=False).returncode == 0:
          return GD("deny", f"tracked host file '{rel}'; use slot_write/slot_edit")
      except (OSError, subprocess.TimeoutExpired): continue
    return None
  def _ask(t, vs):
    if t == "run_command" and vs:
      if (ex := ge._cmd(str(vs[0]))) in _REP: return GD("ask", f"confirm host tool '{ex}'")
      if any("install-antigravity" in (lo := _n(a)) or lo == "scripts/install.py" or lo.endswith("/scripts/install.py") for a in vs): return GD("ask", "confirm installer")
    return GD("ask", "confirm .devcontainer/agent-devcontainer/.gitignore edit") if _is_mut(t, vs) and any(_dc_gi(str(a)) for a in vs) else None
  def _bind(t, a, ctx):
    eff, ks = _s(ctx.root_session_id or ctx.session_id), (("holder", "session_id") if t in _LCS else ("holder",)) if t in _LC else (("session",) if t in _DGS else ())
    if not ks: return None
    if not eff: return GD("deny", f"missing session for {t}")
    rw = {}
    for k in ks:
      if (v := a.get(k)) is not None and str(v).strip():
        if not isinstance(v, str) or v.strip() != eff: return GD("deny", f"foreign {k} '{v}'")
      else: rw[k] = eff
    return GD("rewrite", "bind session", rewritten_args=rw) if rw else None
  return (
    CGR("a-sec", lambda _t, vs: next((GD("deny", f"secret ({h})") for v in vs if (h := _sec_hit(str(v), sh))), None), lambda _t, a: GD("deny", "secret (lease_token)") if _has_lt(a) else None),
    CGR("a-gem", lambda t, vs: next((GD("deny", "~/.gemini/config/** protected") for v in vs if _GC.search(lo := _n(v)) or lo == gh or lo.startswith(gh + "/")), None) if _is_mut(t, vs) else None),
    CGR("a-eng", _eng), CGR("a-trk", mcp_matcher=_trk), CGR("a-ask", _ask), CGR("a-bind", mcp_matcher=_bind),
  )

def _layer_b(cfg, sd):
  def _gm(t, a, ctx):
    if t != "gate_merge": return None
    if (co := a.get("confirm_owner", False)) is not None and type(co) is not bool: return GD("deny", "confirm_owner must be bool")
    if co is True:
      return GD("ask", f"NEEDS_OWNER confirm PR #{a['pr']}" if a.get("pr") is not None else "NEEDS_OWNER confirm") if ctx.is_coordinator else GD("deny", "confirm_owner requires coordinator")
    if cfg.gates.merge_policy != "auto": return GD("ask", f"merge_policy '{cfg.gates.merge_policy}'")
    rp, pr_raw, sha = _s(a.get("repo") or cfg.forge.repo), a.get("pr"), _s(a.get("expected_head_sha"))
    if not rp or not sha or pr_raw is None or isinstance(pr_raw, bool): return GD("ask", "missing repo/pr/expected_head_sha")
    try: pr_n, st = int(pr_raw), StateStore(sd); r = st.read_receipt(rp, sha) or (st.read_receipt(rp, sha.lower()) if sha != sha.lower() else None)
    except (TypeError, ValueError, StateStoreError): return GD("ask", "unverified receipt")
    return None if (r and r.status == "OK" and r.repo.lower() == rp.lower() and r.pr == pr_n and r.head_sha.lower() == sha.lower()) else GD("ask", f"no OK receipt for {rp}#{pr_n}")
  def _bcmd(t, vs):
    if t not in ("run_command", "slot_exec") or len(vs) < 3 or ge._cmd(str(vs[0])) != "gh" or str(vs[1]).lower() != "pr" or str(vs[2]).lower() != "merge": return None
    rest = [str(a).lower() for a in vs[3:]]
    has_auto = any(a == "--auto" or a.startswith("--auto=") for a in rest)
    has_admin = any(a == "--admin" or a.startswith("--admin=") for a in rest)
    gg = cfg.forge.options.get("gh_guard") if cfg.forge.kind == "github" else None
    admin_pol = str(gg.get("pr_merge_admin") or "").strip().lower() if isinstance(gg, Mapping) else ""
    if has_admin and not has_auto and admin_pol in ("ask", "allow"): return None
    return GD("deny", "gh pr merge forbidden; use gate_merge")
  return (CGR("b-cmd", _bcmd), CGR("b-gm", mcp_matcher=_gm))

def handle_pre_tool(payload: dict[str, Any], *, host_os: str | None = None) -> dict[str, Any]:
    del host_os
    tc = payload.get("toolCall")
    if not isinstance(tc, dict) or not str(tc.get("name") or "").strip() or (tc.get("args") is not None and not isinstance(tc.get("args"), dict)): return {"decision": "deny", "reason": "guard failed closed: invalid toolCall"}
    tn, args = str(tc["name"]).strip(), dict(tc.get("args") or {})
    if tn == "swarm": return {"decision": "deny", "reason": "swarm workspace must be 'inherit'"} if str(args.get("action") or args.get("Action") or "").strip().lower() == "add" and str(args.get("workspace") or args.get("Workspace") or "inherit").strip().lower() in ("share", "branch") else {"decision": "allow"}
    ts, uw, ak, err = ge.unwrap_mcp_call(tn, args)
    if err is not None: return {"decision": "deny", "reason": err.reason}
    ea = dict(uw) if isinstance(uw, Mapping) else args
    sid, cwd = str(payload.get("conversationId") or payload.get("sessionId") or "").strip(), (payload["cwd"] if isinstance(payload.get("cwd"), str) and payload["cwd"].strip() else None)
    env = resolve_cli_env()
    rt, (root_sid, is_coord) = _target_root(ts, ea, cwd, env), resolve_session_lineage(payload.get("transcriptPath"), sid, state_dir=env.state_dir)
    rls, prot, stg, loaded_cfg, lb = list(_layer_a(cwd)), (), (), None, False
    if rt and (is_path_link(rt / ".delivery-gate") or (cp := rt / ".delivery-gate" / "config.json").exists() or is_path_link(cp)):
        try:
            ext_reg = ExtensionRegistry.from_env(env, project_root=rt)
            loaded_cfg = cfg_mod.load_config(rt, preset_loader=ext_reg.load_preset)
            reg = build_adapters(loaded_cfg, env, registry=ext_reg); raw_gp = loaded_cfg.forge.options.get("guard_protected_paths"); prot = tuple(g for g in raw_gp if isinstance(g, str) and g) if isinstance(raw_gp, (list, tuple)) else (); stg = (loaded_cfg.forge.default_branch,) if loaded_cfg.forge.default_branch else (); rls.extend([*(reg.workspace.guard_rules() if reg.workspace else ()), *(reg.forge.guard_rules() if reg.forge else ()), *_layer_b(loaded_cfg, env.state_dir)]); lb = True
        except Exception as exc:
            if ts not in _RO: return {"decision": "deny", "reason": f"config error: {exc}"}
    ctx = ge.GuardContext(sid, is_coord, rt if lb else None, env.state_dir if lb else None, Path(cwd) if cwd else None, staging_branches=stg, protected_paths=prot, home_dir=env.home_dir if lb else None, root_session_id=root_sid)
    cfg_ldr = (lambda p: loaded_cfg if (loaded_cfg is not None and p == rt) else cfg_mod.load_config(p, preset_loader=ExtensionRegistry.from_env(env, project_root=p).load_preset)) if lb else None
    dec = ge.evaluate_pre_tool(tn, args, ctx, adapter_rules=rls, config_loader=cfg_ldr, enforce_layer_b=lb, delivery_gate_action="ask" if lb else "allow")
    if dec.action == "deny": return {"decision": "deny", "reason": dec.reason}
    ow: dict[str, Any] = {"CommandLine": dec.rewritten_command} if dec.rewritten_command else {}
    if dec.rewritten_args:
        if tn == "call_mcp_tool": ow[ak or "Arguments"] = {**ea, **dec.rewritten_args}
        else: ow.update(dec.rewritten_args)
    return {"decision": "force_ask", "reason": dec.reason, **({"overwrite": ow} if ow else {})} if dec.action == "ask" else {"decision": "allow", **({"overwrite": ow} if ow else {})}

def _query_slots(cwd: str | None, env: Any, *, runner: Any = None) -> list[dict[str, Any]]:
  ws: AgentDevcontainersWorkspace | None = None
  if cwd and (rt := _walk(Path(cwd))) and (rt / ".delivery-gate" / "config.json").is_file():
    try:
      cfg = cfg_mod.load_config(rt, preset_loader=ExtensionRegistry.from_env(env, project_root=rt).load_preset)
      if cfg.workspace.kind == "agent-devcontainers":
        ws = AgentDevcontainersWorkspace.from_config(cfg, env)
        if runner is not None: ws._runner = runner
    except Exception: ws = None
  ws = ws or AgentDevcontainersWorkspace(state_dir=env.state_dir, runner=runner)
  try: p = ws._ex(["operator", "status", "--json"], timeout=3)
  except Exception: return []
  if getattr(p, "returncode", 1) != 0: return []
  try: d = json.loads(_s(getattr(p, "stdout", "")) or "{}")
  except ValueError: return []
  return [s for s in (d.get("slots") if isinstance(d, dict) else None) or () if isinstance(s, dict)]

def handle_stop(payload: dict[str, Any], *, runner: Any = None) -> dict[str, Any]:
  if payload.get("fullyIdle") is False or payload.get("continuationActive") or not (sid := _s(payload.get("conversationId") or payload.get("sessionId"))): return {}
  env, tp = resolve_cli_env(), payload.get("transcriptPath") or payload.get("fullTranscriptPath") or payload.get("transcriptFullPath")
  eff = resolve_session_lineage(tp, sid, state_dir=env.state_dir)[0] or sid
  wsha, cwd = hashlib.sha256(eff.encode("utf-8")).hexdigest().lower(), (payload["cwd"] if isinstance(payload.get("cwd"), str) and payload["cwd"].strip() else None)
  _sh = lambda s: next((v for src in (s, *(r for r in (s.get("repos") or ()) if isinstance(r, Mapping))) for k in ("head_sha", "head", "commit") if (v := _s(src.get(k)))), "")
  hits = [(wid, _sh(s)) for s in _query_slots(cwd, env, runner=runner) if _s(s.get("state") or "active").lower() in ("active", "creating") and (wid := _s(s.get("slot_id") or s.get("slot") or s.get("id"))) and (_s(s.get("holder")) == eff or _s(s.get("session_sha256")).lower() == wsha)]
  if not hits: return {}
  st = StateStore(env.state_dir)
  for wid, sha in hits:
    rp = st.state_dir / "stop-retries" / f"{wsha}--{_slug(wid)}.json"
    cnts = {str(k): int(v) for k, v in ((st._r(rp) or {}).get("counts") or {}).items()}
    if (cnt := int(cnts.get(sha, 0))) < 3:
      cnts[sha] = cnt + 1
      st._w(rp, {"schema": 1, "session_sha256": wsha, "slot_id": wid, "counts": cnts})
      return {"decision": "continue", "reason": f"active slot '{wid}' open ({cnt + 1}/3); park or release before stopping"}
  return {}

evaluate_hook = lambda p, *, host_os=None, runner=None: (handle_pre_tool(p, host_os=host_os) if "toolCall" in p else handle_stop(p, runner=runner)) if isinstance(p, dict) else {"decision": "deny", "reason": "guard failed closed: invalid payload"}

def main() -> int:
    try: raw = sys.stdin.buffer.read().decode("utf-8", errors="replace").strip(); res = evaluate_hook(json.loads(raw)) if raw else {"decision": "deny", "reason": "empty stdin"}
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)): raise
        sys.stderr.write(f"[delivery-gate-guard] {type(exc).__name__}: {exc}\n"); res = {"decision": "deny", "reason": f"guard failed closed ({type(exc).__name__})"}
    sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n"); sys.stdout.flush(); return 0

if __name__ == "__main__": raise SystemExit(main())
