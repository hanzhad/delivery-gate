#!/usr/bin/env python3
"""Antigravity PreToolUse and Stop hook adapter for delivery-gate."""
from __future__ import annotations
import contextlib, hashlib, json, os, re, shlex, subprocess, sys, urllib.request
from pathlib import Path
from typing import Any
sys.dont_write_bytecode = True
if (_r := next((p for p in Path(__file__).resolve().parents if (p / "core").is_dir()), None)) and str(_r) not in sys.path: sys.path.insert(0, str(_r))
from adapters.cli_env import build_adapters, resolve_cli_env
from adapters.registry import ExtensionRegistry
from core import config as cfg_mod, guard_engine as ge
from core.models import CommandGuardRule, GuardDecision
from core.state_store import StateStore, StateStoreError, _slug, is_path_link

_GC, _SS = re.compile(r"(?:^|[/\\'\"(\s=])\.gemini/config(?:[/\\'\"\s)]|$)"), re.compile(r"\b(CIRCUIT_BREAKER|PR_TOO_LARGE|SLICE_TOO_LARGE|NEEDS_META|BLOCKED_INFRA|NEEDS_OWNER|READY_NO_MERGE|MERGED)\b")
_LC, _WF = re.compile(r"\b(?:dev-container|(?:pr-gate|delivery-gate)\s+workspace)\s+(acquire|resume|park|release)\b(.*)"), re.compile(r"(?:--workspace-id|--slot)(?:=|\s+)([A-Za-z0-9._-]+)")
_WO = re.compile(r'(?:"(?:workspace_id|slot|id)"\s*:\s*"([A-Za-z0-9._-]+)"|slot\s+\'([^\']+)\'\s+leased)')
_MS = ("pr_gate_merge", "gate_config_set", "gate_override_set", "slot_acquire", "slot_release", "slot_park", "slot_resume", "slot_evict", "slot_limit_set", "slot_exec", "slot_write", "slot_edit")
_RO = ("slot_read", "slot_grep", "slot_glob", "slot_diff", "slot_status", "slot_doctor", "slot_limit_get", "pr_gate_status", "diff_check", "gate_config_get", "gate_app_list")
_MCP_LEASE = {"slot_acquire": "acquire", "slot_release": "release", "slot_park": "park", "slot_resume": "resume"}
_PK = ("project_root", "TargetFile", "target_file", "Path", "path", "file_path", "AbsolutePath", "DirectoryPath")
_VF = ("-i", "-l", "-o", "-p", "-L", "-F", "-J", "-B", "-b", "-c", "-D", "-E", "-e", "-I", "-m", "-O", "-Q", "-R", "-S", "-W", "-w")
_SN = re.compile(r"^(?:(?:The following is a <SYSTEM_MESSAGE>[\s\S]{0,400}?\n+)?[^\n]*<SYSTEM_MESSAGE>\s*)?\[Message\]\s+(?:[a-zA-Z_]+=\S+\s+)*sender=([A-Za-z0-9][A-Za-z0-9_-]{0,127})\b")
_SID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
def _msg_sender(d: dict[str, Any]) -> str:
    if str(d.get("source") or "").upper() != "SYSTEM": return ""
    if isinstance(sv := d.get("sender"), str) and _SID_RE.fullmatch(sv.strip()): return sv.strip()
    m = _SN.match(str(d.get("content") or d.get("text") or ""))
    return m.group(1) if m else ""

def _read_l0(p: Path) -> dict[str, Any] | None:
    if is_path_link(p): return None
    try:
        with open(p, encoding="utf-8", errors="replace") as f: raw = f.readline().strip()
        d = json.loads(raw) if raw else None
        return d if isinstance(d, dict) and d.get("step_index", 0) == 0 else None
    except (OSError, ValueError): return None

def _line0(tp: Any) -> dict[str, Any] | None:
    if not isinstance(tp, (str, Path)) or not str(tp).strip(): return None
    p = Path(tp)
    if is_path_link(p): return None
    d = _read_l0(p)
    if d is not None: return d
    return _read_l0(p.with_name("transcript_full.jsonl")) if p.name == "transcript.jsonl" else None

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
    if not is_ue and d0 and isinstance(transcript_path, (str, Path)):
        tp = Path(transcript_path)
        brain = tp.parents[3] if len(tp.parts) >= 4 and tp.parent.name == "logs" and tp.parents[1].name == ".system_generated" and not any(is_path_link(x) for x in (tp, tp.parent, tp.parents[1], tp.parents[2])) and (not sid or tp.parents[2].name == sid) else None
        seen, cur, last_pid = {x for x in (sid, tp.parents[2].name if brain else "") if x}, d0, ""
        for _ in range(8):
            if brain is None or not (pid := _msg_sender(cur)): break
            if pid in seen:
                last_pid = ""
                break
            seen.add(pid)
            sib = brain / pid / ".system_generated" / "logs" / "transcript.jsonl"
            sib_full = sib.with_name("transcript_full.jsonl")
            if any(is_path_link(x) for x in (sib, sib_full, sib.parent, sib.parents[1], sib.parents[2])): break
            if not (nd := _line0(sib)):
                if last_pid: return last_pid, False
                break
            if str(nd.get("source") or "").upper() == "USER_EXPLICIT": return pid, False
            last_pid, cur = pid, nd
    if not sid: return "", is_ue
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
    return sid, is_ue

def _mcp_tool(tn: str, args: dict[str, Any] | None = None) -> str:
    raw = str((args or {}).get("ToolName") or (args or {}).get("tool_name") or (args or {}).get("name") or "") if tn == "call_mcp_tool" else tn
    s = raw.strip()
    if not s: return tn
    n = ge._norm_tool(s)
    if s.startswith("mcp_") and n == s:
        if hit := next((k for k in (*_MS, *_RO) if s.endswith("_" + k) or s.endswith("__" + k)), ""): return hit
    return n

def _root(cwd: str | None, args: dict[str, Any] | None = None) -> Path | None:
    m = args.get("Arguments") if isinstance(args, dict) and isinstance(args.get("Arguments"), dict) else (args.get("arguments") if isinstance(args, dict) and isinstance(args.get("arguments"), dict) else None)
    src = [d for d in (m, args) if isinstance(d, dict)]
    cs = [d[k] for d in src for k in _PK if isinstance(d.get(k), str) and d[k].strip()] + ([cwd] if cwd else [])
    for mk in (".delivery-gate/config.json", ".git"):
        for r in cs:
            p = Path(r).expanduser(); d = Path(cwd) / p if not p.is_absolute() and cwd else p; d = d if d.is_dir() else d.parent
            while not ((d / mk).exists() or is_path_link(d / mk)):
                if d.parent == d: break
                d = d.parent
            else: return d
    return None

def _ag_script(v: Any) -> str:
    if not v: return ""
    b = str(v[0]).replace("\\", "/").rsplit("/", 1)[-1].lower()
    for e in (".exe", ".cmd", ".bat"):
        if b.endswith(e): b = b[:-len(e)]
    if re.match(r"^python(?:3(?:\.\d+)?)?$", b):
        i = 1
        while i < len(v):
            t = str(v[i])
            if t == "--": return str(v[i + 1]) if i + 1 < len(v) else ""
            if t in ("-W", "-X"): i += 2; continue
            if t in ("-c", "-m"): return ""
            if t.startswith("-"): i += 1; continue
            return t
        return ""
    return str(v[0])

def _ag_inst(t: str, v: Any) -> GuardDecision | None:
    if t != "run_command": return None
    c = _ag_script(v).replace("\\", "/").lower()
    if c in ("install-antigravity.py", "scripts/install.py") or c.endswith(("/install-antigravity.py", "/scripts/install.py")):
        return GuardDecision("ask", f"{c.rsplit('/', 1)[-1]} requires confirmation")
    return None

def _rules() -> tuple[CommandGuardRule, ...]:
    return (
        CommandGuardRule("ag-gemini-cfg", lambda t, v: GuardDecision("deny", "~/.gemini/config/** protected") if (t in ge._MT or ge._mut(list(v))) and any(_GC.search(str(a).replace("\\", "/").lower()) for a in v) else None),
        CommandGuardRule("ag-installer", _ag_inst),
    )

_is_ssh_exe = lambda t: t.replace("\\", "/").rsplit("/", 1)[-1].lower() in ("ssh", "ssh.exe")

_CD_META = frozenset("`();|&<>\n\r\x00*?[]{}\"'!")

def _parse_sh_strict(s: str) -> list[str] | None:
    try:
        lx = shlex.shlex(s, posix=True, punctuation_chars=";&|")
        lx.whitespace_split, lx.commenters = True, ""
        return list(lx)
    except ValueError:
        return None

def _quote_cd_path(path_arg: str) -> str | None:
    if not path_arg or path_arg.startswith("-") or any(c in _CD_META for c in path_arg):
        return None
    if "$" in path_arg:
        if path_arg == "$HOME":
            return '"$HOME"'
        if path_arg.startswith("$HOME/") and "$" not in path_arg[6:]:
            tail = path_arg[6:]
            return '"$HOME"/' + shlex.quote(tail) if tail else '"$HOME"/'
        return None
    if "~" in path_arg:
        if path_arg == "~":
            return "~"
        if path_arg.startswith("~/") and "~" not in path_arg[2:]:
            tail = path_arg[2:]
            return "~/" + shlex.quote(tail) if tail else "~/"
        return None
    return shlex.quote(path_arg)

def _fwd_ssh_rewrite(rc: str, tk: list[str], i: int, rem: str, rd: GuardDecision, *, wrapped: bool = False) -> GuardDecision:
    rw = rd.rewritten_command or ""
    toks = None if wrapped or len(ge._st(ge._sp(rc, sh=True))) != 1 else _parse_sh_strict(rem)
    if not toks:
        return GuardDecision("deny", f"cannot rewrite chained ssh command; pass explicit flag: {rw}")
    ops, rs = [t for t in toks if t in ge._OPS], ge._st(toks)
    if not ops and len(rs) == 1 and len(ge._st(ge._uk(rs[0]))) == 1:
        full_rw = rw
    elif (
        ops == ["&&"]
        and len(rs) == 2
        and len(rs[0]) == 2
        and toks[2] == "&&"
        and rs[0][0] == "cd"
        and not any(c in rem for c in ("\n", "\r", "\x00", "`", "$(", "<(", ">(", "(", ")", "<", ">", ";", "|"))
        and (q_path := _quote_cd_path(rs[0][1])) is not None
        and len(rs[1]) >= 2
        and rs[1][0].rsplit("/", 1)[-1] == "dev-container"
        and rs[1][1] == "acquire"
        and len(ge._st(ge._uk(rs[1]))) == 1
        and not any(any(c in _CD_META or c == "$" for c in tok) for tok in rs[1])
        and (rw_tk := _parse_sh_strict(rw)) is not None
        and rw_tk[:len(rs[1])] == rs[1]
    ):
        full_rw = f"cd {q_path} && {rw}"
    else:
        return GuardDecision("deny", f"cannot rewrite chained ssh command; pass explicit flag: {rw}")
    q_rw = f'"{full_rw}"' if not any(c in full_rw for c in ('"', "$", "`", "\\", "\n")) else shlex.quote(full_rw)
    out = f"{shlex.join(tk[:i])} {q_rw}"
    try: chk = shlex.split(out, posix=True)
    except ValueError: chk = []
    if chk[:i] != tk[:i] or " ".join(chk[i:]) != full_rw:
        return GuardDecision("deny", f"unrewritable ssh command quoting; pass explicit flag: {rw}")
    return GuardDecision("rewrite", rd.reason, out)

def _win_ssh(cmd: str, host_os: str | None = None) -> bool:
    if ((host_os or os.name) != "nt" and sys.platform != "win32") or not cmd.strip() or len(ge._st(ge._sp(cmd, sh=True))) != 1: return False
    try: tk = shlex.split(cmd, posix=True)
    except ValueError: return False
    return len(tk) >= 3 and tk[0].replace("\\", "/").rsplit("/", 1)[-1].lower() in ("ssh", "ssh.exe") and "-T" in tk[1:-1] and not any(t.startswith("<") for t in tk)

def handle_pre_tool(payload: dict[str, Any], *, host_os: str | None = None) -> dict[str, Any]:
    tc = payload.get("toolCall")
    if not isinstance(tc, dict) or not str(tc.get("name") or "").strip() or (tc.get("args") is not None and not isinstance(tc.get("args"), dict)): return {"decision": "deny", "reason": "guard failed closed: invalid toolCall"}
    orig_tn, args = str(tc["name"]).strip(), dict(tc.get("args") or {})
    if orig_tn == "swarm": return {"decision": "deny", "reason": "swarm workspace must be 'inherit'"} if str(args.get("action") or args.get("Action") or "").strip().lower() == "add" and str(args.get("workspace") or args.get("Workspace") or "inherit").strip().lower() in ("share", "branch") else {"decision": "allow"}
    was_call_mcp = orig_tn == "call_mcp_tool"
    arg_key = "Arguments" if "Arguments" in args else ("arguments" if "arguments" in args else "Arguments")
    was_arg_str = was_call_mcp and isinstance(args.get(arg_key), str)
    if was_arg_str:
        try: parsed_arg = json.loads(args[arg_key])
        except ValueError: return {"decision": "deny", "reason": "invalid call_mcp_tool Arguments JSON"}
        if not isinstance(parsed_arg, dict): return {"decision": "deny", "reason": "invalid call_mcp_tool Arguments JSON"}
        args[arg_key] = parsed_arg
    elif was_call_mcp and args.get(arg_key) is not None and not isinstance(args.get(arg_key), dict):
        return {"decision": "deny", "reason": "invalid call_mcp_tool Arguments JSON"}
    eff_tn = _mcp_tool(orig_tn, args)
    eval_tn = orig_tn if was_call_mcp else eff_tn
    sid, cwd = str(payload.get("conversationId") or payload.get("sessionId") or "").strip(), (payload["cwd"] if isinstance(payload.get("cwd"), str) and payload["cwd"].strip() else None)
    rt, env, rls, prot, loaded_cfg = _root(cwd, args), resolve_cli_env(), list(_rules()), (), None
    ro = eff_tn in _RO
    if rt and (is_path_link(rt / ".delivery-gate") or (cp := rt / ".delivery-gate" / "config.json").exists() or is_path_link(cp)):
        try:
            ext_reg = ExtensionRegistry.from_env(env, project_root=rt)
            loaded_cfg = cfg_mod.load_config(rt, preset_loader=ext_reg.load_preset)
            reg = build_adapters(loaded_cfg, env, registry=ext_reg); raw_gp = loaded_cfg.forge.options.get("guard_protected_paths"); prot = tuple(g for g in raw_gp if isinstance(g, str) and g) if isinstance(raw_gp, (list, tuple)) else (); rls.extend([*(reg.workspace.guard_rules() if reg.workspace else ()), *(reg.forge.guard_rules() if reg.forge else ())])
        except Exception as exc:
            if not ro: return {"decision": "deny", "reason": f"config error: {exc}"}
    def _merge_rule(t: str, margs: dict[str, Any], ctx: ge.GuardContext) -> GuardDecision | None:
        if t != "pr_gate_merge": return None
        if loaded_cfg is None: return GuardDecision("ask", "pr_gate_merge: missing config")
        raw_pr = margs.get("pr")
        if isinstance(raw_pr, bool) or not (isinstance(raw_pr, int) or (isinstance(raw_pr, str) and raw_pr.strip().isdigit())):
            return GuardDecision("ask", "pr_gate_merge: invalid pr")
        pr_num, eff_sid = int(raw_pr), (ctx.root_session_id or ctx.session_id or "").strip() or None
        try: eff_gates, _ = cfg_mod.resolve_effective_gates(loaded_cfg, pr_number=pr_num, session_id=eff_sid)
        except Exception: return GuardDecision("ask", "pr_gate_merge: failed to resolve effective gates")
        if eff_gates.merge_policy != "auto": return GuardDecision("ask", f"pr_gate_merge: merge_policy={eff_gates.merge_policy}")
        sha = str(margs.get("expected_head_sha") or "").strip()
        if not sha: return GuardDecision("ask", "pr_gate_merge: missing expected_head_sha")
        repo = str(margs.get("repo") or "").strip() or loaded_cfg.forge.repo
        if not repo: return GuardDecision("ask", "pr_gate_merge: missing repo")
        try: rcpt = StateStore(env.state_dir).read_receipt(repo, sha)
        except StateStoreError as exc:
            return GuardDecision("deny", f"pr_gate_merge: {exc}") if "symlink:" in str(exc) else GuardDecision("ask", f"pr_gate_merge: {exc}")
        if rcpt is None or rcpt.repo != repo or rcpt.pr != pr_num or rcpt.head_sha.lower() != sha.lower() or rcpt.status != "OK":
            return GuardDecision("ask", f"pr_gate_merge: unverified receipt for {repo}#{pr_num}")
        return GuardDecision("allow", "pr_gate_merge: verified OK receipt")
    rls.append(CommandGuardRule("ag-pr-gate-merge", lambda _t, _v: None, mcp_matcher=_merge_rule))
    root_sid, is_coord = resolve_session_lineage(payload.get("transcriptPath"), sid, state_dir=env.state_dir)
    ctx = ge.GuardContext(sid, is_coord, rt, env.state_dir, Path(cwd) if cwd else None, protected_paths=prot, home_dir=env.home_dir, root_session_id=root_sid)
    cfg_ldr = (lambda p: loaded_cfg if (loaded_cfg is not None and p == rt) else cfg_mod.load_config(p, preset_loader=ExtensionRegistry.from_env(env, project_root=p).load_preset))
    dec = ge.evaluate_pre_tool(eval_tn, args, ctx, adapter_rules=rls, config_loader=cfg_ldr)
    if orig_tn == "run_command" and dec.action in ("allow", "rewrite") and (rc := str(args.get("CommandLine") or "")):
        try: tk = shlex.split(rc, posix=True)
        except ValueError: tk = []
        if not tk and rc.split() and _is_ssh_exe(rc.split()[0]): return {"decision": "deny", "reason": "unrewritable ssh command quoting"}
        ssh_tk = tk if (tk and _is_ssh_exe(tk[0])) else (uk if (uk := ge._uk(rc)) and _is_ssh_exe(uk[0]) else [])
        if ssh_tk and 0 < (i := next((j + 1 for j in range(1, len(ssh_tk) - 1) if not ssh_tk[j].startswith("-") and ssh_tk[j - 1] not in _VF), -1)) < len(ssh_tk):
            rem = " ".join(ssh_tk[i:])
            rd = ge.evaluate_pre_tool("run_command", {"CommandLine": rem}, ctx, adapter_rules=rls)
            if rd.action in ("deny", "ask"): dec = rd
            elif rd.action == "rewrite" and rd.rewritten_command: dec = _fwd_ssh_rewrite(rc, ssh_tk, i, rem, rd, wrapped=(ssh_tk is not tk))
    if dec.action in ("deny", "ask"): return {"decision": "deny" if dec.action == "deny" else "force_ask", "reason": dec.reason}
    ow: dict[str, Any] = {}
    if dec.action == "rewrite":
        if dec.rewritten_args is not None:
            if was_call_mcp:
                ow = dict(args); ow[arg_key] = json.dumps(dict(dec.rewritten_args)) if was_arg_str else dict(dec.rewritten_args)
            else: ow = dict(dec.rewritten_args)
        elif dec.rewritten_command: ow = {"CommandLine": dec.rewritten_command}
    if orig_tn == "run_command" and _win_ssh(ow.get("CommandLine") or str(args.get("CommandLine") or ""), host_os) and args.get("BypassSandbox") is not True: ow["BypassSandbox"] = True
    return {"decision": "allow", **({"overwrite": ow} if ow else {})}

def parse_transcript_events(path: Path) -> list[ge.SessionLeaseEvent]:
    evs, lw, pa = [], "", False
    if not path.is_file(): return evs
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try: obj = json.loads(raw) if raw.strip() else None
        except ValueError: continue
        if not isinstance(obj, dict): continue
        if ev := (obj if "workspace_id" in obj and "action" in obj else next((obj[k] for k in ("event", "lease_event") if isinstance(obj.get(k), dict) and "workspace_id" in obj[k] and "action" in obj[k]), None)):
            w = str(ev["workspace_id"]).strip(); evs.append(ge.SessionLeaseEvent(w, str(ev["action"]).strip(), str(ev.get("stop_status") or "").strip())); lw, pa = (w or lw), False; continue
        tc_obj = obj.get("toolCall") if isinstance(obj.get("toolCall"), dict) else {}
        tc_name, tc_args = str(tc_obj.get("name") or "").strip(), (tc_obj.get("args") if isinstance(tc_obj.get("args"), dict) else {})
        if tc_name:
            mtool = _mcp_tool(tc_name, tc_args) if (tc_name == "call_mcp_tool" or tc_name.startswith("mcp_") or tc_name in _MCP_LEASE) else ""
            if (mact := _MCP_LEASE.get(mtool)) and obj.get("exitCode") in (None, 0):
                raw_ma = (tc_args.get("Arguments") if tc_args.get("Arguments") is not None else tc_args.get("arguments")) if tc_name == "call_mcp_tool" else tc_args
                if isinstance(raw_ma, str):
                    try: margs = pm if isinstance(pm := json.loads(raw_ma), dict) else {}
                    except ValueError: margs = {}
                else: margs = raw_ma if isinstance(raw_ma, dict) else {}
                raw_out = obj.get("output") or obj.get("stdout") or obj.get("result")
                out_d: dict[str, Any] = raw_out if isinstance(raw_out, dict) else {}
                if not out_d and isinstance(raw_out, str) and raw_out.strip().startswith("{"):
                    try: out_d = po if isinstance(po := json.loads(raw_out), dict) else {}
                    except ValueError: pass
                if out_d.get("ok") is not False:
                    if mact == "acquire":
                        wid = str(out_d.get("id") or out_d.get("slot") or out_d.get("workspace_id") or "").strip()
                        if not wid and isinstance(raw_out, str) and (wm := _WO.search(raw_out)): wid = next((g for g in wm.groups() if g), "")
                    elif mact in ("release", "park"):
                        wid = str(margs.get("slot") or margs.get("workspace_id") or out_d.get("slot") or out_d.get("id") or out_d.get("workspace_id") or "").strip()
                    else:
                        wid = str(margs.get("target") or margs.get("slot") or margs.get("workspace_id") or out_d.get("id") or out_d.get("slot") or out_d.get("workspace_id") or "").strip()
                    if wid: evs.append(ge.SessionLeaseEvent(wid, mact)); lw, pa = wid, False
        cmd = str(tc_args.get("CommandLine") or obj.get("commandLine") or obj.get("CommandLine") or obj.get("cmd") or "")
        out = str(obj.get("output") or obj.get("stdout") or obj.get("result") or "")
        if m := _LC.search(cmd):
            act, rst = m.group(1), m.group(2); wm = _WF.search(rst) or (re.search(r"^\s+([A-Za-z0-9][A-Za-z0-9._-]*)", rst) if act != "acquire" else None) or (_WO.search(out) if act == "acquire" and obj.get("exitCode") in (None, 0) else None)
            if w := (next((g for g in wm.groups() if g), "") if wm else ""): evs.append(ge.SessionLeaseEvent(w, act)); lw, pa = w, False
            elif act == "acquire": pa = True
        elif pa and obj.get("exitCode") in (None, 0) and (wm := _WO.search(out)) and (w := next((g for g in wm.groups() if g), "")): evs.append(ge.SessionLeaseEvent(w, "acquire")); lw, pa = w, False
        if lw and (sm := _SS.search(out)): evs.append(ge.SessionLeaseEvent(lw, "status", sm.group(1)))
    return evs

def _head_sha(cwd: str | None, rt: Path | None, env: Any, wid: str) -> str:
    git_h = lambda d: p.stdout.strip() if (p := subprocess.run(["git", "-C", str(d), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=2, check=False)).returncode == 0 else ""
    try:
        if rt and (rt / ".delivery-gate" / "config.json").is_file() and (ws := build_adapters(cfg_mod.load_config(rt, preset_loader=(ext_r := ExtensionRegistry.from_env(env, project_root=rt)).load_preset), env, registry=ext_r).workspace):
            for st in ws.status(rt, wid):
                if st.worktree_path and st.worktree_path.is_dir() and (s := git_h(st.worktree_path)): return s
            if (r := ws.exec(rt, wid, ["git", "rev-parse", "HEAD"], timeout=5)).exit_code == 0 and r.stdout.strip(): return r.stdout.strip()
        if cwd and Path(cwd).is_dir(): return git_h(cwd)
    except Exception: pass
    return ""

def handle_stop(payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("fullyIdle") is False or not isinstance(tp := payload.get("fullTranscriptPath") or payload.get("transcriptFullPath") or payload.get("transcriptPath"), str) or not tp.strip(): return {}
    fp = Path(tp).with_name("transcript_full.jsonl"); evs = parse_transcript_events(fp if fp.is_file() else Path(tp))
    if not evs or ge.evaluate_stop("", evs, retry_counts={}, head_sha="", max_retries=1).action == "allow": return {}
    sid, env = str(payload.get("conversationId") or payload.get("sessionId") or "").strip(), resolve_cli_env()
    st, ssha, wids, rc, ld = StateStore(env.state_dir), hashlib.sha256(sid.encode()).hexdigest(), list(dict.fromkeys(e.workspace_id.strip() for e in evs if e.workspace_id.strip())), {}, {}
    for w in wids:
        rp = st.state_dir / "stop-retries" / f"{ssha}--{_slug(w)}.json"; cnts = {str(k): int(v) for k, v in ((st._r(rp) or {}).get("counts") or {}).items()}; ld[w] = (rp, cnts); rc.update({(w, sk): c for sk, c in cnts.items()})
    cwd = payload["cwd"] if isinstance(payload.get("cwd"), str) and payload["cwd"].strip() else None
    sha, bef = _head_sha(cwd, _root(cwd), env, wids[-1]), dict(rc); dec = ge.evaluate_stop(sid, evs, retry_counts=rc, head_sha=sha, max_retries=3)
    for w, (rp, cnts) in ld.items():
        if rc.get((w, sha), 0) != bef.get((w, sha), 0): cnts[sha] = rc[(w, sha)]; st._w(rp, {"schema": 1, "session_sha256": ssha, "workspace_id": w, "counts": cnts})
    return {} if dec.action == "allow" else {"decision": "block", "reason": dec.reason}

evaluate_hook = lambda p, *, host_os=None: (handle_pre_tool(p, host_os=host_os) if "toolCall" in p else handle_stop(p)) if isinstance(p, dict) else {"decision": "deny", "reason": "guard failed closed: invalid payload"}

def main() -> int:
    try: raw = sys.stdin.buffer.read().decode("utf-8", errors="replace").strip(); res = evaluate_hook(json.loads(raw)) if raw else {"decision": "deny", "reason": "empty stdin"}
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)): raise
        sys.stderr.write(f"[delivery-gate-guard] {type(exc).__name__}: {exc}\n"); res = {"decision": "deny", "reason": f"guard failed closed ({type(exc).__name__})"}
    sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n"); sys.stdout.flush(); return 0

if __name__ == "__main__": raise SystemExit(main())
