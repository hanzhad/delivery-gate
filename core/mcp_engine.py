"""Pure gate MCP engine and JSON-RPC 2.0 stdio transport."""

from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, BinaryIO, Callable, Literal, Mapping, Sequence, TextIO

from core import __version__, config as _cg, gate_engine as _ge
from core.diff_policy import (
    evaluate_diff_budget as _eb,
    find_test_writer_commit as _find_tw,
    parse_unified_diff as _pd,
    validate_test_writer as _val_tw,
)
from core.models import CommitInfo, ProjectConfig, SizePolicy
from core.ports import ForgePort, WorkspacePort
from core.state_store import StateStore

_H64 = re.compile(r"\b[0-9a-fA-F]{64}\b")
_LT = re.compile(r'(["\']?lease_token["\']?\s*[:=]\s*["\']?)([^\s"\',}]+)(["\']?)', re.I)
_S, _I, _B, _O = ({"type": x} for x in ("string", "integer", "boolean", "object"))
_A = lambda i: {"type": "array", "items": i}
_t = lambda n, p, r=(): {
    "name": n,
    "description": n,
    "inputSchema": {
        **_O,
        "properties": {**p, "project_root": _S},
        "required": list(r),
        "additionalProperties": False,
    },
}

RO_TOOLS: tuple[dict[str, Any], ...] = (
    _t("pr_gate_status", {"pr": _I, "repo": _S, "staging_base": _S, "session": _S, "slot": _S}, ("pr",)),
    _t("diff_check", {"range": _S, "cwd": _S, "check_test_writer": {**_B, "default": False}}),
    _t("gate_config_get", {"repo": _S, "pr": _I, "task": _S, "session": _S, "files": _A(_S)}),
    _t("gate_app_list", {}),
)

RW_TOOLS: tuple[dict[str, Any], ...] = (
    _t("pr_gate_merge", {"pr": _I, "repo": _S, "expected_head_sha": _S, "staging_base": _S, "session": _S, "slot": _S}, ("pr",)),
    _t("gate_config_set", {"config": _O}, ("config",)),
    _t("gate_override_set", {"override": _O, "session": _S}, ("override",)),
)

_MAPS = {"ro": {t["name"]: t for t in RO_TOOLS}, "rw": {t["name"]: t for t in RW_TOOLS}}
_red = lambda t: _H64.sub("[REDACTED]", _LT.sub(r"\1[REDACTED]\3", t))
_ga = lambda o, k, d=None: getattr(o, k, d) if o else d
_er = lambda c, m: {"ok": False, "code": c, "error": m}
_cout = lambda c: {"ok": True, "project_root": str(c.project_root), "config": _cg.config_to_dict(c)}


def _lt(o: Any) -> bool:
    if isinstance(o, Mapping):
        return any(str(k).lower() == "lease_token" or _lt(v) for k, v in o.items())
    return isinstance(o, Sequence) and not isinstance(o, (str, bytes)) and any(_lt(v) for v in o)


def _git_out(cwd: Path, *git_args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *git_args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", errors="replace").strip() or f"git {git_args[0]} failed")
    return proc.stdout.decode("utf-8", errors="replace")


_REV_RE = re.compile(r"^[A-Za-z0-9._/@^{}~:-]+$")


def _validate_rev(ref: str) -> str:
    if not ref or ref.startswith("-") or "\x00" in ref or any(ch.isspace() for ch in ref) or ".." in ref or not _REV_RE.fullmatch(ref):
        raise ValueError(f"invalid revision: {ref!r}")
    return ref


def _validate_rev_range(rev_range: str) -> str:
    if not rev_range or rev_range.startswith("-") or "\x00" in rev_range or any(ch.isspace() for ch in rev_range) or not _REV_RE.fullmatch(rev_range):
        raise ValueError(f"invalid revision range: {rev_range!r}")
    if ".." in rev_range:
        sep = "..." if "..." in rev_range else ".."
        base_ref, head_ref = rev_range.split(sep, 1)
        _validate_rev(base_ref)
        if head_ref:
            _validate_rev(head_ref)
    else:
        _validate_rev(rev_range)
    return rev_range


def _default_diff_provider(cwd: Path, rev_range: str | None) -> str:
    if rev_range is not None:
        _validate_rev_range(rev_range)
        return _git_out(cwd, "diff", "-M", rev_range, "--")
    has_head = subprocess.run(
        ["git", "-C", str(cwd), "rev-parse", "--verify", "HEAD"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    ).returncode == 0
    return _git_out(cwd, "diff", "-M", "HEAD", "--") if has_head else _git_out(cwd, "diff", "-M", "--")


class McpServer:
    def __init__(
        self,
        mode: Literal["ro", "rw"] = "ro",
        *,
        project_root: Path | None = None,
        config: ProjectConfig | None = None,
        workspace: WorkspacePort | None = None,
        forge: ForgePort | None = None,
        state: StateStore | None = None,
        config_loader: Callable[[Path], ProjectConfig] | None = None,
        adapter_factory: Callable[[ProjectConfig], Any] | None = None,
        projects_root: Path | None = None,
        session_id: str | None = None,
        preset_loader: Callable[[str, str], Mapping[str, Any]] | None = None,
        action_resolver: Callable[[str, str], Any] | None = None,
        diff_provider: Callable[[Path, str | None], Any] | None = None,
        app_lister: Callable[[Path | None], Mapping[str, Any]] | None = None,
    ) -> None:
        if mode not in _MAPS:
            raise ValueError(mode)
        self.mode, self._cfg, self._ws, self._fg, self._st, self._pl = mode, config, workspace, forge, state, preset_loader
        self._root = Path(project_root) if project_root else (config and config.project_root)
        self._ldr = config_loader or ((lambda _r: config) if config else (lambda r: _cg.load_config(r, preset_loader=preset_loader)))
        self._fac, self._proot, self.session_id, self._ar = adapter_factory, projects_root, session_id, action_resolver
        self._dp, self._al = diff_provider, app_lister

    def list_tools(self) -> list[dict[str, Any]]:
        return [copy.deepcopy(t) for t in _MAPS[self.mode].values()]

    def _ctx(self, a: Mapping[str, Any], rw: bool = False) -> tuple[Path, ProjectConfig | None, Any]:
        rt = (
            Path(a["project_root"])
            if a.get("project_root")
            else (_cg.discover_project_root_by_repo(self._proot, str(a["repo"])) if a.get("repo") and self._proot else self._root)
        ) or Path.cwd()
        if (c := self._cfg if self._cfg and self._cfg.project_root == rt else None) is None:
            try:
                c = self._ldr(rt)
            except _cg.ConfigError:
                if not rw:
                    raise
        return rt, c, (self._fac(c) if (c and self._fac) else None)

    def _diff_check(self, a: Mapping[str, Any]) -> dict[str, Any]:
        g = a.get
        rt = Path(str(g("project_root"))) if g("project_root") else (self._root or Path.cwd())
        has_cfg = (rt / ".delivery-gate" / "config.json").exists()
        _, c, _ = self._ctx({**a, **({"project_root": str(rt)} if not g("project_root") else {})}, rw=not has_cfg)
        policy = c.gates.size if c else SizePolicy()
        raw_cwd = g("cwd")
        if raw_cwd is not None and str(raw_cwd).strip():
            cp = Path(str(raw_cwd))
            cwd = cp if cp.is_absolute() else (rt / cp)
            if not cwd.resolve().is_relative_to(rt.resolve()):
                raise ValueError(f"cwd outside project_root: {raw_cwd}")
        else:
            cwd = rt
        raw_range = g("range")
        rev_range = _validate_rev_range(str(raw_range)) if raw_range is not None else None
        check_tw = bool(g("check_test_writer", False))
        if self._dp is not None:
            provided = self._dp(cwd, rev_range)
            if isinstance(provided, Mapping):
                return dict(provided)
            diff_text = str(provided)
        else:
            diff_text = _default_diff_provider(cwd, rev_range)
        summary = _eb(_pd(diff_text), policy)
        tw = None
        if check_tw:
            if not rev_range or ".." not in rev_range:
                raise ValueError("--check-test-writer requires range <base>..<head> or <base>...<head>")
            sep = "..." if "..." in rev_range else ".."
            base_ref, head_ref = rev_range.split(sep, 1)
            head_ref = head_ref or "HEAD"
            base_sha = _validate_rev(_git_out(cwd, "merge-base", base_ref, head_ref).strip()) if sep == "..." else _validate_rev(base_ref)
            log = _git_out(cwd, "log", "--reverse", "--format=%H%x1f%P%x1f%B%x1e", f"{base_sha}..{head_ref}", "--")
            commits = [
                CommitInfo(p[0], p[2].strip(), tuple(p[1].split()))
                for rec in log.split("\x1e")
                if rec.strip() and len(p := rec.strip("\n").split("\x1f", 2)) == 3
            ]
            t_c = _find_tw(commits)
            tw = _val_tw(
                commits,
                _pd(_git_out(cwd, "diff", "-M", f"{base_sha}..{t_c.sha}", "--")) if t_c else (),
                _pd(_git_out(cwd, "diff", "-M", f"{t_c.sha}..{head_ref}", "--")) if t_c else (),
                policy,
            )
        code, status, reason = (
            (3, "FIX_CONTRACT", tw.reason)
            if tw and not tw.valid
            else (5, "PR_TOO_LARGE", f"bucket '{summary.exceeded_bucket}' exceeded limit")
            if summary.exceeded_bucket
            else (0, "OK", f"prod={summary.prod_lines}L/{summary.prod_bytes}B test={summary.test_lines}L/{summary.test_bytes}B zero={summary.zero_bytes}B")
        )
        payload: dict[str, Any] = {
            "ok": code == 0,
            "exit_code": code,
            "status": status,
            "reason": reason,
            "exceeded_bucket": summary.exceeded_bucket,
            "buckets": {
                "zero": {"lines": summary.zero_lines, "bytes": summary.zero_bytes},
                "test": {"lines": summary.test_lines, "bytes": summary.test_bytes},
                "prod": {"lines": summary.prod_lines, "bytes": summary.prod_bytes},
            },
            "top_files": list(summary.top_files),
        }
        if tw is not None:
            payload["test_writer"] = {
                "valid": tw.valid,
                "commit_sha": tw.commit_sha,
                "reason": tw.reason,
                "test_files": list(tw.test_files),
                "added_assertions": tw.added_assertions,
            }
        return payload

    def call_tool(self, name: str, arguments: Mapping[str, Any] | None = None) -> dict[str, Any]:
        a = dict(arguments or {})
        g = a.get
        if _lt(a):
            return _er("FORBIDDEN_ARG", "lease_token forbidden")
        if name not in _MAPS[self.mode]:
            return _er("UNKNOWN_TOOL", f"unknown tool '{name}'")
        sess = g("session") or self.session_id
        try:
            if name == "diff_check":
                return self._diff_check(a)
            if name == "gate_app_list":
                if self._al is None:
                    raise RuntimeError("no app_lister")
                rt = Path(a["project_root"]) if g("project_root") else self._root
                return {"ok": True, **dict(self._al(rt))}
            if name in ("gate_config_get", "pr_gate_status", "pr_gate_merge"):
                _, c, rg = self._ctx(a)
                assert c is not None
                if name == "gate_config_get":
                    eff, meta = _cg.resolve_effective_gates(
                        c, changed_files=g("files"), pr_number=g("pr"), task_id=g("task"), session_id=sess
                    )
                    h = rg.collect_reviewer_health(c) if callable(_ga(rg, "collect_reviewer_health")) else {}
                    return {**_cout(c), "resolved": True, "effective_gates": _cg.gate_policy_to_dict(eff), **meta, "reviewer_health": h, **h}
                if (fg := self._fg or _ga(rg, "forge")) is None:
                    raise RuntimeError("no forge")
                rp = str(g("repo") or c.forge.repo)
                pn = int(a["pr"] if g("pr") is not None else a["pr_number"])
                ws, sb, slot = self._ws or _ga(rg, "workspace"), g("staging_base"), str(g("slot") or "")
                ar, tr, rv = self._ar or _ga(rg, "action_resolver"), _ga(rg, "trackers", ()), _ga(rg, "reviewers", ())
                if name == "pr_gate_status":
                    v = _ge.decide_pr_gate(
                        fg.fetch_pr_snapshot(rp, pn),
                        c,
                        forge=fg,
                        trackers=tr,
                        reviewers=rv,
                        workspace=ws,
                        state=self._st,
                        read_only=True,
                        staging_base=sb,
                        session_id=sess,
                        workspace_id=slot,
                        action_resolver=ar,
                    )
                    return {"ok": not v.exit_code, "exit_code": v.exit_code, "status": v.status, "allow_admin": v.allow_admin, "reason": v.reason, "details": dict(v.details)}
                if self._st is None:
                    raise RuntimeError("no state")
                exp_sha = g("expected_head_sha")
                pr_snap = fg.fetch_pr_snapshot(rp, pn)
                eff, _ = _cg.resolve_effective_gates(
                    c,
                    changed_files=[f.path for f in pr_snap.changed_files],
                    pr_number=pn,
                    session_id=sess,
                    head_ref=pr_snap.head_ref,
                    workspace=ws,
                )
                if exp_sha is not None and pr_snap.head_sha.lower() != str(exp_sha).strip().lower():
                    return {
                        "ok": False,
                        "exit_code": 6,
                        "status": "HEAD_DRIFTED",
                        "merge_policy": eff.merge_policy,
                        "allow_admin": False,
                        "reason": f"{exp_sha}->{pr_snap.head_sha}",
                        "details": {"expected_head_sha": str(exp_sha), "actual_head_sha": pr_snap.head_sha},
                    }
                v = _ge.merge_pr(
                    rp,
                    pn,
                    c,
                    forge=fg,
                    state=self._st,
                    trackers=tr,
                    reviewers=rv,
                    workspace=ws,
                    session_id=sess,
                    workspace_id=slot,
                    staging_base=sb,
                    action_resolver=ar,
                )
                return {
                    "ok": v.exit_code == 0,
                    "exit_code": v.exit_code,
                    "status": v.status,
                    "merge_policy": eff.merge_policy,
                    "allow_admin": v.allow_admin,
                    "reason": v.reason,
                    "details": dict(v.details),
                }
            rt = Path(a["project_root"]) if g("project_root") else (self._root or Path.cwd())
            if name == "gate_config_set":
                return _cout(_cg.write_config(rt, a["config"], preset_loader=self._pl))
            return {"ok": True, "override": _cg.override_to_dict(_cg.add_override(rt, a["override"], session_id=sess, preset_loader=self._pl))}
        except Exception as err:
            return _er(getattr(err, "code", "ERROR"), _red(str(err)))


def _rmsg(st: BinaryIO | TextIO) -> tuple[str | None, bool]:
    dec = lambda x: (x.decode("utf-8", errors="replace") if isinstance(x, bytes) else x).strip()
    while raw := st.readline():
        if not (s := dec(raw)):
            continue
        if s.startswith("{") or ":" not in s:
            return s, False
        hdr: dict[str, str] = {}
        while s:
            if ":" in s:
                k, v = s.split(":", 1)
                hdr[k.strip().lower()] = v.strip()
            s = dec(raw) if (raw := st.readline()) else ""
        try:
            n = int(hdr.get("content-length", "0"))
        except ValueError:
            n = 0
        if n <= 0:
            return "", True
        if isinstance(raw, bytes):
            return st.read(n).decode("utf-8", errors="replace"), True  # type: ignore[union-attr]
        buf, got = [], 0
        while got < n and (ch := st.read(1)):
            buf.append(ch)  # type: ignore[arg-type]
            got += len(str(ch).encode("utf-8"))
        return "".join(str(x) for x in buf), True
    return None, False


def _wmsg(st: BinaryIO | TextIO, rid: Any, fr: bool, res: Any = None, err: Any = None) -> None:
    d = json.dumps({"jsonrpc": "2.0", "id": rid, **({"error": err} if err else {"result": res})}, sort_keys=True)
    out = f"Content-Length: {len(d.encode('utf-8'))}\r\n\r\n{d}" if fr else f"{d}\n"
    try:
        st.write(out.encode("utf-8"))  # type: ignore[arg-type]
    except TypeError:
        st.write(out)  # type: ignore[arg-type]
    st.flush()


def serve_stdio(
    mode: Literal["ro", "rw"],
    *,
    server: McpServer | None = None,
    stdin: BinaryIO | TextIO | None = None,
    stdout: BinaryIO | TextIO | None = None,
) -> int:
    if server is None:
        from adapters.cli_env import build_adapters, resolve_cli_env
        from adapters.registry import ExtensionRegistry

        env = resolve_cli_env()
        reg = ExtensionRegistry.from_env(env)

        def _list_apps(pr: Path | None) -> dict[str, Any]:
            r = ExtensionRegistry.from_env(env, project_root=pr)
            apps = [
                {
                    "name": a.name,
                    "source": a.source,
                    "roles": list(a.roles),
                    "actions": sorted(a.actions),
                    "description": a.description,
                }
                for a in r.list_apps()
            ]
            return {
                "ok": True,
                "apps": apps,
                "preset_providers": list(r.list_preset_providers()),
                "harnesses": list(r.list_harnesses()),
            }

        server = McpServer(
            mode=mode,
            projects_root=env.projects_root,
            state=StateStore(env.state_dir),
            preset_loader=reg.load_preset,
            adapter_factory=lambda c: build_adapters(c, env, registry=reg),
            diff_provider=_default_diff_provider,
            app_lister=_list_apps,
        )
    inp, out = stdin or sys.stdin.buffer, stdout or sys.stdout.buffer
    je = lambda i, fr, c, m: _wmsg(out, i, fr, err={"code": c, "message": m})
    while (rf := _rmsg(inp))[0] is not None:
        raw, fr = rf
        try:
            req = json.loads(raw)
        except json.JSONDecodeError:
            je(None, fr, -32700, "Parse error")
            continue
        if not isinstance(req, Mapping) or "id" not in req:
            continue
        rid, m, p = req["id"], req.get("method"), req.get("params") or {}
        if m == "initialize":
            res: dict[str, Any] = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": f"delivery-gate-{server.mode}", "version": __version__},
            }
        elif m == "ping":
            res = {}
        elif m == "tools/list":
            res = {"tools": server.list_tools()}
        elif m == "tools/call":
            r = server.call_tool(str(p.get("name") or ""), p.get("arguments") or {})
            res = {"content": [{"type": "text", "text": json.dumps(r, sort_keys=True)}], "structuredContent": r, "isError": not r.get("ok", True)}
        else:
            je(rid, fr, -32601, f"Method not found: {m}")
            continue
        _wmsg(out, rid, fr, res=res)
    return 0
