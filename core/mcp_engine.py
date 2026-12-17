"""Pure gate MCP engine and JSON-RPC 2.0 stdio transport."""

from __future__ import annotations

import copy
import json
import re
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any, BinaryIO, Callable, Literal, Mapping, Sequence, TextIO

from core import __version__, config as _cg, gate_engine as _ge
from core.config_migrate import MigrationSpec
from core.models import AdapterMcpTool, ProjectConfig
from core.ports import ForgePort, WorkspacePort
from core.state_store import StateStore

_H64 = re.compile(r"\b[0-9a-fA-F]{64}\b")
_S, _I, _B, _O = ({"type": x} for x in ("string", "integer", "boolean", "object"))
_A = lambda i: {"type": "array", "items": i}
_PR_PROP = {**_S, "description": "Absolute path to the repository root containing .delivery-gate/config.json"}
_t = lambda n, p, r=(): {
    "name": n,
    "description": n,
    "inputSchema": {
        **_O,
        "properties": {**p, "project_root": _PR_PROP},
        "required": ["project_root", *r],
        "additionalProperties": False,
    },
}

RO_TOOLS: tuple[dict[str, Any], ...] = (
    _t("pr_gate_status", {"pr": _I, "repo": _S, "staging_base": _S, "session": _S, "workspace_id": _S}, ("pr",)),
    _t("gate_config_get", {"repo": _S, "pr": _I, "task": _S, "session": _S, "files": _A(_S)}),
)

RW_TOOLS: tuple[dict[str, Any], ...] = (
    _t(
        "gate_merge",
        {
            "pr": _I,
            "repo": _S,
            "expected_head_sha": _S,
            "staging_base": _S,
            "session": _S,
            "workspace_id": _S,
            "confirm_owner": {**_B, "default": False},
        },
        ("pr",),
    ),
    _t("gate_config_set", {"config": _O}, ("config",)),
    _t("gate_override_set", {"override": _O, "session": _S}, ("override",)),
)

_MAPS = {"ro": {t["name"]: t for t in RO_TOOLS}, "rw": {t["name"]: t for t in RW_TOOLS}}
RESERVED_TOOLS = frozenset({*(_MAPS["ro"]), *(_MAPS["rw"])})
_TYPE_CHECKS: dict[str, Any] = {
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "array": lambda v: isinstance(v, list),
    "object": lambda v: isinstance(v, Mapping),
}
_red = lambda t, skr=None: _H64.sub("[REDACTED]", skr.sub(r"\1[REDACTED]\3", t) if skr else t)


def _red_obj(v: Any, skr: Any = None, sk: set[str] | frozenset[str] = frozenset()) -> Any:
    if isinstance(v, str):
        return _red(v, skr)
    if isinstance(v, Mapping):
        return {
            k: ("[REDACTED]" if sk and str(k).strip().lower() in sk else _red_obj(val, skr, sk))
            for k, val in v.items()
        }
    if isinstance(v, tuple):
        return tuple(_red_obj(x, skr, sk) for x in v)
    if isinstance(v, list):
        return [_red_obj(x, skr, sk) for x in v]
    return v
_ga = lambda o, k, d=None: getattr(o, k, d) if o else d
_er = lambda c, m: {"ok": False, "code": c, "error": m}
_cout = lambda c: {"ok": True, "project_root": str(c.project_root), "config": _cg.config_to_dict(c)}


def _has_sensitive(o: Any, ks: set[str]) -> str | None:
    if not ks:
        return None
    if isinstance(o, Mapping):
        for k, v in o.items():
            if str(k).strip().lower() in ks:
                return str(k)
            if hit := _has_sensitive(v, ks):
                return hit
    elif isinstance(o, Sequence) and not isinstance(o, (str, bytes)):
        for v in o:
            if hit := _has_sensitive(v, ks):
                return hit
    return None


def _validate_adapter_args(schema: Mapping[str, Any], a: Mapping[str, Any]) -> str | None:
    for req_k in schema.get("required") or ():
        if req_k not in a:
            return f"missing required argument: {req_k}"
    props = schema.get("properties") if isinstance(schema.get("properties"), Mapping) else {}
    if schema.get("additionalProperties") is False:
        for k in a:
            if k not in props:
                return f"unknown argument: {k}"
    for k, v in a.items():
        if isinstance(spec := props.get(k), Mapping) and isinstance(tp := spec.get("type"), str) and (chk := _TYPE_CHECKS.get(tp)):
            if not chk(v):
                return f"bad argument type: {k}"
    return None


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
        session_id: str | None = None,
        preset_loader: Callable[[str, str], Mapping[str, Any]] | None = None,
        action_resolver: Callable[[str, str], Any] | None = None,
        post_merge_sync: Callable[[Path, str], str | None] | None = None,
        sensitive_keys: Sequence[str] = (),
        adapter_tools: Sequence[AdapterMcpTool] = (),
        adapter_tool_runner: Callable[[AdapterMcpTool, Mapping[str, Any], str | None], Mapping[str, Any]] | None = None,
        adapter_caller: Callable[[str, str, Mapping[str, Any], str], Any] | None = None,
        gate_key_aliases: Mapping[str, str] | None = None,
        app_manifest_loader: _cg.AppManifestLoader | None = None,
        migration_spec: MigrationSpec | None = None,
    ) -> None:
        if mode not in _MAPS:
            raise ValueError(mode)
        self.mode, self._cfg, self._ws, self._fg, self._st, self._pl = mode, config, workspace, forge, state, preset_loader
        self._gka = dict(gate_key_aliases) if gate_key_aliases else None
        self._ml = app_manifest_loader
        self._ms = migration_spec if migration_spec is not None else (MigrationSpec(gate_key_aliases=self._gka) if self._gka else None)
        self._root = Path(project_root) if project_root else (config and config.project_root)
        self._ldr = config_loader or (
            (lambda _r: config)
            if config
            else (lambda r: _cg.load_config(r, preset_loader=preset_loader, app_manifest_loader=self._ml, migration_spec=self._ms))
        )
        self._fac, self.session_id, self._ar = adapter_factory, session_id, action_resolver
        self._sync = post_merge_sync
        self._sk = {str(k).strip().lower() for k in sensitive_keys if str(k).strip()}
        self._skr = re.compile(r'(["\']?(?:' + "|".join(re.escape(k) for k in sorted(self._sk)) + r')["\']?\s*[:=]\s*["\']?)([^\s"\',}]+)(["\']?)', re.I) if self._sk else None
        seen_tools: set[str] = set()
        by_mode: dict[str, AdapterMcpTool] = {}
        for tool in adapter_tools:
            if not isinstance(tool.name, str) or not tool.name or tool.name != tool.name.strip():
                raise ValueError(f"bad tool name: {tool.name!r}")
            tl = tool.name.lower()
            if tl in RESERVED_TOOLS or tl in seen_tools:
                raise ValueError(f"mcp tool collision: {tool.name}")
            if tool.mode not in ("ro", "rw"):
                raise ValueError(f"bad mode: {tool.mode}")
            if not isinstance(tool.input_schema, Mapping) or tool.input_schema.get("type") != "object":
                raise ValueError(f"bad input_schema: {tool.name}")
            seen_tools.add(tl)
            if tool.mode == self.mode:
                by_mode[tool.name] = tool
        self._adapter_tools = by_mode
        self._adapter_runner = adapter_tool_runner or (
            (lambda t, args, s: adapter_caller(t.app, t.action, args, s or "")) if adapter_caller is not None else None
        )

    def list_tools(self) -> list[dict[str, Any]]:
        built_in = [copy.deepcopy(t) for t in _MAPS[self.mode].values()]
        ext = [
            {"name": t.name, "description": t.description, "inputSchema": copy.deepcopy(dict(t.input_schema))}
            for t in self._adapter_tools.values()
        ]
        return [*built_in, *ext]

    def _req_root(self, a: Mapping[str, Any]) -> Path:
        if pr := str(a.get("project_root") or "").strip():
            return Path(pr).expanduser()
        if self._root is not None:
            return self._root
        raise _cg.ConfigError("project_root is required", code="CONFIG_ERROR")

    def _ctx(self, a: Mapping[str, Any], rw: bool = False) -> tuple[Path, ProjectConfig | None, Any]:
        rt = self._req_root(a)
        if (c := self._cfg if self._cfg and self._cfg.project_root == rt else None) is None:
            try:
                c = self._ldr(rt)
            except _cg.ConfigError:
                if not rw:
                    raise
        if c is not None and (rp := str(a.get("repo") or "").strip()) and c.repo != rp:
            raise _cg.ConfigError(f"repo mismatch: requested '{a['repo']}' but project_root '{rt}' is '{c.repo}'", code="CONFIG_ERROR")
        return rt, c, (self._fac(c) if (c and self._fac) else None)

    def _resolve_sync(self) -> Callable[[Path, str], str | None] | None:
        return self._sync

    def call_tool(self, name: str, arguments: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if arguments is not None and not isinstance(arguments, Mapping):
            return _er("INVALID_ARGS", "arguments must be an object")
        a = dict(arguments or {})
        g = a.get
        if hit := _has_sensitive(a, self._sk):
            return _er("FORBIDDEN_ARG", f"forbidden argument: {hit}")
        if name not in _MAPS[self.mode] and name not in self._adapter_tools:
            return _er("UNKNOWN_TOOL", f"unknown tool '{name}'")
        bound = str(self.session_id or "").strip()
        raw_sess = g("session")
        raw_sess_s = str(raw_sess).strip() if raw_sess is not None else ""
        if name in ("gate_merge", "gate_override_set") and bound:
            if raw_sess_s and raw_sess_s != bound:
                return _er("SESSION_MISMATCH", f"foreign session '{raw_sess_s}'")
            if name == "gate_override_set" and isinstance(ov := g("override"), Mapping) and isinstance(sc := ov.get("scope"), Mapping):
                if (os_ := str(sc.get("session") or "").strip()) and os_ != bound:
                    return _er("SESSION_MISMATCH", f"foreign session '{os_}'")
                if (oh := str(sc.get("session_sha256") or "").strip()) and oh.lower() != _cg.hash_session_id(bound):
                    return _er("SESSION_MISMATCH", "foreign session_sha256")
            sess: str | None = bound
        else:
            sess = raw_sess_s or bound or None
        try:
            if (tool := self._adapter_tools.get(name)) is not None:
                if err_msg := _validate_adapter_args(tool.input_schema, a):
                    return _er("INVALID_ARGS", err_msg)
                if self._adapter_runner is None:
                    return _er("BLOCKED_INFRA", "adapter tool runner unavailable")
                res = _red_obj(dict(self._adapter_runner(tool, a, sess)), self._skr, self._sk)
                res.setdefault("ok", True)
                return res
            if name in ("gate_config_get", "pr_gate_status", "gate_merge"):
                rg = None
                try:
                    _, c, rg = self._ctx(a)
                    assert c is not None
                    if name == "gate_config_get":
                        eff, meta = _cg.resolve_effective_config(
                            c, changed_files=g("files"), pr_number=g("pr"), task_id=g("task"), session_id=sess
                        )
                        h = rg.collect_reviewer_health(eff) if callable(_ga(rg, "collect_reviewer_health")) else {}
                        th = rg.collect_tracker_health(eff) if callable(_ga(rg, "collect_tracker_health")) else {}
                        return {
                            **_cout(c),
                            "resolved": True,
                            "version": eff.version,
                            "kind": eff.kind,
                            "repo": eff.repo,
                            "default_branch": eff.default_branch,
                            "pr_gate_required": eff.gates.pr_gate_required,
                            "presets": [asdict(p) for p in eff.presets],
                            "effective_apps": [_cg.app_binding_to_dict(b) for b in eff.apps],
                            "effective_roles": _cg.effective_roles_dict(eff),
                            **meta,
                            "reviewer_health": h,
                            "tracker_health": th,
                            **h,
                        }
                    if (fg := self._fg or _ga(rg, "forge")) is None:
                        raise RuntimeError("no forge")
                    rp = str(g("repo") or c.repo)
                    pn = int(a["pr"] if g("pr") is not None else a["pr_number"])
                    ws, sb, wid = self._ws or _ga(rg, "workspace"), g("staging_base"), str(g("workspace_id") or "")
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
                            workspace_id=wid,
                            action_resolver=ar,
                        )
                        return {
                            "ok": not v.exit_code,
                            "exit_code": v.exit_code,
                            "status": v.status,
                            "allow_admin": v.allow_admin,
                            "reason": _red(v.reason, self._skr),
                            "details": _red_obj(dict(v.details), self._skr, self._sk),
                        }
                    raw_confirm = g("confirm_owner", False)
                    if type(raw_confirm) is not bool:
                        raise ValueError("confirm_owner must be boolean")
                    confirm_owner = raw_confirm
                    if confirm_owner and not (sess and str(sess).strip()):
                        return _er("MISSING_SESSION", "confirm_owner requires session")
                    if self._st is None:
                        raise RuntimeError("no state")
                    exp_sha = g("expected_head_sha")
                    pr_snap = fg.fetch_pr_snapshot(rp, pn)
                    if exp_sha is not None and pr_snap.head_sha.lower() != str(exp_sha).strip().lower():
                        return {
                            "ok": False,
                            "exit_code": 6,
                            "status": "HEAD_DRIFTED",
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
                        workspace_id=wid,
                        staging_base=sb,
                        action_resolver=ar,
                        expected_head_sha=str(exp_sha) if exp_sha is not None else pr_snap.head_sha,
                        confirm_owner=confirm_owner,
                        post_merge_sync=self._resolve_sync(),
                    )
                    details = _red_obj(dict(v.details), self._skr, self._sk)
                    resp: dict[str, Any] = {
                        "ok": v.exit_code == 0,
                        "exit_code": v.exit_code,
                        "status": v.status,
                        "allow_admin": v.allow_admin,
                        "reason": _red(v.reason, self._skr),
                        "details": details,
                    }
                    if warn := details.get("sync_warning"):
                        safe_warn = _red(str(warn), self._skr)
                        details["sync_warning"] = safe_warn
                        resp["sync_warning"] = safe_warn
                    return resp
                finally:
                    if callable(_ga(rg, "close")):
                        rg.close()
            rt = self._req_root(a)
            if name == "gate_config_set":
                raw_cfg = a["config"]
                cfg = _cg.write_config(
                    rt,
                    raw_cfg,
                    preset_loader=self._pl,
                    app_manifest_loader=self._ml,
                    migration_spec=self._ms,
                )
                out = _cout(cfg)
                if cfg.kind == "workspace" and isinstance(raw_cfg, Mapping) and isinstance(raw_cfg.get("repos"), Mapping):
                    out["config"]["repos"] = copy.deepcopy(dict(raw_cfg["repos"]))
                return out
            return {
                "ok": True,
                "override": _cg.override_to_dict(
                    _cg.add_override(
                        rt,
                        a["override"],
                        session_id=sess,
                        preset_loader=self._pl,
                        app_manifest_loader=self._ml,
                        migration_spec=self._ms,
                    )
                ),
            }
        except Exception as err:
            return _er(getattr(err, "code", "ERROR"), _red(str(err), self._skr))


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
        raise ValueError("serve_stdio requires an injected McpServer instance")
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
            r = server.call_tool(str(p.get("name") or ""), p.get("arguments"))
            res = {"content": [{"type": "text", "text": json.dumps(r, sort_keys=True)}], "structuredContent": r, "isError": not r.get("ok", True)}
        else:
            je(rid, fr, -32601, f"Method not found: {m}")
            continue
        _wmsg(out, rid, fr, res=res)
    return 0
