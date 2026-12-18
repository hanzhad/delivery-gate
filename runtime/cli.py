"""Command-line entrypoint and subcommand dispatcher for pr-gate."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from core import __version__, config as cfg_mod, gate_engine as ge, guard_engine as g_e
from core.models import AdapterMcpTool, CommandGuardRule as CGR, GateVerdict, GuardDecision as GD
from core.state_store import StateStore, StateStoreError, _slug, is_path_link
from runtime import app_host, catalog, catalog_server, cli_env, local_sync, marketplace as mkt, trust
import contextlib, functools, hashlib, inspect, re, shlex, tempfile
import threading, time
_G_TTL,_G_LK,_G_CFG,_G_WR,_LT,_sup,_is=15.0,threading.Lock(),{},{},(list,tuple),contextlib.suppress,isinstance
_u=lambda xs:tuple(dict.fromkeys(xs))

SubcommandHandler = Callable[[argparse.Namespace], int]
FORMAT_CHOICES, _JM = ("text", "json", "ndjson"), False
SUBCOMMANDS = ("app", "breaker", "catalog", "config", "diff-check", "doctor", "guard", "init", "mcp", "override", "pr", "preset", "receipt", "rules", "setup", "staging", "upgrade", "workspace")
class _CliErr(Exception): pass
class _JAP(argparse.ArgumentParser):
    def __init__(self, *a, jm=None, **kw): self._jm = _JM if jm is None else jm; super().__init__(*a, **kw)
    def add_subparsers(self, **kw): kw.setdefault("parser_class", functools.partial(_JAP, jm=self._jm)); return super().add_subparsers(**kw)
    def error(self, m):
        if self._jm: raise _CliErr(m)
        super().error(m)
def _norm(raw):
    it = list(raw); k = it.index("--") if "--" in it else len(it); bf, af, sj, fs, out, i = it[:k], it[k:], False, [], [], 0
    while i < len(bf):
        t = bf[i]
        if t == "--json": sj = True
        elif t == "--format" and i + 1 < len(bf): fs.append(bf[i + 1]); out += [t, bf[i + 1]]; i += 1
        else:
            if t.startswith("--format="): fs.append(t.split("=", 1)[1])
            out.append(t)
        i += 1
    if sj and any(f != "json" for f in fs): return [], True, "--json conflicts with --format"
    return (["--format", "json", *out] if sj and not fs else out) + af, (sj or "json" in fs), None
resolve_cli_env = cli_env.resolve_cli_env
_reg_for = lambda e, pr=None: type("_R", (), {"load_preset": staticmethod(lambda a, n: cli_env.load_preset(e, a, n))})()
build_adapters = lambda c, e, *, registry=None: cli_env.build_runtime_adapters(c, e)
_cp = lambda p: p.close() if callable(getattr(p, "close", None)) else None


def _extract_trailing_format(rest: Sequence[str], inherited: str | None, default: str = "text") -> tuple[str, list[str]]:
    """Parse --format anywhere before `--` in trailing subcommand arguments."""
    before_sep = list(rest)
    after_sep: list[str] = []
    if "--" in before_sep:
        idx = before_sep.index("--")
        after_sep = before_sep[idx:]
        before_sep = before_sep[:idx]

    fmt_parser = _JAP(prog="pr-gate", add_help=False)
    fmt_parser.add_argument("--format", choices=FORMAT_CHOICES, default=None)
    parsed, remaining = fmt_parser.parse_known_args(before_sep)
    resolved = parsed.format or inherited or default
    return resolved, remaining + after_sep


def _emit(fmt: str, payload: dict[str, Any], rc: int, text: str | None = None) -> int:
    if fmt in ("json", "ndjson"): print(json.dumps(payload, sort_keys=True))
    elif rc == 0: print(text or json.dumps(payload, sort_keys=True))
    else: print(f"1|ERROR|0|{payload.get('error', 'error')}", file=sys.stderr)
    return rc


def _not_wired(name: str) -> SubcommandHandler:
    def _handler(args: argparse.Namespace) -> int:
        fmt, _ = _extract_trailing_format(getattr(args, "rest", ()), getattr(args, "format", None))
        return _emit(fmt, {"ok": False, "code": "NOT_IMPLEMENTED", "command": name,
                           "error": f"Command '{name}' is not wired in this build."}, 1)

    return _handler


def _format_cli_error(err: BaseException) -> str:
    msg, code = str(err), getattr(err, "code", None)
    if code in ("TAMPER_DETECTED", "BLOCKED_INFRA") and "delivery-gate " not in msg:
        hint = "Run 'delivery-gate doctor --json' or 'delivery-gate setup'." if code == "BLOCKED_INFRA" else "Run 'delivery-gate app update' or 'delivery-gate setup'."
        return f"{msg}. {hint}"
    return msg


def _dispatch(args, fn):
    global _JM
    rest = getattr(args, "rest", ())
    pre = list(rest[:rest.index("--")] if "--" in rest else rest)
    default_fmt = "json" if fn is _run_guard and "--stdin-json" in pre else "text"
    fmt, rem = _extract_trailing_format(rest, getattr(args, "format", None), default=default_fmt); prev, _JM = _JM, (_JM or fmt == "json")
    try: pay, txt = fn(rem, fmt) if fn is _run_app else fn(rem); rc = 0 if pay.get("ok", True) else int(pay.pop("_rc", 1)); pay.pop("_rc", None); return _emit(fmt, pay, rc, txt)
    except (cfg_mod.ConfigError, trust.TrustError, app_host.AppHostError, json.JSONDecodeError, ValueError, OSError) as e:
        c = getattr(e, "code", None) or ("INVALID_JSON" if isinstance(e, json.JSONDecodeError) else "ERROR")
        return _emit(fmt, {"ok": False, "code": c, "error": _format_cli_error(e)}, 7 if c == "BLOCKED_INFRA" else 1)
    finally: _JM = prev
def _ao(p, opts):
    for o in opts:
        if o[0] == "?": p.add_argument(o[1:], nargs="?", default="")
        elif o[-1] == "!": p.add_argument(o[:-1], action="store_true")
        elif o[-1] == "*": p.add_argument(o[:-1], action="append", default=[])
        elif o[-1] == "^": p.add_argument(o[:-1], type=Path)
        elif "=" in o: k, v = o.split("=", 1); p.add_argument(k, default=v)
        else: p.add_argument(o)
    return p
def _mkp(prog, specs):
    p = _AP(prog=prog); sp = p.add_subparsers(dest="action", required=True)
    for nm, opts in specs: _ao(sp.add_parser(nm), opts)
    return p
def _confirm_local_action(fmt: str, flag_confirmed: bool, prompt_text: str) -> bool:
    if flag_confirmed:
        return True
    if fmt != "text" or not (sys.stdin is not None and callable(getattr(sys.stdin, "isatty", None)) and sys.stdin.isatty()):
        return False
    sys.stderr.write(f"{prompt_text} [y/N]: ")
    sys.stderr.flush()
    return sys.stdin.readline().strip().lower() in ("y", "yes")


def _run_app(rem, fmt: str = "text"):
    p = _mkp("delivery-gate app", (
        ("search", ("?query", "--source", "--offline!")),
        ("install", ("target", "--source", "--version", "--offline!")),
        ("register", ("path^", "--name", "--confirm-owner!", "--force!")),
        ("update", ("?name", "--offline!")),
        ("remove", ("name", "--confirm-owner!")),
        ("list", ("--project-root^",)),
        ("info", ("name", "--source", "--offline!")),
    ))
    ss = p._subparsers._group_actions[0].add_parser("source").add_subparsers(dest="sa", required=True)
    for nm, opts in (("add", ("url", "--name", "--ref=main")), ("list", ()), ("remove", ("name",))): _ao(ss.add_parser(nm), opts)
    n, e = p.parse_args(rem), resolve_cli_env(); a = n.action
    if a == "source": return {"ok": True, **{"add": lambda: {"source": mkt.source_add(e, n.url, name=n.name, ref=n.ref)}, "list": lambda: {"sources": mkt.source_list(e)}, "remove": lambda: {"removed": mkt.source_remove(e, n.name)}}[n.sa]()}, "ok"
    if a == "register":
        confirmed = _confirm_local_action(fmt, n.confirm_owner, f"Register local app from '{n.path}'")
        ent = mkt.register_local_app(e, n.path, name=n.name, confirm_owner=confirmed, force=n.force)
        return {"ok": True, "app": ent}, f"registered {ent['name']} [local]"
    if a == "remove":
        target = n.name.strip()
        lk = trust.read_apps_lock(e.home_dir)
        if (lk["apps"].get(target) or {}).get("source") == "local":
            confirmed = _confirm_local_action(fmt, n.confirm_owner, f"Remove local app '{target}'")
        else:
            confirmed = bool(n.confirm_owner)
        return {"ok": True, "removed": mkt.remove_app(e, target, confirm_owner=confirmed)}, f"removed {target}"
    if a == "update":
        lk = trust.read_apps_lock(e.home_dir)
        if n.name:
            target = n.name.strip()
            if (lk["apps"].get(target) or {}).get("source") == "local":
                raise mkt.MarketplaceError(
                    f"local app '{target}' must be updated via 'delivery-gate app register <path> --confirm-owner'",
                    code="CONFIG_ERROR",
                )
            names, skipped_local = [target], []
        else:
            all_names = sorted(lk["apps"])
            skipped_local = [nm for nm in all_names if (lk["apps"].get(nm) or {}).get("source") == "local"]
            names = [nm for nm in all_names if (lk["apps"].get(nm) or {}).get("source") != "local"]
        updated = [
            mkt.install_app(
                e,
                nm,
                source_name=(None if (s := (lk["apps"].get(nm) or {}).get("source")) in (None, "official") else str(s)),
                offline=n.offline,
                sync_known=False,
            )
            for nm in names
        ]
        if updated:
            mkt._sync_known(e)
        pay: dict[str, Any] = {"ok": True, "updated": updated}
        if skipped_local:
            pay["skipped_local"] = skipped_local
        lines = [f"updated {u['name']}" for u in updated]
        if skipped_local:
            lines.append(f"skipped local: {', '.join(skipped_local)}")
        return pay, "\n".join(lines) or "no apps updated"
    if a != "list": return {"ok": True, **{"search": lambda: {"apps": mkt.search_apps(e, n.query, source_name=n.source, offline=n.offline)}, "install": lambda: {"app": mkt.install_app(e, n.target, source_name=n.source, version=n.version, offline=n.offline)}, "info": lambda: {"app": mkt.app_info(e, n.name, source_name=n.source, offline=n.offline)}}[a]()}, "ok"
    lk, bn = trust.read_apps_lock(e.home_dir), {}
    for nm, m in sorted(lk["apps"].items()):
        mf: dict[str, Any] = {}
        mp = e.home_dir / "apps" / nm / "app.json"
        if mp.is_file():
            try:
                loaded = json.loads(mp.read_text("utf-8"))
                if isinstance(loaded, dict):
                    mf = loaded
            except (OSError, json.JSONDecodeError):
                pass
        src = str(m.get("source", "official"))
        source_type = "local" if src == "local" else ("official" if src in ("", "official") else "private")
        roles, acts = mf.get("provides"), mf.get("actions")
        bn[nm] = {
            "name": nm,
            "source": src,
            "source_type": source_type,
            "version": m.get("version", ""),
            "roles": list(roles) if isinstance(roles, (list, tuple)) else [],
            "actions": sorted(acts) if isinstance(acts, dict) else [],
            "description": str(mf.get("summary") or ""),
        }
    pr, hn = sorted({k.split("/", 1)[0] for k in lk["presets"]}), [x["name"] for x in bn.values() if "harness" in x["roles"]]
    apps = [bn[k] for k in sorted(bn)]
    txt = "\n".join(f"{x['name']}\t[{x['source']}]\t{x['version']}\t{','.join(x['roles']) or '-'}" for x in apps) or "no apps installed"
    return {"ok": True, "apps": apps, "preset_providers": pr, "harnesses": hn}, txt
def _run_catalog(rem: list[str]) -> tuple[dict[str, Any], str]:
    p = _AP(prog="delivery-gate catalog")
    sp = p.add_subparsers(dest="action", required=True)
    ps = sp.add_parser("search")
    ps.add_argument("query", nargs="?", default="")
    ps.add_argument("--kind", default=None)
    ps.add_argument("--tag", action="append", default=[])
    ps.add_argument("--source", default=None)
    ps.add_argument("--offline", action="store_true")
    pw = sp.add_parser("show")
    pw.add_argument("name")
    pw.add_argument("--source", default=None)
    pw.add_argument("--kind", choices=("app", "preset"), default=None)
    pw.add_argument("--offline", action="store_true")
    pb = sp.add_parser("browse")
    pb.add_argument("--source", default=None)
    pb.add_argument("--port", type=int, default=0)
    pb.add_argument("--no-open", action="store_true")
    pb.add_argument("--offline", action="store_true")
    n, e = p.parse_args(rem), resolve_cli_env()
    if n.action == "browse":
        info = catalog_server.serve_catalog(e, source_name=n.source, port=n.port, no_open=n.no_open, offline=n.offline)
        return {"ok": True, **info}, f"Catalog browser stopped ({info['url']})"
    if n.action == "search":
        items = catalog.search_catalog(e, n.query, kind=n.kind, tag=n.tag or None, source_name=n.source, offline=n.offline)
        txt = "\n".join(f"{it['item_type']}\t{it['source']}/{it['name']}\t{it['version']}\t{it['summary']}" for it in items) or "no catalog items found"
        return {"ok": True, "items": items, "count": len(items)}, txt
    item = catalog.show_catalog_item(e, n.name, source_name=n.source, kind=n.kind, offline=n.offline)
    hdr = f"{item['source']}/{item['name']} ({item['item_type']}:{item['kind']} {item['version']})\ninstall: {item['install_command']}"
    txt = f"{hdr}\n\n{item['readme_markdown']}" if item["readme_markdown"] else hdr
    return {"ok": True, "item": item, "install_command": item["install_command"], "readme_markdown": item["readme_markdown"]}, txt
def _run_preset(rem):
    p = _mkp("delivery-gate preset", (("list", ()), ("export", ("ref",)), ("import", ("file^", "--name")), ("update", ("?ref", "--source", "--offline!"))))
    p._subparsers._group_actions[0].choices["export"].add_argument("-o", "--output", type=Path, required=True)
    n, e = p.parse_args(rem), resolve_cli_env()
    if n.action == "list":
        return {"ok": True, "presets": mkt.preset_list(e)}, "ok"
    if n.action == "export":
        return {"ok": True, "path": str(mkt.preset_export(e, n.ref, n.output))}, "ok"
    if n.action == "update":
        updated = mkt.update_presets(e, n.ref or None, source_name=n.source, offline=n.offline)
        txt = "\n".join(f"{u['ref']}\t{u['version']}" for u in updated) or "no presets updated"
        return {"ok": True, "updated": updated}, txt
    return {"ok": True, "preset": mkt.preset_import(e, Path(n.file), name=n.name)}, "ok"
_ns = lambda nm, opts, rem: _ao(_AP(prog=f"delivery-gate {nm}"), opts).parse_args(rem)
_run_setup = lambda r: (mkt.run_setup(resolve_cli_env(), source_url=(n := _ns("setup", ("--source", "--harness", "--apps=", "--offline!"), r)).source, apps=tuple(x.strip() for x in n.apps.split(",") if x.strip()), offline=n.offline, **({"harness": n.harness} if n.harness is not None else {})), "ok")
def _run_doctor(rem):
    n = _ns("doctor", ("--project-root^", "--offline!"), rem)
    r = mkt.run_doctor(resolve_cli_env(), project_root=n.project_root or (Path.cwd() if (Path.cwd() / ".delivery-gate" / "config.json").exists() else None))
    return ({**r, "_rc": 1} if not r["ok"] else r), "ok"
_run_upgrade = lambda r: (mkt.upgrade_core_and_apps(resolve_cli_env(), check_only=(n := _ns("upgrade", ("--check!", "--offline!"), r)).check, offline=n.offline), "ok")
def _call_rules_sync(env: cli_env.CliEnv, project_root: Path) -> Any:
    import importlib
    rules_sync = importlib.import_module("runtime.rules_sync")
    fn = rules_sync.sync_project_rules
    params = list(inspect.signature(fn).parameters)
    if params and params[0] in ("project_root", "root", "repo_root"):
        return fn(project_root, env=env) if "env" in params else fn(project_root)
    return fn(env, project_root)
def _maybe_sync_rules(env: cli_env.CliEnv, project_root: Path, *, allow_missing_apps: bool = False) -> dict[str, Any] | None:
    try:
        res = _call_rules_sync(env, project_root)
        return dict(res) if isinstance(res, Mapping) else {"ok": True}
    except ImportError:
        return None
    except (cfg_mod.ConfigError, trust.TrustError, app_host.AppHostError) as err:
        if allow_missing_apps and getattr(err, "code", None) in ("BLOCKED_INFRA", "CONFIG_ERROR") and "missing:" in str(err):
            return {"ok": False, "skipped": True, "warning": str(err)}
        if allow_missing_apps and getattr(err, "code", None) == "BLOCKED_INFRA":
            return {"ok": False, "skipped": True, "warning": str(err)}
        raise
def _run_rules(rem: list[str]) -> tuple[dict[str, Any], str]:
    p = _AP(prog="delivery-gate rules"); sp = p.add_subparsers(dest="action", required=True)
    ps = sp.add_parser("sync"); ps.add_argument("--project-root", type=Path)
    ns, env = p.parse_args(rem), resolve_cli_env()
    rt = Path(ns.project_root).expanduser() if ns.project_root else (cfg_mod.find_project_root(Path.cwd()) or Path.cwd())
    try:
        res = _call_rules_sync(env, rt)
    except ImportError:
        return {"ok": False, "code": "NOT_IMPLEMENTED", "command": "rules sync", "error": "Command 'rules sync' requires runtime.rules_sync (not yet available in this build).", "_rc": 1}, "rules sync unavailable"
    pay = dict(res) if isinstance(res, Mapping) else {"ok": True}; pay.setdefault("ok", True)
    return pay, f"synced rules for {rt}"
def _run_init(rem):
    n = _ns("init", ("--project-root^", "--repo", "--workspace", "--forge", "--default-branch", "--from", "--preset*", "--force!"), rem)
    env = resolve_cli_env()
    root = (n.project_root or Path(".")).resolve()
    res = mkt.init_project_config(
        root,
        repo=n.repo,
        workspace=n.workspace.strip() if n.workspace else None,
        forge=n.forge.strip() if n.forge else None,
        default_branch=n.default_branch,
        presets=tuple(n.preset),
        force=n.force,
        from_path=getattr(n, "from", None),
        env=env,
        sync_rules=False,
    )
    _maybe_sync_rules(env, root, allow_missing_apps=True)
    env_path = root / ".delivery-gate" / ".env"
    req_env = res.get("required_env") or []
    env_pfx = res.get("env_prefixes") or []
    uninstalled = res.get("uninstalled_apps") or []
    lines = [
        f"Initialized {res['path']}",
        f"Create {env_path} for project secrets (gitignored; never commit secrets).",
    ]
    if req_env:
        lines.append(f"Required env vars: {', '.join(req_env)}")
    if env_pfx:
        lines.append(f"Allowed env prefixes: {', '.join(env_pfx)}")
    if not req_env and not env_pfx:
        lines.append("No app env vars required by currently installed manifests.")
    if uninstalled:
        lines.append(f"Uninstalled apps (install to inspect env requirements): {', '.join(uninstalled)}")
    return res, "\n".join(lines)
def _resolve_merge_policy(cfg: Any) -> str:
    apps = getattr(cfg, "apps", ()) or ()
    pb = next((b for b in apps if getattr(b, "enabled", True) and isinstance(getattr(b, "options", None), Mapping) and "merge_policy" in b.options), None)
    if pb is not None and (val := str(pb.options.get("merge_policy") or "auto").strip()):
        return val
    return "auto"
def _lb_gm(cfg, sd):
    def _gm(t, a, ctx):
        if t != "gate_merge": return None
        if type(co := a.get("confirm_owner", False)) is not bool and co is not None: return GD("deny", "bad confirm_owner")
        if co is True:
            rsid, sid = (getattr(ctx, "root_session_id", "") or "").strip(), (getattr(ctx, "session_id", "") or "").strip()
            is_sub = not ctx.is_coordinator and bool(rsid) and bool(sid) and rsid != sid
            return GD("deny", "need coord") if is_sub else GD("ask", f"NEEDS_OWNER #{a.get('pr', '')}".strip())
        if (mp := _resolve_merge_policy(cfg)) != "auto": return GD("ask", mp)
        rp, pn, sha = str(a.get("repo") or cfg.repo).strip(), a.get("pr"), str(a.get("expected_head_sha") or "").strip()
        if not rp or not sha or pn is None or isinstance(pn, bool): return GD("ask", "missing receipt")
        try: pn_int = int(pn)
        except (TypeError, ValueError): return GD("ask", "missing receipt")
        st = StateStore(sd)
        try: ev_r = st.read_eval_receipt(rp, pn_int, sha)
        except Exception: ev_r = None
        if ev_r and ev_r.status == "OK" and ev_r.repo.lower() == rp.lower() and ev_r.pr == pn_int and ev_r.head_sha.lower() == sha.lower():
            return None
        try: r = st.read_receipt(rp, sha)
        except Exception: r = None
        return None if (r and r.status == "OK" and r.repo.lower() == rp.lower() and r.pr == pn_int and r.head_sha.lower() == sha.lower()) else GD("ask", "no receipt")
    return CGR("b-gm", mcp_matcher=_gm)
_ssq = lambda v: ((v.strip(),) if v.strip() else ()) if isinstance(v, str) else (tuple(str(x).strip() for x in v if isinstance(x, str) and str(x).strip()) if isinstance(v, (list, tuple)) else ())
_fs = lambda d, ks: next((str(d[k]).strip() for k in ks if d.get(k) is not None and str(d[k]).strip()), "")
_fv = lambda d, ks, df=None: next((d[k] for k in ks if k in d and d[k] is not None), df)
_GLKS = ("protected_paths", "mcp_tool_suffixes", "mutating_tools", "coordinator_blocked_tools", "exec_tools", "sensitive_keys", "read_only_tools")
_ep_k = lambda d, k, df=(): _ssq(d.get(f"{k}_keys" if k else "keys") or d.get(f"{k}_key" if k else "key") or d.get(k) or df)
def _mrg_v(c: Any, n: Any) -> Any:
  if isinstance(n, Mapping): b = dict(c) if isinstance(c, Mapping) else {}; return {**b, **{k: _mrg_v(b.get(k), v) for k, v in n.items()}}
  if isinstance(n, (list, tuple)): o = list(c) if isinstance(c, (list, tuple)) else ([c] if isinstance(c, str) and c else []); return [*o, *(x for x in n if x not in o)]
  return n
def _load_gm(hd: Path, *, manifests_out: dict[str, dict[str, Any]] | None = None, harness_only: bool = False) -> dict[str, Any]:
  lk = trust.read_apps_lock(hd); m: dict[str, Any] = {**{k: [] for k in _GLKS}, "harness_protected_paths": [], "ask_rules": [], "payload_mapping": {}, "response_mapping": {}, "workspace_id_keys": []}
  for an in sorted(lk.get("apps") or {}):
    if harness_only:
      mp = hd / "apps" / an / "app.json"
      if not mp.is_file(): continue
      try: raw_mf = json.loads(mp.read_text(encoding="utf-8"))
      except (OSError, json.JSONDecodeError): raw_mf = {}
      provs_raw = raw_mf.get("provides") if isinstance(raw_mf, Mapping) else None
      if not isinstance(provs_raw, (list, tuple)) or "harness" not in provs_raw: continue
    mf = trust.load_verified_app_manifest(hd, an, lock_data=lk)
    if manifests_out is not None: manifests_out[an] = mf
    for mt in mf.get("mcp_tools") or ():
      if isinstance(mt, Mapping) and isinstance(tn := mt.get("name"), str) and tn not in m["mcp_tool_suffixes"]:
        m["mcp_tool_suffixes"].append(tn)
    if not isinstance(gd := mf.get("guard"), Mapping): continue
    for k in _GLKS: m[k].extend(x for x in (gd.get(k) or ()) if isinstance(x, str) and x not in m[k])
    if isinstance(provs := mf.get("provides"), (list, tuple)) and "harness" in provs:
      m["harness_protected_paths"].extend(x for x in (gd.get("protected_paths") or ()) if isinstance(x, str) and x not in m["harness_protected_paths"])
    m["ask_rules"].extend((an, dict(r)) for r in (gd.get("ask_rules") or ()) if isinstance(r, Mapping))
    for mk in ("payload_mapping", "response_mapping"):
      if isinstance(mv := gd.get(mk), Mapping): m[mk] = _mrg_v(m[mk], mv)
  m["workspace_id_keys"] = list(_ep_k(m["payload_mapping"], "workspace_id"))
  return m
def _load_mcp_tools(hd: Path) -> tuple[AdapterMcpTool, ...]:
  lk, seen, out = trust.read_apps_lock(hd), {}, []
  for an in sorted(lk.get("apps") or {}):
    for rt in trust.load_verified_app_manifest(hd, an, lock_data=lk).get("mcp_tools") or ():
      tn = str(rt["name"])
      if not tn or tn != tn.strip(): raise trust.TrustError(f"bad mcp tool name: {tn!r}", code="TRUST_ERROR")
      tl = tn.lower()
      if tl in trust.RESERVED_MCP_TOOLS or tl in seen: raise trust.TrustError(f"mcp tool collision: {tn}", code="TRUST_ERROR")
      seen[tl] = an
      out.append(AdapterMcpTool(name=tn, mode=rt["mode"], description=str(rt["description"]).strip(), input_schema=dict(rt["inputSchema"]), app=an, action=str(rt["action"]).strip()))
  return tuple(out)
def _norm_args(d: Mapping[str, Any], pm: Mapping[str, Any]) -> dict[str, Any]:
  ck, pk, o = _ep_k(pm, "command"), _ep_k(pm, "path"), dict(d)
  if ck and not any(k in o for k in ("CommandLine", "commandLine", "command", "cmd")) and (cv := _fv(o, ck)): o["command"] = cv
  if pk and (ep := [str(o[k]) for k in pk if isinstance(o.get(k), str) and o[k].strip()]): o["paths"] = [*(list(o["paths"]) if isinstance(o.get("paths"), list) else []), *ep]
  return o
_CLI_VF = frozenset("--format --source --name --ref --version --project-root --preset-file --repo -o --output --harness --apps --mode --workspace-id --port --kind --tag --pr --task --id --branch --head-sha --holder-session-sha256 --holder --timeout --cwd --reason --default-branch --from --preset --staging-base --range --config --head --base --title --body".split())
_CLI_SS = frozenset({("config", "get"), ("override", "add"), ("workspace", "acquire"), ("workspace", "resume")})
def _cli_cmd(t: str) -> str:
  b = t.replace("\\", "/").rsplit("/", 1)[-1].lower()
  return next((b[:-len(e)] for e in (".exe", ".cmd", ".bat", ".ps1", ".sh", ".py") if b.endswith(e)), b)
def build_cli_guard_rule(*, config_loader: Any = None, enforce_layer_b: bool = True, delivery_gate_action: g_e.GuardAction = "ask", extra_rules: Sequence[CGR] = ()) -> CGR:
  def _ev(_ts: str, tk: Sequence[str], ctx: Any = None) -> GD | None:
    if not tk or _cli_cmd(tk[0]) not in ("pr-gate", "delivery-gate"): return None
    r, pos, sess, has_src, has_help, has_check, i = list(tk[1:]), [], None, False, False, False, 0
    while i < len(r) and (t := r[i]) != "--":
      if t == "--session" and i + 1 < len(r): sess = r[i + 1]; i += 2; continue
      if t == "--source" and i + 1 < len(r): has_src = True; i += 2; continue
      if t in ("-h", "--help"): has_help = True; i += 1; continue
      if t == "--check": has_check = True; i += 1; continue
      if t in _CLI_VF and i + 1 < len(r): i += 2; continue
      if t[:10] == "--session=": sess = t[10:]
      elif t[:9] == "--source=": has_src = True
      elif t[:1] != "-": pos.append(t)
      i += 1
    eff = ((getattr(ctx, "root_session_id", "") or "").strip() or getattr(ctx, "session_id", "")) if ctx else ""
    if sess is not None and eff and sess != eff: return GD("deny", f"foreign --session '{sess}'")
    if has_help: return None
    sub, act, arg2 = (pos[0].lower() if pos else ""), (pos[1].lower() if len(pos) > 1 else ""), (pos[2].lower() if len(pos) > 2 else "")
    trust_ask = (sub == "setup" and has_src) or (sub == "app" and ((act == "source" and arg2 in ("add", "remove")) or act in ("install", "register", "update", "remove"))) or (sub == "preset" and act in ("import", "update")) or (sub == "upgrade" and not has_check)
    if sub == "override" or f"{sub}:{act}" in ("config:set", "breaker:clear") or trust_ask: return GD("ask", f"{_cli_cmd(tk[0])} {sub}")
    if (sub, act) == ("workspace", "run") and "--" in tk and (inner := list(tk[tk.index("--") + 1:])) and ctx is not None:
      if enforce_layer_b and ctx.is_coordinator and g_e._mut(g_e._uk(inner, cli_module_aliases=ctx.cli_module_aliases), has_redirect=g_e._has_redir(g_e._uk_pairs(inner, cli_module_aliases=ctx.cli_module_aliases))) and g_e._cblk(ctx, g_e._lcfg(ctx, config_loader)):
        return GD("deny", "coordinator barrier")
      sd = g_e.evaluate_pre_tool("run_command", {"argv": inner}, ctx, adapter_rules=(rule, *extra_rules), config_loader=config_loader, enforce_layer_b=enforce_layer_b, delivery_gate_action=delivery_gate_action)
      if sd.action == "rewrite" and sd.rewritten_command: return GD("rewrite", sd.reason, shlex.join([*tk[:tk.index("--") + 1], *shlex.split(sd.rewritten_command)]))
      if sd.action != "allow": return sd
    if sess is None and eff and pos and (sub not in SUBCOMMANDS or (sub, act) in _CLI_SS): return GD("rewrite", "--session", shlex.join([*tk, "--session", eff]))
    return None
  rule = CGR("cli-guard", matcher=_ev); return rule
def _epay(pay: dict[str, Any], pm: Mapping[str, Any]) -> tuple[str, str, bool, str, Any]:
  sk, rk = ("session_id", *_ep_k(pm, "session_id")), ("root_session_id", *_ep_k(pm, "root_session_id"))
  ts = pm.get("tool_call") or pm.get("tool_call_key")
  tck, tcn, tca = (_ep_k(ts, ""), _ep_k(ts, "name", ("name",)), _ep_k(ts, "args", ("args",))) if isinstance(ts, Mapping) else (_ssq(ts), _ssq(pm.get("tool_call_name_key") or pm.get("tool_call_name_keys") or "name"), _ssq(pm.get("tool_call_args_key") or pm.get("tool_call_args_keys") or "args"))
  tnk, tak = ("tool_name", *_ep_k(pm, "tool_name")), ("args", *(_ep_k(pm, "tool_args") or _ep_k(pm, "args")))
  tc = next((pay[k] for k in tck if isinstance(pay.get(k), Mapping)), None) if tck else None
  tn, ta = (_fs(tc, tcn), _fv(tc, tca, {})) if tc is not None else (_fs(pay, tnk), _fv(pay, tak, {}))
  mw = pm.get("mcp_wrapper") if isinstance(pm.get("mcp_wrapper"), Mapping) else {}
  mwt = _ep_k(mw, "tool") or _ep_k(pm, "mcp_wrapper_tool")
  if mwt and tn in mwt and isinstance(ta, Mapping):
    ia = _fv(ta, _ep_k(mw, "args") or _ep_k(pm, "mcp_args") or ("Arguments", "arguments"), {})
    if isinstance(ia, str):
      with contextlib.suppress(ValueError):
        if isinstance(p := json.loads(ia), dict): ia = p
    tn, ta = "call_mcp_tool", {"ToolName": _fs(ta, _ep_k(mw, "name") or _ep_k(pm, "mcp_name") or ("ToolName", "tool_name", "name")), "Arguments": _norm_args(ia, pm) if isinstance(ia, Mapping) else ia}
  elif isinstance(ta, Mapping): ta = _norm_args(ta, pm)
  return _fs(pay, sk), _fs(pay, rk), bool(pay.get("is_coordinator")), tn, ta
def _mdec(a: str, ph: str, rm: Mapping[str, Any]) -> str:
  if not rm: return a
  s = rm.get("check") or rm.get("pre_tool") if ph == "check" else rm.get("stop")
  t = s if isinstance(s, Mapping) else ({k: v for k, v in rm.items() if isinstance(v, str) and not k.startswith("stop_")} if ph == "check" else {k[5:]: v for k, v in rm.items() if k.startswith("stop_") and isinstance(v, str)})
  return str(t.get(a, a))
def _ask_rules(rules: Sequence[tuple[str, Mapping[str, Any]]]) -> list[CGR]:
  out = []
  for i, (an, rl) in enumerate(rules):
    rn = str(rl.get("id") or rl.get("name") or f"{an}:ask:{i}"); act, rsn = str(rl.get("action") or "ask").strip(), str(rl.get("reason") or rn)
    tools = {*_ssq(rl.get("tool") or rl.get("tool_name")), *_ssq(rl.get("tools"))}
    rp = rl.get("command_prefix") or rl.get("tokens_prefix") or rl.get("prefix")
    pfx = [x.lower() for x in (rp.split() if isinstance(rp, str) else _ssq(rp))]
    pat = rl.get("pattern") or rl.get("regex") or rl.get("command_regex")
    rx = re.compile(str(pat), re.I if rl.get("ignore_case") else 0) if isinstance(pat, str) and pat else None
    cont = _ssq(rl.get("tokens_contains") or rl.get("contains")); hc = bool(pfx or rx or cont)
    def _m(ts, tk, _c=None, *, _t=tools, _p=pfx, _r=rx, _k=cont, _a=act, _s=rsn, _hc=hc):
      if (_t and ts not in _t) or (not _hc and not _t): return None
      if not _hc: return GD(_a, _s)
      j = " ".join(tk)
      return GD(_a, _s) if (not _p or [t.lower() for t in tk[:len(_p)]] == _p) and (not _r or _r.search(j)) and (not _k or all(c in tk or c in j for c in _k)) else None
    out.append(CGR(rn, matcher=_m, mcp_matcher=(lambda ts, _a, _c=None, _t=tools, _ac=act, _s=rsn: GD(_ac, _s) if ts in _t else None) if (tools and not hc) else None))
  return out
def _is_safe_regular_file(path: Path, *, base: Path | None = None) -> bool:
  if base is not None and path.is_relative_to(base):
    cur = path
    while cur != base and cur != cur.parent:
      if is_path_link(cur): return False
      cur = cur.parent
    return path.is_file()
  if is_path_link(path): return False
  if path.parent != path and is_path_link(path.parent): return False
  return path.is_file()
def _harness_rule_patterns(home_dir: Path | None) -> list[str]:
  if home_dir is None: return []
  out: list[str] = []
  with contextlib.suppress(trust.TrustError, OSError, json.JSONDecodeError):
    lk = trust.read_apps_lock(home_dir)
    for an in sorted(lk.get("apps") or {}):
      mf = trust.load_verified_app_manifest(home_dir, an, lock_data=lk)
      provs = mf.get("provides")
      if not isinstance(provs, (list, tuple)) or "harness" not in provs: continue
      if not isinstance(gd := mf.get("guard"), Mapping): continue
      for p in gd.get("protected_paths") or ():
        if isinstance(p, str) and p not in out: out.append(p)
  return out
def _project_rule_candidates(app_name: str, patterns: Sequence[str]) -> list[str]:
  out: list[str] = []
  for pat in patterns:
    if not isinstance(pat, str): continue
    norm = re.sub(r"^(?:\./)+", "", pat.strip().replace("\\", "/"))
    if not norm or norm.startswith(("/", "~")) or norm.endswith("/") or "**" in norm or "*" not in norm: continue
    if ".." in norm.split("/"): continue
    rel = norm.replace("*", app_name)
    if rel not in out: out.append(rel)
  return out
def _project_slug_for_hint(project_root: Path, repo: str = "") -> str:
  try:
    from runtime import rules_sync
    return rules_sync.project_slug(project_root, repo=repo)
  except ImportError:
    resolved = str(Path(project_root).expanduser().resolve(strict=False))
    digest = hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:8]
    try: base = _slug(repo.strip() or Path(project_root).name or "project")
    except Exception: base = "project"
    return f"{base}--{digest}"
def _rule_hint_path(app_name: str, project_root: Path | None, home_dir: Path | None, *, rule_patterns: Sequence[str] | None = None, repo: str = "") -> str | None:
  if not (an := str(app_name or "").strip()): return None
  pats = list(rule_patterns) if rule_patterns is not None else _harness_rule_patterns(home_dir)
  if project_root is not None:
    for rel in _project_rule_candidates(an, pats):
      if _is_safe_regular_file(project_root / rel, base=project_root): return rel
    if home_dir is not None and (rd := _home_rules_dir(home_dir)):
      rd_path = Path(rd)
      if not is_path_link(rd_path):
        slug = _project_slug_for_hint(project_root, repo=repo)
        if _is_safe_regular_file(t2_cand := rd_path / slug / f"dg-{an}.md", base=rd_path):
          return str(t2_cand)
  if home_dir is not None and _is_safe_regular_file(cand := home_dir / "apps" / an / "AGENTS.md", base=home_dir):
    return str(cand)
  return None
def _wrap_guard_rule_with_hint(rule: CGR, project_root: Path | None, home_dir: Path | None, *, rule_patterns: Sequence[str] | None = None, repo: str = "") -> CGR:
  if not rule.name.endswith(":guard"): return rule
  an = rule.name[:-6]
  def _add(dec: GD | None) -> GD | None:
    if dec is None or dec.action not in ("deny", "ask"): return dec
    if not (hint := _rule_hint_path(an, project_root, home_dir, rule_patterns=rule_patterns, repo=repo)) or hint in dec.reason: return dec
    return GD(dec.action, f"{dec.reason} ({hint})" if dec.reason else hint, dec.rewritten_command, dec.rewritten_args)
  mo, mmo = rule.matcher, rule.mcp_matcher
  return CGR(
    rule.name,
    matcher=(lambda ts, vs, ctx=None: _add(mo(ts, vs, ctx) if g_e._takes_ctx(mo) else mo(ts, vs))) if mo is not None else None,
    mcp_matcher=(lambda ts, a, ctx=None: _add(mmo(ts, a, ctx) if g_e._takes_ctx(mmo) else mmo(ts, a))) if mmo is not None else None,
  )
def _home_rules_dir(home_dir: Path) -> str | None:
  try:
    from runtime import rules_sync
    rd = rules_sync.load_home_config(home_dir).get("rules_dir")
    return str(rd) if isinstance(rd, str) and rd else None
  except ImportError:
    hc = home_dir / "config.json"
    trust._no_sym(home_dir)
    trust._no_sym(hc)
    if not hc.exists(): return None
    trust.assert_trusted_path(hc, home_dir=home_dir)
    with contextlib.suppress(OSError, json.JSONDecodeError):
      if isinstance(raw := json.loads(hc.read_text(encoding="utf-8")), Mapping) and isinstance(rd := raw.get("rules_dir"), str) and rd.strip():
        return str(Path(rd.strip()).expanduser())
    return None
_GUARD_STOP_STATUS_TIMEOUT = 3.5


def _workspace_status_with_timeout(ws: Any, project_root: Path, timeout: float) -> list[Any]:
  fn = ws.status
  try:
    params = inspect.signature(fn).parameters
  except (TypeError, ValueError):
    params = {}
  if "timeout" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
    return list(fn(project_root, timeout=timeout))
  return list(fn(project_root))


def _unwrap_tool_args(tn: str, ta: Any) -> Mapping[str, Any] | None:
  if not isinstance(ta, Mapping): return None
  if tn == "call_mcp_tool":
    inner = ta.get("Arguments") if isinstance(ta.get("Arguments"), Mapping) else ta.get("arguments")
    if isinstance(inner, Mapping): return inner
  return ta
def _extract_ws_id(pay: Mapping[str, Any], tn: str, ta: Any, ws_keys: Sequence[str]) -> str:
  keys = tuple(ws_keys) or ("workspace_id",)
  uargs = _unwrap_tool_args(tn, ta)
  if uargs is not None and (v := _fs(uargs, keys)): return v
  if isinstance(ta, Mapping) and ta is not uargs and (v := _fs(ta, keys)): return v
  return _fs(pay, ("workspace_id",))
def _extract_rel_paths(tn: str, ta: Any, roots: Sequence[Path], cwd: Path | None) -> list[str]:
  if (uargs := _unwrap_tool_args(tn, ta)) is None: return []
  raw_ps: list[str] = []
  for k in g_e._PKEYS:
    if isinstance(v := uargs.get(k), str) and v.strip(): raw_ps.append(v.strip())
  for lk in ("paths", "Includes", "includes"):
    if isinstance(pa := uargs.get(lk), (list, tuple)):
      raw_ps.extend(str(p).strip() for p in pa if isinstance(p, str) and str(p).strip())
    elif isinstance(pa, str) and pa.strip(): raw_ps.append(pa.strip())
  if not raw_ps: return []
  res_roots = [r.resolve(strict=False) for r in roots if r is not None]
  out: list[str] = []
  for raw in dict.fromkeys(raw_ps):
    p = Path(raw).expanduser()
    if p.is_absolute():
      rp = p.resolve(strict=False)
      for rr in res_roots:
        if rp == rr or rr in rp.parents:
          if (rel := rp.relative_to(rr).as_posix()) and rel != "." and rel not in out: out.append(rel)
          break
      continue
    matched = False
    if cwd is not None:
      cp = (cwd / p).resolve(strict=False)
      for rr in res_roots:
        if cp == rr or rr in cp.parents:
          if (rel := cp.relative_to(rr).as_posix()) and rel != "." and rel not in out: out.append(rel)
          matched = True; break
    if not matched:
      rel = re.sub(r"^(?:\./)+", "", raw.replace("\\", "/")).lstrip("/")
      if rel and rel != "." and not rel.startswith("../") and rel not in out: out.append(rel)
  return out
def _call_bld(bld: Any, lc: Any, env: Any, **kw: Any) -> Any:
  try: return bld(lc, env, **kw)
  except TypeError:
    if kw.get("workspace_only"):
      try: return bld(lc, env, offline=kw.get("offline", True), workspace_only=True)
      except TypeError: pass
    return bld(lc, env, offline=kw.get("offline", True))


def _resolve_lease_root(lease: Any, cur_rt: Path, cur_cfg: Any, ftr: Any, env: Any, v_mfs: Mapping[str, Any]) -> Path | None:
  for cand in (getattr(lease, "workspace_path", None), getattr(lease, "project_root", None)):
    if not cand: continue
    cp = Path(cand)
    if str(cp) == "." or not cp.exists(): continue
    if (found := ftr(cp)) is not None: return found
  lease_repo = str(getattr(lease, "repo", "") or "").strip()
  cur_repo = str(getattr(cur_cfg, "repo", "") or "").strip()
  if lease_repo and cur_repo and lease_repo.lower() != cur_repo.lower():
    sib = cur_rt.parent / lease_repo.rsplit("/", 1)[-1]
    if sib.is_dir() and (found := ftr(sib)) is not None:
      with _sup(Exception):
        scfg = _lgc(found, env, v_mfs, ensure_apps=False)
        if str(getattr(scfg, "repo", "") or "").strip().lower() == lease_repo.lower():
          return found
  return None


def _guard_needs_tickets(
  apps_seq: Sequence[Any],
  am: Mapping[str, str],
  v_mfs: dict[str, dict[str, Any]],
  home_dir: Path,
  lk: Mapping[str, Any],
  ts_norm: str,
  cmd_segs: Sequence[Sequence[str]],
) -> bool:
  for b in apps_seq:
    if not getattr(b, "enabled", True) or "guard" not in getattr(b, "provides", ()): continue
    an = am.get(b.app, b.app)
    mf = v_mfs.get(an)
    if mf is None and an in (lk.get("apps") or {}):
      with _sup(Exception):
        mf = trust.load_verified_app_manifest(home_dir, an, lock_data=lk)
        v_mfs[an] = mf
    if not isinstance(mf, Mapping): continue
    gd = mf.get("guard")
    if not isinstance(gd, Mapping) or gd.get("needs_tickets") is not True: continue
    if app_host._guard_matches_triggers(mf, ts_norm, cmd_segs):
      return True
  return False


def _resolve_guard_trackers(cfg_obj: Any, pts: Any, am: Mapping[str, str]) -> tuple[Any, ...]:
  if pts is None: return ()
  if pts.trackers: return tuple(pts.trackers)
  if pts.app_host is None or cfg_obj is None: return ()
  return tuple(
    pts.app_host.tracker_adapter(am.get(b.app, b.app), b.options, binding_id=b.id)
    for b in cfg_obj.apps
    if b.enabled and "tracker" in b.provides and am.get(b.app, b.app) in am
  )


def _run_guard(rem):
  ns,pay=_mkp("delivery-gate guard",[(a,("--stdin-json!",))for a in("check","stop","resolve-root")]).parse_args(rem),json.loads(sys.stdin.read()or"{}")
  if not isinstance(pay, dict): raise ValueError("object required")
  env, g = cli_env.resolve_cli_env(), pay.get; cwd = Path(str(g("cwd"))).expanduser() if isinstance(g("cwd"), str) and g("cwd").strip() else None
  v_mfs: dict[str, dict[str, Any]] = {}
  gm = _load_gm(env.home_dir, manifests_out=v_mfs, harness_only=(ns.action == "stop")); sid, rsid, ic, tn, ta = _epay(pay, gm["payload_mapping"])
  hd,sd,bld,ftr,rkf=env.home_dir,env.state_dir,cli_env.build_runtime_adapters,g_e.find_target_root,g_e._root_key
  vpr=ftr(Path(rpr).expanduser())if not cwd and(rpr:=str(g("project_root")or"").strip())else None
  st = StateStore(env.state_dir)
  cfgs,adps,wrm,mka={},{},{},("core.cli","runtime.cli")
  ts_norm, cmd_segs, is_mut_file, is_mut_call, is_cbt = "", (), False, False, False
  try:
    def _cf(rt):
      if rt is None:
        ex,wrs=[*bax,*t2r],()if g_e._in(rkf(sd),rkf(hd))else(str(sd/"worktrees"),)
        rls=[build_cli_guard_rule(enforce_layer_b=0,delivery_gate_action="allow",extra_rules=ex),*ex]
        return g_e.GuardContext(sid,ic,None,sd,cwd,(),_u(bp),15.0,hd,rsid,cli_module_aliases=mka,writable_roots=wrs,protected_env_vars=("DELIVERY_GATE_HOME","PR_GATE_STATE_DIR"),**{k:tuple(gm[k])for k in _GLKS[1:]}),rls,None,0
      rk=rkf(rt);lc=cfgs[rk]=cfgs.get(rk)or _lgc(rt,env,v_mfs,ensure_apps=False)
      pts=adps[rk]=adps.get(rk)or _call_bld(bld,lc,env,offline=True,guard_only=True,ensure_apps=False,verified_manifests=v_mfs)
      ws = pts.workspace if pts else None
      ws_id = _extract_ws_id(pay, tn, ta, gm["workspace_id_keys"])
      resolved_ws_id, branch, ws_path, cached_leases = ws_id, "", None, None
      need_ws_status = bool(ws_id or is_mut_call)
      if ws and rt and need_ws_status:
        with contextlib.suppress(Exception):
          leases_raw = ws.status(rt, workspace_id=ws_id or None)
          leases = list(leases_raw) if isinstance(leases_raw, Sequence) and not isinstance(leases_raw, (str, bytes)) else []
          cached_leases = leases
          matched_lease = None
          if ws_id:
            matched_lease = next((ls for ls in leases if getattr(ls, "workspace_id", "") == ws_id), None)
          else:
            eff_sha = hashlib.sha256(eff_sid.encode("utf-8")).hexdigest() if eff_sid else ""
            active_ls = [ls for ls in leases if getattr(ls, "state", "active") not in ("parked", "released")]
            if eff_sha:
              matched_lease = next((ls for ls in active_ls if getattr(ls, "holder", "") == eff_sid or str(getattr(ls, "session_sha256", "")).lower() == eff_sha), None)
            if matched_lease is None and cwd is not None:
              gr = cwd.resolve(strict=False)
              matched_lease = next((ls for ls in active_ls if getattr(ls, "workspace_path", None) and (gr == (wp := ls.workspace_path.resolve(strict=False)) or wp in gr.parents)), None)
          if matched_lease is not None:
            resolved_ws_id = ws_id or str(getattr(matched_lease, "workspace_id", "") or "").strip()
            branch = str(getattr(matched_lease, "branch", "") or "").strip()
            ws_path = getattr(matched_lease, "workspace_path", None)
            if (lease_rt := _resolve_lease_root(matched_lease, rt, lc, ftr, env, v_mfs)) is not None and rkf(lease_rt) != rk:
              rt, rk = lease_rt, rkf(lease_rt)
              lc = cfgs[rk] = cfgs.get(rk) or _lgc(rt, env, v_mfs, ensure_apps=False)
              pts = adps[rk] = adps.get(rk) or _call_bld(bld, lc, env, offline=True, guard_only=True, ensure_apps=False, verified_manifests=v_mfs)
              ws = (pts.workspace if pts else None) or ws
      _rhead=_mk_rhead(rt,pts,cached_leases=cached_leases)
      dyn_wrs = wrm[rk] if rk in wrm else (_ws_wrs(pts, rt) if (need_ws_status or is_cbt) else ())
      wrs=(*_swrs(lc,env),*dyn_wrs)
      if not branch and need_ws_status:
        branch = _rhead(ws_path or cwd or rt)
      rel_roots = [*( [ws_path] if ws_path else [] ), *(Path(w) for w in wrs), *( [rt] if rt else [] )]
      rel_paths = _extract_rel_paths(tn, ta, rel_roots, cwd)
      task_id = str(g("task_id") or "").strip()
      lk = trust.read_apps_lock(env.home_dir) if env.home_dir.is_dir() else {"apps": {}, "presets": {}}
      am = cli_env._aliases(env.home_dir, lock_data=lk, manifests=v_mfs) if lk.get("apps") else {}
      need_tks_pre = bool(is_mut_file and lc and _guard_needs_tickets(lc.apps, am, v_mfs, env.home_dir, lk, ts_norm, cmd_segs))
      guard_trackers = _resolve_guard_trackers(lc, pts, am) if (need_tks_pre and branch) else ()
      tracker_refs: list[tuple[Any, list[Any]]] = []
      if lc and guard_trackers and branch:
        tr_by_id = {b.id: b for b in lc.apps if "tracker" in b.provides}
        for tr in guard_trackers:
          with contextlib.suppress(Exception):
            tid = str(getattr(tr, "id", "") or "").strip()
            tb = tr_by_id.get(tid)
            t_opts = {**dict(getattr(tr, "options", {}) or {}), **(dict(tb.options) if tb else {})}
            refs = list(tr.extract_refs(branch, options=t_opts or None))
            if refs:
              tracker_refs.append((tr, refs))
              if not task_id: task_id = str(getattr(refs[0], "key", "") or "").strip()
      eff_cfg = lc
      if lc is not None:
        eff_cfg, _ = cfg_mod.resolve_effective_config(lc, changed_files=rel_paths or None, task_id=task_id or None, session_id=eff_sid or None, head_ref=branch or None, workspace=ws)
      active_roles = cfg_mod.effective_roles_dict(eff_cfg) if eff_cfg is not None else {}
      tickets: tuple[Mapping[str, Any], ...] = ()
      need_tks_eff = bool(is_mut_file and eff_cfg and _guard_needs_tickets(eff_cfg.apps, am, v_mfs, env.home_dir, lk, ts_norm, cmd_segs))
      if eff_cfg is not None and need_tks_eff and tracker_refs and active_roles.get("tracker", {}).get("enabled") is True:
        eff_tr_by_id = {b.id: b for b in eff_cfg.apps if "tracker" in b.provides}
        en_tr_bs = [b for b in eff_cfg.apps if "tracker" in b.provides and b.enabled]
        active_trefs: list[tuple[Any, list[Any], dict[str, Any]]] = []
        for tr, refs in tracker_refs:
          tid = str(getattr(tr, "id", "") or "").strip()
          tb = eff_tr_by_id.get(tid)
          if tb is not None and not tb.enabled: continue
          if tb is None and eff_tr_by_id and not en_tr_bs: continue
          t_opts = {**dict(getattr(tr, "options", {}) or {}), **(dict(tb.options) if tb else {})}
          active_trefs.append((tr, refs, t_opts))
        if active_trefs:
          tkey = hashlib.sha256(f"{eff_cfg.repo}\n{resolved_ws_id}\n{branch}\n{task_id}".encode("utf-8")).hexdigest()
          tcache_path = st.state_dir / "tracker-tickets" / f"{tkey}.json"
          cached_t: dict[str, Any] | None = None
          with contextlib.suppress(OSError, json.JSONDecodeError, StateStoreError):
            cached_t = st._r(tcache_path)
          if isinstance(cached_t, dict) and cached_t.get("workspace_id") == resolved_ws_id and cached_t.get("branch") == branch and cached_t.get("task_id") == task_id and isinstance(cached_t.get("tickets"), list):
            tickets = tuple(dict(t) for t in cached_t["tickets"] if isinstance(t, Mapping))
          else:
            fetched: list[dict[str, Any]] = []
            any_infra = False
            for tr, refs, t_opts in active_trefs:
              if not callable(getattr(tr, "get_tickets", None)): continue
              try:
                tv = tr.get_tickets(refs, options=t_opts or None)
              except Exception:
                any_infra = True; continue
              stv = getattr(tv, "status", None)
              if stv == "BLOCKED_INFRA" or str(getattr(tv, "state", "") or "").strip().lower() == "infra_error":
                any_infra = True; continue
              for tk in (getattr(tv, "tickets", ()) or ()):
                if isinstance(tk, Mapping): fetched.append(dict(tk))
            tickets = tuple(fetched)
            if not any_infra:
              with contextlib.suppress(OSError, StateStoreError):
                st._w(tcache_path, {"schema": 1, "workspace_id": resolved_ws_id, "branch": branch, "task_id": task_id, "tickets": fetched})
      cfg_gp = [x for b in (eff_cfg.apps if eff_cfg else ()) if b.enabled and isinstance(rgp := b.options.get("guard_protected_paths"), (list, tuple)) for x in rgp if isinstance(x, str) and x]
      prot=_u((*bp,*cfg_gp));stgs=[*([eff_cfg.default_branch]if eff_cfg.default_branch else()),*(sb for rp,sb in rcs if not eff_cfg.repo or rp==eff_cfg.repo)]
      ldr_fn=lambda x,_rk=rk,_lc=lc:_lc if rkf(Path(x))==_rk else _lgc(Path(x),env,v_mfs,ensure_apps=False)
      if pts and eff_cfg is not None:
        if pts.app_host is not None:
          eff_guard_bindings = [replace(b, app=am.get(b.app, b.app)) for b in eff_cfg.apps if b.enabled and "guard" in b.provides and am.get(b.app, b.app) in am]
          app_guards = pts.app_host.collect_guard_rules(eff_guard_bindings, tool_name=ts_norm, command_segments=cmd_segs, manifests=v_mfs) if eff_guard_bindings else ()
        else:
          raw_guards = pts.guard_rules if pts.guard_rules else ((*(ws.guard_rules() if ws else ()), *(pts.forge.guard_rules() if pts.forge else ())))
          eff_by_app: dict[str, list[Any]] = {}
          for b in eff_cfg.apps:
            eff_by_app.setdefault(am.get(b.app, b.app), []).append(b)
            eff_by_app.setdefault(b.app, []).append(b)
          app_guards = tuple(r for r in raw_guards if not (r.name.endswith(":guard") and (an := r.name[:-6]) in eff_by_app and not any(b.enabled for b in eff_by_app[an])))
      else:
        app_guards = ()
      wrapped_guards = [_wrap_guard_rule_with_hint(r, rt or cwd, env.home_dir, rule_patterns=gm["harness_protected_paths"], repo=eff_cfg.repo if eff_cfg else "") for r in app_guards]
      extra = [*_ask_rules(gm["ask_rules"]), *wrapped_guards, *([_lb_gm(eff_cfg, env.state_dir)] if eff_cfg else ())]
      rls = [build_cli_guard_rule(config_loader=ldr_fn, enforce_layer_b=bool(lc), delivery_gate_action="ask" if lc else "allow", extra_rules=extra), *extra]
      ws_app = next((b.app for b in eff_cfg.apps if b.enabled and "workspace" in b.provides), "") if eff_cfg else ""
      ws_hint = (_rule_hint_path(ws_app, rt or cwd, env.home_dir, rule_patterns=gm["harness_protected_paths"], repo=eff_cfg.repo if eff_cfg else "") or "") if ws_app else ""
      ctx = g_e.GuardContext(sid, ic, rt if lc else None, env.state_dir, cwd, tuple(dict.fromkeys(stgs)), prot, home_dir=env.home_dir, root_session_id=rsid, cli_module_aliases=("core.cli", "runtime.cli"), writable_roots=tuple(dict.fromkeys(wrs)), protected_env_vars=("DELIVERY_GATE_HOME", "PR_GATE_STATE_DIR"), resolve_head_branch=_rhead, workspace_rule_hint=ws_hint, workspace_id=resolved_ws_id, branch=branch, task_id=task_id, active_roles=active_roles, tickets=tickets, **{k: tuple(gm[k]) for k in _GLKS[1:]})
      return ctx, rls, ldr_fn, True
    if ns.action!="stop":
      if ns.action=="check"and not tn:return{"ok":True,"action":"deny","decision":"deny","reason":"missing tool_name"},"deny"
      _pl=lambda wrs=(),fb=None:g_e.extract_guard_targets(tn,ta,cwd=cwd,project_root=vpr,writable_roots=wrs,fallback_root=fb or vpr,mcp_tool_suffixes=gm["mcp_tool_suffixes"],cli_module_aliases=mka)
      plan=_pl()
      if plan.has_ungated_paths and(fb:=plan.cwd_root or vpr):
        fk,fc,ce=rkf(fb),None,(cfg_mod.ConfigError,trust.TrustError,OSError)
        with _sup(*ce):fc=_lgc(fb,env,v_mfs,ensure_apps=False)
        if fc:
          cfgs[fk],sw,now=fc,_swrs(fc,env),time.monotonic()
          wk,dyn=(fk,str(hd),str(sd),*_cst(fb),id(bld)),None
          with _G_LK:
            if(wh:=_G_WR.get(wk))and wh[2]is bld and now-wh[0]<_G_TTL:dyn=wh[1]
          cw=_u((*sw,*(dyn or())))
          _hit=lambda wrs:bool(wrs)and any(ftr(p,cwd=cwd or vpr,writable_roots=wrs,fallback_root=fb)for p,r in plan.path_roots if not r)
          ok_w=_hit(cw)
          if not ok_w and dyn is None and ns.action=="check"and any(b.enabled and"workspace"in b.provides for b in fc.apps):
            fp=None
            try:
              fp=_call_bld(bld,fc,env,offline=True,workspace_only=True,ensure_apps=False,verified_manifests=v_mfs);dw=_ws_wrs(fp,fb)
              with _G_LK:_cput(_G_WR,wk,(time.monotonic(),dw,bld))
              cw=_u((*sw,*dw))
              if(ok_w:=_hit(cw)):adps[fk],wrm[fk],fp=fp,dw,None
            except(*ce,app_host.AppHostError):pass
            finally:_cp(fp)
          if ok_w:plan=_pl(cw,fb)
      if ns.action=="resolve-root":
        p=plan;tr=[str(x)for x in p.target_roots];po=tr[0]if len(tr)==1 else None;eb=p.enforce_layer_b
        return{"ok":True,"project_root":po,"target_roots":tr,"cwd_root":str(p.cwd_root)if p.cwd_root else None,"enforce_layer_b":eb,"has_explicit_paths":p.has_explicit_paths,"multi_root":len(tr)>1,"mode":"layer_b"if eb else"layer_a_only"},po or"none"
      t2,rcs,rd=_home_rules_dir(hd),[],st.receipts_dir
      bp,bax,mt_s=(*gm["protected_paths"],*([t2]if t2 else())),_ask_rules(gm["ask_rules"]),g_e._s3(gm["mutating_tools"])
      ts_norm, _, _, _ = g_e.unwrap_mcp_call(tn, ta, mcp_tool_suffixes=gm["mcp_tool_suffixes"])
      cmd_segs = tuple(tuple(s.tokens) for s in plan.segments if s.tokens)
      is_mut_file = ts_norm in mt_s
      is_mut_call = is_mut_file or any(g_e._mut(s.tokens, has_redirect=s.has_redirect) for s in plan.segments)
      is_cbt = ts_norm in g_e._s3(gm["coordinator_blocked_tools"])
      for sp in(sorted(rd.glob("staging-*.json"))if rd.is_dir()else()):
        with _sup(OSError,json.JSONDecodeError,StateStoreError):
          if _is(rs:=st._r(sp),dict)and _is(sb:=rs.get("staging_branch"),str)and sb.strip():rcs+=[(rs.get("repo"),sb.strip())]
      t2r=[CGR("t2",lambda ts,tk,c=None:g_e._cperim(tk,1,replace(c,project_root=None,staging_branches=(),protected_paths=(t2,)),dg_action="allow")if c and tk and(g_e._mut(tk)if _is(tk,g_e._Seg)else ts in mt_s)else None)]if t2 else[]
      eff_sid=(rsid or sid).strip()
      d=g_e.evaluate_pre_tool_by_targets(tn,ta,plan,_cf,cwd=cwd or vpr)
      return {"ok": True, "action": d.action, "decision": _mdec(d.action, "check", gm["response_mapping"]), "reason": d.reason, **({"rewritten_command": d.rewritten_command} if d.rewritten_command else {}), **({"rewritten_args": dict(d.rewritten_args)} if d.rewritten_args else {})}, d.action
    has_events=_is(g("events"),list);rt=ftr(cwd)if cwd else vpr
    lc=None if has_events or not rt else _lgc(rt,env,v_mfs,ensure_apps=False);pts=adps.setdefault("_stop",_call_bld(bld,lc,env,offline=True,workspace_only=True,ensure_apps=False,verified_manifests=v_mfs))if lc else None
    eff, sha = rsid or sid, str(g("head_sha") or "")
    if has_events:
      evs = [g_e.SessionLeaseEvent(str(e.get("workspace_id") or ""), str(e.get("action") or "acquire"), str(e.get("stop_status") or "")) for e in g("events") if isinstance(e, dict)]
    elif pts and pts.workspace and rt is not None:
      try:
        leases = _workspace_status_with_timeout(pts.workspace, rt, _GUARD_STOP_STATUS_TIMEOUT)
      except (app_host.AppHostError, TimeoutError, OSError) as err:
        ds = _mdec("allow", "stop", gm["response_mapping"])
        return {"ok": True, "action": "allow", "decision": ds, "reason": f"warning: workspace status unavailable ({err})"}, ds
      evs = [g_e.SessionLeaseEvent(l.workspace_id, "acquire", "") for l in leases if l.state not in ("parked", "released") and (not eff or l.holder == eff or l.session_sha256.lower() == hashlib.sha256(eff.encode()).hexdigest())]
    else:
      evs = []
    rp = st.state_dir / "stop-retries" / f"{_slug(eff or 'anon')}.json"
    cnts = {(e.workspace_id, sha): int((((st._r(rp) or {}).get("counts") or {}) if rp.is_file() else {}).get(f"{e.workspace_id}|{sha}", 0)) for e in evs}
    d = g_e.evaluate_stop(eff, evs, retry_counts=cnts, head_sha=sha, max_retries=int(g("max_retries", 3)))
    if evs and cnts: st._w(rp, {"schema": 1, "counts": {f"{w}|{s}": v for (w, s), v in cnts.items()}})
    ds = _mdec(d.action, "stop", gm["response_mapping"]); return {"ok": True, "action": d.action, "decision": ds, "reason": d.reason}, ds
  finally:
    for b in adps.values(): _cp(b)
def _cst(r):
  try:s=(r/".delivery-gate"/"config.json").stat();return s.st_mtime_ns,s.st_size
  except OSError:return(-1,-1)
def _cput(d,k,v):len(d)>=128 and d.pop(next(iter(d)));d[k]=v
def _lgc(r,e,vm=None,*,ensure_apps:bool=True):
  k,ldr,now=(g_e._root_key(r),str(e.home_dir),*_cst(r)),cli_env.load_project_config,time.monotonic()
  with _G_LK:
    if(c:=_G_CFG.get(k))and c[2]is ldr and now-c[0]<_G_TTL:return c[1]
  try:cfg=ldr(r,e,offline=1,ensure_apps=ensure_apps,verified_manifests=vm)
  except TypeError:
    try:cfg=ldr(r,e,offline=1,verified_manifests=vm)
    except TypeError:cfg=ldr(r,e,offline=1)
  with _G_LK:_cput(_G_CFG,k,(now,cfg,ldr))
  return cfg
def _swrs(c,e):
  o=[str(e.state_dir/"worktrees")]
  for b in c.apps:
    if b.enabled and _is(op:=b.options,Mapping):
      if _is(w:=op.get("worktrees_dir"),str)and(w:=w.strip()):o+=[w]
      if _is(ws:=op.get("writable_roots"),_LT):o+=[x for r in ws if _is(r,str)and(x:=r.strip())]
  return _u(o)
def _ws_wrs(pts,rt):
  with _sup(Exception):
    if pts and pts.workspace and _is(rs:=pts.workspace.writable_roots(rt),_LT):return _u(s if Path(s).expanduser().is_absolute()else g_e._ap(s,rt)for p in rs if(s:=str(p).strip()))
  return()
def _mk_rhead(rt,pts,*,cached_leases=None):
  def _rhead(gd):
    if not gd:return""
    with _sup(Exception):
      if pts and pts.workspace:
        gr=gd.resolve(strict=0)
        lss = cached_leases if cached_leases is not None else pts.workspace.status(rt)
        for ls in lss:
          if ls.workspace_path and ls.branch and(gr==(wr:=ls.workspace_path.resolve(strict=0))or wr in gr.parents):return ls.branch.strip()
    with _sup(Exception):
      if(p:=subprocess.run(["git","-C",str(gd),"rev-parse","--abbrev-ref","HEAD"],capture_output=1,text=1,timeout=2,check=0)).returncode==0:return""if(s:=p.stdout.strip())=="HEAD"else s
    return""
  return _rhead
def _run_config(rem: list[str]) -> tuple[dict[str, Any], str]:
    p = _AP(prog="pr-gate config"); sp = p.add_subparsers(dest="action", required=True)
    pg, ps = sp.add_parser("get"), sp.add_parser("set")
    pg.add_argument("--project-root", type=Path); pg.add_argument("--repo")
    for fl, kw in (("--files-stdin", {"action": "store_true"}), ("--resolved", {"action": "store_true"}), ("--pr", {"type": int}), ("--task", {}), ("--session", {})): pg.add_argument(fl, **kw)
    ps.add_argument("--project-root", type=Path, required=True); ps.add_argument("--stdin-json", action="store_true", required=True)
    ns, env = p.parse_args(rem), resolve_cli_env()
    if ns.action == "get":
        cfg = _lcfg(env, ns); reg = _reg_for(env, cfg.project_root)
        files = [ln.strip() for ln in sys.stdin.read().splitlines() if ln.strip()] if ns.files_stdin else None
        eff, meta = cfg_mod.resolve_effective_config(cfg, changed_files=files, pr_number=ns.pr, task_id=ns.task, session_id=ns.session)
        pts = build_adapters(cfg, env, registry=reg)
        try: h = pts.collect_reviewer_health(eff)
        finally: _cp(pts)
        return {"ok": True, "resolved": True, "project_root": str(cfg.project_root), "config": cfg_mod.config_to_dict(cfg), "effective_apps": [cfg_mod.app_binding_to_dict(b) for b in eff.apps], "effective_roles": cfg_mod.effective_roles_dict(eff), "pr_gate_required": eff.gates.pr_gate_required, **meta, "reviewer_health": h, **h}, f"repo={cfg.repo} pr_gate_required={eff.gates.pr_gate_required}"
    cfg = cfg_mod.write_config(ns.project_root, json.loads(sys.stdin.read()), preset_loader=_reg_for(env, ns.project_root).load_preset, app_manifest_loader=cli_env.build_manifest_loader(env.home_dir))
    _maybe_sync_rules(env, cfg.project_root)
    return {"ok": True, "project_root": str(cfg.project_root), "config": cfg_mod.config_to_dict(cfg)}, f"wrote {cfg.project_root / '.delivery-gate' / 'config.json'}"

def _run_override(rem: list[str]) -> tuple[dict[str, Any], str]:
    p = _AP(prog="pr-gate override"); sp = p.add_subparsers(dest="action", required=True)
    pa, pc = sp.add_parser("add"), sp.add_parser("clear")
    pa.add_argument("--project-root", type=Path, required=True); pa.add_argument("--session"); pa.add_argument("--stdin-json", action="store_true", required=True)
    pc.add_argument("--project-root", type=Path, required=True); pc.add_argument("--id", required=True)
    ns = p.parse_args(rem)
    if ns.action == "add":
        env = resolve_cli_env()
        ovr = cfg_mod.add_override(ns.project_root, json.loads(sys.stdin.read()), session_id=ns.session, preset_loader=_reg_for(env, ns.project_root).load_preset, app_manifest_loader=cli_env.build_manifest_loader(env.home_dir))
        return {"ok": True, "override": cfg_mod.override_to_dict(ovr)}, f"added {ovr.id}"
    return {"ok": True, "cleared_id": cfg_mod.clear_override(ns.project_root, ns.id)}, f"cleared {ns.id}"


def _git_out(cwd: str, *git_args: str) -> str:
    proc = subprocess.run(["git", "-C", cwd, *git_args], capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", errors="replace").strip() or f"git {git_args[0]} failed")
    return proc.stdout.decode("utf-8", errors="replace")

def _supports_diff_check(home_dir: Path, canon: str, lock: Mapping[str, Any]) -> bool:
    if canon not in (lock.get("apps") or {}):
        return False
    mf = trust.load_verified_app_manifest(home_dir, canon, lock_data=lock)
    provs = mf.get("provides")
    acts = mf.get("actions")
    caps = mf.get("capabilities")
    return (
        isinstance(provs, (list, tuple)) and "reviewer" in provs
        and isinstance(acts, Mapping) and "check" in acts
        and isinstance(caps, (list, tuple)) and "diff_check" in caps
    )


def _merge_diff_check_cli_opts(args: argparse.Namespace, raw: Mapping[str, Any]) -> dict[str, Any]:
    opts = dict(raw)
    for k in ("max_prod_lines", "max_prod_bytes", "max_test_lines", "max_test_bytes", "max_zero_bucket_bytes"):
        if (cli_v := getattr(args, k, None)) is not None:
            if cli_v < 0:
                raise ValueError("size limits must be >= 0")
            opts[k] = int(cli_v)
        elif k in opts:
            if int(opts[k]) < 0:
                raise ValueError("size limits must be >= 0")
            opts[k] = int(opts[k])
    for k in ("test_globs", "generated_globs", "fixture_globs"):
        vals = opts.get(k, [])
        if not isinstance(vals, list) or not all(isinstance(x, str) for x in vals):
            raise ValueError(f"config field '{k}' must be a list of strings")
        cli_globs = list(getattr(args, k, ()))
        if cli_globs or k in opts:
            opts[k] = [*vals, *cli_globs]
    return opts


def _resolve_diff_check_target(args: argparse.Namespace, env: cli_env.CliEnv) -> tuple[str, dict[str, Any], str, Path]:
    cwd_path = Path(args.cwd).resolve()
    lock = trust.read_apps_lock(env.home_dir)
    am = cli_env._aliases(env.home_dir, lock_data=lock)
    if args.config:
        loaded = json.loads(Path(args.config).read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError("size policy config must be a JSON object")
        if isinstance(apps_map := loaded.get("apps"), Mapping):
            for aid, entry in apps_map.items():
                if not isinstance(entry, Mapping) or entry.get("enabled", True) is False:
                    continue
                an = str(entry.get("app") or aid).strip()
                canon = am.get(an, an)
                if _supports_diff_check(env.home_dir, canon, lock):
                    raw_opts = {k: v for k, v in entry.items() if k not in ("app", "enabled", "hooks", "options")}
                    if isinstance(entry.get("options"), Mapping):
                        raw_opts.update(entry["options"])
                    return canon, _merge_diff_check_cli_opts(args, raw_opts), str(loaded.get("repo") or ""), cwd_path
            raise app_host.AppHostError("no installed reviewer app with check action and diff_check capability", code="BLOCKED_INFRA")
        canon = next((nm for nm in sorted(lock.get("apps") or {}) if _supports_diff_check(env.home_dir, nm, lock)), None)
        if canon is None:
            raise app_host.AppHostError("no installed reviewer app with check action and diff_check capability", code="BLOCKED_INFRA")
        raw_opts = dict(loaded["gates"]["size"]) if isinstance(loaded.get("gates"), Mapping) and isinstance(loaded["gates"].get("size"), Mapping) else dict(loaded)
        return canon, _merge_diff_check_cli_opts(args, raw_opts), "", cwd_path

    if (rt := cfg_mod.find_project_root(cwd_path)) is not None:
        try:
            cfg = cli_env.load_project_config(rt, env, ensure_apps=False)
        except cfg_mod.ConfigError as err:
            if str(err).startswith("missing:"):
                raise app_host.AppHostError(str(err), code="BLOCKED_INFRA") from err
            raise
        for b in cfg.apps:
            if not b.enabled or "reviewer" not in b.provides:
                continue
            canon = am.get(b.app, b.app)
            if _supports_diff_check(env.home_dir, canon, lock):
                return canon, _merge_diff_check_cli_opts(args, b.options), cfg.repo, cfg.project_root
        raise app_host.AppHostError("no installed reviewer app with check action and diff_check capability", code="BLOCKED_INFRA")

    canon = next((nm for nm in sorted(lock.get("apps") or {}) if _supports_diff_check(env.home_dir, nm, lock)), None)
    if canon is None:
        raise app_host.AppHostError("no installed reviewer app with check action and diff_check capability", code="BLOCKED_INFRA")
    return canon, _merge_diff_check_cli_opts(args, {}), "", cwd_path


def _delegate_diff_check(env: cli_env.CliEnv, canon: str, project_root: Path, repo: str, diff_text: str, opts: Mapping[str, Any]) -> dict[str, Any]:
    with app_host.AppHost(env.home_dir, project_root=project_root, repo=repo, state_dir=env.state_dir) as host:
        res = host.process(canon, opts).call("action.run", {"action": "check", "event": {"stage": "diff_check", "when": "before", "repo": repo, "project_root": str(project_root), "options": dict(opts)}, "diff_text": diff_text})
    rm = res if isinstance(res, Mapping) else {}
    vd = rm.get("verdict") if isinstance(rm.get("verdict"), Mapping) else {}
    code = int(vd.get("exit_code", 5 if str(rm.get("decision") or "continue") == "tighten" else 0))
    status = str(vd.get("status") or rm.get("status") or ("PR_TOO_LARGE" if code == 5 else "OK"))
    rsn = str(vd.get("reason") or rm.get("reason") or "")
    dt = vd.get("details") if isinstance(vd.get("details"), Mapping) else {}
    ex = rm.get("exceeded_bucket") if "exceeded_bucket" in rm else dt.get("exceeded_bucket")
    out: dict[str, Any] = {"ok": code == 0, "code": code, "status": status, "reason": rsn, "exceeded_bucket": ex}
    if isinstance(bk := (rm.get("buckets") if isinstance(rm.get("buckets"), Mapping) else dt.get("buckets")), Mapping): out["buckets"] = dict(bk)
    if isinstance(tf := (rm.get("top_files") if isinstance(rm.get("top_files"), list) else dt.get("top_files")), list): out["top_files"] = list(tf)
    return out


def _handle_diff_check(args: argparse.Namespace) -> int:
    fmt = getattr(args, "format", None) or "text"
    try:
        env = resolve_cli_env()
        canon, opts, repo, project_root = _resolve_diff_check_target(args, env)
        diff_text = _git_out(args.cwd, "diff", "-M", args.range) if args.range else (sys.stdin.buffer.read().decode("utf-8", errors="replace") if hasattr(sys.stdin, "buffer") else sys.stdin.read())
        res = _delegate_diff_check(env, canon, project_root, repo, diff_text, opts)
    except (cfg_mod.ConfigError, trust.TrustError, app_host.AppHostError, OSError, ValueError, TypeError, RuntimeError) as err:
        cs, msg = (getattr(err, "code", None) or "ERROR"), _format_cli_error(err)
        print(json.dumps({"ok": False, "code": cs, "error": msg}, sort_keys=True) if fmt in ("json", "ndjson") else f"1|ERROR|0|{msg}", file=sys.stdout if fmt in ("json", "ndjson") else sys.stderr)
        return 7 if cs == "BLOCKED_INFRA" else 1
    code = int(res.pop("code", 0)); status, reason = str(res.get("status") or ("OK" if code == 0 else "PR_TOO_LARGE")), str(res.get("reason") or "")
    print(json.dumps(res, sort_keys=True) if fmt in ("json", "ndjson") else f"{code}|{status}|0|{reason}")
    return code


_AP, _GERR = _JAP, (cfg_mod.ConfigError, trust.TrustError, app_host.AppHostError, StateStoreError, ValueError, RuntimeError, OSError)
def _emit_v(f, v):
  print(json.dumps({"ok": v.exit_code == 0, "exit_code": v.exit_code, "status": v.status, "allow_admin": v.allow_admin, "reason": v.reason, "details": dict(v.details)}, sort_keys=True) if f in ("json", "ndjson") else ge.format_verdict(v), flush=True)
  return v.exit_code
_ev, _ws = (lambda f, m: _emit_v(f, GateVerdict(1, "ERROR", False, m))), (lambda ns: getattr(ns, "workspace_id", None))
_eb = lambda f, e: _emit_v(f, GateVerdict(7, "BLOCKED_INFRA", False, _format_cli_error(e))) if getattr(e, "code", None) == "BLOCKED_INFRA" else _ev(f, _format_cli_error(e))
def _lcfg(e, ns):
  rt = Path(ns.project_root).expanduser() if getattr(ns, "project_root", None) else (cfg_mod.find_project_root(Path.cwd()) or Path.cwd())
  cfg = cli_env.load_project_config(rt, e)
  if (rp := str(getattr(ns, "repo", None) or "").strip()) and cfg.repo != rp:
    raise cfg_mod.ConfigError(f"project_root required for repo '{rp}' (found '{cfg.repo}' at '{cfg.project_root}')", code="CONFIG_ERROR")
  return cfg
def _lw(p, loc=None, ws=0, opts=()):
  if loc is not None: p.add_argument("--project-root", type=Path); p.add_argument("--repo")
  if ws: p.add_argument("--workspace-id")
  for o in opts: p.add_argument(o)
def _dispatch_rc(cmd):
  def _h(args):
    fmt, rem = _extract_trailing_format(getattr(args, "rest", ()), getattr(args, "format", None)); reg = None
    try:
      p = _AP(prog=f"pr-gate {cmd}"); sp = p.add_subparsers(dest="action", required=True)
      if cmd == "staging":
        for a in ("init", "check"): s = sp.add_parser(a); s.add_argument("branch"); _lw(s, 1)
      elif cmd == "breaker":
        s = sp.add_parser("clear"); _lw(s, 0); g = s.add_mutually_exclusive_group(required=True); g.add_argument("--pr", type=int)
        for f in ("--workspace-id", "--task"): g.add_argument(f)
      else: _lw(sp.add_parser("verify"), 1, 1, ("--branch", "--head-sha", "--holder-session-sha256"))
      ns, env = p.parse_args(rem), resolve_cli_env(); st, ws = StateStore(env.state_dir), _ws(ns)
      if cmd == "breaker":
        rp = ns.repo or _lcfg(env, ns).repo; cl = st.clear_circuit_breakers(repo=rp, pr=ns.pr, workspace_id=ws, task_id=ns.task)
        return _emit(fmt, {"ok": True, "repo": rp, "cleared_count": len(cl), "cleared": [asdict(r) for r in cl]}, 0, f"cleared {len(cl)}")
      cfg = _lcfg(env, ns)
      if cmd == "receipt": return _emit_v(fmt, ge.verify_receipt(cfg, state=st, workspace_id=ws, branch=ns.branch, head_sha=ns.head_sha, holder_session_sha256=ns.holder_session_sha256))
      reg, rp = build_adapters(cfg, env), ns.repo or cfg.repo
      if ns.action == "init": return _ev(fmt, "no forge") if not reg.forge else _emit(fmt, {"ok": True, "staging": asdict(r := ge.init_staging(rp, ns.branch, cfg, forge=reg.forge, state=st, branch_validator=reg.branch_validator))}, 0, f"0|OK|0|{r.staging_branch}")
      return _emit_v(fmt, ge.check_staging(rp, ns.branch, cfg, state=st, forge=reg.forge, branch_validator=reg.branch_validator))
    except _GERR as e:
      c = getattr(e, "code", "ERROR"); return _emit(fmt, {"ok": False, "code": c, "error": _format_cli_error(e)}, 7 if c == "BLOCKED_INFRA" else 1)
    finally: _cp(reg)
  return _h
def _run_pr_gate(argv):
  p = _AP(prog="pr-gate"); pa = p.add_argument; pa("pr_pos", nargs="?", type=int); pa("--pr", type=int); _lw(p, 0, 1, ("--staging-base", "--session"))
  pa("--watch", action="store_true"); pa("--merge", action="store_true"); pa("--confirm-owner", action="store_true"); pa("--format", choices=FORMAT_CHOICES, default="text")
  ns = p.parse_args(argv); fmt, n = ns.format, ns.pr if ns.pr is not None else ns.pr_pos
  if (ns.pr_pos and ns.pr and ns.pr_pos != ns.pr) or not n or n <= 0: return _ev(fmt, "PR required")
  try:
    env = resolve_cli_env(); cfg = _lcfg(env, ns); reg = build_adapters(cfg, env)
    if not reg.forge: return _ev(fmt, "no forge")
    kw = {"workspace": reg.workspace, "forge": reg.forge, "trackers": reg.trackers, "reviewers": reg.reviewers, "action_resolver": reg.action_resolver, "branch_validator": reg.branch_validator, "state": StateStore(env.state_dir), "staging_base": ns.staging_base, "session_id": ns.session, "workspace_id": _ws(ns) or ""}
    rp = ns.repo or cfg.repo
    if ns.watch:
      v = ge.watch_pr(rp, n, cfg, on_tick=(lambda t: _emit_v("ndjson", t)) if fmt == "ndjson" else None, **kw)
      if ns.merge and v.exit_code == 0 and v.status == "OK": v = ge.merge_pr(rp, n, cfg, confirm_owner=ns.confirm_owner, post_merge_sync=local_sync.sync_local_checkout, _run_eval_hooks=False, **kw)
    else: v = ge.merge_pr(rp, n, cfg, confirm_owner=ns.confirm_owner, post_merge_sync=local_sync.sync_local_checkout, **kw) if ns.merge else ge.decide_pr_gate(reg.forge.fetch_pr_snapshot(rp, n), cfg, read_only=True, **kw)
    return _emit_v(fmt, v)
  except _GERR as e: return _eb(fmt, e)
  finally: _cp(locals().get('reg'))
def _is_pr_gate(argv):
  i = 0
  while i < len(argv):
    if argv[i] == "--format": i += 2
    elif argv[i].startswith("--format="): i += 1
    else: return argv[i] not in ("-h", "--help", "--version", *SUBCOMMANDS)
  return False


_ld=lambda l:{**asdict(l),"project_root":str(l.project_root),"workspace_path":str(l.workspace_path) if l.workspace_path else None}
def _run_workspace(args):
 fmt,rem=_extract_trailing_format(getattr(args,"rest",()),getattr(args,"format",None));pts=None
 okw=lambda r,m=None:_emit(fmt,{"ok":True,"workspace":_ld(r)},0,m or r.workspace_id)
 try:
  p=_AP(prog="pr-gate workspace");_lw(p,0);sp=p.add_subparsers(dest="action",required=True);ps={}
  for k,fs in (("acquire","--holder! --session --ephemeral? --wait? --timeout#"),("resume","--holder! --session"),("run","--cwd --timeout#"),("park","--holder! --reason"),("release","--holder! --discard?"),("status","")):
   s=sp.add_parser(k);s.add_argument("--project-root",type=Path,default=argparse.SUPPRESS);s.add_argument("--repo",default=argparse.SUPPRESS);ps[k]=s
   if k!="acquire":_lw(s,None,1)
   for f in fs.split():s.add_argument(f.rstrip("!?#"),**({"required":True} if f[-1]=="!" else {"action":"store_true"} if f[-1]=="?" else {"type":int} if f[-1]=="#" else {}))
  ps["run"].add_argument("cmd",nargs=argparse.REMAINDER)
  ns,env=p.parse_args(rem),resolve_cli_env();cfg=_lcfg(env,ns);pts=build_adapters(cfg,env);ws=pts.workspace
  if not ws:return _ev(fmt,"no workspace adapter")
  wid,act,pr=_ws(ns),ns.action,cfg.project_root
  if act in ("resume","run","park","release") and not wid:raise ValueError("--workspace-id required")
  if act=="acquire":
   res=ge.acquire_workspace(cfg,workspace=ws,state=StateStore(env.state_dir),holder=ns.holder,session_id=ns.session,ephemeral=ns.ephemeral,wait=ns.wait,timeout=ns.timeout,action_resolver=pts.action_resolver,forge=pts.forge)
   return _emit_v(fmt,res) if isinstance(res,GateVerdict) else okw(res)
  if act=="resume":return okw(ws.resume(pr,wid,ns.holder,session_id=ns.session))
  if act=="run":
   cmd=ns.cmd[1:] if ns.cmd and ns.cmd[0]=="--" else ns.cmd
   if not cmd:raise ValueError("command required after --")
   res=ws.exec(pr,wid,cmd,cwd=ns.cwd,timeout=ns.timeout)
   if fmt in ("json","ndjson"):print(json.dumps({"ok":res.exit_code==0,"exit_code":res.exit_code,"stdout":res.stdout,"stderr":res.stderr},sort_keys=True))
   else:sys.stdout.write(res.stdout);sys.stderr.write(res.stderr)
   return res.exit_code
  if act=="park":return okw(r:=ws.park(pr,wid,ns.holder,reason=ns.reason),f"parked {r.workspace_id}")
  if act=="release":
   res=ge.release_workspace(cfg,workspace=ws,state=StateStore(env.state_dir),workspace_id=wid,holder=ns.holder,discard=ns.discard,action_resolver=pts.action_resolver,forge=pts.forge)
   if res.exit_code!=0:return _emit_v(fmt,res)
   return _emit(fmt,{"ok":True,"workspace_id":wid,"discard":ns.discard,"status":res.status,"details":dict(res.details)},0,f"released {wid}")
  ls=ws.status(pr,wid);return _emit(fmt,{"ok":True,"workspaces":[_ld(x) for x in ls]},0,"\n".join(f"{x.workspace_id}\t{x.state}\t{x.holder}" for x in ls) or "no workspaces")
 except (*_GERR,PermissionError,json.JSONDecodeError) as e:
  c=getattr(e,"code","ERROR");return _emit(fmt,{"ok":False,"code":c,"error":_format_cli_error(e)},7 if c=="BLOCKED_INFRA" else 1)
 finally:_cp(pts)


def _run_pr(args: argparse.Namespace) -> int:
    fmt, rem = _extract_trailing_format(getattr(args, "rest", ()), getattr(args, "format", None))
    pts = None
    try:
        p = _AP(prog="pr-gate pr")
        sp = p.add_subparsers(dest="action", required=True)
        pc = sp.add_parser("create")
        _lw(pc, 1, 1, ("--head", "--base", "--body", "--session"))
        pc.add_argument("--title", required=True)
        ns, env = p.parse_args(rem), resolve_cli_env()
        cfg = _lcfg(env, ns)
        pts = build_adapters(cfg, env)
        if not pts.forge:
            return _ev(fmt, "no forge")
        wid = _ws(ns) or ""
        head = (ns.head or "").strip()
        if not head and pts.workspace and wid:
            leases = pts.workspace.status(cfg.project_root, wid)
            if leases:
                head = str(getattr(leases[0], "branch", "") or "").strip()
        if not head:
            with contextlib.suppress(Exception):
                b = _git_out(str(cfg.project_root), "rev-parse", "--abbrev-ref", "HEAD").strip()
                if b and b != "HEAD":
                    head = b
        if not head:
            raise ValueError("--head required")
        v = ge.open_pr(
            cfg,
            forge=pts.forge,
            head=head,
            base=ns.base,
            title=ns.title,
            body=ns.body or "",
            repo=ns.repo or cfg.repo,
            trackers=pts.trackers,
            workspace=pts.workspace,
            workspace_id=wid,
            session_id=ns.session,
            action_resolver=pts.action_resolver,
        )
        return _emit_v(fmt, v)
    except _GERR as e:
        return _eb(fmt, e)
    finally:
        _cp(pts)


def _handle_mcp(args: argparse.Namespace) -> int:
    from core.mcp_engine import McpServer, serve_stdio
    env = resolve_cli_env(); reg = _reg_for(env); sync_local_checkout = local_sync.sync_local_checkout
    mf_ldr = cli_env.build_manifest_loader(env.home_dir)
    try:
        gm, tools = _load_gm(env.home_dir), _load_mcp_tools(env.home_dir)
    except trust.TrustError as err:
        sys.stderr.write(f"{err.code}: {_format_cli_error(err)}\n")
        return 1
    def _run_adapter_tool(tool: AdapterMcpTool, tool_args: Mapping[str, Any], sess: str | None) -> Mapping[str, Any]:
        prp = Path(pr_raw).expanduser() if (pr_raw := str(tool_args.get("project_root") or "").strip()) else None
        cfg = cfg_mod.load_config(prp, preset_loader=reg.load_preset, app_manifest_loader=mf_ldr) if prp and (is_path_link(prp / ".delivery-gate") or (prp / ".delivery-gate" / "config.json").exists()) else None
        with app_host.AppHost(
            env.home_dir,
            project_root=cfg.project_root if cfg else prp,
            repo=cfg.repo if cfg else "",
            default_branch=cfg.default_branch if cfg else "main",
            state_dir=env.state_dir,
        ) as host:
            return host.run_mcp_action(tool.app, tool.action, tool_args, mode=tool.mode, session_id=sess, tool_name=tool.name)
    server = McpServer(
        mode=args.mode,
        state=StateStore(env.state_dir),
        preset_loader=reg.load_preset,
        adapter_factory=lambda c: build_adapters(c, env, registry=reg),
        post_merge_sync=sync_local_checkout,
        sensitive_keys=tuple(gm["sensitive_keys"]),
        adapter_tools=tools,
        adapter_tool_runner=_run_adapter_tool,
        app_manifest_loader=mf_ldr,
    )
    orig_call_tool = server.call_tool
    def _wrapped_call_tool(tool_name: str, arguments: Mapping[str, Any] | None = None) -> dict[str, Any]:
        res = orig_call_tool(tool_name, arguments)
        if tool_name == "gate_config_set" and res.get("ok") and res.get("project_root"):
            _maybe_sync_rules(env, Path(str(res["project_root"])))
        return res
    server.call_tool = _wrapped_call_tool  # type: ignore[method-assign]
    return serve_stdio(args.mode, server=server)


def build_parser() -> argparse.ArgumentParser:
    parser = _AP(
        prog="pr-gate",
        description="Pull request merge gate and policy CLI.",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Show version and exit.",
    )
    parser.add_argument(
        "--format",
        choices=FORMAT_CHOICES,
        default=None,
        help="Output format (default: text).",
    )
    parser.add_argument("--json", action="store_true", default=False)
    subparsers = parser.add_subparsers(dest="command")
    handlers = {**{k: (lambda f: lambda a: _dispatch(a, f))(fn) for k, fn in (("app", _run_app), ("catalog", _run_catalog), ("config", _run_config), ("doctor", _run_doctor), ("guard", _run_guard), ("init", _run_init), ("override", _run_override), ("preset", _run_preset), ("rules", _run_rules), ("setup", _run_setup), ("upgrade", _run_upgrade))}, "pr": _run_pr, "workspace": _run_workspace, **{c: _dispatch_rc(c) for c in ("staging", "breaker", "receipt")}}
    for name in SUBCOMMANDS:
        sub = subparsers.add_parser(name, help=f"Run {name} operations.")
        sub.add_argument(
            "--format",
            choices=FORMAT_CHOICES,
            default=argparse.SUPPRESS,
            help="Output format (default: text).",
        )
        if name == "diff-check":
            for opt, kw in (("--range", {"default": None}), ("--cwd", {"default": "."}), ("--config", {"default": None})):
                sub.add_argument(opt, **kw)
            for flag in ("max-prod-lines", "max-prod-bytes", "max-test-lines", "max-test-bytes", "max-zero-bucket-bytes"):
                sub.add_argument(f"--{flag}", type=int, default=None)
            for flag, dest in (("test-glob", "test_globs"), ("generated-glob", "generated_globs"), ("fixture-glob", "fixture_globs")):
                sub.add_argument(f"--{flag}", dest=dest, action="append", default=[])
            sub.set_defaults(handler=_handle_diff_check)
        elif name == "mcp":
            sub.add_argument("--mode", choices=("ro", "rw"), default="ro", help="MCP server mode (default: ro).")
            sub.set_defaults(handler=_handle_mcp)
        else:
            sub.add_argument("rest", nargs=argparse.REMAINDER)
            sub.set_defaults(handler=handlers[name])
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    global _JM
    raw, wj, c = _norm(sys.argv[1:] if argv is None else argv)
    if c: print(json.dumps({"ok": False, "code": "INVALID_ARGS", "error": c}, sort_keys=True)); return 2
    prev, _JM = _JM, wj
    try:
        if _is_pr_gate(raw): return _run_pr_gate(raw)
        p = build_parser(); args, unk = p.parse_known_args(raw)
        if getattr(args, "version", False):
            return _emit("json" if wj else (args.format or "text"), {"ok": True, "version": __version__}, 0, f"pr-gate {__version__}")
        if hasattr(args, "rest"): args.rest = [*unk, *args.rest]
        elif unk: p.error(f"unrecognized arguments: {' '.join(unk)}")
        return h(args) if (h := getattr(args, "handler", None)) else (p.print_help(), 0)[1]
    except _CliErr as e: print(json.dumps({"ok": False, "code": "INVALID_ARGS", "error": str(e)}, sort_keys=True)); return 2
    finally: _JM = prev


if __name__ == "__main__":
    sys.exit(main())
