"""Black-box acceptance tests for Slice 1B guard/tracker plumbing and non_prod_globs."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence
from unittest import mock

from core import config as cfg_mod, gate_engine as ge, guard_engine as g_e
from core.models import (
    ChangedFile,
    CommandGuardRule,
    GuardDecision,
    PRSnapshot,
    ProjectConfig,
    TaskRef,
    TrackerValidation,
    WorkspaceLease,
)
from core.ports import TrackerPort
from core.state_store import StateStore
from runtime import app_host, cli, cli_env, marketplace as mkt, trust

FAKE_PLUMBING_APP = r"""import hashlib, json, sys, time
from pathlib import Path

APP_NAME = "__APP__"
PROVIDES = __PROVIDES__
STATE_DIR = None
SCENARIO_PATH = None


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def recv():
    line = sys.stdin.readline()
    return json.loads(line) if line else None


def load_scenario():
    if SCENARIO_PATH and SCENARIO_PATH.is_file():
        return json.loads(SCENARIO_PATH.read_text(encoding="utf-8"))
    return {}


def log_rpc(method, params):
    if STATE_DIR is None:
        return
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with open(STATE_DIR / f"{APP_NAME}_rpc.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"method": method, "params": params}, sort_keys=True) + "\n")


def rpc_cb(method, params):
    cb_id = f"cb-{int(time.monotonic() * 1e6)}"
    send({"api_version": 1, "id": cb_id, "method": method, "params": params})
    while True:
        msg = recv()
        if msg is None:
            raise RuntimeError("EOF waiting callback")
        if msg.get("id") == cb_id and "ok" in msg:
            return msg


def handle(req):
    global STATE_DIR, SCENARIO_PATH
    rid, m, p = req["id"], req["method"], req.get("params") or {}
    if m == "initialize":
        env_m = p.get("env") or {}
        if env_m.get("state_dir"):
            STATE_DIR = Path(env_m["state_dir"])
            SCENARIO_PATH = STATE_DIR / "scenario.json"
        send({"api_version": 1, "id": rid, "ok": True, "result": {
            "name": APP_NAME,
            "version": "1.0.0",
            "provides": PROVIDES,
            "protected_path_globs": [],
            "actions": {},
        }})
        return
    if m == "shutdown":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"bye": True}})
        sys.exit(0)

    log_rpc(m, p)
    sc = load_scenario()

    if m == "workspace.status":
        leases = sc.get("leases") or [{
            "workspace_id": "slot-42",
            "project_root": p["project_root"],
            "holder": "sess-1",
            "session_sha256": hashlib.sha256(b"sess-1").hexdigest(),
            "branch": sc.get("branch", "feat/42-plumbing"),
            "state": "active",
        }]
        wid_f = p.get("workspace_id")
        if wid_f:
            leases = [ls for ls in leases if ls.get("workspace_id") == wid_f]
        res = {"workspaces": leases}
    elif m == "workspace.verify_session_lease":
        res = {"valid": bool(sc.get("lease_valid", True))}
    elif m == "workspace.writable_roots":
        res = {"writable_roots": sc.get("writable_roots", [])}
    elif m == "workspace.commit_log":
        res = {"commits": [{"sha": "1" * 40, "message": f"[test] base={p.get('base_ref')}", "parents": ["0" * 40]}]}
    elif m == "workspace.compare_commits":
        res = {"files": [{"path": "core/app.py", "additions": 2, "deletions": 1, "status": "modified", "patch": f"{p.get('base_oid')}..{p.get('head_oid')}"}]}
    elif m == "tracker.extract_refs":
        txt = str(p.get("text") or "")
        refs = []
        for token in ("42", "43", "99", "BAD", "INFRA"):
            if token in txt:
                refs.append({"tracker_kind": "demo-tracker", "key": token, "raw": f"#{token}"})
        res = {"refs": refs}
    elif m == "tracker.validate_open":
        ref = p.get("ref") or {}
        key = str(ref.get("key") or "")
        ticket = {
            "key": key,
            "title": f"Task {key}",
            "body": "Problem: fix\nBoundaries: minimal\nAcceptance Criteria:\n- [ ] pass",
            "state": "open" if key not in ("BAD", "INFRA") else "closed",
            "parent": {"key": "EPIC-1", "title": "Epic", "body": "Parent body", "state": "open"},
        }
        if key == "BAD":
            res = {"valid": False, "state": "closed", "error": "closed", "status": "INVALID", "tickets": [ticket]}
        elif key == "INFRA":
            res = {"valid": False, "state": "infra_error", "error": "down", "status": "BLOCKED_INFRA", "tickets": []}
        else:
            res = {"valid": True, "state": "open", "status": "VALID", "tickets": [ticket]}
    elif m == "tracker.get_tickets":
        refs = p.get("refs") or []
        keys = [str(r.get("key") or "") for r in refs]
        if "INFRA" in keys or sc.get("force_infra"):
            res = {"valid": False, "state": "infra_error", "error": "api timeout", "status": "BLOCKED_INFRA", "tickets": []}
        elif "BAD" in keys:
            res = {"valid": False, "state": "closed", "error": "closed", "status": "INVALID", "tickets": [{
                "key": "BAD", "title": "Closed", "body": "", "state": "closed", "parent": None,
            }]}
        else:
            tickets = [{
                "key": k,
                "title": f"Ticket {k}",
                "body": f"Body for {k}",
                "state": "open",
                "parent": {"key": "EPIC-1", "title": "Epic 1", "body": "Epic body", "state": "open"},
            } for k in keys]
            res = {"valid": True, "state": "open", "status": "VALID", "tickets": tickets}
    elif m == "reviewer.evaluate":
        ctx = p.get("context") or {}
        res = {
            "status": "CLEAN",
            "reason": json.dumps({"tickets": ctx.get("tickets"), "active_roles": ctx.get("active_roles")}, sort_keys=True),
            "details": {"tickets": ctx.get("tickets"), "active_roles": ctx.get("active_roles")},
        }
    elif m == "guard.eval":
        args = p.get("args")
        toks = p.get("tokens") or []
        cb_out = {}
        if (isinstance(args, dict) and args.get("do_callbacks")) or ("trigger_callbacks" in toks):
            cb_out["log_explicit"] = rpc_cb("host.workspace_commit_log", {"base_ref": "release/v1"})
            cb_out["log_default"] = rpc_cb("host.workspace_commit_log", {})
            cb_out["compare"] = rpc_cb("host.workspace_compare", {"base_oid": "0" * 40, "head_oid": "1" * 40})
        if isinstance(args, dict) and args.get("probe_missing_ws"):
            cb_out["missing_ws"] = rpc_cb("host.workspace_commit_log", {})
        if STATE_DIR is not None:
            STATE_DIR.mkdir(parents=True, exist_ok=True)
            with open(STATE_DIR / f"{APP_NAME}_guard_eval.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"params": p, "callbacks": cb_out}, sort_keys=True) + "\n")
        if isinstance(args, dict) and args.get("force_deny"):
            res = {"decision": {"action": "deny", "reason": f"{APP_NAME}: denied"}}
        else:
            res = {"decision": {"action": "allow", "reason": json.dumps(cb_out, sort_keys=True) if cb_out else f"{APP_NAME}: ok"}}
    else:
        send({"api_version": 1, "id": rid, "ok": False, "error": {"code": "UNKNOWN_METHOD", "message": m}})
        return
    send({"api_version": 1, "id": rid, "ok": True, "result": res})


while True:
    msg = recv()
    if msg is None:
        break
    handle(msg)
"""


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _jb(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def _install_plumbing_app(
    home: Path,
    name: str,
    provides: Sequence[str],
    *,
    guard: Mapping[str, Any] | None = None,
    extra_manifest: Mapping[str, Any] | None = None,
) -> None:
    app_dir = home / "apps" / name
    app_dir.mkdir(parents=True, exist_ok=True)
    code = FAKE_PLUMBING_APP.replace("__APP__", name).replace("__PROVIDES__", json.dumps(list(provides))).encode("utf-8")
    mf: dict[str, Any] = {
        "schema": 1,
        "api_version": 1,
        "name": name,
        "version": "1.0.0",
        "provides": list(provides),
        "summary": f"Fake {name}",
        "entrypoint": "main.py",
        "files": {"main.py": _sha(code)},
    }
    if guard is not None:
        mf["guard"] = dict(guard)
    if extra_manifest:
        mf.update(dict(extra_manifest))
    mb = _jb(mf)
    (app_dir / "main.py").write_bytes(code)
    (app_dir / "app.json").write_bytes(mb)
    trust.set_readonly(app_dir / "main.py", executable=True)
    trust.set_readonly(app_dir / "app.json")
    fmap = {"app.json": _sha(mb), "main.py": _sha(code)}
    trust.update_apps_lock(
        home,
        lambda d: d["apps"].__setitem__(
            name,
            {
                "version": "1.0.0",
                "api_version": 1,
                "source": "official",
                "source_url": trust.OFFICIAL_INDEX_URL,
                "kind": "script",
                "platform": mkt.current_platform(),
                "entrypoint": "main.py",
                "files": fmap,
                "installed_at": "2026-12-17T00:00:00Z",
            },
        ),
    )


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _run_cli(argv: list[str], *, env: dict[str, str], stdin_text: str = "") -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    old_stdin = sys.stdin
    try:
        sys.stdin = io.StringIO(stdin_text)
        with mock.patch.dict(os.environ, env, clear=False):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(argv)
    finally:
        sys.stdin = old_stdin
    return rc, out.getvalue(), err.getvalue()


class ConfigNonProdGlobsTests(unittest.TestCase):
    _MANIFESTS: dict[str, dict[str, Any]] = {
        "ws-app": {"provides": ["workspace"], "singleton": True},
        "forge-app": {"provides": ["forge"], "singleton": True},
        "tw-app": {
            "provides": ["reviewer", "hooks", "guard"],
            "option_weakening": {"non_prod_globs": "subset_of_base"},
        },
    }

    def _base_cfg(self, tw_entry: dict[str, Any]) -> dict[str, Any]:
        return {
            "version": 3,
            "kind": "repo",
            "repo": "acme/example",
            "default_branch": "main",
            "apps": {
                "ws": {"app": "ws-app"},
                "forge": {"app": "forge-app"},
                "tw": tw_entry,
            },
        }

    def test_non_prod_globs_accepts_relative_slash_globs_and_rejects_traversal_or_abs(self) -> None:
        valid_globs = [".github/**", "*.yaml", "*.yml"]
        for entry in (
            {"app": "tw-app", "options": {"non_prod_globs": valid_globs}},
            {"app": "tw-app", "non_prod_globs": valid_globs},
        ):
            with self.subTest(entry=entry):
                cfg = cfg_mod.parse_config(
                    self._base_cfg(entry),
                    Path("/tmp/repo"),
                    app_manifest_loader=self._MANIFESTS.get,
                )
                tw = next(b for b in cfg.apps if b.id == "tw")
                self.assertEqual(tw.options["non_prod_globs"], valid_globs)

        for bad in (["../escape"], ["/abs/path"], ["dir\\win"], [""], "not-a-list"):
            with self.subTest(bad=bad):
                with self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.parse_config(
                        self._base_cfg({"app": "tw-app", "options": {"non_prod_globs": bad}}),
                        Path("/tmp/repo"),
                        app_manifest_loader=self._MANIFESTS.get,
                    )

        now = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
        exp = (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
        cfg = cfg_mod.parse_config(
            self._base_cfg({"app": "tw-app", "options": {"non_prod_globs": valid_globs}}),
            Path("/tmp/repo"),
            now=now,
            app_manifest_loader=self._MANIFESTS.get,
        )
        self.assertFalse(cfg_mod.is_weakening_override({"apps": {"tw": {"non_prod_globs": [".github/**"]}}}, cfg))
        self.assertTrue(cfg_mod.is_weakening_override({"apps": {"tw": {"non_prod_globs": [*valid_globs, "*.json"]}}}, cfg))
        eff, _ = cfg_mod.resolve_effective_config(
            cfg_mod.parse_config(
                {
                    **self._base_cfg({"app": "tw-app", "options": {"non_prod_globs": [".github/**"]}}),
                    "overrides": [{
                        "id": "ov-1",
                        "scope": {"task": "42"},
                        "apps": {"tw": {"options": {"non_prod_globs": valid_globs}}},
                        "expires_at": exp,
                        "reason": "allow yaml",
                    }],
                },
                Path("/tmp/repo"),
                now=now,
                app_manifest_loader=self._MANIFESTS.get,
            ),
            task_id="42",
            now=now,
        )
        self.assertEqual(next(b for b in eff.apps if b.id == "tw").options["non_prod_globs"], valid_globs)


class GuardContextAndAppHostTests(unittest.TestCase):
    def test_guard_context_fields_apphost_serialization_options_and_reverse_rpc(self) -> None:
        default_ctx = g_e.GuardContext()
        self.assertEqual(default_ctx.workspace_id, "")
        self.assertEqual(default_ctx.branch, "")
        self.assertEqual(default_ctx.task_id, "")
        self.assertEqual(dict(default_ctx.active_roles), {})
        self.assertEqual(default_ctx.tickets, ())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, repo, state_dir = root / "home", root / "repo", root / "state"
            repo.mkdir()
            _install_plumbing_app(home, "demo-ws", ["workspace"])
            _install_plumbing_app(home, "demo-guard", ["guard"])

            roles_payload = {"tracker": {"enabled": True, "apps": ["tr"]}}
            tickets_payload = ({"key": "42", "title": "T42", "body": "B", "state": "open", "parent": None},)
            ctx = g_e.GuardContext(
                session_id="sess-1",
                project_root=repo,
                state_dir=state_dir,
                workspace_id="slot-9",
                branch="feat/42-plumbing",
                task_id="42",
                active_roles=roles_payload,
                tickets=tickets_payload,
            )

            with app_host.AppHost(home, project_root=repo, default_branch="develop", state_dir=state_dir, timeout=5.0) as host:
                host.workspace_adapter("demo-ws")
                opts = {"non_prod_globs": ["*.yml"], "custom_flag": True}
                rules = host.guard_rules("demo-guard", opts)
                self.assertEqual(len(rules), 1)
                rule = rules[0]

                dec_tok = rule.matcher("run_command", ["trigger_callbacks"], ctx)
                self.assertIsNotNone(dec_tok)
                assert dec_tok is not None
                self.assertEqual(dec_tok.action, "allow")

                dec_mcp = rule.mcp_matcher("slot_edit", {"target": "slot-9", "do_callbacks": True}, ctx)
                self.assertIsNotNone(dec_mcp)
                assert dec_mcp is not None
                self.assertEqual(dec_mcp.action, "allow")

            evals = _read_jsonl(state_dir / "demo-guard_guard_eval.jsonl")
            self.assertEqual(len(evals), 2)
            for rec in evals:
                p = rec["params"]
                self.assertEqual(p["options"], opts)
                gctx = p["context"]
                self.assertEqual(gctx["workspace_id"], "slot-9")
                self.assertEqual(gctx["branch"], "feat/42-plumbing")
                self.assertEqual(gctx["task_id"], "42")
                self.assertEqual(gctx["active_roles"], roles_payload)
                self.assertEqual(gctx["tickets"], list(tickets_payload))

                cbs = rec["callbacks"]
                self.assertTrue(cbs["log_explicit"]["ok"], cbs)
                self.assertEqual(cbs["log_explicit"]["result"]["commits"][0]["message"], "[test] base=release/v1")
                self.assertTrue(cbs["log_default"]["ok"], cbs)
                self.assertEqual(cbs["log_default"]["result"]["commits"][0]["message"], "[test] base=develop")
                self.assertTrue(cbs["compare"]["ok"], cbs)
                self.assertEqual(cbs["compare"]["result"]["files"][0]["patch"], f"{'0' * 40}..{'1' * 40}")

            with app_host.AppHost(home, project_root=repo, state_dir=state_dir, timeout=5.0) as host_no_ws:
                rules_no_ws = host_no_ws.guard_rules("demo-guard", {})
                dec_no_ws = rules_no_ws[0].mcp_matcher("slot_edit", {"probe_missing_ws": True}, ctx)
                self.assertIsNotNone(dec_no_ws)
                assert dec_no_ws is not None
                cb_missing = json.loads(dec_no_ws.reason)["missing_ws"]
                self.assertFalse(cb_missing["ok"])


class TrackerGetTicketsAndReviewContextTests(unittest.TestCase):
    def test_tracker_get_tickets_validate_open_and_decide_pr_gate_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, repo, state_dir = root / "home", root / "repo", root / "state"
            (repo / ".delivery-gate").mkdir(parents=True)
            _install_plumbing_app(home, "demo-ws", ["workspace"])
            _install_plumbing_app(home, "demo-forge", ["forge"])
            _install_plumbing_app(home, "demo-tracker", ["tracker"])
            _install_plumbing_app(home, "demo-reviewer", ["reviewer"])

            (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
                "version": 3,
                "kind": "repo",
                "repo": "acme/example",
                "default_branch": "main",
                "apps": {
                    "ws": {"app": "demo-ws"},
                    "forge": {"app": "demo-forge"},
                    "tr": {"app": "demo-tracker"},
                    "rev": {"app": "demo-reviewer"},
                },
            }), encoding="utf-8")
            ce = cli_env.resolve_cli_env({"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(state_dir)})
            cfg = cli_env.load_project_config(repo, ce)

            with app_host.AppHost(home, project_root=repo, repo="acme/example", state_dir=state_dir, timeout=5.0) as host:
                self.assertFalse(hasattr(host, "get_tickets"))
                tr = host.tracker_adapter("demo-tracker", {"repos": ["acme/example"]}, binding_id="tr")
                self.assertIsInstance(tr, TrackerPort)

                for key, exp_valid, exp_st in (("42", True, "VALID"), ("BAD", False, "INVALID"), ("INFRA", False, "BLOCKED_INFRA")):
                    with self.subTest(key=key):
                        tv = tr.get_tickets([TaskRef("demo-tracker", key, f"#{key}")])
                        self.assertIsInstance(tv, TrackerValidation)
                        self.assertEqual(tv.valid, exp_valid)
                        self.assertEqual(tv.status, exp_st)
                        if exp_st == "VALID":
                            self.assertEqual(len(tv.tickets), 1)
                            self.assertEqual(tv.tickets[0]["key"], "42")
                            self.assertEqual(tv.tickets[0]["parent"]["key"], "EPIC-1")

                vo = tr.validate_open(TaskRef("demo-tracker", "42", "#42"))
                self.assertTrue(vo.valid)
                self.assertEqual(vo.status, "VALID")
                self.assertEqual(len(vo.tickets), 1)
                self.assertEqual(vo.tickets[0]["parent"]["key"], "EPIC-1")

                fg = host.forge_adapter("demo-forge")
                rev = host.reviewer_adapter("demo-reviewer", forge=fg, binding_id="rev")
                pr = PRSnapshot(
                    repo="acme/example",
                    number=7,
                    state="OPEN",
                    is_draft=False,
                    mergeable="MERGEABLE",
                    head_ref="feat/42-plumbing",
                    head_sha="a" * 40,
                    base_ref="main",
                    base_sha="b" * 40,
                    title="Fix #42",
                    body="Refs #42",
                    author="worker",
                    changed_files=(ChangedFile("core/a.py", 1, 0, 10),),
                )
                verdict = ge.decide_pr_gate(
                    pr,
                    cfg,
                    forge=fg,
                    state=StateStore(state_dir),
                    trackers=(tr,),
                    reviewers=(rev,),
                    read_only=True,
                )
                self.assertEqual((verdict.exit_code, verdict.status), (0, "OK"))

            rev_calls = [r["params"]["context"] for r in _read_jsonl(state_dir / "demo-reviewer_rpc.jsonl") if r["method"] == "reviewer.evaluate"]
            self.assertEqual(len(rev_calls), 1)
            rctx = rev_calls[0]
            self.assertEqual(len(rctx["tickets"]), 1)
            self.assertEqual(rctx["tickets"][0]["key"], "42")
            self.assertEqual(rctx["tickets"][0]["parent"]["key"], "EPIC-1")
            self.assertEqual(rctx["active_roles"], cfg_mod.effective_roles_dict(cfg))


class RunGuardPlumbingTests(unittest.TestCase):
    def _setup_guard_env(self, root: Path) -> tuple[Path, Path, Path, dict[str, str]]:
        home, repo, state_dir = root / "home", root / "repo", root / "state"
        (repo / ".delivery-gate").mkdir(parents=True)
        _install_plumbing_app(home, "demo-ws", ["workspace"])
        _install_plumbing_app(home, "demo-forge", ["forge"])
        _install_plumbing_app(home, "demo-tracker", ["tracker"])
        _install_plumbing_app(
            home,
            "tw-guard",
            ["reviewer", "guard"],
            extra_manifest={"option_weakening": {"non_prod_globs": "subset_of_base"}},
        )
        _install_plumbing_app(
            home,
            "spec-guard",
            ["reviewer", "guard"],
            guard={"needs_tickets": True},
            extra_manifest={"option_weakening": {"strict_mode": "false"}},
        )
        _install_plumbing_app(
            home,
            "demo-harness",
            ["harness"],
            guard={
                "mcp_tool_suffixes": ["slot_edit"],
                "mutating_tools": ["write_file", "slot_edit"],
                "payload_mapping": {
                    "workspace_id_keys": ["target", "slot_id", "workspace_id"],
                    "session_id_keys": ["conversationId"],
                    "tool_call": {"keys": ["toolCall"], "name_keys": ["name"], "args_keys": ["args"]},
                    "mcp_wrapper": {"tool": "call_mcp_tool", "name_keys": ["ToolName"], "args_keys": ["Arguments"]},
                    "path_keys": ["TargetFile", "path"],
                },
            },
        )
        now = datetime.now(timezone.utc)
        exp = (now + timedelta(hours=2)).isoformat().replace("+00:00", "Z")
        (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
            "version": 3,
            "kind": "repo",
            "repo": "acme/example",
            "default_branch": "main",
            "apps": {
                "ws": {"app": "demo-ws"},
                "forge": {"app": "demo-forge"},
                "tracker": {"app": "demo-tracker"},
                "tw": {"app": "tw-guard", "options": {"non_prod_globs": [".github/**"]}},
                "spec": {"app": "spec-guard", "options": {"strict_mode": True}},
            },
            "path_rules": [
                {
                    "name": "docs-only",
                    "when_all_files_match": ["docs/**", "*.md", "**/*.md"],
                    "apps": {"tw": {"enabled": False}},
                    "roles": {"tracker": {"enabled": False}},
                }
            ],
            "overrides": [
                {
                    "id": "ovr-task-42",
                    "scope": {"task": "42", "session": "sess-1"},
                    "apps": {"spec": {"options": {"strict_mode": False}}},
                    "expires_at": exp,
                    "reason": "task override",
                }
            ],
        }), encoding="utf-8")
        env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(state_dir)}
        return home, repo, state_dir, env

    def _clear_logs(self, state_dir: Path) -> None:
        for p in state_dir.glob("*_rpc.jsonl"):
            p.unlink()
        for p in state_dir.glob("*_guard_eval.jsonl"):
            p.unlink()

    def test_run_guard_extracts_ws_task_resolves_config_caches_tickets_and_skips_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _home, repo, state_dir, env = self._setup_guard_env(root)
            state_dir.mkdir(parents=True, exist_ok=True)
            sess_sha = hashlib.sha256(b"sess-1").hexdigest()
            (state_dir / "scenario.json").write_text(json.dumps({
                "leases": [{
                    "workspace_id": "slot-42",
                    "project_root": str(repo),
                    "holder": "sess-1",
                    "session_sha256": sess_sha,
                    "branch": "feat/42-plumbing",
                    "state": "active",
                }],
                "lease_valid": True,
            }), encoding="utf-8")

            # 1. call_mcp_tool -> slot_edit with target=slot-42 resolves branch, task_id=42, override, and caches tickets.
            pay = json.dumps({
                "project_root": str(repo),
                "conversationId": "sess-1",
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {"ToolName": "mcp_ado_slot_edit", "Arguments": {"target": "slot-42", "path": "src/app.py"}},
                },
            })
            rc, out, err = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=pay)
            self.assertEqual((rc, err), (0, ""), out)
            self.assertEqual(json.loads(out)["decision"], "allow")

            tr_calls_1 = [r for r in _read_jsonl(state_dir / "demo-tracker_rpc.jsonl") if r["method"] == "tracker.get_tickets"]
            self.assertEqual(len(tr_calls_1), 1)
            spec_evals_1 = _read_jsonl(state_dir / "spec-guard_guard_eval.jsonl")
            self.assertGreaterEqual(len(spec_evals_1), 1)
            sp_p = spec_evals_1[0]["params"]
            self.assertEqual(sp_p["options"]["strict_mode"], False)
            sp_ctx = sp_p["context"]
            self.assertEqual(sp_ctx["workspace_id"], "slot-42")
            self.assertEqual(sp_ctx["branch"], "feat/42-plumbing")
            self.assertEqual(sp_ctx["task_id"], "42")
            self.assertTrue(sp_ctx["active_roles"]["tracker"]["enabled"])
            self.assertEqual(sp_ctx["tickets"][0]["key"], "42")

            # 2. Repeated call with same (workspace_id, branch, task_id) hits cache -> zero second get_tickets call.
            self._clear_logs(state_dir)
            rc2, out2, _ = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=pay)
            self.assertEqual(rc2, 0, out2)
            tr_calls_2 = [r for r in _read_jsonl(state_dir / "demo-tracker_rpc.jsonl") if r["method"] == "tracker.get_tickets"]
            self.assertEqual(len(tr_calls_2), 0)
            spec_evals_2 = _read_jsonl(state_dir / "spec-guard_guard_eval.jsonl")
            self.assertEqual(spec_evals_2[0]["params"]["context"]["tickets"][0]["key"], "42")

            # 2b. When verify_session_lease returns False, weakening override does not apply.
            self._clear_logs(state_dir)
            (state_dir / "scenario.json").write_text(json.dumps({
                "leases": [{
                    "workspace_id": "slot-42",
                    "project_root": str(repo),
                    "holder": "sess-1",
                    "session_sha256": sess_sha,
                    "branch": "feat/42-plumbing",
                    "state": "active",
                }],
                "lease_valid": False,
            }), encoding="utf-8")
            rc2b, out2b, _ = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=pay)
            self.assertEqual(rc2b, 0, out2b)
            spec_evals_2b = _read_jsonl(state_dir / "spec-guard_guard_eval.jsonl")
            self.assertEqual(spec_evals_2b[0]["params"]["options"]["strict_mode"], True)

            # 3. Changing branch/task misses cache and calls tracker.get_tickets again.
            self._clear_logs(state_dir)
            (state_dir / "scenario.json").write_text(json.dumps({
                "leases": [{
                    "workspace_id": "slot-42",
                    "project_root": str(repo),
                    "holder": "sess-1",
                    "session_sha256": sess_sha,
                    "branch": "feat/43-next",
                    "state": "active",
                }],
                "lease_valid": True,
            }), encoding="utf-8")
            rc3, out3, _ = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=pay)
            self.assertEqual(rc3, 0, out3)
            tr_calls_3 = [r for r in _read_jsonl(state_dir / "demo-tracker_rpc.jsonl") if r["method"] == "tracker.get_tickets"]
            self.assertEqual(len(tr_calls_3), 1)
            spec_evals_3 = _read_jsonl(state_dir / "spec-guard_guard_eval.jsonl")
            self.assertEqual(spec_evals_3[0]["params"]["options"]["strict_mode"], True)
            self.assertEqual(spec_evals_3[0]["params"]["context"]["task_id"], "43")
            self.assertEqual(spec_evals_3[0]["params"]["context"]["tickets"][0]["key"], "43")

            # 4. path_rules (docs-only) disables tw-guard and tracker role: tw-guard skipped, get_tickets not called.
            self._clear_logs(state_dir)
            docs_pay = json.dumps({
                "project_root": str(repo),
                "conversationId": "sess-1",
                "tool_name": "write_file",
                "args": {"TargetFile": str(repo / "docs" / "README.md"), "slot_id": "slot-42"},
            })
            rc4, out4, _ = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=docs_pay)
            self.assertEqual(rc4, 0, out4)
            self.assertEqual(_read_jsonl(state_dir / "tw-guard_guard_eval.jsonl"), [])
            self.assertEqual([r for r in _read_jsonl(state_dir / "demo-tracker_rpc.jsonl") if r["method"] == "tracker.get_tickets"], [])
            spec_evals_4 = _read_jsonl(state_dir / "spec-guard_guard_eval.jsonl")
            self.assertGreaterEqual(len(spec_evals_4), 1)
            self.assertFalse(spec_evals_4[0]["params"]["context"]["active_roles"]["tracker"]["enabled"])

            # 5. BLOCKED_INFRA is never cached: repeated calls invoke tracker.get_tickets every time.
            self._clear_logs(state_dir)
            (state_dir / "scenario.json").write_text(json.dumps({
                "leases": [{
                    "workspace_id": "slot-99",
                    "project_root": str(repo),
                    "holder": "sess-1",
                    "session_sha256": sess_sha,
                    "branch": "feat/99-infra",
                    "state": "active",
                }],
                "force_infra": True,
            }), encoding="utf-8")
            pay_infra = json.dumps({
                "project_root": str(repo),
                "conversationId": "sess-1",
                "tool_name": "write_file",
                "args": {"TargetFile": str(repo / "src" / "x.py"), "workspace_id": "slot-99"},
            })
            for expected_n in (1, 2):
                rc_i, out_i, _ = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=pay_infra)
                self.assertEqual(rc_i, 0, out_i)
                tr_inf = [r for r in _read_jsonl(state_dir / "demo-tracker_rpc.jsonl") if r["method"] == "tracker.get_tickets"]
                self.assertEqual(len(tr_inf), expected_n)

    def test_ticket_cache_hit_is_fast_and_avoids_second_tracker_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _home, repo, state_dir, env = self._setup_guard_env(root)
            calls = {"get_tickets": 0}
            seen_ctxs: list[Any] = []

            class _FakeWs:
                def status(self, project_root: Path, workspace_id: str | None = None) -> list[WorkspaceLease]:
                    return [WorkspaceLease("slot-77", project_root, "sess-1", hashlib.sha256(b"sess-1").hexdigest(), "feat/42-fast", "active")]

                def verify_session_lease(self, project_root: Path, head_ref: str, session_id: str) -> bool:
                    return True

                def writable_roots(self, project_root: Path) -> tuple[Path, ...]:
                    return ()

                def guard_rules(self) -> tuple[Any, ...]:
                    return ()

            class _FakeTracker:
                id = "tracker"
                options = {}

                def extract_refs(self, text: str, options: Mapping[str, Any] | None = None) -> list[TaskRef]:
                    return [TaskRef("demo-tracker", "42", "#42")] if "42" in text else []

                def validate_open(self, ref: TaskRef, options: Mapping[str, Any] | None = None) -> TrackerValidation:
                    return TrackerValidation(True, "open", status="VALID")

                def get_tickets(self, refs: Sequence[TaskRef], options: Mapping[str, Any] | None = None) -> TrackerValidation:
                    calls["get_tickets"] += 1
                    return TrackerValidation(True, "open", status="VALID", tickets=({"key": "42", "title": "Fast", "body": "B", "state": "open", "parent": None},))

                def health(self, config: ProjectConfig) -> dict[str, Any]:
                    return {}

            def _capture_guard(_ts: str, _args: Any, ctx: Any = None) -> GuardDecision | None:
                seen_ctxs.append(ctx)
                return None

            reg = cli_env.RuntimeAdapters(
                workspace=_FakeWs(),
                trackers=(_FakeTracker(),),
                guard_rules=(CommandGuardRule("spec-guard:guard", mcp_matcher=_capture_guard),),
            )
            pay = json.dumps({
                "project_root": str(repo),
                "conversationId": "sess-1",
                "tool_name": "call_mcp_tool",
                "args": {"ToolName": "slot_edit", "Arguments": {"target": "slot-77", "path": "src/a.py"}},
            })
            with mock.patch("runtime.cli_env.build_runtime_adapters", return_value=reg):
                rc1, out1, _ = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=pay)
                self.assertEqual(rc1, 0, out1)
                self.assertEqual(calls["get_tickets"], 1)

                cache_files = list((state_dir / "tracker-tickets").glob("*.json"))
                self.assertEqual(len(cache_files), 1)
                cached = json.loads(cache_files[0].read_text(encoding="utf-8"))
                self.assertEqual(cached["workspace_id"], "slot-77")
                self.assertEqual(cached["branch"], "feat/42-fast")
                self.assertEqual(cached["task_id"], "42")
                self.assertEqual(cached["tickets"][0]["key"], "42")

                rc2, out2, _ = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=pay)
                self.assertEqual(rc2, 0, out2)
                self.assertEqual(calls["get_tickets"], 1)
                self.assertEqual(len(seen_ctxs), 2)
                self.assertEqual(seen_ctxs[1].task_id, "42")
                self.assertEqual(seen_ctxs[1].tickets[0]["key"], "42")


if __name__ == "__main__":
    unittest.main()
