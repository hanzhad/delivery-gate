"""Unit tests for runtime.app_host JSON-over-stdio api_version=1 protocol."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from core.hook_engine import HookOutcome, StageHookEvent, dispatch_hooks
from core.models import (
    AppBinding,
    GatePolicy,
    GateVerdict,
    HookSpec,
    PRSnapshot,
    ProjectConfig,
    ReviewEvalContext,
    TaskNode,
    TaskRef,
)
from core.ports import ForgePort, ReviewerPort, TrackerPort, WorkspacePort
from runtime import app_host, trust

FAKE_APP_SCRIPT = r"""import json, os, sys

calls = []
while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    if req.get("api_version") != 1:
        sys.exit(2)
    rid = req["id"]
    m = req["method"]
    p = req.get("params") or {}
    calls.append((m, p))

    def ok(res):
        sys.stdout.write(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}) + "\n")
        sys.stdout.flush()

    def err(code, msg):
        sys.stdout.write(json.dumps({"api_version": 1, "id": rid, "ok": False, "error": {"code": code, "message": msg}}) + "\n")
        sys.stdout.flush()

    if m == "initialize":
        ok({
            "name": p.get("app"),
            "version": "1.2.3",
            "provides": ["workspace", "forge", "tracker", "reviewer", "hooks", "guard", "harness"],
            "protected_path_globs": [".github/workflows/**"],
            "priority": 25,
            "run_last": True,
            "evaluates_on_findings": True,
            "counts_toward_breaker": True,
            "actions": {"scan": {"read_only": True, "mutating": False, "description": "ro scan"}},
        })
    elif m == "shutdown":
        ok({"bye": True})
        break
    elif m == "workspace.resolve_project_root":
        ok({"project_root": p["raw_path"]})
    elif m == "workspace.writable_roots":
        ok({"writable_roots": [p["project_root"] + "/sandboxes"]})
    elif m == "workspace.acquire":
        ok({
            "workspace_id": "slot-1", "project_root": p["project_root"], "holder": p["holder"],
            "branch": "feat/x", "state": "active", "workspace_path": p["project_root"] + "/wt-1",
            "env_seen": dict(os.environ),
            "dont_write_bytecode": sys.flags.dont_write_bytecode,
        })
    elif m in ("workspace.resume", "workspace.park"):
        ok({"workspace_id": p["workspace_id"], "project_root": p["project_root"], "holder": p["holder"], "state": "parked" if m.endswith("park") else "active"})
    elif m == "workspace.status":
        ok({"workspaces": [{"workspace_id": "slot-1", "project_root": p["project_root"], "holder": "alice", "state": "active"}]})
    elif m == "workspace.verify_session_lease":
        ok({"valid": p["session_id"] == "s-ok"})
    elif m == "workspace.exec":
        if p.get("command") == ["sleep"]:
            import time; time.sleep(2.0)
        if p.get("command") == ["bad-json"]:
            sys.stdout.write("not-json\n"); sys.stdout.flush(); continue
        if p.get("command") == ["bad-ver"]:
            sys.stdout.write(json.dumps({"api_version": 2, "id": rid, "ok": True, "result": {}}) + "\n"); sys.stdout.flush(); continue
        if p.get("command") == ["app-err"]:
            err("CUSTOM_APP_ERR", "controlled failure"); continue
        ok({"exit_code": 0, "stdout": f"ran:{p.get('timeout')}", "stderr": ""})
    elif m == "workspace.fs_diff":
        ok({"diff": "diff --git a/x.py b/x.py\n+breakpoint()\n"})
    elif m.startswith("workspace.fs_"):
        ok({"ok": True, "method": m, "path": p.get("path", "")})
    elif m == "workspace.release":
        ok({"released": True})
    elif m == "forge.fetch_pr_snapshot":
        ok({
            "repo": p["repo"], "number": p["pr_number"], "state": "OPEN", "is_draft": False,
            "mergeable": "MERGEABLE", "head_ref": "feat/x", "head_sha": "a" * 40,
            "base_ref": "main", "base_sha": "b" * 40, "title": "t", "body": "b", "author": "alice",
            "changed_files": [{"path": "core/a.py", "additions": 2, "deletions": 1}],
        })
    elif m == "forge.find_open_prs_by_head":
        ok({"prs": []})
    elif m == "forge.compare_commits":
        ok({"files": [{"path": "core/a.py", "additions": 1, "deletions": 0}]})
    elif m == "forge.ensure_remote_branch":
        ok({"oid": "c" * 40})
    elif m == "forge.create_pr":
        ok({"number": 42})
    elif m in ("forge.post_comment", "forge.approve_pr"):
        ok({"ok": True})
    elif m == "forge.current_actor":
        ok({"actor": "alice"})
    elif m == "forge.squash_merge":
        ok({"merged": True, "merge_commit_oid": "d" * 40, "drifted": False})
    elif m == "tracker.extract_refs":
        ok({"refs": [{"tracker_kind": "demo", "key": "ENG-1", "raw": "ENG-1"}]})
    elif m == "tracker.validate_open":
        ok({"valid": True, "state": "In Progress"})
    elif m == "tracker.ensure_plan_tickets":
        ok({"parent_id": "ENG-1", "slice_tickets": {"t1": "ENG-2"}, "mode": "sub_issues"})
    elif m == "reviewer.evaluate":
        c = p["context"]
        ok({
            "status": "NEEDS_OWNER",
            "reason": f"fc={','.join(c['finding_commits'])} apps={','.join(c['active_apps'])} opt={c['options'].get('harness')}",
            "verdict_status": "CUSTOM_STATUS",
            "owner_causes": ["protected_paths"],
            "receipt_eligible": False,
            "details": {"evaluated": True},
        })
    elif m == "reviewer.health":
        ok({"demo": {"ok": True, "repo": p["repo"], "pr_gate": p["pr_gate_required"], "apps": p["active_apps"]}})
    elif m == "reviewer.format_rollup_bypass_marker":
        ok({"marker": f"marker:{p['head_sha']}:{p['slice_count']}"})
    elif m == "guard.eval":
        if "gh" in p.get("tokens", []) or (isinstance(p.get("args"), dict) and p["args"].get("bad")):
            ok({"decision": {"action": "deny", "reason": "blocked by app"}})
        else:
            ok({"decision": None})
    elif m == "action.run":
        if "breakpoint()" in (p.get("diff_text") or ""):
            ok({"decision": "tighten", "verdict": {"exit_code": 3, "status": "FIX_FINDINGS", "allow_admin": False, "reason": "debug leftover"}, "reason": "debug leftover"})
        else:
            ok({"decision": "continue", "reason": "ok"})
    elif m == "harness.sync_rules":
        ok({"op": m, "project_root": p.get("project_root"), "active_apps": p.get("active_apps")})
    elif m.startswith("harness."):
        ok({"op": m, "target_dir": p.get("target_dir"), "os_name": p.get("os_name")})
    else:
        err("UNKNOWN_METHOD", m)
"""


def _install_fake_app(home: Path, app_name: str = "demo-app", *, script: str = FAKE_APP_SCRIPT, priority: int | None = 25) -> Path:
    app_dir = home / "apps" / app_name
    app_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, object] = {
        "schema": 1,
        "name": app_name,
        "version": "1.2.3",
        "api_version": 1,
        "provides": ["workspace", "forge", "tracker", "reviewer", "hooks", "guard", "harness"],
        "command": ["python3", "server.py"],
        "env_allowlist": ["GH_TOKEN", "LINEAR_API_KEY"],
        "env_prefixes": ["AGENT_DEVCONTAINERS_"],
    }
    if priority is not None:
        manifest["priority"] = priority
    (app_dir / "app.json").write_text(json.dumps(manifest), encoding="utf-8")
    (app_dir / "server.py").write_text(script, encoding="utf-8")
    files = {
        "app.json": trust.sha256_file(app_dir / "app.json"),
        "server.py": trust.sha256_file(app_dir / "server.py"),
    }
    trust.set_readonly(app_dir / "app.json")
    trust.set_readonly(app_dir / "server.py")
    trust.update_apps_lock(
        home,
        lambda d: d["apps"].__setitem__(
            app_name,
            {
                "version": "1.2.3",
                "api_version": 1,
                "source": "official",
                "source_url": trust.OFFICIAL_INDEX_URL,
                "kind": "script",
                "platform": "linux-amd64",
                "entrypoint": "server.py",
                "files": files,
                "installed_at": "2026-12-15T00:00:00Z",
            },
        ),
    )
    return app_dir


class AppHostTests(unittest.TestCase):
    def test_ports_env_scrubbing_bytecode_and_all_roles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            app_dir = _install_fake_app(home)
            env = {
                "PATH": os.environ.get("PATH", ""),
                "DELIVERY_GATE_HOME": str(home),
                "GH_TOKEN": "gh-tok",
                "LINEAR_API_KEY": "lin-tok",
                "AGENT_DEVCONTAINERS_TRANSPORT": "docker",
                "GIT_TERMINAL_PROMPT": "0",
                "UNRELATED_SECRET": "must-not-leak",
            }
            cfg = ProjectConfig(
                version=3,
                kind="repo",
                project_root=repo_dir,
                repo="acme/example",
                default_branch="main",
                gates=GatePolicy(pr_gate_required=True),
                apps=(
                    AppBinding("ws", "demo-app", provides=("workspace",), options={"transport": "docker"}),
                    AppBinding("fg", "demo-app", provides=("forge",)),
                    AppBinding("rev", "demo-app", provides=("reviewer", "guard")),
                ),
            )

            with app_host.AppHost(home, project_root=repo_dir, repo="acme/example", environ=env, timeout=5.0) as host:
                ws = host.workspace_adapter("demo-app", {"transport": "docker"})
                fg = host.forge_adapter("demo-app")
                tr = host.tracker_adapter("demo-app")
                rv = host.reviewer_adapter("demo-app", {"harness": "codex"}, binding_id="rev")

                self.assertIsInstance(ws, WorkspacePort)
                self.assertIsInstance(fg, ForgePort)
                self.assertIsInstance(tr, TrackerPort)
                self.assertIsInstance(rv, ReviewerPort)

                # Env scrubbing & PYTHONDONTWRITEBYTECODE=1 / -B verified via child flags and __pycache__ absence.
                proc = host.process("demo-app", {"transport": "docker"})
                acq_raw = proc.call("workspace.acquire", {"project_root": str(repo_dir), "holder": "alice"})
                self.assertEqual(acq_raw["dont_write_bytecode"], 1)
                self.assertEqual(acq_raw["env_seen"].get("PYTHONDONTWRITEBYTECODE"), "1")
                self.assertEqual(acq_raw["env_seen"].get("GH_TOKEN"), "gh-tok")
                self.assertEqual(acq_raw["env_seen"].get("LINEAR_API_KEY"), "lin-tok")
                self.assertEqual(acq_raw["env_seen"].get("AGENT_DEVCONTAINERS_TRANSPORT"), "docker")
                self.assertEqual(acq_raw["env_seen"].get("GIT_TERMINAL_PROMPT"), "0")
                self.assertNotIn("UNRELATED_SECRET", acq_raw["env_seen"])
                self.assertFalse((app_dir / "__pycache__").exists())

                # WorkspacePort operations + writable_roots
                self.assertEqual(ws.resolve_project_root(str(repo_dir)), repo_dir)
                self.assertEqual(ws.writable_roots(repo_dir), (Path(str(repo_dir) + "/sandboxes"),))
                lease = ws.acquire(repo_dir, "alice")
                self.assertEqual(lease.workspace_id, "slot-1")
                self.assertEqual(lease.workspace_path, Path(str(repo_dir) + "/wt-1"))
                self.assertEqual(ws.resume(repo_dir, "slot-1", "alice").state, "active")
                self.assertEqual(ws.status(repo_dir)[0].holder, "alice")
                self.assertTrue(ws.verify_session_lease(repo_dir, "feat/x", "s-ok"))
                self.assertEqual(ws.exec(repo_dir, "slot-1", ["echo"], timeout=12).stdout, "ran:12")
                self.assertTrue(ws.fs_read(repo_dir, "slot-1", "a.py")["ok"])
                self.assertTrue(ws.fs_grep(repo_dir, "slot-1", "x")["ok"])
                self.assertTrue(ws.fs_glob(repo_dir, "slot-1", "*.py")["ok"])
                self.assertIn("breakpoint()", ws.fs_diff(repo_dir, "slot-1")["diff"])
                self.assertTrue(ws.fs_write(repo_dir, "slot-1", "a.py", "x")["ok"])
                self.assertTrue(ws.fs_edit(repo_dir, "slot-1", "a.py", [{"old": "x", "new": "y"}])["ok"])
                self.assertEqual(ws.park(repo_dir, "slot-1", "alice", "pause").state, "parked")
                ws.release(repo_dir, "slot-1", "alice", discard=True)
                ws_rules = ws.guard_rules()
                self.assertEqual(len(ws_rules), 1)
                self.assertEqual(ws_rules[0].matcher("run_command", ("gh", "pr", "merge")).action, "deny")
                self.assertIsNone(ws_rules[0].matcher("run_command", ("ls",)))
                self.assertEqual(ws_rules[0].mcp_matcher("slot_exec", {"bad": True}).action, "deny")
                self.assertEqual(len(host.collect_guard_rules(cfg.apps)), 1)

                # ForgePort operations
                self.assertEqual(fg.protected_path_globs, (".github/workflows/**",))
                snap = fg.fetch_pr_snapshot("acme/example", 7)
                self.assertEqual(snap.number, 7)
                self.assertEqual(fg.find_open_prs_by_head("acme/example", "feat/x"), ())
                self.assertEqual(fg.compare_commits("acme/example", "a" * 40, "b" * 40)[0].path, "core/a.py")
                self.assertEqual(fg.ensure_remote_branch("acme/example", "feat/stg", "main"), "c" * 40)
                self.assertEqual(fg.create_pr("acme/example", "feat/x", "main", "title"), 42)
                fg.post_comment("acme/example", 7, "hi")
                self.assertEqual(fg.current_actor(), "alice")
                fg.approve_pr("acme/example", 7, "a" * 40)
                self.assertTrue(fg.squash_merge("acme/example", 7, "a" * 40).merged)
                self.assertEqual(len(fg.guard_rules()), 1)

                # TrackerPort operations
                refs = tr.extract_refs("fix ENG-1")
                self.assertEqual(refs[0], TaskRef("demo", "ENG-1", "ENG-1"))
                self.assertTrue(tr.validate_open(refs[0]).valid)
                self.assertEqual(tr.ensure_plan_tickets((TaskNode("t1", "t", "feat/1"),), "feat/stg").parent_id, "ENG-1")

                # ReviewerPort v3 operations: finding_commits, active_apps, verdict_status, owner_causes, receipt_eligible, details
                rv_ctx = ReviewEvalContext("acme/example", 7, "a" * 40, False, False, cfg, finding_commits=("b" * 40,), active_apps=("demo-app",))
                rv_res = rv.evaluate(snap, rv_ctx)
                self.assertEqual(rv_res.status, "NEEDS_OWNER")
                self.assertEqual(rv_res.verdict_status, "CUSTOM_STATUS")
                self.assertEqual(rv_res.owner_causes, ("protected_paths",))
                self.assertFalse(rv_res.receipt_eligible)
                self.assertEqual(rv_res.details, {"evaluated": True})
                self.assertIn(f"fc={'b' * 40}", rv_res.reason)
                self.assertIn("apps=demo-app", rv_res.reason)
                self.assertIn("opt=codex", rv_res.reason)
                hl = rv.health(cfg)["demo"]
                self.assertEqual(hl["repo"], "acme/example")
                self.assertTrue(hl["pr_gate"])
                self.assertEqual(hl["apps"], ["demo-app", "demo-app", "demo-app"])
                self.assertEqual(rv.format_rollup_bypass_marker("a" * 40, 2), f"marker:{'a' * 40}:2")
                self.assertEqual(rv.id, "rev")
                self.assertEqual(rv.priority, 25)
                self.assertTrue(rv.run_last)
                self.assertTrue(rv.evaluates_on_findings)
                self.assertFalse(host.reviewer_adapter("demo-app", {"run_last": False}).run_last)
                self.assertTrue(rv.counts_toward_breaker)
                self.assertFalse(host.reviewer_adapter("demo-app", {"counts_toward_breaker": False}).counts_toward_breaker)

                # Hook action_resolver + diff_text injection + dispatch_hooks
                act_fn = host.action_resolver("demo-app", "scan")
                self.assertTrue(act_fn.read_only)
                self.assertFalse(act_fn.mutating)
                dr = dispatch_hooks(
                    (HookSpec("s1", "open_pr", "before", "sync", "demo-app", "scan"),),
                    StageHookEvent(stage="open_pr", when="before", project_root=repo_dir, workspace_id="slot-1", base_branch="main", workspace=ws),
                    action_resolver=host.action_resolver,
                )
                self.assertTrue(dr.ok)
                self.assertEqual(dr.outcome.decision, "tighten")
                assert dr.outcome.verdict is not None
                self.assertEqual((dr.outcome.verdict.exit_code, dr.outcome.verdict.status), (3, "FIX_FINDINGS"))

                # Harness calls including sync_rules
                for op in ("install", "check", "uninstall"):
                    hres = host.harness_call("demo-app", op, target_dir=home / "target", os_name="linux")
                    self.assertEqual(hres["op"], f"harness.{op}")
                sres = host.harness_sync_rules("demo-app", project_root=repo_dir, active_apps=("demo-app",))
                self.assertEqual(sres["op"], "harness.sync_rules")
                self.assertEqual(sres["active_apps"], ["demo-app"])

    def test_tamper_timeout_protocol_errors_and_app_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            app_dir = _install_fake_app(home)

            # Tampered file blocks spawning with actionable recovery hint
            srv_py = app_dir / "server.py"
            trust.clear_readonly(srv_py)
            srv_py.write_text("print('tampered')\n", encoding="utf-8")
            trust.set_readonly(srv_py)
            with app_host.AppHost(home) as host_bad:
                with self.assertRaises(app_host.AppHostError) as ctx_t:
                    host_bad.process("demo-app")
                self.assertEqual(ctx_t.exception.code, "TAMPER_DETECTED")
                self.assertIn("delivery-gate app update demo-app", str(ctx_t.exception))
                with self.assertRaises(app_host.AppHostError) as ctx_u:
                    host_bad.process("missing-app")
                self.assertEqual(ctx_u.exception.code, "BLOCKED_INFRA")
                self.assertIn("delivery-gate setup", str(ctx_u.exception))

            # Reinstall clean app for runtime protocol failure tests
            trust.clear_readonly_tree(app_dir)
            _install_fake_app(home)
            with app_host.AppHost(home, timeout=0.25) as host:
                ws = host.workspace_adapter("demo-app")
                # App-level ok:false error does NOT kill reusable process
                with self.assertRaises(app_host.AppHostError) as ctx_app:
                    ws.exec(Path(tmp), "slot-1", ["app-err"])
                self.assertEqual(ctx_app.exception.code, "CUSTOM_APP_ERR")
                self.assertEqual(ws.exec(Path(tmp), "slot-1", ["ok"]).stdout, "ran:None")

                # Timeout kills child process with actionable recovery hint
                proc = host.process("demo-app")
                with self.assertRaises(app_host.AppHostError) as ctx_to:
                    ws.exec(Path(tmp), "slot-1", ["sleep"])
                self.assertIn("delivery-gate app update demo-app", str(ctx_to.exception))
                self.assertIsNone(proc._proc)

                # Bad JSON and wrong api_version kill child process
                for bad_cmd in (["bad-json"], ["bad-ver"]):
                    with self.assertRaises(app_host.AppHostError):
                        ws.exec(Path(tmp), "slot-1", bad_cmd)
                    self.assertIsNone(proc._proc)

    def test_stderr_flood_does_not_deadlock(self) -> None:
        flood_script = r"""import json, sys

while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    rid = req["id"]
    m = req["method"]
    sys.stderr.write("e" * (192 * 1024) + "\n")
    sys.stderr.flush()
    if m == "initialize":
        res = {"name": "flood-app", "version": "1.0.0"}
    elif m == "shutdown":
        res = {"bye": True}
    else:
        res = {"ok": True}
    sys.stdout.write(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}) + "\n")
    sys.stdout.flush()
    if m == "shutdown":
        break
"""
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            _install_fake_app(home, "flood-app", script=flood_script)
            with app_host.AppHost(home, timeout=2.0) as host:
                proc = host.process("flood-app")
                meta = proc.start()
                self.assertEqual(meta["name"], "flood-app")
                self.assertEqual(proc.call("ping", {}), {"ok": True})

    def test_initialize_failure_kills_process_and_respawns(self) -> None:
        flaky_script = r"""import json, sys
from pathlib import Path

while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    rid = req["id"]
    m = req["method"]
    p = req.get("params") or {}
    if m == "initialize":
        marker = Path(p["config"]["options"]["marker"])
        if not marker.exists():
            marker.write_text("1", encoding="utf-8")
            resp = {"api_version": 1, "id": rid, "ok": False, "error": {"code": "INIT_FAIL", "message": "not ready"}}
        else:
            resp = {"api_version": 1, "id": rid, "ok": True, "result": {"name": "flaky-app", "version": "1.0.0"}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif m == "shutdown":
        sys.stdout.write(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"bye": True}}) + "\n")
        sys.stdout.flush()
        break
"""
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            marker = Path(tmp) / "init.marker"
            _install_fake_app(home, "flaky-app", script=flaky_script)
            with app_host.AppHost(home, timeout=2.0) as host:
                proc = host.process("flaky-app", {"marker": str(marker)})
                with self.assertRaises(app_host.AppHostError) as ctx:
                    proc.start()
                self.assertEqual(ctx.exception.code, "INIT_FAIL")
                self.assertIsNone(proc._proc)
                self.assertEqual(proc.metadata, {})

                meta = proc.start()
                self.assertEqual(meta, {"name": "flaky-app", "version": "1.0.0"})
                self.assertIsNotNone(proc._proc)
                self.assertIsNone(proc._proc.poll())

    def test_old_reader_eof_does_not_poison_respawned_queue(self) -> None:
        import threading

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            _install_fake_app(home)
            with app_host.AppHost(home, timeout=2.0) as host:
                proc = host.process("demo-app")
                self.assertEqual(proc.start()["name"], "demo-app")
                old_q = proc._q
                proc._kill()
                while not old_q.empty():
                    old_q.get_nowait()

                entered = threading.Event()
                release = threading.Event()

                class _SlowPipe:
                    def readline(self) -> str:
                        entered.set()
                        release.wait(timeout=2.0)
                        return ""

                old_thread = threading.Thread(target=proc._reader, args=(_SlowPipe(), old_q), daemon=True)
                old_thread.start()
                self.assertTrue(entered.wait(timeout=2.0))

                orig_rpc = proc._rpc

                def _release_before_init(method: str, params: dict, *, timeout: float | None = None):
                    if method == "initialize":
                        release.set()
                        old_thread.join(timeout=2.0)
                        self.assertFalse(old_thread.is_alive())
                    return orig_rpc(method, params, timeout=timeout)

                proc._rpc = _release_before_init  # type: ignore[method-assign]
                try:
                    meta = proc.start()
                finally:
                    proc._rpc = orig_rpc  # type: ignore[method-assign]

                self.assertEqual(meta["name"], "demo-app")
                self.assertIsNot(proc._q, old_q)
                self.assertIsNone(old_q.get_nowait())
                self.assertTrue(proc._q.empty())
                self.assertEqual(proc.call("forge.current_actor", {}), {"actor": "alice"})


    def test_frozen_binary_resolves_system_python_for_script_apps(self) -> None:
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            ad = home / "apps" / "demo-app"
            ad.mkdir(parents=True)
            (ad / "main.py").write_text("print(1)\n", encoding="utf-8")
            (ad / "app.json").write_text('{"name": "demo-app"}', encoding="utf-8")
            le = {"kind": "script", "entrypoint": "main.py"}
            with mock.patch("sys.executable", "/opt/delivery-gate"), mock.patch("shutil.which", return_value="/usr/bin/python3"):
                cmd, _, is_py = app_host._build_command(home, "demo-app", le)
            self.assertTrue(is_py)
            self.assertEqual(cmd[:2], ["/usr/bin/python3", "-B"])
            with mock.patch("sys.executable", "/opt/delivery-gate"), mock.patch("shutil.which", return_value=None):
                with self.assertRaises(app_host.AppHostError) as ctx:
                    app_host._build_command(home, "demo-app", le)
            self.assertEqual(ctx.exception.code, "BLOCKED_INFRA")

    def test_scrub_app_env_sets_utf8_unconditionally(self) -> None:
        base = {
            "PATH": "/usr/bin",
            "GH_TOKEN": "gh-secret",
            "GITHUB_TOKEN": "gh2-secret",
            "LINEAR_API_KEY": "lin-secret",
            "AGENT_DEVCONTAINERS_MODE": "docker",
            "DEVCONTAINER_ORCHESTRATOR_X": "1",
            "AUTO_REVIEW_KEY": "ar-secret",
            "PYTHONUTF8": "0",
            "PYTHONIOENCODING": "cp1252",
            "UNRELATED": "drop",
        }
        env_bin = app_host.scrub_app_env(base, is_python=False)
        self.assertEqual(env_bin["PYTHONUTF8"], "1")
        self.assertEqual(env_bin["PYTHONIOENCODING"], "utf-8")
        self.assertNotIn("PYTHONDONTWRITEBYTECODE", env_bin)
        for dropped in ("UNRELATED", "GH_TOKEN", "GITHUB_TOKEN", "LINEAR_API_KEY", "AGENT_DEVCONTAINERS_MODE", "DEVCONTAINER_ORCHESTRATOR_X", "AUTO_REVIEW_KEY"):
            self.assertNotIn(dropped, env_bin)

        env_py = app_host.scrub_app_env(base, is_python=True)
        self.assertEqual(env_py["PYTHONUTF8"], "1")
        self.assertEqual(env_py["PYTHONIOENCODING"], "utf-8")
        self.assertEqual(env_py["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertNotIn("UNRELATED", env_py)

    def test_non_ascii_payload_roundtrip(self) -> None:
        utf8_script = r"""import json, os, sys

while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    rid = req["id"]
    m = req["method"]
    p = req.get("params") or {}
    if m == "initialize":
        res = {"name": "utf8-app", "version": "1.0.0"}
    elif m == "shutdown":
        res = {"bye": True}
    else:
        res = {
            "echo": p.get("text"),
            "pythonutf8": os.environ.get("PYTHONUTF8"),
            "pythonioencoding": os.environ.get("PYTHONIOENCODING"),
        }
    sys.stdout.write(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    if m == "shutdown":
        break
"""
        payload = "feat/a \u2192 main — caf\u00e9 \u65e5\u672c\u8a9e"
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            _install_fake_app(home, "utf8-app", script=utf8_script, priority=None)
            with app_host.AppHost(home, timeout=2.0) as host:
                proc = host.process("utf8-app")
                res = proc.call("echo", {"text": payload})
                self.assertEqual(res["echo"], payload)
                self.assertEqual(res["pythonutf8"], "1")
                self.assertEqual(res["pythonioencoding"], "utf-8")
                self.assertFalse(host.reviewer_adapter("utf8-app").counts_toward_breaker)
                self.assertFalse(host.reviewer_adapter("utf8-app").run_last)
                self.assertFalse(host.reviewer_adapter("utf8-app").evaluates_on_findings)
                self.assertEqual(host.reviewer_adapter("utf8-app").priority, 100)

    def test_legacy_workspace_writable_roots_defaults_to_empty(self) -> None:
        legacy_script = r"""import json, sys
while True:
    line = sys.stdin.readline()
    if not line:
        break
    req = json.loads(line)
    rid, m = req["id"], req["method"]
    if m == "initialize":
        resp = {"api_version": 1, "id": rid, "ok": True, "result": {"name": "legacy-ws", "version": "1.0.0", "provides": ["workspace"]}}
    elif m == "shutdown":
        resp = {"api_version": 1, "id": rid, "ok": True, "result": {"bye": True}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
        break
    else:
        resp = {"api_version": 1, "id": rid, "ok": False, "error": {"code": "UNKNOWN_METHOD", "message": f"unknown {m}"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"""
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            _install_fake_app(home, "legacy-ws", script=legacy_script)
            with app_host.AppHost(home, timeout=2.0) as host:
                ws = host.workspace_adapter("legacy-ws")
                self.assertEqual(ws.writable_roots(Path(tmp)), ())


if __name__ == "__main__":
    unittest.main()
