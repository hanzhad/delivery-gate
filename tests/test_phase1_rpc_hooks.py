"""Acceptance and regression tests for Slice 1B ports, reverse RPC, and hooks."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Mapping, Sequence

from core.hook_engine import HookOutcome, StageHookEvent, dispatch_hooks
from core.models import (
    ChangedFile,
    CheckResult,
    CommitInfo,
    ExecResult,
    ForgeConfig,
    GatePolicy,
    HookSpec,
    MergeOutcome,
    PRSnapshot,
    ProjectConfig,
    ReviewEvalContext,
    ReviewerConfig,
    SizePolicy,
    TaskNode,
    WorkspaceConfig,
    WorkspaceLease,
)
from core.ports import WorkspacePort
from runtime import app_host, trust

APP_SCRIPT = r"""import json, os, sys, time

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def recv():
    line = sys.stdin.readline()
    if not line:
        return None
    return json.loads(line)

def rpc_cb(method, params):
    cb_id = f"cb-{int(time.monotonic() * 1e6)}"
    send({"api_version": 1, "id": cb_id, "method": method, "params": params})
    while True:
        msg = recv()
        if msg is None:
            raise RuntimeError("EOF waiting callback")
        if msg.get("id") == cb_id and "ok" in msg:
            return msg
        if "method" in msg:
            handle_req(msg)

def handle_req(req):
    rid = req["id"]
    m = req["method"]
    p = req.get("params") or {}
    if m == "initialize":
        send({"api_version": 1, "id": rid, "ok": True, "result": {
            "name": p.get("app"),
            "version": "1.0.0",
            "provides": ["workspace", "forge", "reviewer", "hooks"],
            "actions": {
                "scan": {"read_only": True, "mutating": False},
                "review": {"read_only": False, "mutating": True},
            },
        }})
    elif m == "shutdown":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"bye": True}})
        sys.exit(0)
    elif m == "env.dump":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"env": dict(os.environ)}})
    elif m == "workspace.commit_log":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"commits": [
            {"sha": "1" * 40, "message": f"log:{p.get('base_ref')}", "parents": ["0" * 40]},
        ]}})
    elif m == "workspace.compare_commits":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"files": [
            {"path": "core/x.py", "additions": 3, "deletions": 1, "status": "modified", "patch": f"{p.get('base_oid')}..{p.get('head_oid')}"},
        ]}})
    elif m == "workspace.fetch":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"fetched": f"{p.get('remote')}:{p.get('ref')}"}})
    elif m == "workspace.checkout":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"branch": p.get("branch"), "start_point": p.get("start_point"), "create": p.get("create")}})
    elif m == "workspace.is_ancestor":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"is_ancestor": p.get("ancestor_ref") == "origin/main"}})
    elif m == "workspace.rebase":
        if p.get("onto_ref") == "origin/conflict":
            send({"api_version": 1, "id": rid, "ok": True, "result": {"exit_code": 1, "stdout": "CONFLICT", "stderr": "merge conflict"}})
        else:
            send({"api_version": 1, "id": rid, "ok": True, "result": {"exit_code": 0, "stdout": "ok", "stderr": ""}})
    elif m == "workspace.push":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"pushed": p.get("branch"), "force_with_lease": p.get("force_with_lease")}})
    elif m == "workspace.fs_diff":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"diff": f"diff:{p.get('base_ref')}"}})
    elif m == "workspace.exec":
        if p.get("command") == ["sleep"]:
            time.sleep(1.5)
        send({"api_version": 1, "id": rid, "ok": True, "result": {"exit_code": 0, "stdout": "done", "stderr": ""}})
    elif m == "forge.compare_commits":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"files": [
            {"path": "runtime/a.py", "additions": 5, "deletions": 2, "status": "modified"},
        ]}})
    elif m == "reviewer.evaluate":
        ctx = p["context"]
        fc = rpc_cb("host.forge_compare", {"repo": ctx["repo"], "base_oid": "b" * 40, "head_oid": ctx["head_sha"]})
        send({"api_version": 1, "id": rid, "ok": True, "result": {
            "status": "CLEAN",
            "reason": "ok",
            "health": {"ctx": ctx, "forge_compare": fc},
        }})
    elif m == "test.cb_loop":
        results = []
        for idx in range(int(p.get("count", 1))):
            results.append(rpc_cb(p.get("cb_method", "host.workspace_commit_log"), {"index": idx}))
        send({"api_version": 1, "id": rid, "ok": True, "result": {"callbacks": results}})
    elif m == "action.run":
        ev = p["event"]
        opts = ev.get("options") or {}
        mode = opts.get("mode", "reentrant")
        if mode == "reentrant":
            cmp_r = rpc_cb("host.workspace_compare", {"workspace_id": ev["workspace_id"], "base_oid": "0" * 40, "head_oid": "1" * 40})
            log_r = rpc_cb("host.workspace_commit_log", {"workspace_id": ev["workspace_id"]})
            send({"api_version": 1, "id": rid, "ok": True, "result": {
                "decision": "continue",
                "reason": json.dumps({"cmp": cmp_r, "log": log_r, "task": ev.get("task"), "diff": p.get("diff_text")}),
            }})
        elif mode == "forbidden":
            bad_r = rpc_cb("host.evil_method", {})
            send({"api_version": 1, "id": rid, "ok": True, "result": {"decision": "continue", "reason": json.dumps(bad_r)}})
        elif mode == "mismatch_wid":
            bad_r = rpc_cb("host.workspace_compare", {"workspace_id": "other-slot", "base_oid": "0" * 40, "head_oid": "1" * 40})
            send({"api_version": 1, "id": rid, "ok": True, "result": {"decision": "continue", "reason": json.dumps(bad_r)}})
        elif mode == "probe_callbacks":
            fc = rpc_cb("host.forge_compare", {"repo": ev["repo"], "base_oid": "0" * 40, "head_oid": "1" * 40})
            wc = rpc_cb("host.workspace_compare", {"workspace_id": ev["workspace_id"], "base_oid": "0" * 40, "head_oid": "1" * 40})
            wl = rpc_cb("host.workspace_commit_log", {"workspace_id": ev["workspace_id"]})
            send({"api_version": 1, "id": rid, "ok": True, "result": {
                "decision": "continue",
                "reason": json.dumps({"fc": fc, "wc": wc, "wl": wl, "task": ev.get("task")}),
            }})
        elif mode == "subagent":
            req_p = dict(opts.get("subagent_params") or {})
            sub_r = rpc_cb("host.run_subagent", req_p)
            send({"api_version": 1, "id": rid, "ok": True, "result": {
                "decision": "continue",
                "reason": json.dumps({"sub": sub_r, "task": ev.get("task")}),
            }})
        elif mode == "deliver_before":
            wl = rpc_cb("host.workspace_commit_log", {"workspace_id": ev["workspace_id"]})
            sub_r = rpc_cb("host.run_subagent", {"role": "HookAuditor", "prompt": "Audit task", "read_only": True})
            send({"api_version": 1, "id": rid, "ok": True, "result": {
                "decision": "continue",
                "reason": json.dumps({"wl": wl, "sub": sub_r, "task": ev.get("task")}),
            }})
        else:
            send({"api_version": 1, "id": rid, "ok": True, "result": {"decision": "continue", "reason": "ok"}})
    else:
        send({"api_version": 1, "id": rid, "ok": False, "error": {"code": "UNKNOWN_METHOD", "message": m}})

while True:
    msg = recv()
    if msg is None:
        break
    handle_req(msg)
"""

CONCURRENT_APP_SCRIPT = r"""import json, sys, threading, time

write_lock = threading.Lock()
cb_lock = threading.Lock()
cb_waiters = {}
cb_seq = 0

def send(obj):
    line = json.dumps(obj) + "\n"
    with write_lock:
        sys.stdout.write(line)
        sys.stdout.flush()

def rpc_cb(method, params):
    global cb_seq
    ev = threading.Event()
    box = []
    with cb_lock:
        cb_seq += 1
        cb_id = f"ccb-{cb_seq}"
        cb_waiters[cb_id] = (ev, box)
    send({"api_version": 1, "id": cb_id, "method": method, "params": params})
    ev.wait(timeout=5.0)
    return box[0]

def handle_req(req):
    rid = req["id"]
    m = req["method"]
    p = req.get("params") or {}
    if m == "initialize":
        send({"api_version": 1, "id": rid, "ok": True, "result": {
            "name": p.get("app"),
            "version": "1.0.0",
            "provides": ["workspace", "hooks"],
            "actions": {"scan": {"read_only": True, "mutating": False}},
        }})
    elif m == "shutdown":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"bye": True}})
    elif m == "test.no_cb":
        time.sleep(float(p.get("delay", 0.05)))
        send({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True, "tag": p.get("tag")}})
    elif m == "test.try_cb":
        cb_res = rpc_cb("host.workspace_commit_log", {"workspace_id": p.get("workspace_id", "slot-1")})
        send({"api_version": 1, "id": rid, "ok": True, "result": {"cb": cb_res}})
    elif m == "action.run":
        ev = p["event"]
        wid = ev["workspace_id"]
        if wid == "slot-1":
            time.sleep(0.03)
        cb_res = rpc_cb("host.workspace_commit_log", {"workspace_id": wid})
        send({"api_version": 1, "id": rid, "ok": True, "result": {
            "decision": "continue",
            "reason": json.dumps({"wid": wid, "cb": cb_res}),
        }})
    else:
        send({"api_version": 1, "id": rid, "ok": False, "error": {"code": "UNKNOWN_METHOD", "message": m}})

while True:
    line = sys.stdin.readline()
    if not line:
        break
    msg = json.loads(line)
    if "method" in msg:
        if msg["method"] == "shutdown":
            handle_req(msg)
            break
        threading.Thread(target=handle_req, args=(msg,), daemon=True).start()
    else:
        mid = msg.get("id")
        with cb_lock:
            waiter = cb_waiters.pop(mid, None)
        if waiter is not None:
            ev, box = waiter
            box.append(msg)
            ev.set()
"""


def _install_app(
    home: Path,
    app_name: str,
    *,
    script: str = APP_SCRIPT,
    extra_manifest: Mapping[str, Any] | None = None,
) -> Path:
    app_dir = home / "apps" / app_name
    app_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, Any] = {
        "schema": 1,
        "name": app_name,
        "version": "1.0.0",
        "api_version": 1,
        "provides": ["workspace", "forge", "reviewer", "hooks"],
        "command": ["python3", "server.py"],
    }
    if extra_manifest:
        manifest.update(extra_manifest)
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
                "version": "1.0.0",
                "api_version": 1,
                "source": "official",
                "source_url": trust.OFFICIAL_INDEX_URL,
                "kind": "script",
                "platform": "linux-amd64",
                "entrypoint": "server.py",
                "files": files,
                "installed_at": "2026-12-16T00:00:00Z",
            },
        ),
    )
    return app_dir


class _FakeWorkspace:
    def __init__(self) -> None:
        self.diff_calls: list[tuple[str, str | None]] = []
        self.leases: dict[str, WorkspaceLease] = {}

    def acquire(self, project_root: Path, holder: str, session_id: str | None = None, **_: Any) -> WorkspaceLease:
        lease = WorkspaceLease("slot-1", project_root, holder, "h" * 64, "feat/t1", "active", project_root)
        self.leases["slot-1"] = lease
        return lease

    def exec(self, project_root: Path, workspace_id: str, command: Sequence[str], **_: Any) -> ExecResult:
        return ExecResult(0, "ok", "")

    def fs_diff(self, project_root: Path, workspace_id: str, *, base_ref: str | None = None) -> dict[str, Any]:
        self.diff_calls.append((workspace_id, base_ref))
        return {"diff": f"diff:{base_ref}"}

    def commit_log(self, project_root: Path, workspace_id: str, *, base_ref: str | None = None) -> tuple[CommitInfo, ...]:
        return (CommitInfo("c" * 40, f"commit:{base_ref}", ("0" * 40,)),)

    def compare_commits(self, project_root: Path, workspace_id: str, base_oid: str, head_oid: str) -> tuple[ChangedFile, ...]:
        return (ChangedFile("src/a.py", 2, 0, status="modified", patch="+x=1"),)

    def park(self, project_root: Path, workspace_id: str, holder: str, reason: str | None = None) -> WorkspaceLease:
        lease = WorkspaceLease(workspace_id, project_root, holder, "h" * 64, "feat/t1", "parked", project_root)
        self.leases[workspace_id] = lease
        return lease

    def release(self, project_root: Path, workspace_id: str, holder: str, discard: bool = False) -> None:
        self.leases.pop(workspace_id, None)


class _FakeForge:
    def __init__(self, *, pr_open: bool = False) -> None:
        self.pr_open = pr_open

    def find_open_prs_by_head(self, repo: str, head_ref: str) -> tuple[PRSnapshot, ...]:
        if not self.pr_open:
            return ()
        return (self.fetch_pr_snapshot(repo, 7),)

    def fetch_pr_snapshot(self, repo: str, pr_number: int) -> PRSnapshot:
        return PRSnapshot(
            repo=repo,
            number=pr_number,
            state="OPEN",
            is_draft=False,
            mergeable="MERGEABLE",
            head_ref="feat/t1",
            head_sha="a" * 40,
            base_ref="main",
            base_sha="b" * 40,
            title="Task 1",
            body="<!-- EXECUTORS:START -->\n- test-agent\n<!-- EXECUTORS:END -->\n",
            author="alice",
            changed_files=(ChangedFile("core/x.py", 4, 1),),
            checks=(CheckResult("ci", "completed", "success"), CheckResult("lint", "completed", "success")),
        )

    def compare_commits(self, repo: str, base_oid: str, head_oid: str) -> tuple[ChangedFile, ...]:
        return (ChangedFile("core/from_forge.py", 1, 0, status="modified"),)

    def post_comment(self, repo: str, pr_number: int, body: str) -> None:
        return None

    def squash_merge(self, repo: str, pr_number: int, expected_head_sha: str) -> MergeOutcome:
        return MergeOutcome(True, "d" * 40, False)


class _RecordingRunner:
    def __init__(self, forge: _FakeForge | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self._forge = forge

    def run_agent(
        self,
        role: str,
        prompt: str,
        *,
        read_only: bool = False,
        context: Mapping[str, Any] | None = None,
    ) -> str:
        self.calls.append({"role": role, "prompt": prompt, "read_only": read_only, "context": dict(context or {})})
        if role == "Implementer" and self._forge is not None:
            self._forge.pr_open = True
        return f"ran:{role}"


class Phase1RpcHooksTests(unittest.TestCase):
    def test_per_app_env_isolation_and_invalid_prefix_rejection(self) -> None:
        base_env = {
            "PATH": os.environ.get("PATH", ""),
            "GH_TOKEN": "gh-secret",
            "GITHUB_TOKEN": "gh2-secret",
            "LINEAR_API_KEY": "lin-secret",
            "AGENT_DEVCONTAINERS_MODE": "docker",
            "GIT_TERMINAL_PROMPT": "0",
            "FOO_KEY": "foo-secret",
            "FOO_EXTRA": "foo-extra",
            "BAR_KEY": "bar-secret",
            "BAR_EXTRA": "bar-extra",
            "UNRELATED": "drop-me",
        }
        legacy = app_host.scrub_app_env(base_env)
        self.assertEqual(legacy.get("GH_TOKEN"), "gh-secret")
        self.assertEqual(legacy.get("LINEAR_API_KEY"), "lin-secret")
        self.assertEqual(legacy.get("AGENT_DEVCONTAINERS_MODE"), "docker")
        self.assertNotIn("FOO_KEY", legacy)
        self.assertNotIn("UNRELATED", legacy)

        isolated_a = app_host.scrub_app_env(base_env, env_allowlist=["FOO_KEY"], env_prefixes=["FOO_"])
        self.assertEqual(isolated_a.get("FOO_KEY"), "foo-secret")
        self.assertEqual(isolated_a.get("FOO_EXTRA"), "foo-extra")
        self.assertEqual(isolated_a.get("GIT_TERMINAL_PROMPT"), "0")
        for forbidden in ("GH_TOKEN", "GITHUB_TOKEN", "LINEAR_API_KEY", "AGENT_DEVCONTAINERS_MODE", "BAR_KEY", "UNRELATED"):
            self.assertNotIn(forbidden, isolated_a)

        bad_inputs: tuple[Any, ...] = ("", "  ", [""], ["   "], [123], [None], "FOO_")
        for bad in bad_inputs:
            for kw_name in ("env_allowlist", "env_prefixes"):
                with self.subTest(kw_name=kw_name, bad=bad):
                    with self.assertRaises(app_host.AppHostError) as ctx:
                        app_host.scrub_app_env(base_env, **{kw_name: bad})
                    self.assertEqual(ctx.exception.code, "TRUST_ERROR")

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg"
            _install_app(home, "app-a", extra_manifest={"env_allowlist": ["FOO_KEY"], "env_prefixes": ["FOO_"]})
            _install_app(home, "app-b", extra_manifest={"env_allowlist": ["BAR_KEY"]})
            _install_app(home, "app-legacy")
            _install_app(home, "app-bad", extra_manifest={"env_prefixes": ["   "]})
            with app_host.AppHost(home, environ={**base_env, "DELIVERY_GATE_HOME": str(home)}, timeout=5.0) as host:
                env_a = host.process("app-a").call("env.dump", {})["env"]
                self.assertEqual(env_a.get("FOO_KEY"), "foo-secret")
                self.assertEqual(env_a.get("FOO_EXTRA"), "foo-extra")
                for secret in ("GH_TOKEN", "LINEAR_API_KEY", "AGENT_DEVCONTAINERS_MODE", "BAR_KEY"):
                    self.assertNotIn(secret, env_a)

                env_b = host.process("app-b").call("env.dump", {})["env"]
                self.assertEqual(env_b.get("BAR_KEY"), "bar-secret")
                for secret in ("FOO_KEY", "BAR_EXTRA", "GH_TOKEN", "LINEAR_API_KEY", "AGENT_DEVCONTAINERS_MODE"):
                    self.assertNotIn(secret, env_b)

                env_leg = host.process("app-legacy").call("env.dump", {})["env"]
                self.assertEqual(env_leg.get("GH_TOKEN"), "gh-secret")
                self.assertEqual(env_leg.get("LINEAR_API_KEY"), "lin-secret")
                self.assertEqual(env_leg.get("AGENT_DEVCONTAINERS_MODE"), "docker")

                with self.assertRaises(app_host.AppHostError) as bad_ctx:
                    host.process("app-bad")
                self.assertEqual(bad_ctx.exception.code, "TRUST_ERROR")

    def test_workspace_port_new_methods(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg"
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _install_app(home, "ws-app")
            with app_host.AppHost(home, project_root=repo, timeout=5.0) as host:
                ws = host.workspace_adapter("ws-app")
                self.assertIsInstance(ws, WorkspacePort)

                commits = ws.commit_log(repo, "slot-1", base_ref="main")
                self.assertEqual(commits, (CommitInfo("1" * 40, "log:main", ("0" * 40,)),))

                files = ws.compare_commits(repo, "slot-1", "a" * 40, "b" * 40)
                self.assertEqual(len(files), 1)
                self.assertEqual(files[0].path, "core/x.py")
                self.assertIn("a" * 40, files[0].patch)

                self.assertIsNone(ws.fetch(repo, "slot-1", "main", remote="upstream"))
                self.assertIsNone(ws.checkout(repo, "slot-1", "feat/x", start_point="origin/main", create=True))
                self.assertTrue(ws.is_ancestor(repo, "slot-1", "origin/main", "HEAD"))
                self.assertFalse(ws.is_ancestor(repo, "slot-1", "origin/other", "HEAD"))

                reb_ok = ws.rebase(repo, "slot-1", "origin/main")
                self.assertEqual(reb_ok, ExecResult(0, "ok", ""))
                reb_conflict = ws.rebase(repo, "slot-1", "origin/conflict")
                self.assertEqual(reb_conflict, ExecResult(1, "CONFLICT", "merge conflict"))

                self.assertIsNone(ws.push(repo, "slot-1", "feat/x", remote="origin", force_with_lease=True))

    def test_reverse_rpc_reentrant_forbidden_budget_and_shared_deadline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg"
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _install_app(home, "combo-app")
            _install_app(home, "slow-ws")
            with app_host.AppHost(home, project_root=repo, repo="acme/example", timeout=5.0) as host:
                # Re-entrant callback using the same AppProcess for hooks and workspace
                ws = host.workspace_adapter("combo-app")
                fn = host.action_resolver("combo-app", "scan")
                out = fn(
                    StageHookEvent(
                        stage="implement",
                        when="before",
                        repo="acme/example",
                        project_root=repo,
                        workspace_id="slot-1",
                        base_branch="main",
                        workspace=ws,
                        options={"mode": "reentrant"},
                    )
                )
                self.assertEqual(out.decision, "continue")
                payload = json.loads(out.reason)
                self.assertTrue(payload["cmp"]["ok"])
                self.assertEqual(payload["cmp"]["result"]["files"][0]["path"], "core/x.py")
                self.assertTrue(payload["log"]["ok"])
                self.assertEqual(payload["log"]["result"]["commits"][0]["message"], "log:main")

                # Disallowed callback returns FORBIDDEN_CALLBACK error frame
                out_bad = fn(
                    StageHookEvent(
                        stage="implement",
                        when="before",
                        repo="acme/example",
                        project_root=repo,
                        workspace_id="slot-1",
                        options={"mode": "forbidden"},
                    )
                )
                bad_frame = json.loads(out_bad.reason)
                self.assertFalse(bad_frame["ok"])
                self.assertEqual(bad_frame["error"]["code"], "FORBIDDEN_CALLBACK")

                # Exceeding max_callbacks raises CALLBACK_BUDGET_EXCEEDED and kills process
                proc = host.process("combo-app")
                with self.assertRaises(app_host.AppHostError) as budget_ctx:
                    proc.call(
                        "test.cb_loop",
                        {"count": 3},
                        callback_handler=lambda _m, _p, _r: {"commits": []},
                        max_callbacks=2,
                    )
                self.assertEqual(budget_ctx.exception.code, "CALLBACK_BUDGET_EXCEEDED")
                self.assertIsNone(proc._proc)

                # Shared RPC deadline is not reset across slow callbacks
                def _slow_cb(_m: str, _p: Mapping[str, Any], _rem: float) -> dict[str, Any]:
                    time.sleep(0.15)
                    return {"commits": []}

                t0 = time.monotonic()
                with self.assertRaises(app_host.AppHostError):
                    proc.call("test.cb_loop", {"count": 3}, timeout=0.35, callback_handler=_slow_cb)
                self.assertLess(time.monotonic() - t0, 1.0)
                self.assertIsNone(proc._proc)

                # Re-entrant call inherits outer _RPC_TL.deadline instead of inner 5s timeout
                slow_ws = host.workspace_adapter("slow-ws")
                t1 = time.monotonic()
                with self.assertRaises(app_host.AppHostError):
                    proc.call(
                        "test.cb_loop",
                        {"count": 1},
                        timeout=0.30,
                        callback_handler=lambda _m, _p, _r: slow_ws.exec(repo, "slot-1", ["sleep"]),
                    )
                self.assertLess(time.monotonic() - t1, 1.0)

    def test_reviewer_evaluate_forwards_base_sha_size_and_forge_compare(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg"
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _install_app(home, "rev-app")
            cfg = ProjectConfig(
                version=2,
                kind="repo",
                project_root=repo,
                workspace=WorkspaceConfig("rev-app"),
                forge=ForgeConfig("rev-app", "acme/example", "main"),
                gates=GatePolicy(
                    reviewers=(ReviewerConfig("rev-app"),),
                    size=SizePolicy(
                        max_prod_lines=111,
                        max_prod_bytes=2222,
                        max_test_lines=333,
                        max_test_bytes=4444,
                        max_zero_bucket_bytes=5555,
                        test_globs=("tests/**",),
                        generated_globs=("gen/**",),
                        fixture_globs=("fixtures/**",),
                    ),
                ),
            )
            pr = _FakeForge().fetch_pr_snapshot("acme/example", 7)
            with app_host.AppHost(home, project_root=repo, repo="acme/example", timeout=5.0) as host:
                host.forge_adapter("rev-app")
                rv = host.reviewer_adapter("rev-app")
                verdict = rv.evaluate(pr, ReviewEvalContext("acme/example", 7, pr.head_sha, False, False, cfg))
                self.assertEqual(verdict.status, "CLEAN")
                ctx = verdict.health["ctx"]
                self.assertEqual(ctx["base_sha"], pr.base_sha)
                self.assertEqual(ctx["gates"]["base_sha"], pr.base_sha)
                self.assertEqual(ctx["gates"]["size"], {
                    "max_prod_lines": 111,
                    "max_prod_bytes": 2222,
                    "max_test_lines": 333,
                    "max_test_bytes": 4444,
                    "max_zero_bucket_bytes": 5555,
                    "test_globs": ["tests/**"],
                    "generated_globs": ["gen/**"],
                    "fixture_globs": ["fixtures/**"],
                })
                fc = verdict.health["forge_compare"]
                self.assertTrue(fc["ok"])
                self.assertEqual(fc["result"]["files"][0]["path"], "runtime/a.py")

    def test_action_resolver_base_ref_task_snapshot_callbacks_and_run_subagent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg"
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _install_app(home, "hook-app")
            ws = _FakeWorkspace()
            fg = _FakeForge()
            runner = _RecordingRunner()
            task = TaskNode(
                task_id="T-1",
                title="Implement Slice",
                branch="feat/t1",
                problem="Need feature",
                boundaries=("Stay in core/",),
                acceptance_criteria=("Pass tests",),
                test_command="python3 -m unittest",
            )
            with app_host.AppHost(home, project_root=repo, repo="acme/example", timeout=5.0) as host:
                fn = host.action_resolver("hook-app", "review")
                out = fn(
                    StageHookEvent(
                        stage="implement",
                        when="before",
                        repo="acme/example",
                        project_root=repo,
                        workspace_id="slot-1",
                        base_branch="main",
                        workspace=ws,
                        forge=fg,
                        task=task,
                        options={"mode": "probe_callbacks"},
                    )
                )
                self.assertEqual(ws.diff_calls, [("slot-1", "main")])
                probe = json.loads(out.reason)
                self.assertEqual(probe["task"], {
                    "task_id": "T-1",
                    "title": "Implement Slice",
                    "problem": "Need feature",
                    "boundaries": ["Stay in core/"],
                    "acceptance_criteria": ["Pass tests"],
                    "test_command": "python3 -m unittest",
                })
                self.assertEqual(probe["fc"]["result"]["files"][0]["path"], "core/from_forge.py")
                self.assertEqual(probe["wc"]["result"]["files"][0]["path"], "src/a.py")
                self.assertEqual(probe["wl"]["result"]["commits"][0]["message"], "commit:main")

                # Empty base_branch passes None and workspace_id mismatch is rejected
                out_mm = fn(
                    StageHookEvent(
                        stage="implement",
                        when="before",
                        repo="acme/example",
                        project_root=repo,
                        workspace_id="slot-1",
                        base_branch="",
                        workspace=ws,
                        options={"mode": "mismatch_wid"},
                    )
                )
                self.assertEqual(ws.diff_calls[-1], ("slot-1", None))
                mm_frame = json.loads(out_mm.reason)
                self.assertFalse(mm_frame["ok"])
                self.assertEqual(mm_frame["error"]["code"], "FORBIDDEN_CALLBACK")

                # host.run_subagent enforcement
                cases = (
                    ("ro_blocks_mutating", True, {"role": "R", "prompt": "p"}, False, "FORBIDDEN_CALLBACK"),
                    ("ro_blocks_false", True, {"role": "R", "prompt": "p", "read_only": False}, False, "FORBIDDEN_CALLBACK"),
                    ("ro_allows_ro", True, {"role": "R", "prompt": "p", "read_only": True}, True, None),
                    ("rejects_impl_session", False, {"role": "R", "prompt": "p", "hook_session": "impl-1"}, False, "SESSION_ISOLATION_ERROR"),
                    ("rejects_parent_session", False, {"role": "R", "prompt": "p", "hook_session": "coord-1"}, False, "SESSION_ISOLATION_ERROR"),
                    ("generates_distinct_session", False, {"role": "R", "prompt": "p"}, True, None),
                )
                for label, ev_ro, sub_params, expect_ok, expect_code in cases:
                    with self.subTest(label=label):
                        before_calls = len(runner.calls)
                        res = fn(
                            StageHookEvent(
                                stage="implement",
                                when="before",
                                repo="acme/example",
                                project_root=repo,
                                workspace_id="slot-1",
                                session_id="coord-1",
                                implementer_session="impl-1",
                                read_only=ev_ro,
                                subagent_runner=runner,
                                options={"mode": "subagent", "subagent_params": sub_params},
                            )
                        )
                        sub_frame = json.loads(res.reason)["sub"]
                        if expect_ok:
                            self.assertTrue(sub_frame["ok"], sub_frame)
                            gen_sid = sub_frame["result"]["hook_session"]
                            self.assertTrue(gen_sid)
                            self.assertNotIn(gen_sid, ("impl-1", "coord-1"))
                            self.assertEqual(len(runner.calls), before_calls + 1)
                            self.assertEqual(runner.calls[-1]["context"]["session_id"], gen_sid)
                        else:
                            self.assertFalse(sub_frame["ok"], sub_frame)
                            self.assertEqual(sub_frame["error"]["code"], expect_code)
                            self.assertEqual(len(runner.calls), before_calls)

    def test_implement_before_hook_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            home = Path(tmp) / "dg"
            root.mkdir()
            _install_app(home, "hook-app")
            ws = _FakeWorkspace()
            fg = _FakeForge(pr_open=False)
            runner = _RecordingRunner(forge=fg)
            hooks = (HookSpec("hb", "implement", "before", "sync", "hook-app", "review", options={"mode": "deliver_before"}),)
            task = TaskNode(
                task_id="T-9",
                title="End-to-end hook",
                branch="feat/t1",
                problem="Verify implement before hook",
                boundaries=("Only tests",),
                acceptance_criteria=("Hook runs first",),
                test_command="",
            )
            with app_host.AppHost(home, project_root=root, repo="acme/example", timeout=5.0) as host:
                ev = StageHookEvent(
                    stage="implement",
                    when="before",
                    repo="acme/example",
                    project_root=root,
                    workspace_id="slot-1",
                    branch="feat/t1",
                    base_branch="main",
                    task_id=task.task_id,
                    session_id="coord-e2e",
                    read_only=False,
                    workspace=ws,
                    forge=fg,
                    task=task,
                    subagent_runner=runner,
                    implementer_session="impl-e2e",
                )
                dr = dispatch_hooks(hooks, ev, action_resolver=host.action_resolver)
                self.assertTrue(dr.ok, dr.error)
                self.assertEqual(dr.outcome.decision, "continue")
                self.assertEqual([c["role"] for c in runner.calls], ["HookAuditor"])
                hook_call = runner.calls[0]
                self.assertTrue(hook_call["read_only"])
                self.assertNotIn(hook_call["context"]["session_id"], ("impl-e2e", "coord-e2e"))

    def test_concurrent_calls_on_one_app_process_route_callbacks_without_hijack(self) -> None:
        class _SlotWorkspace(_FakeWorkspace):
            def commit_log(self, project_root: Path, workspace_id: str, *, base_ref: str | None = None) -> tuple[CommitInfo, ...]:
                if workspace_id == "slot-2":
                    time.sleep(0.02)
                return (CommitInfo("c" * 40, f"{workspace_id}:commit", ("0" * 40,)),)

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg"
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _install_app(home, "conc-app", script=CONCURRENT_APP_SCRIPT)
            ws = _SlotWorkspace()
            with app_host.AppHost(home, project_root=repo, repo="acme/example", timeout=5.0) as host:
                proc = host.process("conc-app")
                fn = host.action_resolver("conc-app", "scan")

                # Standalone callback_handler=None call rejects reverse-RPC callback cleanly
                try_res = proc.call("test.try_cb", {"workspace_id": "slot-1"})
                self.assertFalse(try_res["cb"]["ok"])
                self.assertEqual(try_res["cb"]["error"]["code"], "FORBIDDEN_CALLBACK")

                # Mixed concurrent callback_handler=None + action_resolver on the same AppProcess
                with ThreadPoolExecutor(max_workers=3) as pool:
                    fut_nocb = pool.submit(proc.call, "test.no_cb", {"delay": 0.12, "tag": "plain"})
                    fut_hook = pool.submit(
                        fn,
                        StageHookEvent(
                            stage="implement",
                            when="before",
                            repo="acme/example",
                            project_root=repo,
                            workspace_id="slot-1",
                            base_branch="main",
                            workspace=ws,
                        ),
                    )
                    self.assertEqual(fut_nocb.result(), {"ok": True, "tag": "plain"})
                    hook_payload = json.loads(fut_hook.result().reason)
                    self.assertTrue(hook_payload["cb"]["ok"], hook_payload)
                    self.assertEqual(hook_payload["cb"]["result"]["commits"][0]["message"], "slot-1:commit")

                # Parallel slot-1 and slot-2 callbacks on the same AppProcess across multiple rounds
                with ThreadPoolExecutor(max_workers=2) as pool:
                    for rnd in range(5):
                        with self.subTest(round=rnd):
                            f1 = pool.submit(
                                fn,
                                StageHookEvent(
                                    stage="implement",
                                    when="before",
                                    repo="acme/example",
                                    project_root=repo,
                                    workspace_id="slot-1",
                                    base_branch="main",
                                    workspace=ws,
                                ),
                            )
                            f2 = pool.submit(
                                fn,
                                StageHookEvent(
                                    stage="implement",
                                    when="before",
                                    repo="acme/example",
                                    project_root=repo,
                                    workspace_id="slot-2",
                                    base_branch="main",
                                    workspace=ws,
                                ),
                            )
                            p1 = json.loads(f1.result().reason)
                            p2 = json.loads(f2.result().reason)
                            self.assertEqual(p1["wid"], "slot-1")
                            self.assertEqual(p1["cb"]["result"]["commits"][0]["message"], "slot-1:commit")
                            self.assertEqual(p2["wid"], "slot-2")
                            self.assertEqual(p2["cb"]["result"]["commits"][0]["message"], "slot-2:commit")

    def test_timeout_followed_by_respawn_does_not_kill_new_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg"
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _install_app(home, "respawn-app")
            with app_host.AppHost(home, project_root=repo, timeout=5.0) as host:
                proc = host.process("respawn-app")
                proc.start()
                self.assertEqual(proc._gen, 1)

                # Timeout followed immediately by respawn succeeds
                with self.assertRaises(app_host.AppHostError):
                    proc.call("workspace.exec", {"command": ["sleep"]}, timeout=0.10)
                res = proc.call("env.dump", {})
                self.assertIn("env", res)
                self.assertEqual(proc._gen, 2)
                self.assertIsNotNone(proc._proc)
                self.assertIsNone(proc._proc.poll())

                # Stale _abort_rpc(expected_gen=2) firing AFTER respawn to gen=3 must NOT kill gen=3
                entered_abort = threading.Event()
                proceed_abort = threading.Event()
                orig_abort = proc._abort_rpc

                def _gated_abort(msg: str, *, code: str = "BLOCKED_INFRA", expected_gen: int | None = None) -> app_host.AppHostError:
                    if expected_gen == 2:
                        entered_abort.set()
                        proceed_abort.wait(timeout=3.0)
                    return orig_abort(msg, code=code, expected_gen=expected_gen)

                proc._abort_rpc = _gated_abort  # type: ignore[method-assign]
                try:
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        fut_timeout = pool.submit(proc.call, "workspace.exec", {"command": ["sleep"]}, timeout=0.10)
                        self.assertTrue(entered_abort.wait(timeout=3.0))
                        # Another thread kills gen=2 and respawns gen=3 before stale _abort_rpc runs
                        proc._kill(expected_gen=2)
                        respawn_env = proc.call("env.dump", {})
                        self.assertIn("env", respawn_env)
                        self.assertEqual(proc._gen, 3)
                        new_proc = proc._proc
                        self.assertIsNotNone(new_proc)

                        # Release stale gen=2 _abort_rpc
                        proceed_abort.set()
                        with self.assertRaises(app_host.AppHostError):
                            fut_timeout.result()

                    # gen=3 process must remain alive and healthy
                    self.assertIs(proc._proc, new_proc)
                    self.assertIsNone(proc._proc.poll())
                    self.assertIn("env", proc.call("env.dump", {}))
                finally:
                    proc._abort_rpc = orig_abort  # type: ignore[method-assign]

    def test_stale_gen1_pumper_finally_does_not_clear_gen2_pumping_flag(self) -> None:
        race_script = r"""import json, sys

held = []

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    rid, m = req["id"], req["method"]
    if m == "initialize":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"name": "race-app", "version": "1.0.0"}})
    elif m == "shutdown":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"bye": True}})
        break
    elif m == "slow.hold":
        held.append(rid)
    elif m == "slow.release":
        for h_id in held:
            send({"api_version": 1, "id": h_id, "ok": True, "result": {"held": True}})
        held.clear()
        send({"api_version": 1, "id": rid, "ok": True, "result": {"released": True}})
    elif m == "fast.ping":
        send({"api_version": 1, "id": rid, "ok": True, "result": {"pong": True}})
    else:
        send({"api_version": 1, "id": rid, "ok": False, "error": {"code": "UNKNOWN_METHOD", "message": m}})
"""
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg"
            _install_app(home, "race-app", script=race_script)
            with app_host.AppHost(home, timeout=5.0) as host:
                proc = host.process("race-app")
                self.assertEqual(proc.start()["name"], "race-app")
                self.assertEqual(proc._gen, 1)

                q1 = proc._q
                orig_q1_get = q1.get
                gen1_entered = threading.Event()
                gen1_release = threading.Event()

                def gated_q1_get(timeout: float | None = None) -> str | None:
                    gen1_entered.set()
                    gen1_release.wait(timeout=5.0)
                    return orig_q1_get(timeout=timeout)

                q1.get = gated_q1_get  # type: ignore[method-assign]
                gen1_errs: list[BaseException] = []

                def run_gen1() -> None:
                    try:
                        proc.call("fast.ping", {}, timeout=5.0)
                    except BaseException as exc:
                        gen1_errs.append(exc)

                t_gen1 = threading.Thread(target=run_gen1, daemon=True)
                t_gen1.start()
                self.assertTrue(gen1_entered.wait(timeout=2.0))

                proc._kill(expected_gen=1)
                self.assertIsNone(proc._proc)
                self.assertEqual(proc.start()["name"], "race-app")
                self.assertEqual(proc._gen, 2)
                gen2_proc = proc._proc
                self.assertIsNotNone(gen2_proc)

                q2 = proc._q
                self.assertIsNot(q2, q1)
                orig_q2_get = q2.get
                gen2_pumping = threading.Event()
                gen2_release_q = threading.Event()
                first_q2 = [True]

                def gated_q2_get(timeout: float | None = None) -> str | None:
                    if first_q2[0]:
                        first_q2[0] = False
                        gen2_pumping.set()
                        gen2_release_q.wait(timeout=5.0)
                    return orig_q2_get(timeout=timeout)

                q2.get = gated_q2_get  # type: ignore[method-assign]

                orig_wait = proc._rx_cond.wait
                short_waiting = threading.Event()

                def tracked_wait(timeout: float | None = None) -> bool:
                    short_waiting.set()
                    return orig_wait(timeout=timeout)

                proc._rx_cond.wait = tracked_wait  # type: ignore[method-assign]

                pump_res: list[Any] = []
                pump_errs: list[BaseException] = []
                short_res: list[Any] = []
                short_errs: list[BaseException] = []

                def run_gen2_pump() -> None:
                    try:
                        pump_res.append(proc.call("slow.hold", {}, timeout=5.0))
                    except BaseException as exc:
                        pump_errs.append(exc)

                def run_gen2_short() -> None:
                    try:
                        short_res.append(proc.call("fast.ping", {}, timeout=0.6))
                    except BaseException as exc:
                        short_errs.append(exc)

                t_pump = threading.Thread(target=run_gen2_pump, daemon=True)
                t_pump.start()
                self.assertTrue(gen2_pumping.wait(timeout=2.0))

                t_short = threading.Thread(target=run_gen2_short, daemon=True)
                t_short.start()
                self.assertTrue(short_waiting.wait(timeout=2.0))

                gen1_release.set()
                t_gen1.join(timeout=2.0)
                self.assertFalse(t_gen1.is_alive())
                with proc._rx_cond:
                    self.assertTrue(proc._pumping)

                gen2_release_q.set()
                t_short.join(timeout=2.0)
                self.assertFalse(t_short.is_alive())
                self.assertEqual(short_errs, [])
                self.assertEqual(short_res, [{"pong": True}])

                self.assertEqual(proc.call("slow.release", {}, timeout=2.0), {"released": True})
                t_pump.join(timeout=2.0)
                self.assertFalse(t_pump.is_alive())
                self.assertEqual(pump_errs, [])
                self.assertEqual(pump_res, [{"held": True}])
                self.assertIs(proc._proc, gen2_proc)
                self.assertEqual(proc._gen, 2)
                self.assertGreaterEqual(len(gen1_errs), 1)


if __name__ == "__main__":
    unittest.main()
