"""Unit and CLI tests for AgentDevcontainersWorkspace (Operator JSON API adapter)."""
from __future__ import annotations

import contextlib
import hashlib
import inspect
import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path, PurePosixPath, PureWindowsPath
from unittest import mock

from adapters import cli_env
from adapters.workspaces import AgentDevcontainersWorkspace
from runtime import cli
from core.guard_engine import GuardContext
from core.models import ForgeConfig, ProjectConfig, WorkspaceConfig
from core.ports import WorkspacePort

SECRET_HEX = "ab" * 32
ALT_SECRET_HEX = "cd" * 32
FILE_SHA = "11" * 32
NEXT_SHA = "22" * 32


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _cp(args: list[str], rc: int = 0, out: str = "", err: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=args, returncode=rc, stdout=out, stderr=err)


def _eval_rules(rules, tool: str, args: list[str], ctx: GuardContext | None = None):
    decisions = []
    for rule in rules:
        ps = inspect.signature(rule.matcher).parameters
        res = rule.matcher(tool, args, ctx) if len(ps) >= 3 else rule.matcher(tool, args)
        if res is not None:
            decisions.append(res)
    for action in ("deny", "ask", "rewrite", "allow"):
        for dec in decisions:
            if dec.action == action:
                return dec
    return None


class AgentDevcontainersWorkspaceTests(unittest.TestCase):
    def test_port_conformance_transports_and_from_config(self) -> None:
        ws = AgentDevcontainersWorkspace(transport="docker", engine_container="devcontainer-orchestrator-1", projects_root="/projects")
        self.assertIsInstance(ws, WorkspacePort)
        self.assertEqual(ws.transport, "docker")
        self.assertEqual(ws.engine_container, "devcontainer-orchestrator-1")

        win_env = cli_env.CliEnv(Path("/tmp/st"), PureWindowsPath("C:/Users/user/Projects"))
        cfg_docker = ProjectConfig(
            version=1,
            kind="repo",
            project_root=Path("/tmp/repo"),
            workspace=WorkspaceConfig("agent-devcontainers", {"engine_container": "eng-2"}),
            forge=ForgeConfig("github", "acme/example", "main"),
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            reg_d = cli_env.build_adapters(cfg_docker, win_env)
            self.assertIsInstance(reg_d.workspace, AgentDevcontainersWorkspace)
            self.assertEqual(reg_d.workspace.transport, "docker")
            self.assertEqual(reg_d.workspace.projects_root, PurePosixPath("/projects"))

        cfg_ssh = ProjectConfig(
            version=1,
            kind="repo",
            project_root=Path("/tmp/repo"),
            workspace=WorkspaceConfig("agent-devcontainers", {"ssh_target": "vps-box", "projects_root": "/srv/projects"}),
            forge=ForgeConfig("github", "acme/example", "main"),
        )
        reg_s = cli_env.build_adapters(cfg_ssh, win_env)
        self.assertEqual(reg_s.workspace.transport, "ssh")
        self.assertEqual(reg_s.workspace.ssh_target, "vps-box")
        self.assertEqual(reg_s.workspace.projects_root, PurePosixPath("/srv/projects"))

        cfg_local = ProjectConfig(
            version=1,
            kind="repo",
            project_root=Path("/tmp/repo"),
            workspace=WorkspaceConfig("agent-devcontainers", {"transport": "local"}),
            forge=ForgeConfig("github", "acme/example", "main"),
        )
        reg_l = cli_env.build_adapters(cfg_local, cli_env.CliEnv(Path("/tmp/st"), Path("/home/user/Projects")))
        self.assertEqual(reg_l.workspace.transport, "local")
        self.assertEqual(reg_l.workspace.projects_root, Path("/home/user/Projects"))

        for bad_kw in (
            {"transport": "grpc"},
            {"transport": "ssh"},
            {"transport": "ssh", "ssh_target": "   "},
            {"engine_container": "bad container;rm"},
            {"engine_bin": "dev engine"},
            {"transport": "ssh", "ssh_target": "-oProxyCommand=bad"},
            {"remote_project_root": "../escape"},
        ):
            with self.subTest(bad_kw=bad_kw):
                with mock.patch.dict(os.environ, {}, clear=True):
                    with self.assertRaises(ValueError):
                        AgentDevcontainersWorkspace(**bad_kw)

        cfg_ssh_missing = ProjectConfig(
            version=1,
            kind="repo",
            project_root=Path("/tmp/repo"),
            workspace=WorkspaceConfig("agent-devcontainers", {"transport": "ssh"}),
            forge=ForgeConfig("github", "acme/example", "main"),
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                AgentDevcontainersWorkspace.from_config(cfg_ssh_missing, win_env)

    def test_devcontainer_orchestrator_container_env_override(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            ws_default = AgentDevcontainersWorkspace(transport="docker")
            self.assertEqual(ws_default.engine_container, "devcontainer-orchestrator")
            self.assertEqual(ws_default.engine_bin, "devcontainer-orchestrator")

        with mock.patch.dict(os.environ, {"DEVCONTAINER_ORCHESTRATOR_CONTAINER": "orch-custom"}, clear=True):
            ws_env = AgentDevcontainersWorkspace(transport="docker")
            self.assertEqual(ws_env.engine_container, "orch-custom")

            ws_explicit = AgentDevcontainersWorkspace(transport="docker", engine_container="orch-explicit")
            self.assertEqual(ws_explicit.engine_container, "orch-explicit")

    def test_resolve_project_root_preserves_owner_repo_markers_and_rejects_traversal(self) -> None:
        ws = AgentDevcontainersWorkspace(transport="docker", projects_root="/projects")
        self.assertEqual(ws.resolve_project_root("acme/example"), PurePosixPath("acme/example"))
        self.assertEqual(ws.resolve_project_root(r"C:\Users\user\IdeaProjects\ws\repo"), PurePosixPath("/projects/ws/repo"))
        self.assertEqual(ws.resolve_project_root(r"C:\Users\user\Projects\acme\api"), PurePosixPath("/projects/acme/api"))
        self.assertEqual(ws.resolve_project_root("/opt/workspaces/demo"), PurePosixPath("/projects/demo"))
        self.assertEqual(ws.resolve_project_root("/projects/ws/repo"), PurePosixPath("/projects/ws/repo"))
        self.assertEqual(ws.resolve_project_root(r"D:\work\standalone"), PurePosixPath("/projects/standalone"))

        ws_remote = AgentDevcontainersWorkspace(transport="ssh", ssh_target="vps", remote_project_root="/srv/custom/repo")
        self.assertEqual(ws_remote.resolve_project_root("acme/example"), PurePosixPath("/srv/custom/repo"))

        ssh_calls: list[list[str]] = []

        def ssh_runner(cmd: list[str], **_kw):
            ssh_calls.append(list(cmd))
            if "exec" in cmd[-1]:
                return _cp(cmd, 0, json.dumps({"slot_id": "slot-1", "exit_code": 0, "stdout": "", "stderr": ""}))
            return _cp(cmd, 0, json.dumps({"version": "v1", "slots": []}))

        ws_tilde = AgentDevcontainersWorkspace(transport="ssh", ssh_target="h", remote_project_root="~/proj", runner=ssh_runner)
        ws_tilde.status("acme/example")
        self.assertIn('"$HOME"/proj', ssh_calls[-1][-1])
        self.assertNotIn("'~/proj'", ssh_calls[-1][-1])

        ws_tilde_root = AgentDevcontainersWorkspace(transport="ssh", ssh_target="h", remote_project_root="~", runner=ssh_runner)
        ws_tilde_root.status("acme/example")
        self.assertIn('"$HOME"', ssh_calls[-1][-1])
        self.assertNotIn("'~'", ssh_calls[-1][-1])

        ws_tilde._lease_tokens["slot-1"] = SECRET_HEX
        ws_tilde.exec("acme/example", "slot-1", ["grep", "~/literal", "a.py"])
        self.assertIn("'~/literal'", ssh_calls[-1][-1])
        self.assertNotIn('"$HOME"/literal', ssh_calls[-1][-1])

        for bad in ("", "   ", "../escape", "acme/../escape", "//wsl.localhost/Ubuntu/projects/r", "/mnt/c/Users/user/r", "C:\\", "a\x00b"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ws.resolve_project_root(bad)

    def test_transports_and_full_lifecycle_with_token_management_and_redaction(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(cmd: list[str], **_kw):
            calls.append(list(cmd))
            joined = " ".join(cmd)
            if "acquire" in joined:
                return _cp(
                    cmd,
                    0,
                    json.dumps(
                        {
                            "slot_id": "slot-1",
                            "lease_token": SECRET_HEX,
                            "holder": "alice",
                            "state": "active",
                            "repos": [{"name": "example", "branch": "feat/m6b"}],
                        }
                    ),
                )
            if "status" in joined:
                return _cp(
                    cmd,
                    0,
                    json.dumps(
                        {
                            "version": "v1",
                            "slots": [
                                {
                                    "slot_id": "slot-1",
                                    "repo_root": "/projects/example",
                                    "holder": "alice",
                                    "session_sha256": _sha256("s1"),
                                    "branch": "feat/m6b",
                                    "branches": {"example": "feat/m6b"},
                                    "state": "active",
                                }
                            ],
                        }
                    ),
                )
            if "resume" in joined:
                return _cp(
                    cmd,
                    0,
                    json.dumps(
                        {
                            "slot_id": "slot-1",
                            "lease_token": ALT_SECRET_HEX,
                            "holder": "alice",
                            "state": "active",
                            "repos": [{"name": "example", "branch": "feat/m6b"}],
                        }
                    ),
                )
            if "exec" in joined:
                if "exit4" in joined:
                    return _cp(cmd, 4, json.dumps({"slot_id": "slot-1", "exit_code": 4, "stdout": f"out {ALT_SECRET_HEX}", "stderr": f"err lease_token={ALT_SECRET_HEX}"}))
                if "boom" in joined:
                    return _cp(cmd, 1, "", f"ERR_INVALID_STATE: bad token={ALT_SECRET_HEX}")
                return _cp(cmd, 0, json.dumps({"slot_id": "slot-1", "exit_code": 0, "stdout": "ok\n", "stderr": ""}))
            if "park" in joined:
                return _cp(cmd, 0, json.dumps({"slot_id": "slot-1", "state": "parked"}))
            if "release" in joined:
                return _cp(cmd, 0, json.dumps({"slot_id": "slot-1", "state": "removed", "released": True}))
            return _cp(cmd, 0, "{}")

        with tempfile.TemporaryDirectory() as tmpdir:
            state_dir = Path(tmpdir) / "state"
            ws = AgentDevcontainersWorkspace(
                transport="docker",
                engine_container="devcontainer-orchestrator-box",
                projects_root="/projects",
                state_dir=state_dir,
                runner=fake_runner,
            )

            lease = ws.acquire("acme/example", "alice", session_id="s1", ephemeral=True, wait=True, timeout=30, fresh_db=True, refresh=True, allow_hosts=["api.example.com"])
            self.assertEqual(lease.workspace_id, "slot-1")
            self.assertEqual(lease.branch, "feat/m6b")
            self.assertEqual(lease.session_sha256, _sha256("s1"))
            self.assertNotIn(SECRET_HEX, str(lease))
            self.assertEqual(calls[0][:5], ["docker", "exec", "-i", "devcontainer-orchestrator-box", "devcontainer-orchestrator"])
            self.assertIn("--project", calls[0])
            self.assertIn("acme/example", calls[0])
            self.assertIn("--ephemeral", calls[0])
            self.assertIn("--wait", calls[0])
            self.assertIn("--fresh-db", calls[0])
            self.assertIn("--refresh", calls[0])
            self.assertIn("--allow-host", calls[0])

            tok_file = state_dir / "agent-devcontainers-tokens" / "slot-1.token"
            self.assertTrue(tok_file.is_file())
            self.assertEqual(stat.S_IMODE(tok_file.stat().st_mode), 0o600)

            statuses = ws.status("acme/example", "slot-1")
            self.assertEqual(len(statuses), 1)
            self.assertEqual(statuses[0].project_root, PurePosixPath("/projects/example"))
            self.assertEqual(statuses[0].branch, "feat/m6b")

            # Resume rotates lease_token cleanly.
            resumed = ws.resume("acme/example", "slot-1", "alice", session_id="s1")
            self.assertEqual(resumed.state, "active")

            # New instance without in-memory token loads persisted 0600 token from state_dir.
            ws2 = AgentDevcontainersWorkspace(transport="ssh", ssh_target="vps-host", engine_container="devcontainer-orchestrator-box", state_dir=state_dir, runner=fake_runner)
            res = ws2.exec("acme/example", "slot-1", ["pytest", "-q"], cwd="sub", timeout=60)
            self.assertEqual(res.exit_code, 0)
            self.assertEqual(res.stdout, "ok\n")
            self.assertEqual(calls[-1][:5], ["ssh", "-T", "-o", "BatchMode=yes", "vps-host"])
            self.assertIn("docker exec -i devcontainer-orchestrator-box devcontainer-orchestrator operator exec slot-1", calls[-1][5])
            self.assertIn(f"--lease-token {ALT_SECRET_HEX}", calls[-1][5])

            # Non-zero command exit returns ExecResult with redacted token.
            res4 = ws2.exec("acme/example", "slot-1", ["exit4"])
            self.assertEqual(res4.exit_code, 4)
            self.assertNotIn(ALT_SECRET_HEX, res4.stdout)
            self.assertNotIn(ALT_SECRET_HEX, res4.stderr)
            self.assertIn("[REDACTED]", res4.stderr)

            # Engine error raises RuntimeError with redacted token.
            with self.assertRaises(RuntimeError) as err_ctx:
                ws2.exec("acme/example", "slot-1", ["boom"])
            self.assertNotIn(ALT_SECRET_HEX, str(err_ctx.exception))
            self.assertIn("[REDACTED]", str(err_ctx.exception))

            parked = ws.park("acme/example", "slot-1", "alice", reason="handoff")
            self.assertEqual(parked.state, "parked")
            self.assertEqual(calls[-1], ["docker", "exec", "-i", "devcontainer-orchestrator-box", "devcontainer-orchestrator", "operator", "park", "slot-1", "--holder", "alice", "--reason", "handoff", "--json"])

            ws.release("acme/example", "slot-1", "alice", discard=True)
            self.assertFalse(tok_file.exists())
            with self.assertRaises(RuntimeError):
                ws.exec("acme/example", "slot-1", ["echo", "hi"])

    def test_verify_session_lease_status_and_lease_check_fallback(self) -> None:
        responses: list[subprocess.CompletedProcess[str]] = []

        ws = AgentDevcontainersWorkspace(transport="local", projects_root="/home/user/Projects", runner=lambda *_a, **_k: responses.pop(0))
        root = Path("/home/user/Projects/acme/example")

        self.assertFalse(ws.verify_session_lease(root, "feat/x", ""))

        # Matching session_sha256 + branches map value on active slot.
        responses.append(_cp([], 0, json.dumps({"version": "v1", "slots": [{"slot_id": "slot-1", "state": "active", "session_sha256": _sha256("s1"), "branches": {"example": "feat/x"}}]})))
        self.assertTrue(ws.verify_session_lease(root, "feat/x", "s1"))

        # Parked slot does not satisfy verify_session_lease.
        responses.append(_cp([], 0, json.dumps({"version": "v1", "slots": [{"slot_id": "slot-1", "state": "parked", "session_sha256": _sha256("s1"), "branch": "feat/x"}]})))
        self.assertFalse(ws.verify_session_lease(root, "feat/x", "s1"))

        # Mismatched session_sha256 returns False without false fallback.
        responses.append(_cp([], 0, json.dumps({"version": "v1", "slots": [{"slot_id": "slot-1", "state": "active", "session_sha256": _sha256("other"), "branch": "feat/x"}]})))
        self.assertFalse(ws.verify_session_lease(root, "feat/x", "s1"))

        # Missing session_sha256 falls back to operator lease-check --json.
        responses.extend([
            _cp([], 0, json.dumps({"version": "v1", "slots": [{"slot_id": "slot-1", "state": "active", "holder": "alice", "branch": "feat/x"}]})),
            _cp([], 0, json.dumps({"valid": True, "slot_id": "slot-1", "state": "active"})),
        ])
        self.assertTrue(ws.verify_session_lease(root, "feat/x", "s1"))

        responses.extend([
            _cp([], 0, json.dumps({"version": "v1", "slots": [{"slot_id": "slot-1", "state": "active", "holder": "alice", "branch": "feat/x"}]})),
            _cp([], 1, json.dumps({"valid": False, "slot_id": "slot-1", "reason": "session_id mismatch"})),
        ])
        self.assertFalse(ws.verify_session_lease(root, "feat/x", "s1"))

    def test_fs_ops_slotfs_schemas_and_at_main_protection(self) -> None:
        seen: list[tuple[list[str], dict]] = []

        def fake_runner(cmd: list[str], **kw):
            payload = json.loads(kw["input"])
            seen.append((list(cmd), payload))
            op = payload["op"]
            if op == "read":
                return _cp(cmd, 0, json.dumps({"target": payload["target"], "path": "a.py", "content": "x=1\ny=2\n", "sha256": FILE_SHA, "size_bytes": 8}))
            if op == "grep":
                return _cp(cmd, 0, json.dumps({"target": payload["target"], "matches": ["a.py:1:x=1", {"path": "b.py", "line": 2, "text": "x=2"}], "truncated": False}))
            if op == "glob":
                return _cp(cmd, 0, json.dumps({"target": payload["target"], "matches": ["a.py", "b.py"], "truncated": False}))
            if op == "diff":
                return _cp(cmd, 0, json.dumps({"target": payload["target"], "diff": "diff --git a/a.py b/a.py", "truncated": True}))
            if op == "write":
                return _cp(cmd, 0, json.dumps({"target": payload["target"], "path": payload["path"], "sha256": FILE_SHA, "size_bytes": len(payload["content"])}))
            if op == "edit":
                sha = NEXT_SHA if payload["old_text"] == "1" else FILE_SHA
                return _cp(cmd, 0, json.dumps({"target": payload["target"], "path": payload["path"], "sha256": sha, "size_bytes": 8}))
            return _cp(cmd, 1, "", "ERR_READONLY_REPO: read-only")

        ws = AgentDevcontainersWorkspace(transport="local", projects_root="/home/user/Projects", runner=fake_runner)
        root = Path("/home/user/Projects/acme/example")

        for wid in ("@main", "main", ""):
            rd = ws.fs_read(root, wid, "a.py", offset_line=2, limit_lines=10)
            self.assertEqual(rd, {"ok": True, "path": "a.py", "content": "x=1\ny=2\n", "sha256": FILE_SHA, "total_lines": 2})
            self.assertEqual(seen[-1][0][:5], ["devcontainer-orchestrator", "operator", "fs", "read", "@main"])
            self.assertEqual(seen[-1][1]["start_line"], 2)
            self.assertEqual(seen[-1][1]["end_line"], 11)
            with self.assertRaises(PermissionError):
                ws.fs_write(root, wid, "a.py", "nope\n")
            with self.assertRaises(PermissionError):
                ws.fs_edit(root, wid, "a.py", [{"old_string": "1", "new_string": "2"}])

        gr = ws.fs_grep(root, "@main", "x=", path="src")
        self.assertEqual(gr, {"ok": True, "matches": [{"path": "a.py", "line": 1, "text": "x=1"}, {"path": "b.py", "line": 2, "text": "x=2"}], "truncated": False})

        gl = ws.fs_glob(root, "slot-1", "*.py")
        self.assertEqual(gl, {"ok": True, "paths": ["a.py", "b.py"], "truncated": False})

        df = ws.fs_diff(root, "slot-1", base_ref="origin/main")
        self.assertEqual(df, {"ok": True, "diff": "diff --git a/a.py b/a.py", "truncated": True})

        wr = ws.fs_write(root, "slot-1", "a.py", "x=1\ny=2\n", expected_sha256=FILE_SHA)
        self.assertEqual(wr, {"ok": True, "path": "a.py", "sha256": FILE_SHA, "bytes": 8})

        # fs_edit auto-fetches sha256 if omitted and chains CAS sha256 across edits.
        ed = ws.fs_edit(root, "slot-1", "a.py", [{"old_string": "1", "new_string": "2"}, {"old": "2", "new": "3"}])
        self.assertEqual(ed, {"ok": True, "path": "a.py", "sha256": FILE_SHA, "replacements": 2})
        self.assertEqual(seen[-2][1]["expected_sha256"], FILE_SHA)
        self.assertEqual(seen[-1][1]["expected_sha256"], NEXT_SHA)

        with self.assertRaises(ValueError):
            ws.fs_edit(root, "slot-1", "a.py", [])

        ws_ro_err = AgentDevcontainersWorkspace(transport="local", projects_root="/home/user/Projects", runner=lambda c, **_k: _cp(c, 1, "", "ERR_READONLY_REPO: ro subrepo"))
        with self.assertRaises(PermissionError):
            ws_ro_err.fs_write(root, "slot-1", "sub/a.py", "x\n")

    def test_guard_rules_protect_engine_state_tokens_and_host_checkouts(self) -> None:
        ws = AgentDevcontainersWorkspace(
            transport="local",
            projects_root="/home/user/Projects",
            state_dir="/tmp/dg-state",
        )
        rules = ws.guard_rules()
        ctx = GuardContext(session_id="worker-1", root_session_id="root-9")

        cases = (
            ("read_file", ["/run/devcontainer-orchestrator/orchestrator.sock"], "deny"),
            ("read_file", ["/tmp/dg-state/agent-devcontainers-tokens/slot-1.token"], "deny"),
            ("read_file", ["/home/user/Projects/repo/.devcontainer/agent-devcontainer/agent.env"], "deny"),
            ("read_file", ["/state/signing/abcd1234/container_signing"], "deny"),
            ("write_file", ["/home/user/Projects/ws/repo/app.py"], None),
            ("run_command", ["rm", "-f", "/opt/IdeaProjects/ws/repo/app.py"], None),
            ("run_command", ["devcontainer-orchestrator", "operator", "status", "--project", "/home/user/Projects/ws/repo"], None),
            ("run_command", ["devcontainer-orchestrator", "operator", "acquire", "--project", "acme/example", "--holder", "agent"], "rewrite"),
            ("run_command", ["docker", "exec", "-i", "devcontainer-orchestrator", "devcontainer-orchestrator", "operator", "acquire", "--holder", "agent"], "rewrite"),
            ("run_command", ["devcontainer-orchestrator", "operator", "acquire", "--holder", "agent", "--session", "spoof"], "deny"),
            ("run_command", ["devcontainer-orchestrator", "operator", "acquire", "--holder", "agent", "--ephemeral"], "deny"),
            ("run_command", ["devcontainer-orchestrator", "operator", "acquire", "--holder", "agent", "--ephemeral", "--session", "root-9"], "ask"),
            ("run_command", ["devcontainer-orchestrator", "operator", "release", "slot-1", "--holder", "agent", "--discard"], "ask"),
            ("run_command", ["devcontainer-orchestrator", "operator", "park", "slot-1", "--holder", "agent"], "ask"),
            ("run_command", ["devcontainer-orchestrator", "operator", "park", "slot-1", "--holder", "agent", "--reason", "done"], None),
            ("run_command", ["devcontainer-orchestrator", "operator", "exec", "slot-1", "--lease-token", SECRET_HEX, "--", "ls"], "ask"),
            ("run_command", ["devcontainer-orchestrator", "auth-unlock", "--project", "repo"], "ask"),
        )
        for tool, args, expected in cases:
            with self.subTest(tool=tool, args=args):
                dec = _eval_rules(rules, tool, args, ctx=ctx)
                if expected is None:
                    self.assertIsNone(dec)
                else:
                    self.assertIsNotNone(dec)
                    self.assertEqual(dec.action, expected)
                    if expected == "rewrite":
                        self.assertIn("--session root-9", dec.rewritten_command or "")

    def test_workspace_cli_with_agent_devcontainers_kind(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = tmp / "repo"
            (repo / ".delivery-gate").mkdir(parents=True)
            (repo / ".delivery-gate" / "config.json").write_text(
                json.dumps(
                    {
                        "version": 1,
                        "kind": "repo",
                        "workspace": {"kind": "agent-devcontainers", "transport": "local"},
                        "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
                    }
                ),
                encoding="utf-8",
            )
            fake_bin = tmp / "bin"
            fake_bin.mkdir()
            de_script = fake_bin / "devcontainer-orchestrator"
            de_script.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "sub = args[1] if len(args) > 1 and args[0] == 'operator' else args[0]\n"
                "if sub == 'acquire':\n"
                f"    print(json.dumps({{'slot_id': 'slot-7', 'lease_token': {SECRET_HEX!r}, 'holder': 'alice', 'state': 'active'}}))\n"
                "elif sub == 'status':\n"
                "    print(json.dumps({'version': 'v1', 'slots': [{'slot_id': 'slot-7', 'holder': 'alice', 'state': 'active', 'branch': 'feat/cli'}]}))\n"
                "elif sub == 'exec':\n"
                "    print(json.dumps({'slot_id': 'slot-7', 'exit_code': 0, 'stdout': 'cli-ran\\n', 'stderr': ''}))\n"
                "elif sub == 'park':\n"
                "    print(json.dumps({'slot_id': 'slot-7', 'state': 'parked'}))\n"
                "elif sub == 'resume':\n"
                f"    print(json.dumps({{'slot_id': 'slot-7', 'lease_token': {ALT_SECRET_HEX!r}, 'holder': 'bob', 'state': 'active'}}))\n"
                "elif sub == 'release':\n"
                "    print(json.dumps({'slot_id': 'slot-7', 'state': 'removed', 'released': True}))\n",
                encoding="utf-8",
            )
            de_script.chmod(0o755)
            state_dir = tmp / "state"
            env = {**os.environ, "PR_GATE_STATE_DIR": str(state_dir), "PR_GATE_PROJECTS_ROOT": str(tmp), "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}

            def run_cli(argv: list[str]) -> tuple[int, str, str]:
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.dict(os.environ, env, clear=True):
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = cli.main(argv)
                return rc, out.getvalue(), err.getvalue()

            rc, out, err = run_cli(["workspace", "acquire", "--project-root", str(repo), "--holder", "alice", "--session", "s1", "--format", "json"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["workspace"]["workspace_id"], "slot-7")
            self.assertNotIn(SECRET_HEX, out)

            rc, out, err = run_cli(["workspace", "status", "--project-root", str(repo), "--slot", "slot-7", "--format", "json"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["workspaces"][0]["branch"], "feat/cli")

            rc, out, err = run_cli(["workspace", "run", "--project-root", str(repo), "--slot", "slot-7", "--format", "json", "--", "echo", "hi"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["stdout"].strip(), "cli-ran")

            rc, out, err = run_cli(["workspace", "park", "--project-root", str(repo), "--slot", "slot-7", "--holder", "alice", "--reason", "pause", "--format", "json"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["workspace"]["state"], "parked")

            rc, out, err = run_cli(["workspace", "resume", "--project-root", str(repo), "--slot", "slot-7", "--holder", "bob", "--format", "json"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["workspace"]["state"], "active")

            rc, out, err = run_cli(["workspace", "release", "--project-root", str(repo), "--slot", "slot-7", "--holder", "bob", "--discard", "--format", "json"])
            self.assertEqual(rc, 0, err)
            self.assertTrue(json.loads(out)["discard"])


    def test_wsl_transport_config_and_windows_docker_fallback(self) -> None:
        win_env = cli_env.CliEnv(Path("/tmp/st"), PureWindowsPath("C:/Users/user/Projects"))

        # Explicit transport="wsl", ssh_target="wsl", and AGENT_DEVCONTAINERS_TRANSPORT=wsl resolve to wsl with POSIX /projects root.
        for opts, env_vars in (
            ({"transport": "wsl", "engine_container": "orch-wsl"}, {}),
            ({"ssh_target": "wsl", "engine_container": "orch-wsl"}, {}),
            ({"engine_container": "orch-wsl"}, {"AGENT_DEVCONTAINERS_TRANSPORT": "wsl"}),
        ):
            with self.subTest(opts=opts, env_vars=env_vars):
                cfg_wsl = ProjectConfig(
                    version=1,
                    kind="repo",
                    project_root=Path("/tmp/repo"),
                    workspace=WorkspaceConfig("agent-devcontainers", opts),
                    forge=ForgeConfig("github", "acme/example", "main"),
                )
                with mock.patch.dict(os.environ, env_vars, clear=True):
                    ws_wsl = AgentDevcontainersWorkspace.from_config(cfg_wsl, win_env)
                self.assertEqual(ws_wsl.transport, "wsl")
                self.assertEqual(ws_wsl.ssh_target, "")
                self.assertEqual(ws_wsl.projects_root, PurePosixPath("/projects"))

        # transport="wsl" runs wsl.exe -e docker exec -i ...
        seen: list[list[str]] = []
        ws_exec = AgentDevcontainersWorkspace(
            transport="wsl",
            engine_container="orch-wsl",
            runner=lambda cmd, **_kw: (seen.append(list(cmd)), _cp(cmd, 0, json.dumps({"slots": []})))[1],
        )
        self.assertEqual(ws_exec.status("acme/example"), ())
        self.assertEqual(
            seen,
            [["wsl.exe", "-e", "docker", "exec", "-i", "orch-wsl", "devcontainer-orchestrator", "operator", "status", "--project", "acme/example", "--json"]],
        )

        # Windows docker-to-WSL fallback on FileNotFoundError and missing Docker Desktop daemon stderr.
        for fail_mode in (
            "fnf",
            "error during connect: open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.",
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock.",
            "The system cannot find the file specified.",
        ):
            with self.subTest(fail_mode=fail_mode):
                rp_calls: list[list[str]] = []

                def fake_rp(cmd: list[str], cwd=None, inp=None, to=None):
                    rp_calls.append(list(cmd))
                    if cmd[0] == "docker":
                        if fail_mode == "fnf":
                            raise FileNotFoundError("docker")
                        return _cp(cmd, 1, "", fail_mode)
                    return _cp(cmd, 0, json.dumps({"slots": []}))

                ws_fb = AgentDevcontainersWorkspace(transport="docker", engine_container="orch-win")
                with (
                    mock.patch("adapters.workspaces.agent_devcontainers._rp", side_effect=fake_rp),
                    mock.patch("adapters.workspaces.agent_devcontainers.os.name", "nt"),
                    mock.patch("adapters.workspaces.agent_devcontainers.shutil.which", return_value=r"C:\Windows\System32\wsl.exe"),
                ):
                    self.assertEqual(ws_fb.status("acme/example"), ())
                self.assertEqual(len(rp_calls), 2)
                self.assertEqual(rp_calls[0][:5], ["docker", "exec", "-i", "orch-win", "devcontainer-orchestrator"])
                self.assertEqual(rp_calls[1], ["wsl.exe", "-e", *rp_calls[0]])

        # Unrelated docker error, non-Windows host, missing wsl.exe, or injected runner do not fall back to WSL.
        unrelated_calls: list[list[str]] = []

        def fake_rp_unrelated(cmd: list[str], cwd=None, inp=None, to=None):
            unrelated_calls.append(list(cmd))
            return _cp(cmd, 1, "", "Error response from daemon: No such container: orch-win")

        ws_no_fb = AgentDevcontainersWorkspace(transport="docker", engine_container="orch-win")
        with (
            mock.patch("adapters.workspaces.agent_devcontainers._rp", side_effect=fake_rp_unrelated),
            mock.patch("adapters.workspaces.agent_devcontainers.os.name", "nt"),
            mock.patch("adapters.workspaces.agent_devcontainers.shutil.which", return_value=r"C:\Windows\System32\wsl.exe"),
        ):
            with self.assertRaises(RuntimeError):
                ws_no_fb.status("acme/example")
        self.assertEqual(len(unrelated_calls), 1)

        custom_calls: list[list[str]] = []
        ws_custom = AgentDevcontainersWorkspace(
            transport="docker",
            engine_container="orch-win",
            runner=lambda cmd, **_kw: (custom_calls.append(list(cmd)), _cp(cmd, 1, "", "dockerDesktopLinuxEngine"))[1],
        )
        with (
            mock.patch("adapters.workspaces.agent_devcontainers.os.name", "nt"),
            mock.patch("adapters.workspaces.agent_devcontainers.shutil.which", return_value=r"C:\Windows\System32\wsl.exe"),
        ):
            with self.assertRaises(RuntimeError):
                ws_custom.status("acme/example")
        self.assertEqual(len(custom_calls), 1)
        self.assertEqual(custom_calls[0][0], "docker")


if __name__ == "__main__":
    unittest.main()
