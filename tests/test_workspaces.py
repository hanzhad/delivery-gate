"""Black-box acceptance and regression tests for Slice S5 workspace adapters and CLI."""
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
from adapters.workspaces import DevSlotsWorkspace, LocalWorktreeWorkspace
from adapters.workspaces.dev_slots import _remote_shell_quote
from core import cli, gate_engine as ge
from core.guard_engine import GuardContext, evaluate_pre_tool
from core.models import (
    CircuitBreakerRecord,
    ExecResult,
    ForgeConfig,
    GatePolicy,
    GateReceipt,
    ProjectConfig,
    WorkspaceConfig,
    WorkspaceLease,
)
from core.ports import WorkspacePort
from core.state_store import StateStore

REPO_ROOT = Path(__file__).resolve().parents[1]
SECRET_HEX = "ab" * 32
ALT_SECRET_HEX = "cd" * 32
FILE_SHA = "11" * 32
SHA_BASE = "0" * 40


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


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _init_git_repo(tmp: Path, *, pr_gate_required: bool = True) -> tuple[Path, Path, ProjectConfig]:
    origin = tmp / "origin.git"
    repo = tmp / "repo"
    subprocess.run(["git", "init", "--bare", str(origin)], capture_output=True, text=True, check=True)
    subprocess.run(["git", "init", "-b", "main", str(repo)], capture_output=True, text=True, check=True)
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "user@example.com")
    (repo / ".delivery-gate").mkdir(parents=True, exist_ok=True)
    (repo / ".delivery-gate" / "config.json").write_text(
        json.dumps(
            {
                "version": 1,
                "kind": "repo",
                "workspace": {"kind": "local-worktree"},
                "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
                "gates": {"pr_gate_required": pr_gate_required},
            }
        ),
        encoding="utf-8",
    )
    (repo / "README.md").write_text("hello\nworld\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "chore: initial commit")
    _git(repo, "remote", "add", "origin", str(origin))
    _git(repo, "push", "-u", "origin", "main")
    _git(origin, "symbolic-ref", "HEAD", "refs/heads/main")
    cfg = ProjectConfig(
        version=1,
        kind="repo",
        project_root=repo,
        workspace=WorkspaceConfig("local-worktree"),
        forge=ForgeConfig("github", "acme/example", "main"),
        gates=GatePolicy(pr_gate_required=pr_gate_required),
    )
    return repo, origin, cfg


class DevSlotsWorkspaceTests(unittest.TestCase):
    def test_port_conformance_and_cli_factory(self) -> None:
        ws = DevSlotsWorkspace(ssh_target="dev-engine", projects_root="/home/user/Projects")
        self.assertIsInstance(ws, WorkspacePort)
        cfg = ProjectConfig(
            version=1,
            kind="repo",
            project_root=Path("/home/user/Projects/ws/repo"),
            workspace=WorkspaceConfig("dev-slots", {"ssh_target": "custom-host", "projects_root": "/home/user/WS"}),
            forge=ForgeConfig("github", "acme/example", "main"),
        )
        reg = cli_env.build_adapters(cfg, cli_env.CliEnv(Path("/tmp/st"), Path("/home/user/Projects")))
        self.assertIsInstance(reg.workspace, DevSlotsWorkspace)
        self.assertEqual(reg.workspace.ssh_target, "custom-host")
        self.assertEqual(reg.workspace.projects_root, Path("/home/user/WS"))

    def test_resolve_project_root_preserves_nested_tail_and_rejects_traversal(self) -> None:
        ws = DevSlotsWorkspace(projects_root="/home/user/Projects")
        expected = Path("/home/user/Projects/ws/repo")
        valid_cases = (
            "/home/user/Projects/ws/repo",
            r"C:\Users\user\IdeaProjects\ws\repo",
            r"C:\Users\user\Projects\ws\repo",
            "/opt/projects/ws/repo",
            "ws/repo",
        )
        for raw in valid_cases:
            with self.subTest(raw=raw):
                self.assertEqual(ws.resolve_project_root(raw), expected)

        rejected_cases = (
            "",
            "   ",
            "//wsl.localhost/Ubuntu/home/user/Projects/repo",
            r"\\wsl$\Ubuntu\home\user\Projects\repo",
            "/mnt/c/Users/user/Projects/repo",
            "../escape",
            "ws/../escape",
        )
        for raw in rejected_cases:
            with self.subTest(rejected=raw):
                with self.assertRaises(ValueError):
                    ws.resolve_project_root(raw)

    def test_lifecycle_acquire_resume_status_exec_park_release(self) -> None:
        calls: list[tuple[list[str], str | None]] = []

        def fake_runner(cmd, **kw):
            calls.append((list(cmd), kw.get("cwd")))
            cmdline = " ".join(cmd)
            if "acquire" in cmdline:
                if "bob" in cmdline:
                    return _cp(cmd, 0, "slot 'slot-2' leased\n")
                return _cp(cmd, 0, '{"id": "slot-1", "holder": "alice [s1]"}\n')
            if "status" in cmdline:
                return _cp(
                    cmd,
                    0,
                    json.dumps(
                        {
                            "slots": [
                                {
                                    "slot": "slot-1",
                                    "holder": "alice [s1]",
                                    "repo_root": "/home/user/Projects/ws/repo",
                                    "branch": "feat/s5",
                                    "state": "active",
                                }
                            ]
                        }
                    ),
                )
            if "run" in cmdline:
                return _cp(cmd, 0, "ok-out\n", f"warn token={SECRET_HEX}\n")
            return _cp(cmd, 0, "slot 'slot-2' leased\n")

        ws = DevSlotsWorkspace(ssh_target="dev-engine", projects_root="/home/user/Projects", runner=fake_runner)
        root = r"C:\Users\user\IdeaProjects\ws\repo"

        lease = ws.acquire(root, "alice", session_id="s1", ephemeral=True, wait=True, timeout=15)
        self.assertEqual(lease.workspace_id, "slot-1")
        self.assertEqual(lease.project_root, Path("/home/user/Projects/ws/repo"))
        self.assertEqual(lease.session_sha256, _sha256("s1"))
        self.assertEqual(calls[0][0][:5], ["ssh", "-T", "-o", "BatchMode=yes", "dev-engine"])
        self.assertIn("dev-container acquire --for alice --as 'alice [s1]' --ephemeral --wait --timeout 15", calls[0][0][5])

        statuses = ws.status(root, "slot-1")
        self.assertEqual(len(statuses), 1)
        self.assertEqual(statuses[0].branch, "feat/s5")

        resumed = ws.resume(root, "slot-1", "alice", session_id="s1")
        self.assertEqual(resumed.state, "active")
        self.assertEqual(resumed.branch, "feat/s5")

        res = ws.exec(root, "slot-1", ["pytest", "-q"], cwd="sub")
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout, "ok-out\n")
        self.assertNotIn(SECRET_HEX, res.stderr)
        self.assertIn("[REDACTED]", res.stderr)
        self.assertIn("dev-container run slot-1 -- sh -lc", calls[-1][0][5])

        parked = ws.park(root, "slot-1", "alice", reason="done")
        self.assertEqual(parked.state, "parked")
        self.assertIn("dev-container park slot-1 --for alice", calls[-1][0][5])

        ws.release(root, "slot-1", "alice", discard=True)
        self.assertIn("dev-container release slot-1 --for alice --discard", calls[-1][0][5])

        # Fallback regex parsing when acquire returns text instead of JSON, plus ssh_target="local".
        ws_local = DevSlotsWorkspace(ssh_target="local", projects_root="/home/user/Projects", runner=fake_runner)
        lease2 = ws_local.acquire(root, "bob")
        self.assertEqual(lease2.workspace_id, "slot-2")
        self.assertEqual(calls[-1][0], ["dev-container", "acquire", "--for", "bob"])
        self.assertEqual(calls[-1][1], "/home/user/Projects/ws/repo")

    def test_verify_session_lease_scar6(self) -> None:
        responses: list[subprocess.CompletedProcess[str]] = []

        def runner(cmd, **_kw):
            return responses.pop(0)

        ws = DevSlotsWorkspace(ssh_target="local", projects_root="/home/user/Projects", runner=runner)
        root = Path("/home/user/Projects/ws/repo")

        self.assertFalse(ws.verify_session_lease(root, "feat/s5", ""))

        # Direct holder tag match with matching branch.
        responses.append(_cp([], 0, json.dumps({"slots": [{"slot": "slot-1", "holder": "alice [sess-1]", "branch": "feat/s5"}]})))
        self.assertTrue(ws.verify_session_lease(root, "feat/s5", "sess-1"))

        # Branch mismatch skips slot, falls through to False.
        responses.append(_cp([], 0, json.dumps({"slots": [{"slot": "slot-1", "holder": "alice [sess-1]", "branch": "other"}]})))
        self.assertFalse(ws.verify_session_lease(root, "feat/s5", "sess-1"))

        # Fallback to dev-container lease-check when holder tag is not inline.
        responses.extend([
            _cp([], 0, json.dumps({"slots": [{"slot": "slot-1", "holder": "alice", "branch": "feat/s5"}]})),
            _cp([], 0, ""),
        ])
        self.assertTrue(ws.verify_session_lease(root, "feat/s5", "sess-1"))

        # lease-check nonzero returns False.
        responses.extend([
            _cp([], 0, json.dumps({"slots": [{"slot": "slot-1", "holder": "alice", "branch": "feat/s5"}]})),
            _cp([], 1, ""),
        ])
        self.assertFalse(ws.verify_session_lease(root, "feat/s5", "sess-1"))

    def test_at_main_fs_reads_and_canonical_schemas(self) -> None:
        seen: list[tuple[list[str], dict]] = []

        def runner(cmd, **kw):
            payload = json.loads(kw["input"])
            seen.append((list(cmd), payload))
            op = cmd[2]
            if op == "read":
                return _cp(cmd, 0, json.dumps({"ok": True, "path": "a.py", "content": "x=1\n", "sha256": FILE_SHA, "total_lines": 1}))
            if op == "grep":
                return _cp(cmd, 0, json.dumps({"ok": True, "matches": [{"path": "a.py", "line": 1, "text": "x=1"}], "truncated": False}))
            if op == "glob":
                return _cp(cmd, 0, json.dumps({"ok": True, "paths": ["a.py"], "truncated": False}))
            return _cp(cmd, 0, json.dumps({"ok": True, "diff": "diff --git", "truncated": True}))

        ws = DevSlotsWorkspace(ssh_target="local", projects_root="/home/user/Projects", runner=runner)
        root = Path("/home/user/Projects/ws/repo")

        for wid in ("@main", "main", ""):
            r = ws.fs_read(root, wid, "a.py")
            self.assertEqual(set(r), {"ok", "path", "content", "sha256", "total_lines"})
            self.assertEqual(seen[-1][0][:4], ["dev-container", "fs", "read", "@main"])

        g = ws.fs_grep(root, "@main", "x=1", path="a.py")
        self.assertEqual(set(g), {"ok", "matches", "truncated"})
        gl = ws.fs_glob(root, "main", "*.py")
        self.assertEqual(set(gl), {"ok", "paths", "truncated"})
        df = ws.fs_diff(root, "", base_ref="origin/main")
        self.assertEqual(set(df), {"ok", "diff", "truncated"})
        self.assertTrue(df["truncated"])

        for wid in ("@main", "main", ""):
            with self.assertRaises(PermissionError):
                ws.fs_write(root, wid, "a.py", "x=2\n")
            with self.assertRaises(PermissionError):
                ws.fs_edit(root, wid, "a.py", [{"old_string": "1", "new_string": "2"}])

    def test_fs_write_and_edit_helper_injects_token_and_redacts_secrets_scar10(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            dc_home = tmp / "dc-home"
            (dc_home / "lease-tokens").mkdir(parents=True)
            (dc_home / "lease-tokens" / "slot-1.token").write_text(SECRET_HEX + "\n", encoding="utf-8")

            fake_bin = tmp / "bin"
            fake_bin.mkdir()
            dc_script = fake_bin / "dev-container"
            capture = tmp / "stdin.json"
            dc_script.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "raw = sys.stdin.read()\n"
                f"open({str(capture)!r}, 'a', encoding='utf-8').write(raw + '\\n')\n"
                "req = json.loads(raw)\n"
                "mode = os.environ.get('FAKE_DC_MODE', 'ok')\n"
                "if mode == 'fail':\n"
                f"    sys.stderr.write(f'auth failed lease_token={{req.get(\"lease_token\")}} raw={ALT_SECRET_HEX}\\n')\n"
                "    print(json.dumps({'ok': False, 'error': f'rejected {req.get(\"lease_token\")}'}))\n"
                "    sys.exit(1)\n"
                "if sys.argv[2] == 'write':\n"
                f"    print(json.dumps({{'ok': True, 'path': req['path'], 'sha256': {FILE_SHA!r}, 'bytes': len(req['content']), 'lease_token': req['lease_token']}}))\n"
                "else:\n"
                f"    print(json.dumps({{'ok': True, 'path': req['path'], 'sha256': {FILE_SHA!r}, 'replacements': 1, 'lease_token': req['lease_token']}}))\n",
                encoding="utf-8",
            )
            dc_script.chmod(0o755)
            repo = tmp / "repo"
            repo.mkdir()

            ws = DevSlotsWorkspace(ssh_target="local", projects_root=str(tmp))
            env = {
                **os.environ,
                "DEV_CONTAINER_HOME": str(dc_home),
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
            }
            with mock.patch.dict(os.environ, env, clear=True):
                w = ws.fs_write(repo, "slot-1", "src/a.py", "print(1)\n", expected_sha256="0" * 64)
                self.assertEqual(w, {"ok": True, "path": "src/a.py", "sha256": FILE_SHA, "bytes": 9})
                self.assertNotIn("lease_token", w)

                e = ws.fs_edit(
                    repo,
                    "slot-1",
                    "src/a.py",
                    [{"old": "1", "new": "2"}, {"target": "2", "replacement": "3"}],
                    expected_sha256=FILE_SHA,
                )
                self.assertEqual(e, {"ok": True, "path": "src/a.py", "sha256": FILE_SHA, "replacements": 2})

                with self.assertRaises(ValueError):
                    ws.fs_edit(repo, "slot-1", "src/a.py", [])

                os.environ["FAKE_DC_MODE"] = "fail"
                with self.assertRaises(RuntimeError) as ctx:
                    ws.fs_write(repo, "slot-1", "src/a.py", "fail\n")
                msg = str(ctx.exception)
                self.assertNotIn(SECRET_HEX, msg)
                self.assertNotIn(ALT_SECRET_HEX, msg)
                self.assertIn("[REDACTED]", msg)

            logged = [json.loads(line) for line in capture.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(logged[0]["lease_token"], SECRET_HEX)
            self.assertEqual(logged[1]["expected_sha256"], FILE_SHA)

    def test_guard_rules_scar7(self) -> None:
        ws = DevSlotsWorkspace(projects_root="/home/user/Projects")
        rules = ws.guard_rules()
        cases = (
            ("read_file", ["$DEV_CONTAINER_HOME/lease-tokens/s1.token"], "deny"),
            ("read_file", ["/home/user/.dev-containers/secrets.json"], "deny"),
            ("read_file", ["/home/user/.dev-containers/limits.json"], "ask"),
            ("run_command", ["cat", "/run/dev-container/token"], "deny"),
            ("write_file", ["/tmp/.dev-container-adopted"], "deny"),
            ("write_file", ["/home/user/Projects/ws/repo/a.py"], "deny"),
            ("run_command", ["rm", "-f", "/opt/IdeaProjects/ws/repo/a.py"], "deny"),
            ("run_command", ["dev-container", "acquire", "--for", "agent", "--ephemeral"], "deny"),
            ("run_command", ["dev-container", "acquire", "--for", "agent", "--ephemeral", "--as", "agent [sess-99]"], "ask"),
            ("run_command", ["dev-container", "acquire", "--for", "agent"], "rewrite"),
            ("run_command", ["dev-container", "release", "slot-1", "--for", "agent", "--discard"], "ask"),
            ("run_command", ["dev-container", "evict", "slot-1"], "ask"),
            ("run_command", ["dev-container", "clean"], "ask"),
            ("run_command", ["dev-container", "down", "--force"], "ask"),
            ("run_command", ["dev-container", "up"], "ask"),
            ("run_command", ["dev-container", "up", "--toolbox"], None),
            ("run_command", ["dev-container", "park", "slot-1", "--for", "agent"], "ask"),
            ("run_command", ["dev-container", "park", "slot-1", "--for", "agent", "--reason", "done"], None),
            ("run_command", ["bash", "scripts/engine"], "ask"),
            ("run_command", ["bash", "install-cli.sh"], "ask"),
        )
        ctx = GuardContext(session_id="sess-99")
        if True:
            for tool, args, expected in cases:
                with self.subTest(tool=tool, args=args):
                    dec = _eval_rules(rules, tool, args, ctx=ctx)
                    if expected is None:
                        self.assertIsNone(dec)
                    else:
                        self.assertIsNotNone(dec)
                        self.assertEqual(dec.action, expected)
                        if expected == "rewrite":
                            self.assertIn("--as 'agent [sess-99]'", dec.rewritten_command or "")

    def test_dev_slots_denies_spoofed_as_and_rewrites_ssh_acquire(self) -> None:
        ws = DevSlotsWorkspace(projects_root="/home/user/Projects")
        rules = ws.guard_rules()
        root_ctx = GuardContext(session_id="worker-1", root_session_id="root-1")
        # Missing --for defaults holder to agent; --for=<holder> parses inline holder.
        r_no_for = _eval_rules(rules, "run_command", ["dev-container", "acquire"], ctx=root_ctx)
        self.assertEqual(r_no_for.action, "rewrite")
        self.assertEqual(r_no_for.rewritten_command, "dev-container acquire --as 'agent [root-1]'")
        r_eq_for = _eval_rules(rules, "run_command", ["dev-container", "acquire", "--for=alice"], ctx=root_ctx)
        self.assertEqual(r_eq_for.action, "rewrite")
        self.assertEqual(r_eq_for.rewritten_command, "dev-container acquire --for=alice --as 'alice [root-1]'")
        # Matching [root-1] and [local_root-1] are allowed; --ephemeral asks only when --as is valid and denies when --as is absent.
        for ok_args in (
            ["dev-container", "acquire", "--for", "alice", "--as", "alice [root-1]"],
            ["dev-container", "acquire", "--for", "alice", "--as=alice [local_root-1]"],
        ):
            self.assertIsNone(_eval_rules(rules, "run_command", ok_args, ctx=root_ctx))
        self.assertEqual(_eval_rules(rules, "run_command", ["dev-container", "acquire", "--for", "alice", "--ephemeral", "--as", "alice [root-1]"], ctx=root_ctx).action, "ask")
        self.assertEqual(_eval_rules(rules, "run_command", ["dev-container", "acquire", "--ephemeral", "--as", "agent [root-1]"], ctx=root_ctx).action, "ask")
        eph_no_as = _eval_rules(rules, "run_command", ["dev-container", "acquire", "--ephemeral"], ctx=root_ctx)
        self.assertEqual(eph_no_as.action, "deny")
        self.assertIn("--as 'agent [root-1]'", eph_no_as.reason)
        eph_for_x = _eval_rules(rules, "run_command", ["dev-container", "acquire", "--for", "x", "--ephemeral"], ctx=root_ctx)
        self.assertEqual(eph_for_x.action, "deny")
        self.assertIn("--as 'x [root-1]'", eph_for_x.reason)
        # Spoofed, duplicate, missing [<ref>], or empty eff_root must deny (even with --ephemeral).
        for bad_args in (
            ["dev-container", "acquire", "--for", "alice", "--as", "alice [worker-1]"],
            ["dev-container", "acquire", "--for", "alice", "--as", "alice [other]"],
            ["dev-container", "acquire", "--for", "alice", "--as", "alice"],
            ["dev-container", "acquire", "--for", "alice", "--as", "alice []"],
            ["dev-container", "acquire", "--for", "alice", "--as", "alice [evil] [root-1]"],
            ["dev-container", "acquire", "--for", "alice", "--as"],
            ["dev-container", "acquire", "--for", "alice", "--as", "alice [root-1]", "--as", "alice [other]"],
            ["dev-container", "acquire", "--for", "alice", "--as=alice [root-1]", "--as=alice [root-1]"],
            ["dev-container", "acquire", "--for", "alice", "--ephemeral", "--as", "alice [other]"],
        ):
            with self.subTest(bad_args=bad_args):
                self.assertEqual(_eval_rules(rules, "run_command", bad_args, ctx=root_ctx).action, "deny")
        empty_ctx = GuardContext(session_id="", root_session_id="")
        for args in (
            ["dev-container", "acquire", "--for", "alice"],
            ["dev-container", "acquire", "--for", "alice", "--ephemeral"],
            ["dev-container", "acquire", "--for", "alice", "--as", "alice [x]"],
        ):
            self.assertEqual(_eval_rules(rules, "run_command", args, ctx=empty_ctx).action, "deny")

    def test_remote_ssh_windows_paths_and_tilde_expansion(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(cmd, **_kw):
            calls.append(list(cmd))
            remote = cmd[5] if len(cmd) > 5 else ""
            if "status --json" in remote:
                return _cp(
                    cmd,
                    0,
                    json.dumps(
                        {
                            "slots": [
                                {
                                    "slot": "slot-1",
                                    "holder": "agent",
                                    "repo_root": "/home/user/Projects/pr-auto-review",
                                    "branch": "feat/x",
                                    "state": "active",
                                }
                            ]
                        }
                    ),
                )
            if "fs read" in remote:
                return _cp(
                    cmd,
                    0,
                    json.dumps({"ok": True, "path": "README.md", "content": "hi\n", "sha256": FILE_SHA, "total_lines": 1}),
                )
            return _cp(cmd, 0, "")

        ws = DevSlotsWorkspace(ssh_target="dev-engine", projects_root="~/Projects", runner=fake_runner)
        self.assertEqual(ws.projects_root, PurePosixPath("~/Projects"))
        self.assertEqual(str(ws.projects_root), "~/Projects")

        cases = (
            (r"C:\Users\user\IdeaProjects\pr-auto-review", PurePosixPath("~/Projects/pr-auto-review")),
            (r"C:\Users\user\IdeaProjects\firmledger\api", PurePosixPath("~/Projects/firmledger/api")),
            ("C:/Users/user/Projects/foo", PurePosixPath("~/Projects/foo")),
            ("pr-auto-review", PurePosixPath("~/Projects/pr-auto-review")),
            ("~/Projects/pr-auto-review", PurePosixPath("~/Projects/pr-auto-review")),
            (r"D:\work\standalone", PurePosixPath("~/Projects/standalone")),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                resolved = ws.resolve_project_root(raw)
                self.assertEqual(resolved, expected)
                self.assertEqual(str(resolved), expected.as_posix())
                self.assertNotIn("\\", str(resolved))

        for bad in ("C:\\", "C:"):
            with self.assertRaises(ValueError):
                ws.resolve_project_root(bad)

        statuses = ws.status(r"C:\Users\user\IdeaProjects\pr-auto-review")
        self.assertEqual(len(statuses), 1)
        self.assertEqual(str(statuses[0].project_root), "/home/user/Projects/pr-auto-review")
        status_cmd = calls[-1][5]
        self.assertEqual(
            status_cmd,
            'cd "$HOME"/Projects/pr-auto-review && dev-container status --json --project "$HOME"/Projects/pr-auto-review',
        )
        self.assertNotIn("C:\\", status_cmd)
        self.assertNotIn("\\", status_cmd)
        self.assertNotIn("'~/", status_cmd)

        ws.fs_read(r"C:\Users\user\IdeaProjects\firmledger\api", "@main", "README.md")
        self.assertEqual(
            calls[-1][5],
            'cd "$HOME"/Projects/firmledger/api && dev-container fs read @main --stdin-json',
        )

        self.assertTrue(ws.verify_session_lease(r"C:\Users\user\IdeaProjects\pr-auto-review", "feat/x", "sess-1"))
        self.assertEqual(
            calls[-2][5],
            'cd "$HOME"/Projects/pr-auto-review && dev-container status --json --project "$HOME"/Projects/pr-auto-review',
        )
        self.assertEqual(
            calls[-1][5],
            'cd "$HOME"/Projects/pr-auto-review && dev-container lease-check slot-1 --project-root "$HOME"/Projects/pr-auto-review --session sess-1',
        )

        ws.exec(r"C:\Users\user\IdeaProjects\pr-auto-review", "slot-1", ["grep", "~/literal", "a.py"])
        self.assertEqual(
            calls[-1][5],
            'cd "$HOME"/Projects/pr-auto-review && dev-container run slot-1 -- grep \'~/literal\' a.py',
        )

        ws_abs = DevSlotsWorkspace(ssh_target="dev-engine", projects_root="/srv/projects", runner=fake_runner)
        self.assertEqual(ws_abs.resolve_project_root("C:/Users/user/Projects/foo"), PurePosixPath("/srv/projects/foo"))

    def test_remote_from_config_defaults_to_tilde_projects_on_windows(self) -> None:
        win_env = cli_env.CliEnv(Path("/tmp/st"), PureWindowsPath("C:/Users/user/Projects"))
        cfg_default = ProjectConfig(
            version=1,
            kind="repo",
            project_root=Path("/tmp/repo"),
            workspace=WorkspaceConfig("dev-slots", {}),
            forge=ForgeConfig("github", "acme/example", "main"),
        )

        with mock.patch.dict(os.environ, {}, clear=True):
            ws = DevSlotsWorkspace.from_config(cfg_default, win_env)
            self.assertEqual(ws.ssh_target, "dev-engine")
            self.assertEqual(ws.projects_root, PurePosixPath("~/Projects"))
            self.assertEqual(str(ws.projects_root), "~/Projects")

        with mock.patch.dict(os.environ, {}, clear=True):
            env_win_ov = cli_env.resolve_cli_env({"PR_GATE_PROJECTS_ROOT": r"C:\Users\user\Projects"})
            ws_win_env = DevSlotsWorkspace.from_config(cfg_default, env_win_ov)
            self.assertEqual(ws_win_env.projects_root, PurePosixPath("~/Projects"))

            env_posix_ov = cli_env.resolve_cli_env({"PR_GATE_PROJECTS_ROOT": "/srv/projects"})
            ws_posix_env = DevSlotsWorkspace.from_config(cfg_default, env_posix_ov)
            self.assertEqual(ws_posix_env.projects_root, PurePosixPath("/srv/projects"))

            env_tilde_ov = cli_env.resolve_cli_env({"DEV_CONTAINER_PROJECTS_ROOT": "~/RemoteProjects"})
            ws_tilde_env = DevSlotsWorkspace.from_config(cfg_default, env_tilde_ov)
            self.assertEqual(ws_tilde_env.projects_root, PurePosixPath("~/RemoteProjects"))

            env_empty = cli_env.resolve_cli_env({})
            ws_empty = DevSlotsWorkspace.from_config(cfg_default, env_empty)
            self.assertEqual(ws_empty.projects_root, PurePosixPath("~/Projects"))

        cfg_opt = ProjectConfig(
            version=1,
            kind="repo",
            project_root=Path("/tmp/repo"),
            workspace=WorkspaceConfig("dev-slots", {"projects_root": "~/Projects"}),
            forge=ForgeConfig("github", "acme/example", "main"),
        )
        ws_opt = DevSlotsWorkspace.from_config(cfg_opt, win_env)
        self.assertEqual(ws_opt.projects_root, PurePosixPath("~/Projects"))

        ws_win_direct = DevSlotsWorkspace(ssh_target="dev-engine", projects_root=r"C:\Users\user\Projects")
        self.assertEqual(ws_win_direct.projects_root, PurePosixPath("~/Projects"))

        cfg_local = ProjectConfig(
            version=1,
            kind="repo",
            project_root=Path("/tmp/repo"),
            workspace=WorkspaceConfig("dev-slots", {"ssh_target": "local"}),
            forge=ForgeConfig("github", "acme/example", "main"),
        )
        ws_local = DevSlotsWorkspace.from_config(cfg_local, cli_env.CliEnv(Path("/tmp/st"), Path("/tmp/local-projects")))
        self.assertEqual(ws_local.ssh_target, "local")
        self.assertEqual(ws_local.projects_root, Path("/tmp/local-projects"))

    def test_remote_shell_quote_spaces_and_metacharacters(self) -> None:
        self.assertEqual(_remote_shell_quote("~"), '"$HOME"')
        self.assertEqual(_remote_shell_quote("~/"), '"$HOME"/')
        self.assertEqual(_remote_shell_quote("~/Projects/pr-auto-review"), '"$HOME"/Projects/pr-auto-review')
        self.assertEqual(_remote_shell_quote("~/Projects/my repo; rm -rf /"), '"$HOME"/\'Projects/my repo; rm -rf /\'')
        self.assertEqual(_remote_shell_quote("~/Projects/$(touch /tmp/pwn)"), '"$HOME"/\'Projects/$(touch /tmp/pwn)\'')
        self.assertEqual(_remote_shell_quote("~other/repo"), "'~other/repo'")
        self.assertEqual(_remote_shell_quote("/srv/my repo; id"), "'/srv/my repo; id'")

        calls: list[list[str]] = []

        def fake_runner(cmd, **_kw):
            calls.append(list(cmd))
            return _cp(cmd, 0, '{"slots": []}')

        ws = DevSlotsWorkspace(ssh_target="dev-engine", projects_root="~/Projects", runner=fake_runner)
        ws.status(r"C:\Users\user\IdeaProjects\my repo; rm -rf /tmp")
        self.assertEqual(
            calls[-1][5],
            'cd "$HOME"/\'Projects/my repo; rm -rf /tmp\' && dev-container status --json --project "$HOME"/\'Projects/my repo; rm -rf /tmp\'',
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            marker = Path(tmpdir) / "pwned"
            quoted = _remote_shell_quote(f"~/Projects/my repo; touch {marker}; $(id)")
            proc = subprocess.run(
                ["/bin/sh", "-c", f"printf '%s' {quoted}"],
                env={**os.environ, "HOME": "/tmp/fakehome"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, f"/tmp/fakehome/Projects/my repo; touch {marker}; $(id)")
            self.assertFalse(marker.exists())


    def test_rp_uses_utf8_encoding_for_text_mode_and_omits_for_bytes(self) -> None:
        from adapters.workspaces import _rp

        seen_kwargs: list[dict[str, object]] = []

        def fake_run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[object]:
            seen_kwargs.append(dict(kw))
            return subprocess.CompletedProcess(cmd, 0, "ok — utf8" if kw.get("text") else b"ok", "" if kw.get("text") else b"")

        with mock.patch.object(subprocess, "run", side_effect=fake_run):
            res_txt = _rp(["echo", "hi"], txt=True)
            res_bin = _rp(["echo", "hi"], txt=False)

        self.assertEqual(res_txt.stdout, "ok — utf8")
        self.assertEqual(seen_kwargs[0].get("encoding"), "utf-8")
        self.assertEqual(seen_kwargs[0].get("errors"), "replace")
        self.assertEqual(res_bin.stdout, b"ok")
        self.assertNotIn("encoding", seen_kwargs[1])
        self.assertNotIn("errors", seen_kwargs[1])

    def test_remote_project_root_option_resolution_and_validation(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(cmd, **_kw):
            calls.append(list(cmd))
            return _cp(cmd, 0, '{"slots": []}')

        win_env = cli_env.CliEnv(Path("/tmp/st"), PureWindowsPath("C:/Users/user/IdeaProjects"))
        nested_win_path = r"C:\Users\user\IdeaProjects\acme\platform\crm"

        # Remote SSH target uses remote_project_root directly
        ws_remote = DevSlotsWorkspace(
            ssh_target="dev-engine",
            projects_root="~/Projects",
            remote_project_root="~/Projects/acme/crm",
            runner=fake_runner,
        )
        self.assertEqual(ws_remote.remote_project_root, PurePosixPath("~/Projects/acme/crm"))
        self.assertEqual(ws_remote.resolve_project_root(nested_win_path), PurePosixPath("~/Projects/acme/crm"))
        self.assertEqual(ws_remote.resolve_project_root("/any/local/path"), PurePosixPath("~/Projects/acme/crm"))
        with self.assertRaises(ValueError):
            ws_remote.resolve_project_root("../escape")

        ws_remote.status(nested_win_path)
        self.assertEqual(
            calls[-1][5],
            'cd "$HOME"/Projects/acme/crm && dev-container status --json --project "$HOME"/Projects/acme/crm',
        )

        # Absolute POSIX remote_project_root via from_config
        cfg_remote = ProjectConfig(
            version=1,
            kind="repo",
            project_root=Path("/tmp/repo"),
            workspace=WorkspaceConfig(
                "dev-slots",
                {"ssh_target": "dev-engine", "remote_project_root": "/srv/projects/acme/crm"},
            ),
            forge=ForgeConfig("github", "acme/crm", "main"),
        )
        ws_from_cfg = DevSlotsWorkspace.from_config(cfg_remote, win_env)
        self.assertEqual(ws_from_cfg.remote_project_root, PurePosixPath("/srv/projects/acme/crm"))
        self.assertEqual(ws_from_cfg.resolve_project_root(nested_win_path), PurePosixPath("/srv/projects/acme/crm"))

        # Local ssh_target ignores valid remote_project_root and preserves local resolution
        cfg_local = ProjectConfig(
            version=1,
            kind="repo",
            project_root=Path("/tmp/repo"),
            workspace=WorkspaceConfig(
                "dev-slots",
                {"ssh_target": "local", "remote_project_root": "~/Projects/acme/crm"},
            ),
            forge=ForgeConfig("github", "acme/crm", "main"),
        )
        ws_local = DevSlotsWorkspace.from_config(cfg_local, cli_env.CliEnv(Path("/tmp/st"), Path("/tmp/local-projects")))
        self.assertEqual(ws_local.ssh_target, "local")
        self.assertEqual(
            ws_local.resolve_project_root(nested_win_path),
            Path("/tmp/local-projects/acme/platform/crm"),
        )

        # Invalid remote_project_root values fail closed with ValueError for both remote and local targets
        invalid_roots = (
            "",
            "   ",
            "Projects/acme/crm",
            r"C:\Users\user\Projects\acme\crm",
            "C:/Users/user/Projects/acme/crm",
            "~/Projects/../escape",
            "/home/user/../../etc",
            "//wsl.localhost/Ubuntu/home/user/crm",
            "/mnt/c/Users/user/crm",
            "~/Projects/acme\\crm",
            123,
            True,
            ["~/Projects/crm"],
        )
        for bad in invalid_roots:
            for target in ("dev-engine", "local"):
                with self.subTest(bad=bad, target=target):
                    with self.assertRaises(ValueError):
                        DevSlotsWorkspace(ssh_target=target, remote_project_root=bad)
                    bad_cfg = ProjectConfig(
                        version=1,
                        kind="repo",
                        project_root=Path("/tmp/repo"),
                        workspace=WorkspaceConfig("dev-slots", {"ssh_target": target, "remote_project_root": bad}),
                        forge=ForgeConfig("github", "acme/crm", "main"),
                    )
                    with self.assertRaises(ValueError):
                        DevSlotsWorkspace.from_config(bad_cfg, win_env)


    def test_guard_rules_structured_mcp_and_false_positives(self) -> None:
        ws = DevSlotsWorkspace(projects_root="/home/user/Projects")
        rules = ws.guard_rules()
        ctx = GuardContext(session_id="worker-1", root_session_id="root-1", is_coordinator=False)
        coord_ctx = GuardContext(session_id="root-1", root_session_id="root-1", is_coordinator=True)
        empty_ctx = GuardContext(session_id="", root_session_id="")

        # False-positive CLI/grep/commit strings must return None (allow), while true targets enforce ask/deny.
        for benign in (
            ["echo", "scripts/engine"],
            ["git", "commit", "-m", "update scripts/install.py and .dev-containers/limits.json"],
            ["grep", "-n", "limits.json", "README.md"],
            ["grep", "-n", ".dev-containers/limits.json", "README.md"],
        ):
            with self.subTest(benign=benign):
                self.assertIsNone(_eval_rules(rules, "run_command", benign, ctx=ctx))

        self.assertEqual(_eval_rules(rules, "run_command", ["bash", "scripts/engine"], ctx=ctx).action, "ask")
        self.assertEqual(_eval_rules(rules, "run_command", ["cat", "$DEV_CONTAINER_HOME/lease-tokens/s1.token"], ctx=ctx).action, "deny")
        self.assertIn(_eval_rules(rules, "write_file", ["/home/user/.dev-containers/limits.json"], ctx=ctx).action, ("ask", "deny"))

        def _mcp_calls(tool: str, args: dict[str, object]):
            return (
                ("direct", f"mcp_agent-dev-slots_{tool}", dict(args)),
                ("call-dict", "call_mcp_tool", {"ToolName": tool, "Arguments": dict(args)}),
                ("call-str", "call_mcp_tool", {"ToolName": tool, "Arguments": json.dumps(args)}),
            )

        # slot_acquire: empty session -> deny; spoof -> deny; omitted session -> rewrite; valid -> allow; ephemeral -> ask.
        for kind, name, args in _mcp_calls("slot_acquire", {"holder": "dev"}):
            self.assertEqual(evaluate_pre_tool(name, args, empty_ctx, adapter_rules=rules).action, "deny", kind)
            rw = evaluate_pre_tool(name, args, ctx, adapter_rules=rules)
            self.assertEqual(rw.action, "rewrite", (kind, rw))
            self.assertIn("root-1", rw.rewritten_command or "")

        for bad in (
            {"holder": "dev", "session": "other"},
            {"holder": "dev", "session": "worker-1"},
            {"holder": "dev", "as_owner": "dev [other]"},
            {"holder": "dev", "as_owner": "dev [worker-1]"},
            {"holder": "dev", "ephemeral": True, "session": "other"},
        ):
            for kind, name, args in _mcp_calls("slot_acquire", bad):
                self.assertEqual(evaluate_pre_tool(name, args, ctx, adapter_rules=rules).action, "deny", (bad, kind))

        for sess in ("root-1", "local_root-1"):
            for kind, name, args in _mcp_calls("slot_acquire", {"holder": "dev", "session": sess}):
                self.assertEqual(evaluate_pre_tool(name, args, ctx, adapter_rules=rules).action, "allow", (sess, kind))

        for eph in (
            {"holder": "dev", "ephemeral": True, "session": "root-1"},
            {"holder": "dev", "ephemeral": True},
        ):
            for kind, name, args in _mcp_calls("slot_acquire", eph):
                dec = evaluate_pre_tool(name, args, ctx, adapter_rules=rules)
                self.assertEqual(dec.action, "ask", (eph, kind))
                if "session" not in eph:
                    self.assertIsInstance(dec.rewritten_args, dict, (eph, kind, dec))
                    self.assertEqual(dec.rewritten_args["session"], "root-1", (eph, kind, dec))
                    self.assertEqual(json.loads(dec.rewritten_command or "{}")["session"], "root-1", (eph, kind, dec))
                else:
                    self.assertIsNone(dec.rewritten_args, (eph, kind, dec))

        # Ask tools.
        for tool, targs in (
            ("slot_limit_set", {"session": "root-1", "limit": 2}),
            ("slot_evict", {"slot": "slot-1"}),
            ("slot_release", {"slot": "slot-1", "holder": "dev", "discard": True}),
        ):
            for kind, name, args in _mcp_calls(tool, targs):
                self.assertEqual(evaluate_pre_tool(name, args, ctx, adapter_rules=rules).action, "ask", (tool, kind))

        # Allow tools.
        for tool, targs in (
            ("slot_release", {"slot": "slot-1", "holder": "dev", "discard": False}),
            ("slot_exec", {"slot": "slot-1", "argv": ["python3", "-m", "unittest"]}),
            ("slot_read", {"slot": "@main", "path": "README.md"}),
            ("slot_grep", {"slot": "@main", "pattern": "hello"}),
            ("slot_glob", {"slot": "@main", "pattern": "*.py"}),
            ("slot_diff", {"slot": "@main"}),
            ("slot_status", {}),
            ("slot_doctor", {}),
            ("slot_limit_get", {}),
            ("slot_park", {"slot": "slot-1", "holder": "dev"}),
            ("slot_resume", {"target": "slot-1"}),
        ):
            for kind, name, args in _mcp_calls(tool, targs):
                self.assertEqual(evaluate_pre_tool(name, args, ctx, adapter_rules=rules).action, "allow", (tool, kind))

        # slot_write / slot_edit coordinator barrier.
        for tool, targs in (
            ("slot_write", {"slot": "slot-1", "path": "src/a.py", "content": "x = 1\n"}),
            ("slot_edit", {"slot": "slot-1", "path": "src/a.py", "edits": []}),
        ):
            for kind, name, args in _mcp_calls(tool, targs):
                self.assertEqual(evaluate_pre_tool(name, args, coord_ctx, adapter_rules=rules).action, "deny", (tool, kind))
                self.assertEqual(evaluate_pre_tool(name, args, ctx, adapter_rules=rules).action, "allow", (tool, kind))


    def test_guard_perim_blocks_shell_mutators_on_readonly_checkout(self) -> None:
        """Read-only project checkouts must reject in-place editors, inline python writes, and compact redirections."""
        rules = DevSlotsWorkspace(projects_root="/home/user/Projects").guard_rules()
        ctx = GuardContext(session_id="w-1", root_session_id="r-1", is_coordinator=False)
        for tokens in (
            ["sed", "-i", "s/a/b/", "/home/user/Projects/repo/a.py"],
            ["perl", "-i", "-pe", "s/a/b/", "/home/user/Projects/repo/a.py"],
            ["install", "/tmp/x", "/home/user/Projects/repo/a.py"],
            ["echo", "hi", ">>/home/user/Projects/repo/a.py"],
            ["echo", "hi", "1>/home/user/Projects/repo/a.py"],
            ["echo", "hi", ">|/home/user/Projects/repo/a.py"],
            ["python3", "-c", "open('/home/user/Projects/repo/a.py','w').write('x')"],
        ):
            with self.subTest(tokens=tokens):
                self.assertEqual(evaluate_pre_tool("run_command", tokens, ctx, adapter_rules=rules).action, "deny", tokens)
        for cmd in (
            "echo hi >|/home/user/Projects/repo/a.py",
            "echo hi >| /home/user/Projects/repo/a.py",
            "echo x>|~/.dev-containers/limits.json",
            "sh -c 'echo x>|~/.dev-containers/limits.json'",
            "echo x >|.delivery-gate/config.json",
            "echo hi 1>|/home/user/Projects/repo/a.py",
            "echo hi 1>| /home/user/Projects/repo/a.py",
            "echo hi 2>|/home/user/Projects/repo/a.py",
            "echo hi 1>> /home/user/Projects/repo/a.py",
            "echo hi 2>> /home/user/Projects/repo/a.py",
            "echo x 1>| ~/.dev-containers/limits.json",
            "echo hi &>/home/user/Projects/repo/a.py",
            "echo hi &>>/home/user/Projects/repo/a.py",
            "echo hi >>.delivery-gate/config.json",
            "echo hi 1>>.delivery-gate/config.json",
            "echo hi >>.handbook/x.md",
        ):
            with self.subTest(cmd=cmd):
                self.assertIn(evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, adapter_rules=rules).action, ("ask", "deny"), cmd)


    def test_guard_rules_installer_engine_prefix_and_cli_forms(self) -> None:
        rules = DevSlotsWorkspace(projects_root="/home/user/Projects").guard_rules()
        ctx = GuardContext(session_id="worker-1", root_session_id="root-1", is_coordinator=False)
        ENG = "scripts/" + "engine"
        ICLI = "install-" + "cli."

        for cmd in (
            f"python {ENG}.py",
            f"{ENG}/x.sh",
            f"bash {ENG}/run.sh",
            ENG,
            f"{ICLI}sh",
            f"bash ./{ICLI}ps1",
        ):
            with self.subTest(ask_cmd=cmd):
                rule_dec = _eval_rules(rules, "run_command", cmd.split(), ctx=ctx)
                self.assertIsNotNone(rule_dec, cmd)
                self.assertEqual(rule_dec.action, "ask", (cmd, rule_dec))
                self.assertEqual(rule_dec.reason, "installer", (cmd, rule_dec))
                dec = evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, adapter_rules=rules)
                self.assertEqual(dec.action, "ask", (cmd, dec))
                self.assertEqual(dec.reason, "installer", (cmd, dec))

        for cmd in (f"cat {ENG}.py", f"echo {ICLI}sh"):
            with self.subTest(allow_cmd=cmd):
                self.assertIsNone(_eval_rules(rules, "run_command", cmd.split(), ctx=ctx), cmd)
                dec = evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, adapter_rules=rules)
                self.assertEqual(dec.action, "allow", (cmd, dec))


    def test_guard_rules_installer_wrappers_and_inline_scripts(self) -> None:
        rules = DevSlotsWorkspace(projects_root="/home/user/Projects").guard_rules()
        ctx = GuardContext(session_id="worker-1", root_session_id="root-1", is_coordinator=False)
        ENG = "scripts/" + "engine"
        IC = "install-" + "cli.sh"

        ask_cases = (
            (f"env A=1 {ENG}/x", ["env", "A=1", f"{ENG}/x"]),
            (f"sudo ./{ENG}/x", ["sudo", f"./{ENG}/x"]),
            (f"nohup {ENG}/x", ["nohup", f"{ENG}/x"]),
            (f"command {ENG}/x", ["command", f"{ENG}/x"]),
            (f'bash -c "{ENG}/x"', ["bash", "-c", f"{ENG}/x"]),
            (f'sh -c "{IC}"', ["sh", "-c", IC]),
            (f'bash -c "sudo {ENG}/x"', ["bash", "-c", f"sudo {ENG}/x"]),
        )
        for cmd, tokens in ask_cases:
            with self.subTest(ask_cmd=cmd):
                dec = evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, adapter_rules=rules)
                self.assertEqual(dec.action, "ask", (cmd, dec))
                self.assertEqual(dec.reason, "installer", (cmd, dec))
                rule_dec = _eval_rules(rules, "run_command", tokens, ctx=ctx)
                self.assertIsNotNone(rule_dec, (tokens, rule_dec))
                self.assertEqual(rule_dec.action, "ask", (tokens, rule_dec))
                self.assertEqual(rule_dec.reason, "installer", (tokens, rule_dec))

        allow_cases = (
            (f"cat {ENG}.py", ["cat", f"{ENG}.py"]),
            (f"echo {IC}", ["echo", IC]),
            (f'git commit -m "mention {ENG}"', ["git", "commit", "-m", f"mention {ENG}"]),
        )
        for cmd, tokens in allow_cases:
            with self.subTest(allow_cmd=cmd):
                dec = evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, adapter_rules=rules)
                self.assertEqual(dec.action, "allow", (cmd, dec))
                self.assertIsNone(_eval_rules(rules, "run_command", tokens, ctx=ctx), tokens)


class LocalWorktreeWorkspaceTests(unittest.TestCase):
    def test_acquire_creates_worktree_and_0600_lease(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo, _origin, cfg = _init_git_repo(tmp)
            state_dir = tmp / "state"
            wt_root = tmp / "worktrees"
            ws = LocalWorktreeWorkspace(state_dir=state_dir, worktrees_dir=wt_root, default_branch="main", config=cfg)
            self.assertIsInstance(ws, WorkspacePort)

            lease = ws.acquire(repo, "alice", session_id="sess-1")
            self.assertEqual(lease.state, "active")
            self.assertEqual(lease.holder, "alice")
            self.assertEqual(lease.session_sha256, _sha256("sess-1"))
            self.assertIsNotNone(lease.worktree_path)
            self.assertTrue(lease.worktree_path.is_dir())
            self.assertTrue(str(lease.worktree_path).startswith(str(wt_root)))

            lease_file = StateStore(state_dir).local_lease_path(lease.workspace_id)
            self.assertTrue(lease_file.is_file())
            self.assertEqual(stat.S_IMODE(lease_file.stat().st_mode), 0o600)
            saved = json.loads(lease_file.read_text(encoding="utf-8"))
            self.assertEqual(saved["lease_branches"], [])
            self.assertEqual(saved["state"], "active")

    def test_at_main_fs_ops_without_creating_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo, _origin, cfg = _init_git_repo(tmp)
            state_dir = tmp / "state"
            ws = LocalWorktreeWorkspace.from_config(cfg, cli_env.CliEnv(state_dir, tmp))

            for wid in ("@main", "main", ""):
                rd = ws.fs_read(repo, wid, "README.md", offset_line=2, limit_lines=1)
                self.assertEqual(set(rd), {"ok", "path", "content", "sha256", "total_lines"})
                self.assertEqual(rd["content"], "world\n")
                self.assertEqual(rd["total_lines"], 2)

            gr = ws.fs_grep(repo, "@main", "greet")
            self.assertEqual(set(gr), {"ok", "matches", "truncated"})
            self.assertEqual(gr["matches"][0]["path"], "src/app.py")

            gl = ws.fs_glob(repo, "main", "src/*.py")
            self.assertEqual(gl, {"ok": True, "paths": ["src/app.py"], "truncated": False})
            self.assertEqual(ws.fs_diff(repo, ""), {"ok": True, "diff": "", "truncated": False})
            self.assertEqual(ws.status(repo), ())
            self.assertFalse((state_dir / "worktrees").exists())

            with self.assertRaises(PermissionError):
                ws.fs_write(repo, "@main", "README.md", "nope\n")
            with self.assertRaises(PermissionError):
                ws.fs_edit(repo, "main", "README.md", [{"old_string": "hello", "new_string": "hi"}])

    def test_active_fs_ops_cas_atomic_and_containment_scar7(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo, _origin, cfg = _init_git_repo(tmp)
            state_dir = tmp / "state"
            ws = LocalWorktreeWorkspace(state_dir=state_dir, default_branch="main", config=cfg)
            lease = ws.acquire(repo, "alice", session_id="s1")
            wt = lease.worktree_path
            assert wt is not None

            # Canonical fs_write + CAS check.
            w = ws.fs_write(repo, lease.workspace_id, "notes.txt", "line1\nline2\n")
            self.assertEqual(w, {"ok": True, "path": "notes.txt", "sha256": _sha256("line1\nline2\n"), "bytes": 12})
            with self.assertRaises(RuntimeError):
                ws.fs_write(repo, lease.workspace_id, "notes.txt", "bad\n", expected_sha256="0" * 64)

            e = ws.fs_edit(
                repo,
                lease.workspace_id,
                "notes.txt",
                [{"old_string": "line1", "new_string": "LINE1"}, {"old": "line2", "new": "LINE2"}],
                expected_sha256=w["sha256"],
            )
            self.assertEqual(e["replacements"], 2)
            self.assertEqual((wt / "notes.txt").read_text(encoding="utf-8"), "LINE1\nLINE2\n")

            with self.assertRaises(ValueError):
                ws.fs_edit(repo, lease.workspace_id, "notes.txt", [])
            with self.assertRaises(RuntimeError):
                ws.fs_edit(repo, lease.workspace_id, "notes.txt", [{"old_string": "missing", "new_string": "x"}])

            # Binary file skipped by fs_grep; glob/diff include new/modified files.
            (wt / "bin.dat").write_bytes(b"\x00\x01\x02greet")
            grep_res = ws.fs_grep(repo, lease.workspace_id, "LINE1|greet")
            paths = {m["path"] for m in grep_res["matches"]}
            self.assertEqual(paths, {"notes.txt", "src/app.py"})
            self.assertIn("notes.txt", ws.fs_glob(repo, lease.workspace_id, "*.txt")["paths"])

            ws.fs_write(repo, lease.workspace_id, "README.md", "updated\n")
            diff_res = ws.fs_diff(repo, lease.workspace_id)
            self.assertIn("updated", diff_res["diff"])

            # Containment & perimeter blocks (Scar #7).
            outside = tmp / "secret.txt"
            outside.write_text("secret", encoding="utf-8")
            (wt / "escape_link").symlink_to(outside)
            for bad_path in ("../secret.txt", "/etc/passwd", ".git/config", ".handbook/config.json", ".delivery-gate/config.json", "escape_link"):
                with self.subTest(bad_path=bad_path):
                    with self.assertRaises(PermissionError):
                        ws.fs_read(repo, lease.workspace_id, bad_path)
                    with self.assertRaises(PermissionError):
                        ws.fs_write(repo, lease.workspace_id, bad_path, "pwn\n")

    def test_exec_tracks_branches_park_resume_and_verify_session_lease_scar6(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo, _origin, cfg = _init_git_repo(tmp)
            state_dir = tmp / "state"
            ws = LocalWorktreeWorkspace(state_dir=state_dir, default_branch="main", config=cfg)
            lease = ws.acquire(repo, "alice", session_id="sess-1")
            wid = lease.workspace_id

            res = ws.exec(repo, wid, ["git", "checkout", "-b", "feat/s5-branch"])
            self.assertEqual(res.exit_code, 0)
            sub_res = ws.exec(repo, wid, ["pwd"], cwd="src")
            self.assertEqual(sub_res.exit_code, 0)
            self.assertTrue(sub_res.stdout.strip().endswith("/src"))

            saved = StateStore(state_dir).read_local_lease(wid)
            self.assertEqual(saved["lease_branches"], ["feat/s5-branch"])

            # verify_session_lease (Scar #6).
            self.assertTrue(ws.verify_session_lease(repo, "feat/s5-branch", "sess-1"))
            self.assertFalse(ws.verify_session_lease(repo, "feat/other", "sess-1"))
            self.assertFalse(ws.verify_session_lease(repo, "feat/s5-branch", "wrong-session"))
            self.assertFalse(ws.verify_session_lease(repo, "feat/s5-branch", ""))

            # Park preserves worktree path and blocks active operations until resumed.
            parked = ws.park(repo, wid, "alice", reason="handoff")
            self.assertEqual(parked.state, "parked")
            self.assertTrue(parked.worktree_path and parked.worktree_path.is_dir())
            self.assertFalse(ws.verify_session_lease(repo, "feat/s5-branch", "sess-1"))
            with self.assertRaises(RuntimeError):
                ws.exec(repo, wid, ["true"])
            with self.assertRaises(RuntimeError):
                ws.fs_write(repo, wid, "x.txt", "x\n")

            resumed = ws.resume(repo, wid, "bob", session_id="sess-2")
            self.assertEqual(resumed.state, "active")
            self.assertEqual(resumed.holder, "bob")
            self.assertEqual(resumed.branch, "feat/s5-branch")
            self.assertTrue(ws.verify_session_lease(repo, "feat/s5-branch", "sess-2"))

    def test_release_circuit_breaker_and_receipt_gates_scar5_scar6(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo, _origin, cfg = _init_git_repo(tmp, pr_gate_required=True)
            state_dir = tmp / "state"
            st = StateStore(state_dir)
            ws = LocalWorktreeWorkspace(state_dir=state_dir, default_branch="main", config=cfg)

            # 1. Clean detached HEAD with empty session_id releases without receipt (empty session_sha256 -> None).
            clean = ws.acquire(repo, "alice", session_id=None)
            ws.release(repo, clean.workspace_id, "alice")
            self.assertIsNone(st.read_local_lease(clean.workspace_id))
            self.assertFalse(clean.worktree_path.exists())

            # 2. Circuit breaker blocks release even on clean detached HEAD (Scar #5).
            blocked = ws.acquire(repo, "alice", session_id="s1")
            st.save_circuit_breaker(
                CircuitBreakerRecord(1, "acme/example", 10, "feat/cb", blocked.workspace_id, "", _sha256("s1"), 3, "2026-01-01T00:00:00Z")
            )
            with self.assertRaises(RuntimeError) as cb_err:
                ws.release(repo, blocked.workspace_id, "alice")
            self.assertIn("CIRCUIT_BREAKER", str(cb_err.exception))
            ws.release(repo, blocked.workspace_id, "alice", discard=True)
            st.clear_circuit_breakers(repo="acme/example", pr=10)

            # 3. Ahead/off-default branch requires valid GateReceipt and matching session (Scar #6).
            gated = ws.acquire(repo, "alice", session_id="sess-1")
            wt = gated.worktree_path
            assert wt is not None
            with self.assertRaises(PermissionError):
                ws.release(repo, gated.workspace_id, "wrong-holder")

            ws.exec(repo, gated.workspace_id, ["git", "checkout", "-b", "feat/gated"])
            ws.fs_write(repo, gated.workspace_id, "feat.txt", "data\n")
            ws.exec(repo, gated.workspace_id, ["git", "add", "feat.txt"])
            ws.exec(repo, gated.workspace_id, ["git", "-c", "user.name=T", "-c", "user.email=user@example.com", "commit", "-m", "feat: add"])
            head_sha = _git(wt, "rev-parse", "HEAD")

            with self.assertRaises(RuntimeError) as miss_err:
                ws.release(repo, gated.workspace_id, "alice")
            self.assertIn("RECEIPT_MISSING", str(miss_err.exception))

            # Mismatched override_session_sha256 blocks release (Scar #6).
            st.save_receipt(
                GateReceipt(
                    schema=1,
                    allow_release=True,
                    status="MERGED",
                    repo="acme/example",
                    pr=11,
                    head_sha=head_sha,
                    base_ref="main",
                    override_session_sha256=_sha256("other-session"),
                )
            )
            with self.assertRaises(RuntimeError) as ses_err:
                ws.release(repo, gated.workspace_id, "alice")
            self.assertIn("SESSION_MISMATCH", str(ses_err.exception))

            # Matching override_session_sha256 allows release and cleans up worktree + lease.
            st.save_receipt(
                GateReceipt(
                    schema=1,
                    allow_release=True,
                    status="MERGED",
                    repo="acme/example",
                    pr=11,
                    head_sha=head_sha,
                    base_ref="main",
                    override_session_sha256=_sha256("sess-1"),
                )
            )
            ws.release(repo, gated.workspace_id, "alice")
            self.assertFalse(wt.exists())
            self.assertIsNone(st.read_local_lease(gated.workspace_id))

            # 4. Unmerged lease_branches blocks even if HEAD returns to origin/main detached.
            multi = ws.acquire(repo, "alice", session_id="sess-2")
            ws.exec(repo, multi.workspace_id, ["git", "checkout", "-b", "feat/unmerged"])
            ws.fs_write(repo, multi.workspace_id, "u.txt", "u\n")
            ws.exec(repo, multi.workspace_id, ["git", "add", "u.txt"])
            ws.exec(repo, multi.workspace_id, ["git", "-c", "user.name=T", "-c", "user.email=user@example.com", "commit", "-m", "feat: u"])
            ws.exec(repo, multi.workspace_id, ["git", "checkout", "--detach", "origin/main"])
            with self.assertRaises(RuntimeError) as unm_err:
                ws.release(repo, multi.workspace_id, "alice")
            self.assertIn("RECEIPT_MISSING", str(unm_err.exception))
            ws.release(repo, multi.workspace_id, "alice", discard=True)

    def test_guard_rules_scar7(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = tmp / "repo"
            state_dir = tmp / "state"
            wt_dir = tmp / "worktrees"
            cfg = ProjectConfig(
                1, "repo", repo, WorkspaceConfig("local-worktree"), ForgeConfig("github", "acme/example", "main")
            )
            ws = LocalWorktreeWorkspace(state_dir=state_dir, worktrees_dir=wt_dir, config=cfg)
            rules = ws.guard_rules()
            self.assertEqual(_eval_rules(rules, "read_file", [str(state_dir / "local-leases" / "wt-1.json")]).action, "deny")
            self.assertEqual(_eval_rules(rules, "write_file", [str(repo / "src" / "a.py")]).action, "deny")
            self.assertIsNone(_eval_rules(rules, "write_file", [str(wt_dir / "wt-1" / "src" / "a.py")]))


    def test_fs_write_and_edit_preserve_executable_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo, _origin, cfg = _init_git_repo(tmp)
            script = repo / "bin" / "run.sh"
            script.parent.mkdir()
            script.write_text("#!/bin/sh\necho one\n", encoding="utf-8")
            script.chmod(0o755)
            _git(repo, "add", "bin/run.sh")
            _git(repo, "commit", "-m", "chore: add executable script")
            _git(repo, "push", "origin", "main")

            ws = LocalWorktreeWorkspace(state_dir=tmp / "state", default_branch="main", config=cfg)
            lease = ws.acquire(repo, "alice", session_id="s1")
            wt = lease.worktree_path
            assert wt is not None
            wt_script = wt / "bin" / "run.sh"
            self.assertEqual(stat.S_IMODE(wt_script.stat().st_mode), 0o755)

            ws.fs_edit(repo, lease.workspace_id, "bin/run.sh", [{"old_string": "one", "new_string": "two"}])
            self.assertEqual(stat.S_IMODE(wt_script.stat().st_mode), 0o755)

            ws.fs_write(repo, lease.workspace_id, "bin/run.sh", "#!/bin/sh\necho three\n")
            self.assertEqual(stat.S_IMODE(wt_script.stat().st_mode), 0o755)

            ws.fs_write(repo, lease.workspace_id, "new_file.txt", "plain\n")
            self.assertEqual(stat.S_IMODE((wt / "new_file.txt").stat().st_mode) & 0o111, 0)


    def test_dirty_release_blocks_until_discard(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo, _origin, cfg = _init_git_repo(tmp)
            state_dir = tmp / "state"
            st = StateStore(state_dir)
            ws = LocalWorktreeWorkspace(state_dir=state_dir, default_branch="main", config=cfg)
            lease = ws.acquire(repo, "alice", session_id=None)
            wt = lease.worktree_path
            assert wt is not None

            ws.fs_write(repo, lease.workspace_id, "dirty.txt", "uncommitted\n")
            with self.assertRaises(RuntimeError):
                ws.release(repo, lease.workspace_id, "alice", discard=False)
            self.assertTrue((wt / "dirty.txt").is_file())
            self.assertIsNotNone(st.read_local_lease(lease.workspace_id))

            ws.release(repo, lease.workspace_id, "alice", discard=True)
            self.assertFalse(wt.exists())
            self.assertIsNone(st.read_local_lease(lease.workspace_id))

    def test_at_main_fs_grep_treats_dash_patterns_literally(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo, _origin, cfg = _init_git_repo(tmp)
            (repo / "flags.txt").write_text("alpha\n-v\nomega\n", encoding="utf-8")
            _git(repo, "add", "flags.txt")
            _git(repo, "commit", "-m", "chore: add flags fixture")
            _git(repo, "push", "origin", "main")

            ws = LocalWorktreeWorkspace(state_dir=tmp / "state", default_branch="main", config=cfg)
            pwn_marker = tmp / "pwned"
            pager_res = ws.fs_grep(repo, "@main", f"--open-files-in-pager=touch {pwn_marker}")
            self.assertEqual(pager_res, {"ok": True, "matches": [], "truncated": False})
            self.assertFalse(pwn_marker.exists())

            dash_v = ws.fs_grep(repo, "@main", "-v")
            self.assertTrue(dash_v["ok"])
            self.assertEqual(dash_v["matches"], [{"path": "flags.txt", "line": 2, "text": "-v"}])


class WorkspaceCliTests(unittest.TestCase):
    def _run_cli(self, env_vars: dict[str, str], argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env_vars, clear=False):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_workspace_cli_lifecycle_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo, _origin, _cfg = _init_git_repo(tmp, pr_gate_required=True)
            env = {"PR_GATE_STATE_DIR": str(tmp / "state")}

            rc, out, err = self._run_cli(
                env, ["workspace", "acquire", "--project-root", str(repo), "--holder", "alice", "--session", "s1", "--format", "json"]
            )
            self.assertEqual(rc, 0, err)
            wid = json.loads(out)["workspace"]["workspace_id"]

            rc, out, err = self._run_cli(
                env, ["workspace", "status", "--project-root", str(repo), "--slot", wid, "--format", "json"]
            )
            self.assertEqual(rc, 0, err)
            self.assertEqual(len(json.loads(out)["workspaces"]), 1)

            rc, out, err = self._run_cli(
                env,
                ["workspace", "run", "--project-root", str(repo), "--workspace-id", wid, "--format", "json", "--", "python3", "-c", "print('ran')"],
            )
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["stdout"].strip(), "ran")

            rc, out, err = self._run_cli(
                env, ["workspace", "run", "--project-root", str(repo), "--slot", wid, "--", "python3", "-c", "import sys; sys.exit(4)"]
            )
            self.assertEqual(rc, 4)

            rc, out, err = self._run_cli(
                env, ["workspace", "park", "--project-root", str(repo), "--slot", wid, "--holder", "alice", "--reason", "pause", "--format", "json"]
            )
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["workspace"]["state"], "parked")

            rc, out, err = self._run_cli(
                env, ["workspace", "resume", "--project-root", str(repo), "--workspace-id", wid, "--holder", "bob", "--format", "json"]
            )
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["workspace"]["state"], "active")

            rc, out, err = self._run_cli(
                env, ["workspace", "release", "--project-root", str(repo), "--slot", wid, "--holder", "bob", "--discard", "--format", "json"]
            )
            self.assertEqual(rc, 0, err)
            self.assertTrue(json.loads(out)["discard"])

            # Missing workspace-id / missing command after -- return exit code 1.
            for bad in (
                ["workspace", "park", "--project-root", str(repo), "--holder", "alice", "--format", "json"],
                ["workspace", "run", "--project-root", str(repo), "--slot", "wt-1", "--format", "json"],
            ):
                rc, out, _ = self._run_cli(env, bad)
                self.assertEqual(rc, 1)
                self.assertFalse(json.loads(out)["ok"])

            # Subprocess bin/pr-gate smoke check.
            proc = subprocess.run(
                [str(REPO_ROOT / "bin" / "delivery-gate"), "workspace", "status", "--project-root", str(repo), "--format", "json"],
                env={**os.environ, **env},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["workspaces"], [])


if __name__ == "__main__":
    unittest.main()
