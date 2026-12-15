"""Black-box acceptance and regression tests for Slice S8 Antigravity harness and installer."""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from typing import Any, Mapping, Sequence
from unittest import mock

from adapters import cli_env
from adapters.workspaces.local_worktree import LocalWorktreeWorkspace
from core.models import (
    ChangedFile,
    CheckResult,
    CommitInfo,
    ExecResult,
    MergeOutcome,
    PRSnapshot,
    WorkspaceLease,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGIN_SRC = REPO_ROOT / "adapters" / "harnesses" / "antigravity"
GUARD_PY = PLUGIN_SRC / "hooks" / "guard.py"
RO_MCP_PY = PLUGIN_SRC / "mcp" / "ro_mcp.py"
RW_MCP_PY = PLUGIN_SRC / "mcp" / "rw_mcp.py"
DELIVER_PY = PLUGIN_SRC / "skills" / "slot-delivery" / "scripts" / "deliver.py"
INSTALLER_PY = REPO_ROOT / "scripts" / "install-antigravity.py"

SHA_BASE = "0" * 40
SHA_HEAD = "2" * 40
SHA_MERGE = "3" * 40
SECRET_64 = "deadbeef" * 8
EXEC_BODY = "Summary\n<!-- EXECUTORS:START -->\n- test-agent\n<!-- EXECUTORS:END -->\n"


def _load_module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _clean_env(state_dir: Path, projects_root: Path | None = None, *, home: Path | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "DEV_CONTAINER_HOME", "DEV_CONTAINER_PROJECTS_ROOT")}
    env["PR_GATE_STATE_DIR"] = str(state_dir)
    if projects_root is not None:
        env["PR_GATE_PROJECTS_ROOT"] = str(projects_root)
    if home is not None:
        env["HOME"] = str(home)
    return env


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def _init_git_repo(root: Path, *, with_config: bool = True, pr_gate_required: bool = True) -> Path:
    bare = root / "remote.git"
    repo = root / "repo"
    subprocess.run(["git", "init", "--bare", str(bare)], capture_output=True, text=True, check=True)
    subprocess.run(["git", "init", "-b", "main", str(repo)], capture_output=True, text=True, check=True)
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    if with_config:
        (repo / ".delivery-gate").mkdir(parents=True, exist_ok=True)
        (repo / ".delivery-gate" / "config.json").write_text(
            json.dumps({
                "version": 1,
                "kind": "repo",
                "workspace": {"kind": "local-worktree"},
                "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
                "gates": {"pr_gate_required": pr_gate_required, "ci_required": False, "linter_required": False, "reviewers": []},
            }),
            encoding="utf-8",
        )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    _git(repo, "remote", "add", "origin", str(bare))
    _git(repo, "push", "-u", "origin", "main")
    return repo


def _run_guard_subproc(script: Path, payload: Any, *, cwd: Path, env: dict[str, str]) -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, "-B", str(script)],
        input=payload if isinstance(payload, str) else json.dumps(payload),
        capture_output=True,
        text=True,
        cwd=str(cwd),
        env=env,
        timeout=10,
    )
    assert proc.returncode == 0, f"guard stderr={proc.stderr!r} stdout={proc.stdout!r}"
    return json.loads(proc.stdout)


def _mcp_exchange(script: Path, requests: list[dict[str, Any]], *, cwd: Path, env: dict[str, str]) -> list[dict[str, Any]]:
    stdin_bytes = b"".join(
        f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
        for body in (json.dumps(req).encode("utf-8") for req in requests)
    )
    proc = subprocess.run(
        [sys.executable, "-B", str(script)],
        input=stdin_bytes,
        capture_output=True,
        cwd=str(cwd),
        env=env,
        timeout=10,
    )
    assert proc.returncode == 0, f"mcp rc={proc.returncode} stderr={proc.stderr.decode(errors='replace')!r}"
    raw, pos, responses = proc.stdout, 0, []
    while pos < len(raw):
        hdr_end = raw.find(b"\r\n\r\n", pos)
        assert hdr_end != -1, f"missing header terminator in {raw[pos:]!r}"
        hdr = raw[pos:hdr_end].decode("ascii")
        length = int(next(line.split(":", 1)[1].strip() for line in hdr.splitlines() if line.lower().startswith("content-length:")))
        start = hdr_end + 4
        responses.append(json.loads(raw[start:start + length].decode("utf-8")))
        pos = start + length
    return responses


class ManifestAndDocConstraintsTests(unittest.TestCase):
    def test_manifests_logo_and_doc_budgets(self) -> None:
        plugin = json.loads((PLUGIN_SRC / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin["name"], "delivery-gate")
        self.assertEqual(plugin["displayName"], "PR Gate & Workspace Delivery")
        self.assertEqual(plugin["logo"], "assets/logo.svg")

        logo_bytes = (PLUGIN_SRC / plugin["logo"]).read_bytes()
        self.assertNotIn(b"\x00", logo_bytes)
        logo_text = logo_bytes.decode("utf-8")
        self.assertIn("<svg", logo_text)

        hooks = json.loads((PLUGIN_SRC / "hooks.json").read_text(encoding="utf-8"))
        guard_hooks = hooks["pr-gate-guard"]
        self.assertIn("PreToolUse", guard_hooks)
        self.assertIn("Stop", guard_hooks)
        self.assertIsInstance(guard_hooks["Stop"], list)
        self.assertGreaterEqual(len(guard_hooks["Stop"]), 1)
        for handler in guard_hooks["Stop"]:
            self.assertIsInstance(handler, dict)
            self.assertNotIn("hooks", handler)
            self.assertEqual(handler.get("type"), "command")
            self.assertIn("guard.py", handler.get("command", ""))
        matcher = guard_hooks["PreToolUse"][0]["matcher"]
        for expected in ("run_command", "write_file", "edit_file", "write_to_file", "replace_file_content", "multi_replace_file_content", "call_mcp_tool", "mcp_.*", "swarm"):
            self.assertIn(expected, matcher)

        mcp_cfg = json.loads((PLUGIN_SRC / "mcp_config.json").read_text(encoding="utf-8"))
        servers = mcp_cfg["mcpServers"]
        self.assertEqual(set(servers.keys()), {"delivery-gate-ro", "delivery-gate-rw"})
        self.assertIn("${PLUGIN_ROOT}/mcp/ro_mcp.py", servers["delivery-gate-ro"]["args"])
        self.assertIn("${PLUGIN_ROOT}/mcp/rw_mcp.py", servers["delivery-gate-rw"]["args"])

        self.assertLess((PLUGIN_SRC / "rules" / "AGENTS.md").stat().st_size, 4500)
        for skill in ("slot-delivery", "project-onboarding"):
            skill_md = PLUGIN_SRC / "skills" / skill / "SKILL.md"
            self.assertTrue(skill_md.is_file())
            self.assertLess(skill_md.stat().st_size, 24000)


class AntigravityGuardTests(unittest.TestCase):
    def test_coordinator_zero_ms_barrier_and_swarm_inherit(self) -> None:
        """Security scar #8: line-0 transcript coordinator barrier and swarm workspace='inherit'."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = _init_git_repo(tmp)
            state_dir = tmp / "state"
            env = _clean_env(state_dir, tmp)

            coord_tp = tmp / "coord.jsonl"
            sub_tp = tmp / "sub.jsonl"
            trailing_noise = ("\n" + ("{not-json-at-all " * 64)) * 2048
            coord_tp.write_text(json.dumps({"step_index": 0, "source": "USER_EXPLICIT", "text": "ship"}) + trailing_noise, encoding="utf-8")
            sub_tp.write_text(json.dumps({"step_index": 0, "source": "SYSTEM", "text": "worker"}) + trailing_noise, encoding="utf-8")

            guard_mod = _load_module("ag_guard_scar8", GUARD_PY)

            direct_tools = (
                ("write_file", {"Path": str(repo / "core" / "x.py")}),
                ("edit_file", {"Path": str(repo / "core" / "x.py")}),
                ("write_to_file", {"TargetFile": str(repo / "core" / "x.py")}),
                ("replace_file_content", {"TargetFile": str(repo / "core" / "x.py")}),
                ("multi_replace_file_content", {"TargetFile": str(repo / "core" / "x.py")}),
                ("call_mcp_tool", {"ToolName": "slot_write", "Arguments": {"slot": "slot-1", "path": "core/x.py", "content": "x"}}),
                ("mcp_delivery-gate-rw_slot_edit", {"slot": "slot-1", "path": "core/x.py", "edits": []}),
            )
            self.assertTrue(guard_mod._is_coord(str(coord_tp)))
            self.assertFalse(guard_mod._is_coord(str(sub_tp)))
            for tool_name, tool_args in direct_tools:
                res = guard_mod.evaluate_hook({
                    "conversationId": "coord-sess-1",
                    "cwd": str(repo),
                    "transcriptPath": str(coord_tp),
                    "toolCall": {"name": tool_name, "args": tool_args},
                })
                self.assertEqual(res["decision"], "deny", f"expected deny for coordinator {tool_name}: {res}")

            # Read-only tools remain allowed for coordinator, and SYSTEM subagent is allowed to write.
            ro_res = _run_guard_subproc(
                GUARD_PY,
                {"conversationId": "coord-sess-1", "cwd": str(repo), "transcriptPath": str(coord_tp), "toolCall": {"name": "mcp_delivery-gate-ro_slot_read", "args": {"slot": "@main", "path": "README.md"}}},
                cwd=repo,
                env=env,
            )
            self.assertEqual(ro_res["decision"], "allow")

            for tool_name, tool_args in (
                ("mcp_delivery-gate-rw_slot_write", {"slot": "slot-1", "path": "core/x.py", "content": "x"}),
                ("write_file", {"Path": str(state_dir / "worktrees" / "repo" / "wt-1" / "core" / "x.py")}),
            ):
                sub_res = _run_guard_subproc(
                    GUARD_PY,
                    {"conversationId": "sub-sess-1", "cwd": str(repo), "transcriptPath": str(sub_tp), "toolCall": {"name": tool_name, "args": tool_args}},
                    cwd=repo,
                    env=env,
                )
                self.assertEqual(sub_res["decision"], "allow", f"expected allow for subagent {tool_name}: {sub_res}")

            # Swarm workspace barrier: share/branch denied, inherit allowed.
            for ws_mode, want in (("share", "deny"), ("branch", "deny"), ("inherit", "allow"), ("", "allow")):
                args: dict[str, Any] = {"action": "add", "role": "Worker"}
                if ws_mode:
                    args["workspace"] = ws_mode
                sw_res = guard_mod.evaluate_hook({"toolCall": {"name": "swarm", "args": args}})
                self.assertEqual(sw_res["decision"], want)

    def test_stop_hook_subagent_exemption_and_retry_cap(self) -> None:
        """Security scar #9: fullyIdle=False skip, subagent exemption, 3-retry 0600 persistence, and release reset."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = _init_git_repo(tmp)
            state_dir = tmp / "state"
            env = _clean_env(state_dir, tmp)
            tdir = tmp / "session"
            tdir.mkdir()
            tp = tdir / "transcript.jsonl"
            full_tp = tdir / "transcript_full.jsonl"

            # 1. fullyIdle=False returns {} even if an unclosed acquire exists.
            full_tp.write_text(
                json.dumps({"toolCall": {"args": {"CommandLine": "dev-container acquire --for dev"}}, "exitCode": 0, "output": "slot 'slot-1' leased"}) + "\n",
                encoding="utf-8",
            )
            tp.write_text(json.dumps({"step_index": 0, "source": "USER_EXPLICIT"}) + "\n", encoding="utf-8")
            idle_false = _run_guard_subproc(
                GUARD_PY,
                {"conversationId": "stop-sess-1", "cwd": str(repo), "transcriptPath": str(tp), "fullyIdle": False},
                cwd=repo,
                env=env,
            )
            self.assertEqual(idle_false, {})

            # 2. Subagent / deliver.py session with zero lease events returns {} immediately.
            sub_dir = tmp / "sub_session"
            sub_dir.mkdir()
            sub_tp = sub_dir / "transcript.jsonl"
            sub_full = sub_dir / "transcript_full.jsonl"
            sub_tp.write_text(json.dumps({"step_index": 0, "source": "SYSTEM"}) + "\n", encoding="utf-8")
            sub_full.write_text(
                json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -m unittest"}}}) + "\n",
                encoding="utf-8",
            )
            sub_stop = _run_guard_subproc(
                GUARD_PY,
                {"conversationId": "deliver-worker-1", "cwd": str(repo), "transcriptPath": str(sub_tp), "fullyIdle": True},
                cwd=repo,
                env=env,
            )
            self.assertEqual(sub_stop, {})

            # 3. Acquired unclosed lease blocks 3 times with 0600 retry persistence, then allows on 4th attempt.
            ws = LocalWorktreeWorkspace(state_dir=state_dir)
            lease = ws.acquire(repo, "dev", session_id="stop-sess-1")
            wid = lease.workspace_id
            full_tp.write_text(
                json.dumps({"toolCall": {"args": {"CommandLine": "pr-gate workspace acquire --holder dev"}}, "exitCode": 0, "output": json.dumps({"workspace_id": wid})}) + "\n",
                encoding="utf-8",
            )
            stop_payload = {"conversationId": "stop-sess-1", "cwd": str(repo), "transcriptPath": str(tp), "fullyIdle": True}
            for attempt in (1, 2, 3):
                res = _run_guard_subproc(GUARD_PY, stop_payload, cwd=repo, env=env)
                self.assertEqual(res.get("decision"), "block", f"attempt {attempt}: {res}")
                self.assertIn(f"({attempt}/3)", res.get("reason", ""))

            retry_files = list((state_dir / "stop-retries").glob(f"*--{wid}.json"))
            self.assertEqual(len(retry_files), 1)
            self.assertEqual(stat.S_IMODE(retry_files[0].stat().st_mode), 0o600)

            fourth = _run_guard_subproc(GUARD_PY, stop_payload, cwd=repo, env=env)
            self.assertEqual(fourth, {})

            # 4. New HEAD commit gives fresh 3-retry budget, and release/park/terminal status immediately clears block.
            assert lease.worktree_path is not None
            (lease.worktree_path / "README.md").write_text("updated\n", encoding="utf-8")
            _git(lease.worktree_path, "add", "README.md")
            _git(lease.worktree_path, "commit", "-m", "second")
            new_head_res = _run_guard_subproc(GUARD_PY, stop_payload, cwd=repo, env=env)
            self.assertEqual(new_head_res.get("decision"), "block")
            self.assertIn("(1/3)", new_head_res.get("reason", ""))

            for close_event in (
                {"toolCall": {"args": {"CommandLine": f"dev-container release {wid} --for dev"}}, "exitCode": 0, "output": "released"},
                {"workspace_id": wid, "action": "park"},
                {"workspace_id": wid, "action": "status", "stop_status": "MERGED"},
            ):
                base_acquire = json.dumps({"toolCall": {"args": {"CommandLine": "pr-gate workspace acquire --holder dev"}}, "exitCode": 0, "output": json.dumps({"workspace_id": wid})})
                full_tp.write_text(base_acquire + "\n" + json.dumps(close_event) + "\n", encoding="utf-8")
                cleared = _run_guard_subproc(GUARD_PY, stop_payload, cwd=repo, env=env)
                self.assertEqual(cleared, {})
            ws.release(repo, wid, "dev", discard=True)

    def test_perimeter_and_wire_protocol_translation_scar7(self) -> None:
        """Security scar #7: ~/.gemini/config/** deny, install-antigravity force_ask, rewrite, and Windows ssh BypassSandbox."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = _init_git_repo(tmp)
            state_dir = tmp / "state"
            env = _clean_env(state_dir, tmp)
            guard_mod = _load_module("ag_guard_scar7", GUARD_PY)

            # ~/.gemini/config/** protected on direct writes and shell mutations.
            for tool_name, tool_args in (
                ("write_file", {"Path": "/home/user/.gemini/config/settings.json"}),
                ("edit_file", {"TargetFile": "~/.gemini/config/plugins/pr-gate/hooks.json"}),
                ("run_command", {"CommandLine": "rm -f ~/.gemini/config/plugins/handbook/hooks.json"}),
            ):
                res = guard_mod.evaluate_hook({"conversationId": "s-1", "cwd": str(repo), "toolCall": {"name": tool_name, "args": tool_args}})
                self.assertEqual(res["decision"], "deny", f"{tool_name} {tool_args} -> {res}")

            # install-antigravity.py (direct and unwrapped via python3 / bash) translates ask -> force_ask.
            for cmd in (
                "scripts/install-antigravity.py --target /tmp/ag",
                "python3 scripts/install-antigravity.py --target /tmp/ag",
                "bash -lc 'python3 scripts/install-antigravity.py --check'",
            ):
                res = _run_guard_subproc(
                    GUARD_PY,
                    {"conversationId": "s-1", "cwd": str(repo), "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}},
                    cwd=repo,
                    env=env,
                )
                self.assertEqual(res["decision"], "force_ask", f"{cmd} -> {res}")

            # ask -> force_ask, rewrite -> allow + overwrite.CommandLine.
            ask_res = guard_mod.evaluate_hook({"conversationId": "s-1", "cwd": str(repo), "toolCall": {"name": "gate_config_set", "args": {"config": {}}}})
            self.assertEqual(ask_res["decision"], "force_ask")

            rw_res = guard_mod.evaluate_hook({
                "conversationId": "s-1",
                "cwd": str(repo),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "pr-gate 42 --repo acme/example"}},
            })
            self.assertEqual(rw_res["decision"], "allow")
            self.assertIn("--session s-1", rw_res["overwrite"]["CommandLine"])

            # Windows ssh -T translation sets BypassSandbox=True only for direct single ssh -T <host> commands.
            win_ok = guard_mod.evaluate_hook(
                {"conversationId": "s-1", "cwd": str(repo), "toolCall": {"name": "run_command", "args": {"CommandLine": 'ssh -T dev-engine "echo ok"'}}},
                host_os="nt",
            )
            self.assertEqual(win_ok, {"decision": "allow", "overwrite": {"BypassSandbox": True}})

            for bad_ssh in (
                'FOO=1 ssh -T dev-engine "echo ok"',
                '$SSH -T dev-engine "echo ok"',
                '$env:FOO=1; ssh -T dev-engine "echo ok"',
                'ssh -T dev-engine "echo ok" && echo done',
                'ssh -T <host> "echo ok"',
            ):
                bad_res = guard_mod.evaluate_hook(
                    {"conversationId": "s-1", "cwd": str(repo), "toolCall": {"name": "run_command", "args": {"CommandLine": bad_ssh}}},
                    host_os="nt",
                )
                self.assertFalse((bad_res.get("overwrite") or {}).get("BypassSandbox", False), f"unexpected BypassSandbox for {bad_ssh}: {bad_res}")

            # Remote command wrapped in ssh -T dev-engine "..." still enforces installer/guard rules.
            ssh_inst = guard_mod.evaluate_hook(
                {"conversationId": "s-1", "cwd": str(repo), "toolCall": {"name": "run_command", "args": {"CommandLine": 'ssh -T dev-engine "python3 scripts/install-antigravity.py"'}}},
                host_os="nt",
            )
            self.assertEqual(ssh_inst["decision"], "force_ask")

            # Empty stdin fails closed.
            empty_res = _run_guard_subproc(GUARD_PY, "", cwd=repo, env=env)
            self.assertEqual(empty_res["decision"], "deny")

    def test_malformed_or_symlinked_config_fails_closed_for_mutations(self) -> None:
        """Malformed .delivery-gate/config.json or broken .delivery-gate symlinks deny mutations while allowing RO MCP and unconfigured repos."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            guard_mod = _load_module("ag_guard_bad_cfg", GUARD_PY)

            bad_json_repo = _init_git_repo(tmp / "bad_json")
            (bad_json_repo / ".delivery-gate" / "config.json").write_text("{", encoding="utf-8")

            broken_cfg_repo = _init_git_repo(tmp / "broken_cfg")
            (broken_cfg_repo / ".delivery-gate" / "config.json").unlink()
            (broken_cfg_repo / ".delivery-gate" / "config.json").symlink_to(tmp / "missing-config.json")

            broken_dir_repo = _init_git_repo(tmp / "broken_dir", with_config=False)
            (broken_dir_repo / ".delivery-gate").symlink_to(tmp / "missing-handbook-dir")

            for bad_repo in (bad_json_repo, broken_cfg_repo, broken_dir_repo):
                for tool_name, tool_args in (
                    ("write_file", {"Path": str(bad_repo / "README.md")}),
                    ("run_command", {"CommandLine": "echo hi"}),
                    ("mcp_delivery-gate-rw_slot_write", {"slot": "slot-1", "path": "README.md", "content": "x"}),
                    ("call_mcp_tool", {"ToolName": "slot_write", "Arguments": {"slot": "slot-1", "path": "README.md", "content": "x"}}),
                ):
                    res = guard_mod.evaluate_hook({
                        "conversationId": "s-bad",
                        "cwd": str(bad_repo),
                        "toolCall": {"name": tool_name, "args": tool_args},
                    })
                    self.assertEqual(res["decision"], "deny", f"{bad_repo.name} {tool_name}: {res}")
                    self.assertIn("config error", res.get("reason", ""))

                for ro_name, ro_args in (
                    ("mcp_delivery-gate-ro_slot_read", {"slot": "@main", "path": "README.md"}),
                    ("call_mcp_tool", {"ToolName": "gate_config_get", "Arguments": {"project_root": str(bad_repo)}}),
                ):
                    ro_res = guard_mod.evaluate_hook({
                        "conversationId": "s-bad",
                        "cwd": str(bad_repo),
                        "toolCall": {"name": ro_name, "args": ro_args},
                    })
                    self.assertEqual(ro_res["decision"], "allow", f"{bad_repo.name} {ro_name}: {ro_res}")

            unconf = _init_git_repo(tmp / "unconf", with_config=False)
            for tool_name, tool_args in (
                ("write_file", {"Path": str(unconf / "README.md")}),
                ("run_command", {"CommandLine": "echo hi"}),
            ):
                ok_res = guard_mod.evaluate_hook({
                    "conversationId": "s-ok",
                    "cwd": str(unconf),
                    "toolCall": {"name": tool_name, "args": tool_args},
                })
                self.assertEqual(ok_res["decision"], "allow", f"unconfigured {tool_name}: {ok_res}")

    def test_dev_slots_denies_spoofed_as_and_rewrites_ssh_acquire(self) -> None:
        """Security scar #13: SSH rewrite forwarding and --as anti-spoofing using root_session_id."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = _init_git_repo(tmp, with_config=False)
            (repo / ".delivery-gate").mkdir(parents=True, exist_ok=True)
            (repo / ".delivery-gate" / "config.json").write_text(
                json.dumps({
                    "version": 1,
                    "kind": "repo",
                    "workspace": {"kind": "dev-slots", "projects_root": str(tmp)},
                    "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
                    "gates": {"ci_required": False, "linter_required": False, "reviewers": []},
                }),
                encoding="utf-8",
            )
            state_dir = tmp / "state"
            brain = tmp / "brain"
            root_id, worker_id = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
            for uid, line0 in (
                (root_id, {"step_index": 0, "source": "USER_EXPLICIT", "content": "go"}),
                (worker_id, {"step_index": 0, "source": "SYSTEM", "content": f"[Message] sender={root_id} content=work"}),
            ):
                lp = brain / uid / ".system_generated" / "logs" / "transcript.jsonl"
                lp.parent.mkdir(parents=True, exist_ok=True)
                lp.write_text(json.dumps(line0) + "\n", encoding="utf-8")
            worker_tp = brain / worker_id / ".system_generated" / "logs" / "transcript.jsonl"
            guard_mod = _load_module("ag_guard_scar13", GUARD_PY)
            env = _clean_env(state_dir, tmp)

            def _eval(cmd: str, *, host_os: str | None = "nt") -> dict[str, Any]:
                with mock.patch.dict(os.environ, env, clear=True):
                    return guard_mod.evaluate_hook(
                        {"conversationId": worker_id, "cwd": str(repo), "transcriptPath": str(worker_tp), "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}},
                        host_os=host_os,
                    )

            # Direct SSH acquire without --as forwards rewrite with root_session_id and preserves BypassSandbox on Windows.
            rw = _eval('ssh -T dev-engine "dev-container acquire --for m3-v2"')
            self.assertEqual(rw["decision"], "allow")
            self.assertTrue(rw["overwrite"]["BypassSandbox"])
            rw_cmd = rw["overwrite"]["CommandLine"]
            self.assertIn(f"--as 'm3-v2 [{root_id}]'", rw_cmd)
            self.assertTrue(rw_cmd.startswith("ssh -T dev-engine "))
            # Rewritten command is idempotent on re-evaluation.
            re_eval = _eval(rw_cmd)
            self.assertEqual(re_eval, {"decision": "allow", "overwrite": {"BypassSandbox": True}})

            # Missing --for and --for=<holder> inside SSH also rewrite cleanly.
            rw_nofor = _eval('ssh -T dev-engine "dev-container acquire"')
            self.assertIn(f"--as 'agent [{root_id}]'", rw_nofor["overwrite"]["CommandLine"])
            rw_eq = _eval('ssh -T dev-engine "dev-container acquire --for=alice"')
            self.assertIn(f"--as 'alice [{root_id}]'", rw_eq["overwrite"]["CommandLine"])

            # pr-gate inside ssh -T forwards --session <root_id>.
            rw_pg = _eval('ssh -T dev-engine "pr-gate 42 --repo acme/example"')
            self.assertIn(f"--session {root_id}", rw_pg["overwrite"]["CommandLine"])

            # Strictly `cd <single_path_arg> && dev-container acquire ...` rewrites cleanly and is idempotent on re-eval.
            for cd_cmd, expect_cd, expect_as in (
                ('ssh -T dev-engine "cd /repo && dev-container acquire --for m3-v2"', "cd /repo && ", f"--as 'm3-v2 [{root_id}]'"),
                ('ssh -T dev-engine "cd ~/Projects/delivery-gate && dev-container acquire --for wave4"', "cd ~/Projects/delivery-gate && ", f"--as 'wave4 [{root_id}]'"),
                ("ssh -T dev-engine \"cd '~/My Projects/repo' && dev-container acquire --for wave4\"", "cd ~/'My Projects/repo' && ", f"--as 'wave4 [{root_id}]'"),
                ("ssh -T dev-engine 'cd \"$HOME/Projects/delivery-gate\" && dev-container acquire --for wave4'", 'cd "$HOME"/Projects/delivery-gate && ', f"wave4 [{root_id}]"),
            ):
                with self.subTest(cd_cmd=cd_cmd):
                    rw_cd = _eval(cd_cmd)
                    self.assertEqual(rw_cd["decision"], "allow", rw_cd)
                    rw_cd_cmd = rw_cd["overwrite"]["CommandLine"]
                    self.assertIn(expect_cd, rw_cd_cmd)
                    self.assertIn(expect_as, rw_cd_cmd)
                    re_cd = _eval(rw_cd_cmd)
                    self.assertEqual(re_cd["decision"], "allow", re_cd)
                    self.assertNotIn("CommandLine", re_cd.get("overwrite") or {})

            # Spoofed --as (foreign, worker's own id, duplicate, missing ref) and unsafe chained/injected SSH fail closed with deny.
            for bad_cmd in (
                'ssh -T dev-engine "dev-container acquire --for m3-v2 --as \'m3-v2 [spoofed]\'"',
                f'ssh -T dev-engine "dev-container acquire --for m3-v2 --as \'m3-v2 [{worker_id}]\'"',
                f'ssh -T dev-engine "dev-container acquire --for m3-v2 --as \'m3-v2 [{root_id}]\' --as \'m3-v2 [evil]\'"',
                'ssh -T dev-engine "dev-container acquire --for m3-v2 --as m3-v2"',
                'ssh -T dev-engine "cd /repo && pr-gate 42"',
                'ssh -T dev-engine "cd /repo && dev-container acquire --for m3-v2 && echo pwn"',
                'ssh -T dev-engine "cd /repo || dev-container acquire --for m3-v2"',
                'ssh -T dev-engine "cd /repo; dev-container acquire --for m3-v2"',
                'ssh -T dev-engine "cd /repo | dev-container acquire --for m3-v2"',
                'ssh -T dev-engine "cd $(id) && dev-container acquire --for m3-v2"',
                'ssh -T dev-engine "cd `id` && dev-container acquire --for m3-v2"',
                'ssh -T dev-engine "cd /repo && dev-container acquire --for $(id)"',
                'ssh -T dev-engine "cd /repo && dev-container acquire --for x > /tmp/pwn"',
                'ssh -T dev-engine "cd -P /repo && dev-container acquire --for m3-v2"',
                'ssh -T dev-engine "cd /repo && bash -c \'dev-container acquire --for m3-v2\'"',
                'ssh -T dev-engine "dev-container acquire --for m3-v2',
            ):
                with self.subTest(bad_cmd=bad_cmd):
                    self.assertEqual(_eval(bad_cmd)["decision"], "deny")

            # Chained SSH with explicit valid root --as is allowed.
            ok_chain = _eval(f'ssh -T dev-engine "cd /repo && dev-container acquire --for m3-v2 --as \'m3-v2 [{root_id}]\'"')
            self.assertEqual(ok_chain["decision"], "allow")

            # --ephemeral without --as is denied (both direct and via ssh -T); with valid --as it prompts (force_ask).
            for eph_deny in (
                "dev-container acquire --ephemeral",
                'ssh -T dev-engine "dev-container acquire --for x --ephemeral"',
            ):
                res_d = _eval(eph_deny)
                self.assertEqual(res_d["decision"], "deny", eph_deny)
                self.assertIn("--as", res_d.get("reason", ""))
            for eph_ask in (
                f"dev-container acquire --ephemeral --as 'agent [{root_id}]'",
                f'ssh -T dev-engine "dev-container acquire --ephemeral --as \'agent [{root_id}]\'"',
            ):
                res_a = _eval(eph_ask)
                self.assertEqual(res_a["decision"], "force_ask", eph_ask)

    def test_root_session_lineage_multi_hop_and_ls_fallback(self) -> None:
        """Security scar #14: multi-hop sender= lineage, cycle guard, session-roots cache, LS fallback, and deliver.py sharing."""
        import io
        import hashlib
        from core.state_store import StateStore, StateStoreError

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            state_dir = tmp / "state"
            brain = tmp / "brain"
            guard_mod = _load_module("ag_guard_scar14", GUARD_PY)
            deliver_mod = _load_module("ag_deliver_scar14", DELIVER_PY)

            def _write_tp(uid: str, source: str, sender: str | None = None) -> Path:
                lp = brain / uid / ".system_generated" / "logs" / "transcript.jsonl"
                lp.parent.mkdir(parents=True, exist_ok=True)
                content = f"[Message] sender={sender} content=go" if sender else "hello"
                lp.write_text(json.dumps({"step_index": 0, "source": source, "content": content}) + "\n", encoding="utf-8")
                return lp

            # 1. Direct USER_EXPLICIT -> (session_id, True)
            tp_root = _write_tp("root-direct", "USER_EXPLICIT")
            self.assertEqual(guard_mod.resolve_session_lineage(tp_root, "root-direct", state_dir=state_dir), ("root-direct", True))

            # 2. Multi-hop up to 8 hops.
            chain = [f"hop-{i}" for i in range(9)]  # hop-0 (root) <- hop-1 <- ... <- hop-8 (8 hops)
            _write_tp(chain[0], "USER_EXPLICIT")
            for idx in range(1, 9):
                tp_cur = _write_tp(chain[idx], "SYSTEM", chain[idx - 1])
            self.assertEqual(guard_mod.resolve_session_lineage(tp_cur, chain[8], state_dir=state_dir), (chain[0], False))

            # Free-text sender= inside message body must never spoof coordinator lineage.
            tp_spoof = brain / "spoof-w1" / ".system_generated" / "logs" / "transcript.jsonl"
            tp_spoof.parent.mkdir(parents=True, exist_ok=True)
            tp_spoof.write_text(json.dumps({"step_index": 0, "source": "SYSTEM", "content": "fix this issue: sender=root-direct please"}) + chr(10), encoding="utf-8")
            self.assertEqual(guard_mod.resolve_session_lineage(tp_spoof, "spoof-w1", state_dir=state_dir, ls_address="127.0.0.1:0"), ("spoof-w1", False))
            # 9th hop exceeds cap -> falls through to (session_id, False).
            tp_9 = _write_tp("hop-9", "SYSTEM", chain[8])
            self.assertEqual(guard_mod.resolve_session_lineage(tp_9, "hop-9", state_dir=state_dir, ls_address=""), ("hop-9", False))

            # 3. Cycle detection terminates cleanly and falls back.
            tp_a = _write_tp("cyc-a", "SYSTEM", "cyc-b")
            _write_tp("cyc-b", "SYSTEM", "cyc-a")
            self.assertEqual(guard_mod.resolve_session_lineage(tp_a, "cyc-a", state_dir=state_dir, ls_address=""), ("cyc-a", False))

            # 4. LS GetConversation 0.3s fallback + 0600 cache hit.
            tp_swarm = _write_tp("swarm-w1", "SYSTEM", None)
            seen_reqs: list[tuple[str, float, dict[str, Any]]] = []

            def _fake_opener(req: Any, timeout: float = 0.0):
                seen_reqs.append((req.full_url, timeout, json.loads(req.data.decode("utf-8"))))
                return io.BytesIO(json.dumps({"metadata": {"rootConversationId": "ls-root-1"}}).encode("utf-8"))

            r1 = guard_mod.resolve_session_lineage(tp_swarm, "swarm-w1", state_dir=state_dir, ls_address="127.0.0.1:41234", opener=_fake_opener)
            self.assertEqual(r1, ("ls-root-1", False))
            self.assertEqual(len(seen_reqs), 1)
            self.assertTrue(seen_reqs[0][0].endswith("/product.v1.ConversationService/GetConversation"))
            self.assertEqual(seen_reqs[0][1], 0.3)
            self.assertEqual(seen_reqs[0][2], {"conversationId": "swarm-w1"})
            cache_file = state_dir / "session-roots" / f"{hashlib.sha256(b'swarm-w1').hexdigest()}.json"
            self.assertTrue(cache_file.is_file())
            self.assertEqual(stat.S_IMODE(cache_file.stat().st_mode), 0o600)

            # Cache hit skips opener.
            r2 = guard_mod.resolve_session_lineage(tp_swarm, "swarm-w1", state_dir=state_dir, ls_address="127.0.0.1:41234", opener=lambda *_a, **_kw: self.fail("must hit cache"))
            self.assertEqual(r2, ("ls-root-1", False))

            # LS failure falls back to (session_id, False).
            self.assertEqual(guard_mod.resolve_session_lineage(None, "no-ls-1", state_dir=state_dir, ls_address="127.0.0.1:1", opener=lambda *_a, **_kw: (_ for _ in ()).throw(TimeoutError("t"))), ("no-ls-1", False))

            # Symlink in session-roots fails closed.
            sym_link = StateStore(state_dir).session_root_path("sym-w")
            sym_target = tmp / "outside.json"
            sym_target.write_text('{"root_session_id": "bad"}', encoding="utf-8")
            sym_link.symlink_to(sym_target)
            with self.assertRaises(StateStoreError):
                guard_mod.resolve_session_lineage(None, "sym-w", state_dir=state_dir, ls_address="")

            # 5. deliver.py shares resolve_session_lineage and resolves worker session_id -> root_id.
            self.assertEqual(deliver_mod.resolve_session_lineage(tp_cur, chain[8], state_dir=state_dir), (chain[0], False))

            # 6. handle_stop stays bound to worker's own session_id (not root_session_id).
            repo = _init_git_repo(tmp / "stop_repo")
            sub_full = tp_cur.with_name("transcript_full.jsonl")
            sub_full.write_text(json.dumps({"toolCall": {"args": {"CommandLine": "dev-container acquire --for w"}}, "exitCode": 0, "output": "slot 'slot-9' leased"}) + "\n", encoding="utf-8")
            with mock.patch.dict(os.environ, _clean_env(state_dir, tmp), clear=True):
                stop_res = guard_mod.evaluate_hook({"conversationId": chain[8], "cwd": str(repo), "transcriptPath": str(tp_cur), "fullyIdle": True})
            self.assertEqual(stop_res.get("decision"), "block")
            w_hash = hashlib.sha256(chain[8].encode()).hexdigest()
            r_hash = hashlib.sha256(chain[0].encode()).hexdigest()
            self.assertTrue((state_dir / "stop-retries" / f"{w_hash}--slot-9.json").is_file())
            self.assertFalse((state_dir / "stop-retries" / f"{r_hash}--slot-9.json").exists())


    def test_guard_allows_workflows_by_default_and_honors_guard_protected_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = _init_git_repo(tmp)
            state_dir = tmp / "state"
            sub_tp = tmp / "sub.jsonl"
            sub_tp.write_text(json.dumps({"step_index": 0, "source": "SYSTEM"}) + "\n", encoding="utf-8")
            guard_mod = _load_module("ag_guard_wf", GUARD_PY)
            env = _clean_env(state_dir, tmp)

            with mock.patch.dict(os.environ, env, clear=True):
                # By default, editing .github/workflows/** inside a slot is allowed at edit time (enforced at merge gate).
                ok_wf = guard_mod.evaluate_hook({
                    "conversationId": "sub-wf-1",
                    "cwd": str(repo),
                    "transcriptPath": str(sub_tp),
                    "toolCall": {"name": "mcp_delivery-gate-rw_slot_write", "args": {"slot": "slot-1", "path": ".github/workflows/ci.yml", "content": "name: ci\n"}},
                })
                self.assertEqual(ok_wf["decision"], "allow", ok_wf)

                # Local config perimeter (.delivery-gate/**, ~/.gemini/config/**) stays denied.
                deny_cfg = guard_mod.evaluate_hook({
                    "conversationId": "sub-wf-1",
                    "cwd": str(repo),
                    "transcriptPath": str(sub_tp),
                    "toolCall": {"name": "mcp_delivery-gate-rw_slot_write", "args": {"slot": "slot-1", "path": ".delivery-gate/config.json", "content": "{}"}},
                })
                self.assertEqual(deny_cfg["decision"], "deny", deny_cfg)

                # Explicit forge.options.guard_protected_paths is honored by guard.py.
                cfg_path = repo / ".delivery-gate" / "config.json"
                cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
                cfg_data["forge"]["guard_protected_paths"] = [".github/workflows/**", "secrets/**"]
                cfg_path.write_text(json.dumps(cfg_data), encoding="utf-8")

                deny_wf = guard_mod.evaluate_hook({
                    "conversationId": "sub-wf-1",
                    "cwd": str(repo),
                    "transcriptPath": str(sub_tp),
                    "toolCall": {"name": "mcp_delivery-gate-rw_slot_write", "args": {"slot": "slot-1", "path": ".github/workflows/ci.yml", "content": "name: ci\n"}},
                })
                self.assertEqual(deny_wf["decision"], "deny", deny_wf)

                allow_code = guard_mod.evaluate_hook({
                    "conversationId": "sub-wf-1",
                    "cwd": str(repo),
                    "transcriptPath": str(sub_tp),
                    "toolCall": {"name": "mcp_delivery-gate-rw_slot_write", "args": {"slot": "slot-1", "path": "core/app.py", "content": "x = 1\n"}},
                })
                self.assertEqual(allow_code["decision"], "allow", allow_code)

class McpAndDeliverEntrypointTests(unittest.TestCase):
    def _assert_mcp_stdio(self, ro_script: Path, rw_script: Path, *, repo: Path, state_dir: Path, cwd: Path) -> None:
        env = _clean_env(state_dir, repo.parent)
        ro_resps = _mcp_exchange(
            ro_script,
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "gate_config_get", "arguments": {"project_root": str(repo)}}},
            ],
            cwd=cwd,
            env=env,
        )
        self.assertEqual(ro_resps[0]["result"]["serverInfo"]["name"], "delivery-gate-ro")
        ro_names = {t["name"] for t in ro_resps[1]["result"]["tools"]}
        self.assertEqual(ro_names, {"pr_gate_status", "gate_config_get"})
        self.assertFalse(ro_resps[2]["result"]["isError"])
        self.assertEqual(ro_resps[2]["result"]["structuredContent"]["config"]["forge"]["repo"], "acme/example")

        valid_cfg = {
            "version": 1,
            "kind": "repo",
            "workspace": {"kind": "local-worktree"},
            "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
            "gates": {"pr_gate_required": True, "ci_required": False, "linter_required": False, "reviewers": []},
        }
        rw_resps = _mcp_exchange(
            rw_script,
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "method_missing", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "gate_config_set", "arguments": {"project_root": str(repo), "config": valid_cfg, "lease_token": SECRET_64}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "gate_config_set", "arguments": {"project_root": str(repo), "config": valid_cfg}}},
            ],
            cwd=cwd,
            env=env,
        )
        self.assertEqual(rw_resps[0]["result"]["serverInfo"]["name"], "delivery-gate-rw")
        self.assertEqual(rw_resps[1]["error"]["code"], -32601)
        rw_tools = rw_resps[2]["result"]["tools"]
        self.assertEqual({t["name"] for t in rw_tools}, {"gate_merge", "gate_config_set", "gate_override_set"})
        self.assertNotIn("lease_token", json.dumps(rw_tools))
        self.assertTrue(rw_resps[3]["result"]["isError"])
        self.assertEqual(rw_resps[3]["result"]["structuredContent"]["code"], "FORBIDDEN_ARG")
        self.assertFalse(rw_resps[4]["result"]["isError"])
        self.assertTrue(rw_resps[4]["result"]["structuredContent"]["ok"])

    def test_ro_and_rw_mcp_stdio_in_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = _init_git_repo(tmp)
            self._assert_mcp_stdio(RO_MCP_PY, RW_MCP_PY, repo=repo, state_dir=tmp / "state", cwd=REPO_ROOT)

    def test_deliver_py_runs_engine_without_lease_token_leakage_scar10(self) -> None:
        """Security scar #10: deliver.py bridges DeliveryEngine via agent(...) with zero lease_token leakage."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = _init_git_repo(tmp)
            state_dir = tmp / "state"
            deliver_mod = _load_module("ag_deliver_test", DELIVER_PY)
            seen_prompts: list[str] = []

            class _FakeWorkspace:
                def resolve_project_root(self, raw_path: str) -> Path:
                    return Path(raw_path)

                def acquire(self, project_root: Path, holder: str, session_id: str | None = None, **options: Any) -> WorkspaceLease:
                    return WorkspaceLease("slot-1", project_root, holder, state="active")

                def resume(self, project_root: Path, workspace_id: str, holder: str, session_id: str | None = None) -> WorkspaceLease:
                    return WorkspaceLease(workspace_id, project_root, holder, state="active")

                def status(self, project_root: Path, workspace_id: str | None = None) -> Sequence[WorkspaceLease]:
                    return ()

                def verify_session_lease(self, project_root: Path, head_ref: str, session_id: str) -> bool:
                    return True

                def exec(self, project_root: Path, workspace_id: str, command: Sequence[str], *, cwd: str | None = None, timeout: int | None = None) -> ExecResult:
                    if list(command[:3]) == ["git", "rev-parse", "HEAD"]:
                        return ExecResult(0, SHA_HEAD + "\n", "")
                    return ExecResult(0, "", "")

                def fs_read(self, project_root: Path, workspace_id: str, path: str, *, offset_line: int = 1, limit_lines: int = 400) -> dict[str, Any]:
                    return {"ok": True, "path": path, "content": "", "sha256": "0" * 64, "total_lines": 0}

                def fs_grep(self, project_root: Path, workspace_id: str, pattern: str, *, path: str | None = None) -> dict[str, Any]:
                    return {"ok": True, "matches": [], "truncated": False}

                def fs_glob(self, project_root: Path, workspace_id: str, pattern: str) -> dict[str, Any]:
                    return {"ok": True, "paths": [], "truncated": False}

                def fs_diff(self, project_root: Path, workspace_id: str, *, base_ref: str | None = None) -> dict[str, Any]:
                    return {"ok": True, "diff": "", "truncated": False}

                def fs_write(self, project_root: Path, workspace_id: str, path: str, content: str, *, expected_sha256: str | None = None) -> dict[str, Any]:
                    return {"ok": True, "path": path, "sha256": "0" * 64, "bytes": len(content)}

                def fs_edit(self, project_root: Path, workspace_id: str, path: str, edits: Sequence[Mapping[str, str]], *, expected_sha256: str | None = None) -> dict[str, Any]:
                    return {"ok": True, "path": path, "sha256": "0" * 64, "replacements": 1}

                def park(self, project_root: Path, workspace_id: str, holder: str, reason: str | None = None) -> WorkspaceLease:
                    return WorkspaceLease(workspace_id, project_root, holder, state="parked")

                def release(self, project_root: Path, workspace_id: str, holder: str, discard: bool = False) -> None:
                    return None

                def guard_rules(self) -> Sequence[Any]:
                    return ()

            class _FakeForge:
                def fetch_pr_snapshot(self, repo_slug: str, pr_number: int) -> PRSnapshot:
                    return PRSnapshot(
                        repo=repo_slug,
                        number=pr_number,
                        state="OPEN",
                        is_draft=False,
                        mergeable="MERGEABLE",
                        head_ref="feat/s8-demo",
                        head_sha=SHA_HEAD,
                        base_ref="main",
                        base_sha=SHA_BASE,
                        title="Demo PR",
                        body=EXEC_BODY,
                        author="dev-author",
                        files_status="ok",
                        changed_files=(ChangedFile("core/demo.py", 4, 0, 40, "added"),),
                        commits=(CommitInfo(SHA_HEAD, "feat: demo", (SHA_BASE,)),),
                        checks=(CheckResult("Unit Tests", "completed", "success"), CheckResult("Lint", "completed", "success")),
                    )

                def find_open_prs_by_head(self, repo_slug: str, head_ref: str) -> Sequence[PRSnapshot]:
                    return (self.fetch_pr_snapshot(repo_slug, 15),)

                def compare_commits(self, repo_slug: str, base_oid: str, head_oid: str) -> Sequence[ChangedFile]:
                    return ()

                def ensure_remote_branch(self, repo_slug: str, branch: str, from_ref: str) -> str:
                    return SHA_BASE

                def post_comment(self, repo_slug: str, pr_number: int, body: str) -> None:
                    return None

                def squash_merge(self, repo_slug: str, pr_number: int, expected_head_sha: str) -> MergeOutcome:
                    return MergeOutcome(True, SHA_MERGE)

                def guard_rules(self) -> Sequence[Any]:
                    return ()

            async def _async_agent(*, prompt: str, role: str, type_name: str, model: str, schema: dict[str, Any]) -> str:
                seen_prompts.append(prompt)
                self.assertEqual(type_name, "self")
                self.assertNotIn("lease_token", prompt.lower())
                self.assertNotIn(SECRET_64, prompt)
                return f"{role}: done"

            runner = deliver_mod.AntigravitySubagentRunner(_async_agent)
            out_direct = runner.run_agent("Implementer", f"Implement with {SECRET_64}", context={"lease_token": SECRET_64, "note": f"token={SECRET_64}"})
            self.assertEqual(out_direct, "Implementer: done")
            self.assertNotIn(SECRET_64, seen_prompts[-1])

            async def _run_in_thread() -> dict[str, Any]:
                loop = asyncio.get_running_loop()
                return await asyncio.to_thread(
                    deliver_mod.run_delivery,
                    {
                        "project_root": str(repo),
                        "task_id": "S8-DEMO",
                        "title": "Demo delivery",
                        "branch": "feat/s8-demo",
                        "problem": "Deliver slice cleanly",
                        "boundaries": ["core/only"],
                        "acceptance_criteria": ["tests pass"],
                        "skip_test_writer": True,
                    },
                    agent_fn=_async_agent,
                    session_id="coord-deliver-1",
                    loop=loop,
                )

            fake_reg = cli_env.AdapterRegistry(workspace=_FakeWorkspace(), forge=_FakeForge())
            with mock.patch.dict(os.environ, _clean_env(state_dir, tmp), clear=True), mock.patch.object(deliver_mod, "build_adapters", return_value=fake_reg):
                res = asyncio.run(_run_in_thread())
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["result"]["status"], "MERGED")
            self.assertTrue(seen_prompts)

    def test_deliver_py_enforces_read_only_subagent_restriction(self) -> None:
        deliver_mod = _load_module("ag_deliver_ro_test", DELIVER_PY)
        calls: list[dict[str, Any]] = []

        def _strict_sync(*, prompt: str, role: str, type_name: str, model: str, schema: dict[str, Any]) -> str:
            calls.append({"mode": "strict_sync", "type_name": type_name, "role": role, "prompt": prompt})
            return "ok-strict"

        def _ro_sync(*, prompt: str, role: str, type_name: str, model: str, schema: dict[str, Any], read_only: bool = False) -> str:
            calls.append({"mode": "ro_sync", "type_name": type_name, "read_only": read_only})
            return "ok-ro-sync"

        def _kwargs_sync(**kwargs: Any) -> str:
            calls.append({"mode": "kwargs_sync", **kwargs})
            return "ok-kwargs-sync"

        async def _ro_async(*, prompt: str, role: str, type_name: str, model: str, schema: dict[str, Any], read_only: bool = False) -> str:
            calls.append({"mode": "ro_async", "type_name": type_name, "read_only": read_only})
            return "ok-ro-async"

        async def _kwargs_async(**kwargs: Any) -> str:
            calls.append({"mode": "kwargs_async", **kwargs})
            return "ok-kwargs-async"

        self.assertEqual(
            deliver_mod.AntigravitySubagentRunner(_strict_sync).run_agent("Implementer", "x", read_only=False),
            "ok-strict",
        )
        self.assertEqual(calls[-1]["type_name"], "self")

        before = len(calls)
        with self.assertRaises(RuntimeError):
            deliver_mod.AntigravitySubagentRunner(_strict_sync).run_agent("Slice Triage Auditor", "x", read_only=True)
        self.assertEqual(len(calls), before)

        for fn in (_ro_sync, _kwargs_sync):
            deliver_mod.AntigravitySubagentRunner(fn).run_agent("Slice Triage Auditor", "x", read_only=True)
            self.assertEqual(calls[-1]["type_name"], "self")
            self.assertIs(calls[-1]["read_only"], True)

        async def _run_async_ro() -> None:
            loop = asyncio.get_running_loop()
            for fn in (_ro_async, _kwargs_async):
                await asyncio.to_thread(
                    deliver_mod.AntigravitySubagentRunner(fn, loop=loop).run_agent,
                    "Slice Triage Auditor",
                    "x",
                    read_only=True,
                )
                self.assertEqual(calls[-1]["type_name"], "self")
                self.assertIs(calls[-1]["read_only"], True)

        asyncio.run(_run_async_ro())


class InstallerAndOutOfRepoExecutionTests(unittest.TestCase):
    def test_dual_hook_barrier_and_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for legacy_dir in ("handbook", "pr-gate"):
              for legacy_name in ("hooks.json", "mcp_config.json"):
                target = tmp / f"tgt-{legacy_dir}-{legacy_name}"
                hb = target / "config" / "plugins" / legacy_dir
                hb.mkdir(parents=True)
                (hb / legacy_name).write_text("{}\n", encoding="utf-8")

                proc = subprocess.run(
                    [sys.executable, "-B", str(INSTALLER_PY), "--target", str(target)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 1)
                self.assertIn("Dual-hook barrier", proc.stderr)
                self.assertFalse((target / "config" / "plugins" / "delivery-gate").exists())

            clean_target = tmp / "clean-dry"
            dry = subprocess.run(
                [sys.executable, "-B", str(INSTALLER_PY), "--target", str(clean_target), "--dry-run"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(dry.returncode, 0)
            self.assertIn("add plugin.json", dry.stdout)
            self.assertFalse((clean_target / "config" / "plugins" / "delivery-gate").exists())

            combo = subprocess.run(
                [sys.executable, "-B", str(INSTALLER_PY), "--target", str(clean_target), "--check", "--dry-run"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(combo.returncode, 2)

    def test_clean_install_check_drift_and_out_of_repo_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            inst_mod = _load_module("ag_installer_test", INSTALLER_PY)
            self.assertEqual(inst_mod.default_python_command(os_name="posix"), "python3")
            self.assertEqual(inst_mod.default_python_command(os_name="nt", executable="C:\\Py\\python.exe"), "C:\\Py\\python.exe")

            tmp = Path(tmpdir)
            target = tmp / "gemini-home"
            outside_cwd = tmp / "outside"
            outside_cwd.mkdir()

            inst = subprocess.run(
                [sys.executable, "-B", str(INSTALLER_PY), "--target", str(target), "--python-cmd", "/usr/bin/python3"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(inst.returncode, 0, inst.stderr)
            plugin_dir = target / "config" / "plugins" / "delivery-gate"
            self.assertTrue((plugin_dir / "plugin.json").is_file())
            self.assertTrue((plugin_dir / "core" / "guard_engine.py").is_file())
            self.assertTrue((plugin_dir / "adapters" / "cli_env.py").is_file())
            self.assertFalse((plugin_dir / "adapters" / "harnesses" / "antigravity").exists())

            for p in plugin_dir.rglob("*"):
                self.assertFalse(p.is_symlink(), f"unexpected symlink: {p}")

            rendered_mcp = json.loads((plugin_dir / "mcp_config.json").read_text(encoding="utf-8"))
            self.assertEqual(rendered_mcp["mcpServers"]["delivery-gate-ro"]["command"], "/usr/bin/python3")
            self.assertEqual(rendered_mcp["mcpServers"]["delivery-gate-rw"]["command"], "/usr/bin/python3")

            chk_ok = subprocess.run(
                [sys.executable, "-B", str(INSTALLER_PY), "--target", str(target), "--python-cmd", "/usr/bin/python3", "--check"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(chk_ok.returncode, 0, chk_ok.stdout + chk_ok.stderr)

            # Drift and stale files are detected by --check without modifying target.
            (plugin_dir / "plugin.json").write_text('{"drifted":true}\n', encoding="utf-8")
            stale = plugin_dir / "stale.txt"
            stale.write_text("stale\n", encoding="utf-8")
            chk_bad = subprocess.run(
                [sys.executable, "-B", str(INSTALLER_PY), "--target", str(target), "--python-cmd", "/usr/bin/python3", "--check"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(chk_bad.returncode, 1)
            self.assertIn("update plugin.json", chk_bad.stdout)
            self.assertIn("remove stale.txt", chk_bad.stdout)
            self.assertTrue(stale.is_file())

            # Re-install repairs drift and removes stale files.
            repair = subprocess.run(
                [sys.executable, "-B", str(INSTALLER_PY), "--target", str(target), "--python-cmd", "/usr/bin/python3"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(repair.returncode, 0)
            self.assertFalse(stale.exists())

            # Installed hooks/guard.py, mcp/ro_mcp.py, and mcp/rw_mcp.py execute cleanly outside repo tree.
            repo = _init_git_repo(tmp / "proj")
            state_dir = tmp / "state"
            env = _clean_env(state_dir, repo.parent)

            guard_res = _run_guard_subproc(
                plugin_dir / "hooks" / "guard.py",
                {"conversationId": "inst-1", "cwd": str(repo), "toolCall": {"name": "swarm", "args": {"action": "add", "workspace": "share"}}},
                cwd=outside_cwd,
                env=env,
            )
            self.assertEqual(guard_res["decision"], "deny")

            McpAndDeliverEntrypointTests()._assert_mcp_stdio(
                plugin_dir / "mcp" / "ro_mcp.py",
                plugin_dir / "mcp" / "rw_mcp.py",
                repo=repo,
                state_dir=state_dir,
                cwd=outside_cwd,
            )



    def test_v2_presets_work_in_guard_deliver_and_override_add(self) -> None:
        import contextlib, io
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = _init_git_repo(tmp)
            dg_home = tmp / 'dg_home'
            (dg_home / 'presets').mkdir(parents=True)
            (dg_home / 'presets' / 'x.json').write_text(json.dumps({
                'workspace': {'kind': 'local-worktree'},
                'forge': {'kind': 'github', 'repo': 'acme/example', 'default_branch': 'main'},
                'gates': {'pr_gate_required': True, 'ci_required': False, 'linter_required': False},
            }), encoding='utf-8')
            (repo / '.delivery-gate').mkdir(parents=True, exist_ok=True)
            (repo / '.delivery-gate' / 'config.json').write_text(json.dumps({
                'version': 2, 'kind': 'repo',
                'presets': [{'app': 'local', 'name': 'x'}],
            }), encoding='utf-8')
            sub_tp = tmp / 'sub.jsonl'
            sub_tp.write_text(json.dumps({'step_index': 0, 'source': 'SYSTEM'}) + '\n', encoding='utf-8')
            guard_mod = _load_module('ag_guard_presets', GUARD_PY)
            with mock.patch.dict(os.environ, {'DELIVERY_GATE_HOME': str(dg_home), 'PR_GATE_STATE_DIR': str(dg_home / 'state')}, clear=False):
                res = guard_mod.evaluate_hook({
                    'conversationId': 'sub-p1',
                    'cwd': str(repo),
                    'transcriptPath': str(sub_tp),
                    'toolCall': {'name': 'slot_write', 'args': {'slot': 'slot-1', 'path': 'core/x.py', 'content': 'x'}},
                })
                self.assertEqual(res['decision'], 'allow', res)

                from core import cli as core_cli
                from datetime import datetime, timedelta, timezone
                exp = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat().replace('+00:00', 'Z')
                ovr_json = json.dumps({'id': 'o1', 'scope': {'repo': 'acme/example'}, 'gates': {'pr_gate_required': False}, 'reason': 'test', 'expires_at': exp})
                with mock.patch('sys.stdin', io.StringIO(ovr_json)), contextlib.redirect_stdout(io.StringIO()):
                    rc = core_cli.main(['override', 'add', '--project-root', str(repo), '--session', 'coord-p1', '--stdin-json'])
                self.assertEqual(rc, 0)
                coord_tp = tmp / 'coord.jsonl'
                coord_tp.write_text(json.dumps({'step_index': 0, 'source': 'USER_EXPLICIT'}) + chr(10), encoding='utf-8')
                res_c = guard_mod.evaluate_hook({'conversationId': 'coord-p1', 'cwd': str(repo), 'transcriptPath': str(coord_tp), 'toolCall': {'name': 'write_file', 'args': {'Path': str(dg_home / 'state' / 'worktrees' / 'wt1' / 'a.py')}}})
                self.assertEqual(res_c['decision'], 'allow', res_c)

                deliver_mod = _load_module('ag_deliver_presets', DELIVER_PY)
                with self.assertRaises(Exception) as ctx:
                    deliver_mod.run_delivery({'project_root': str(repo), 'branch': 'feat/x', 'problem': 'p'}, runner_override=mock.MagicMock())
                self.assertNotIn('no preset_loader', str(ctx.exception))
                self.assertNotIn('CONFIG_ERROR', str(ctx.exception))

    def test_user_explicit_child_lineage_checks_cache_and_ls(self) -> None:
        """USER_EXPLICIT sessions check cache and LS GetConversation before concluding coordinator."""
        import io
        import hashlib

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            state_dir = tmp / "state"
            brain = tmp / "brain"
            guard_mod = _load_module("ag_guard_ue_child", GUARD_PY)

            def _write_ue(uid: str) -> Path:
                lp = brain / uid / ".system_generated" / "logs" / "transcript.jsonl"
                lp.parent.mkdir(parents=True, exist_ok=True)
                lp.write_text(json.dumps({"step_index": 0, "source": "USER_EXPLICIT", "content": "run"}) + "\n", encoding="utf-8")
                return lp

            # 1. Child session with USER_EXPLICIT + LS rootConversationId != sid -> (root_id, False) + 0600 cache hit.
            tp_child = _write_ue("wf-child-1")
            seen: list[str] = []

            def _child_opener(req: Any, timeout: float = 0.0):
                seen.append(req.full_url)
                return io.BytesIO(json.dumps({"metadata": {"rootConversationId": "wf-root-1"}}).encode("utf-8"))

            r1 = guard_mod.resolve_session_lineage(tp_child, "wf-child-1", state_dir=state_dir, ls_address="127.0.0.1:41234", opener=_child_opener)
            self.assertEqual(r1, ("wf-root-1", False))
            self.assertEqual(len(seen), 1)
            cache_file = state_dir / "session-roots" / f"{hashlib.sha256(b'wf-child-1').hexdigest()}.json"
            self.assertTrue(cache_file.is_file())
            self.assertEqual(stat.S_IMODE(cache_file.stat().st_mode), 0o600)
            r1_cached = guard_mod.resolve_session_lineage(tp_child, "wf-child-1", state_dir=state_dir, ls_address="127.0.0.1:41234", opener=lambda *_a, **_kw: self.fail("must hit cache"))
            self.assertEqual(r1_cached, ("wf-root-1", False))

            # 2. Root session with USER_EXPLICIT + LS rootConversationId == sid -> (sid, True) + cache hit.
            tp_root = _write_ue("wf-root-2")

            def _root_opener(req: Any, timeout: float = 0.0):
                return io.BytesIO(json.dumps({"metadata": {"rootConversationId": "wf-root-2"}}).encode("utf-8"))

            r2 = guard_mod.resolve_session_lineage(tp_root, "wf-root-2", state_dir=state_dir, ls_address="127.0.0.1:41234", opener=_root_opener)
            self.assertEqual(r2, ("wf-root-2", True))
            r2_cached = guard_mod.resolve_session_lineage(tp_root, "wf-root-2", state_dir=state_dir, ls_address="127.0.0.1:41234", opener=lambda *_a, **_kw: self.fail("must hit cache"))
            self.assertEqual(r2_cached, ("wf-root-2", True))

            # 3. USER_EXPLICIT with unreachable LS fails closed -> (sid, True).
            tp_fail = _write_ue("wf-unreach-1")
            r3 = guard_mod.resolve_session_lineage(tp_fail, "wf-unreach-1", state_dir=state_dir, ls_address="127.0.0.1:1", opener=lambda *_a, **_kw: (_ for _ in ()).throw(TimeoutError("down")))
            self.assertEqual(r3, ("wf-unreach-1", True))

    def test_deliver_py_exec_without_dunder_file(self) -> None:
        """deliver.py loads resolve_session_lineage and run_delivery when executed without __file__."""
        src = DELIVER_PY.read_text(encoding="utf-8")
        ns: dict[str, Any] = {}
        with mock.patch.dict(os.environ, {"DELIVERY_GATE_HOME": str(REPO_ROOT)}, clear=False):
            exec(compile(src, "<deliver>", "exec"), ns)
        self.assertTrue(callable(ns.get("resolve_session_lineage")))
        self.assertTrue(callable(ns.get("run_delivery")))

    def test_deliver_py_wires_default_pr_opener(self) -> None:
        """deliver.py wires default pr_opener to DeliveryEngine when forge provides create_pr."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = _init_git_repo(tmp)
            state_dir = tmp / "state"
            deliver_mod = _load_module("ag_deliver_pr_opener", DELIVER_PY)
            created: list[dict[str, Any]] = []
            seen_prompts: list[str] = []

            class _Ws:
                def resolve_project_root(self, raw_path: str) -> Path: return Path(raw_path)
                def acquire(self, project_root: Path, holder: str, session_id: str | None = None, **options: Any) -> WorkspaceLease: return WorkspaceLease("slot-1", project_root, holder, state="active")
                def resume(self, project_root: Path, workspace_id: str, holder: str, session_id: str | None = None) -> WorkspaceLease: return WorkspaceLease(workspace_id, project_root, holder, state="active")
                def status(self, project_root: Path, workspace_id: str | None = None) -> Sequence[WorkspaceLease]: return ()
                def verify_session_lease(self, project_root: Path, head_ref: str, session_id: str) -> bool: return True
                def exec(self, project_root: Path, workspace_id: str, command: Sequence[str], *, cwd: str | None = None, timeout: int | None = None) -> ExecResult:
                    if list(command[:3]) == ["git", "rev-parse", "HEAD"]: return ExecResult(0, SHA_HEAD + "\n", "")
                    return ExecResult(0, "", "")
                def fs_read(self, project_root: Path, workspace_id: str, path: str, *, offset_line: int = 1, limit_lines: int = 400) -> dict[str, Any]: return {"ok": True, "path": path, "content": "", "sha256": "0" * 64, "total_lines": 0}
                def fs_grep(self, project_root: Path, workspace_id: str, pattern: str, *, path: str | None = None) -> dict[str, Any]: return {"ok": True, "matches": [], "truncated": False}
                def fs_glob(self, project_root: Path, workspace_id: str, pattern: str) -> dict[str, Any]: return {"ok": True, "paths": [], "truncated": False}
                def fs_diff(self, project_root: Path, workspace_id: str, *, base_ref: str | None = None) -> dict[str, Any]: return {"ok": True, "diff": "", "truncated": False}
                def fs_write(self, project_root: Path, workspace_id: str, path: str, content: str, *, expected_sha256: str | None = None) -> dict[str, Any]: return {"ok": True, "path": path, "sha256": "0" * 64, "bytes": len(content)}
                def fs_edit(self, project_root: Path, workspace_id: str, path: str, edits: Sequence[Mapping[str, str]], *, expected_sha256: str | None = None) -> dict[str, Any]: return {"ok": True, "path": path, "sha256": "0" * 64, "replacements": 1}
                def park(self, project_root: Path, workspace_id: str, holder: str, reason: str | None = None) -> WorkspaceLease: return WorkspaceLease(workspace_id, project_root, holder, state="parked")
                def release(self, project_root: Path, workspace_id: str, holder: str, discard: bool = False) -> None: return None
                def guard_rules(self) -> Sequence[Any]: return ()

            class _ForgeWithCreate:
                def __init__(self) -> None:
                    self._opened: int | None = None
                def create_pr(self, repo_slug: str, *, title: str, head: str, base: str, body: str = "") -> int:
                    created.append({"repo": repo_slug, "title": title, "head": head, "base": base, "body": body})
                    self._opened = 77
                    return 77
                def fetch_pr_snapshot(self, repo_slug: str, pr_number: int) -> PRSnapshot:
                    return PRSnapshot(
                        repo=repo_slug, number=pr_number, state="OPEN", is_draft=False, mergeable="MERGEABLE",
                        head_ref="feat/auto-open", head_sha=SHA_HEAD, base_ref="main", base_sha=SHA_BASE,
                        title="Auto PR", body=created[-1]["body"] if created else EXEC_BODY, author="dev-author",
                        files_status="ok", changed_files=(ChangedFile("core/a.py", 3, 0, 30, "added"),),
                        commits=(CommitInfo(SHA_HEAD, "feat: auto", (SHA_BASE,)),),
                        checks=(CheckResult("Unit Tests", "completed", "success"), CheckResult("Lint", "completed", "success")),
                    )
                def find_open_prs_by_head(self, repo_slug: str, head_ref: str) -> Sequence[PRSnapshot]:
                    return (self.fetch_pr_snapshot(repo_slug, self._opened),) if self._opened else ()
                def compare_commits(self, repo_slug: str, base_oid: str, head_oid: str) -> Sequence[ChangedFile]: return ()
                def ensure_remote_branch(self, repo_slug: str, branch: str, from_ref: str) -> str: return SHA_BASE
                def post_comment(self, repo_slug: str, pr_number: int, body: str) -> None: return None
                def squash_merge(self, repo_slug: str, pr_number: int, expected_head_sha: str) -> MergeOutcome: return MergeOutcome(True, SHA_MERGE)
                def guard_rules(self) -> Sequence[Any]: return ()

            def _agent(*, prompt: str, role: str, type_name: str, model: str, schema: dict[str, Any]) -> str:
                seen_prompts.append(prompt)
                return f"{role}: done"

            fake_reg = cli_env.AdapterRegistry(workspace=_Ws(), forge=_ForgeWithCreate())
            with mock.patch.dict(os.environ, _clean_env(state_dir, tmp), clear=True), mock.patch.object(deliver_mod, "build_adapters", return_value=fake_reg):
                res = deliver_mod.run_delivery(
                    {
                        "project_root": str(repo),
                        "task_id": "PR-OPEN-1",
                        "title": "Auto open PR",
                        "branch": "feat/auto-open",
                        "problem": "Open PR automatically",
                        "acceptance_criteria": ["PR opens cleanly"],
                        "skip_test_writer": True,
                    },
                    agent_fn=_agent,
                    session_id="coord-open-1",
                )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["result"]["status"], "MERGED")
            self.assertEqual(res["result"]["pr_number"], 77)
            self.assertEqual(len(created), 1)
            self.assertEqual(created[0]["head"], "feat/auto-open")
            self.assertEqual(created[0]["base"], "main")
            self.assertIn("<!-- EXECUTORS:START -->", created[0]["body"])
            self.assertIn("<!-- EXECUTORS:END -->", created[0]["body"])
            self.assertTrue(any("commit and push the branch" in p for p in seen_prompts))

    def test_deliver_py_post_merge_sync_fast_forwards_and_warns_without_failing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = _init_git_repo(tmp)
            bare = tmp / "remote.git"
            state_dir = tmp / "state"
            deliver_mod = _load_module("ag_deliver_sync_test", DELIVER_PY)

            # Push a commit to bare origin/main to verify post-merge pull --ff-only advances local repo.
            peer = tmp / "peer"
            subprocess.run(["git", "clone", "-b", "main", str(bare), str(peer)], capture_output=True, text=True, check=True)
            _git(peer, "config", "user.name", "Test User")
            _git(peer, "config", "user.email", "test@example.com")
            (peer / "upstream.txt").write_text("synced\n", encoding="utf-8")
            _git(peer, "add", "upstream.txt")
            _git(peer, "commit", "-m", "feat: upstream merge")
            _git(peer, "push", "origin", "main")
            remote_head = _git(peer, "rev-parse", "HEAD")

            class _Ws:
                def resolve_project_root(self, raw_path: str) -> Path: return Path(raw_path)
                def acquire(self, project_root: Path, holder: str, session_id: str | None = None, **options: Any) -> WorkspaceLease: return WorkspaceLease("slot-1", project_root, holder, state="active")
                def resume(self, project_root: Path, workspace_id: str, holder: str, session_id: str | None = None) -> WorkspaceLease: return WorkspaceLease(workspace_id, project_root, holder, state="active")
                def status(self, project_root: Path, workspace_id: str | None = None) -> Sequence[WorkspaceLease]: return ()
                def verify_session_lease(self, project_root: Path, head_ref: str, session_id: str) -> bool: return True
                def exec(self, project_root: Path, workspace_id: str, command: Sequence[str], *, cwd: str | None = None, timeout: int | None = None) -> ExecResult: return ExecResult(0, SHA_HEAD + "\n" if list(command[:3]) == ["git", "rev-parse", "HEAD"] else "", "")
                def fs_read(self, project_root: Path, workspace_id: str, path: str, *, offset_line: int = 1, limit_lines: int = 400) -> dict[str, Any]: return {"ok": True, "path": path, "content": "", "sha256": "0" * 64, "total_lines": 0}
                def fs_grep(self, project_root: Path, workspace_id: str, pattern: str, *, path: str | None = None) -> dict[str, Any]: return {"ok": True, "matches": [], "truncated": False}
                def fs_glob(self, project_root: Path, workspace_id: str, pattern: str) -> dict[str, Any]: return {"ok": True, "paths": [], "truncated": False}
                def fs_diff(self, project_root: Path, workspace_id: str, *, base_ref: str | None = None) -> dict[str, Any]: return {"ok": True, "diff": "", "truncated": False}
                def fs_write(self, project_root: Path, workspace_id: str, path: str, content: str, *, expected_sha256: str | None = None) -> dict[str, Any]: return {"ok": True, "path": path, "sha256": "0" * 64, "bytes": len(content)}
                def fs_edit(self, project_root: Path, workspace_id: str, path: str, edits: Sequence[Mapping[str, str]], *, expected_sha256: str | None = None) -> dict[str, Any]: return {"ok": True, "path": path, "sha256": "0" * 64, "replacements": 1}
                def park(self, project_root: Path, workspace_id: str, holder: str, reason: str | None = None) -> WorkspaceLease: return WorkspaceLease(workspace_id, project_root, holder, state="parked")
                def release(self, project_root: Path, workspace_id: str, holder: str, discard: bool = False) -> None: return None
                def guard_rules(self) -> Sequence[Any]: return ()

            class _Fg:
                def fetch_pr_snapshot(self, repo_slug: str, pr_number: int) -> PRSnapshot:
                    return PRSnapshot(
                        repo=repo_slug, number=pr_number, state="OPEN", is_draft=False, mergeable="MERGEABLE",
                        head_ref="feat/sync-demo", head_sha=SHA_HEAD, base_ref="main", base_sha=SHA_BASE,
                        title="Sync demo", body=EXEC_BODY, author="dev-author", files_status="ok",
                        changed_files=(ChangedFile("core/demo.py", 2, 0, 20, "added"),),
                        commits=(CommitInfo(SHA_HEAD, "feat: sync", (SHA_BASE,)),),
                        checks=(CheckResult("Unit Tests", "completed", "success"), CheckResult("Lint", "completed", "success")),
                    )
                def find_open_prs_by_head(self, repo_slug: str, head_ref: str) -> Sequence[PRSnapshot]: return (self.fetch_pr_snapshot(repo_slug, 22),)
                def compare_commits(self, repo_slug: str, base_oid: str, head_oid: str) -> Sequence[ChangedFile]: return ()
                def ensure_remote_branch(self, repo_slug: str, branch: str, from_ref: str) -> str: return SHA_BASE
                def post_comment(self, repo_slug: str, pr_number: int, body: str) -> None: return None
                def squash_merge(self, repo_slug: str, pr_number: int, expected_head_sha: str) -> MergeOutcome: return MergeOutcome(True, SHA_MERGE)
                def guard_rules(self) -> Sequence[Any]: return ()

            def _agent(*, prompt: str, role: str, type_name: str, model: str, schema: dict[str, Any]) -> str:
                return f"{role}: done"

            fake_reg = cli_env.AdapterRegistry(workspace=_Ws(), forge=_Fg())
            base_args = {
                "project_root": str(repo),
                "task_id": "SYNC-1",
                "title": "Sync test",
                "branch": "feat/sync-demo",
                "problem": "Verify local sync",
                "skip_test_writer": True,
            }
            with mock.patch.dict(os.environ, _clean_env(state_dir, tmp), clear=True), mock.patch.object(deliver_mod, "build_adapters", return_value=fake_reg):
                res_ok = deliver_mod.run_delivery(base_args, agent_fn=_agent, session_id="coord-sync-1")
            self.assertTrue(res_ok["ok"], res_ok)
            self.assertEqual(res_ok["result"]["status"], "MERGED")
            self.assertNotIn("sync_warning", res_ok)
            self.assertEqual(_git(repo, "rev-parse", "HEAD"), remote_head)

            # Dirty checkout skips pull and returns sync_warning without failing merge.
            (repo / "dirty.txt").write_text("dirty\n", encoding="utf-8")
            with mock.patch.dict(os.environ, _clean_env(state_dir, tmp), clear=True), mock.patch.object(deliver_mod, "build_adapters", return_value=fake_reg):
                res_warn = deliver_mod.run_delivery(base_args, agent_fn=_agent, session_id="coord-sync-2")
            self.assertTrue(res_warn["ok"], res_warn)
            self.assertEqual(res_warn["result"]["status"], "MERGED")
            self.assertIn("dirty", res_warn.get("sync_warning", ""))

if __name__ == "__main__":
    unittest.main()
