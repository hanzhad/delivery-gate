"""Black-box acceptance and regression tests for Slice S8 Antigravity harness and installer."""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import json
import os
import re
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
    GateReceipt,
    MergeOutcome,
    PRSnapshot,
    StagingRecord,
    WorkspaceLease,
)
from core.state_store import StateStore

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
        for expected in (
            "run_command",
            "write_file",
            "edit_file",
            "write_to_file",
            "replace_file_content",
            "multi_replace_file_content",
            "delete_file",
            "move_file",
            "create_file",
            "notebook_edit",
            "call_mcp_tool",
            "mcp_.*",
            "swarm",
            "acquire",
            "resume",
            "park",
            "release",
            "slot_.*",
            "gate_.*",
            "pr_gate_.*",
        ):
            self.assertIn(expected, matcher)
        rx = re.compile(rf"^(?:{matcher})$")
        for sample in (
            "run_command",
            "delete_file",
            "move_file",
            "create_file",
            "notebook_edit",
            "call_mcp_tool",
            "mcp_agent-mcp_slot_exec",
            "mcp_delivery-gate-rw_gate_merge",
            "swarm",
            "acquire",
            "resume",
            "park",
            "release",
            "slot_write",
            "slot_exec",
            "gate_merge",
            "gate_config_get",
            "pr_gate_status",
        ):
            self.assertIsNotNone(rx.fullmatch(sample), f"matcher did not match {sample!r}")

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

    def test_docs_and_plugin_have_no_legacy_references(self) -> None:
        targets = (
            REPO_ROOT / "README.md",
            REPO_ROOT / "AGENTS.md",
            PLUGIN_SRC / "README.md",
            PLUGIN_SRC / "rules" / "AGENTS.md",
            PLUGIN_SRC / "skills" / "slot-delivery" / "SKILL.md",
            PLUGIN_SRC / "skills" / "project-onboarding" / "SKILL.md",
            INSTALLER_PY,
        )
        legacy = (
            "dev-slots",
            "agent-dev-slots",
            "dev-container",
            "dev-engine",
            "pr_gate_merge",
            "diff_check",
            "gate_app_list",
        )
        joined_docs: list[str] = []
        for path in targets:
            text = path.read_text(encoding="utf-8")
            if path.suffix == ".md":
                joined_docs.append(text)
            for token in legacy:
                self.assertNotIn(token, text, f"legacy token {token!r} found in {path.relative_to(REPO_ROOT)}")

        all_docs = "\n".join(joined_docs)
        for required in (
            "agent-devcontainers",
            "devcontainer-orchestrator",
            "agent-mcp",
            "pr_gate_status",
            "gate_config_get",
            "gate_config_set",
            "gate_override_set",
            "gate_merge",
            "confirm_owner",
            "delivery-gate diff-check",
            "delivery-gate app list",
        ):
            self.assertIn(required, all_docs, f"missing current term {required!r} across docs")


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

    def test_stop_hook_continue_operator_status_and_retry_cap(self) -> None:
        """Stop hook queries operator status --json, returns 'continue' (never 'block'), honors continuationActive, and caps retries at 3 per (slot_id, head_sha)."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = _init_git_repo(tmp)
            state_dir = tmp / "state"
            env = _clean_env(state_dir, tmp)
            tdir = tmp / "session"
            tdir.mkdir()
            tp = tdir / "transcript.jsonl"
            tp.write_text(json.dumps({"step_index": 0, "source": "USER_EXPLICIT"}) + "\n", encoding="utf-8")
            guard_mod = _load_module("ag_guard_stop", GUARD_PY)

            head_ref = ["a" * 40]
            slot_state = ["active"]
            seen_cmds: list[tuple[list[str], int | None]] = []

            def fake_runner(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                seen_cmds.append((list(cmd), kw.get("timeout")))
                slots = [
                    {"slot_id": "slot-1", "holder": "stop-sess-1", "state": slot_state[0], "head_sha": head_ref[0]},
                    {"slot_id": "slot-other", "holder": "foreign-sess", "state": "active", "head_sha": "f" * 40},
                ]
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"slots": slots}), "")

            payload = {"conversationId": "stop-sess-1", "cwd": str(repo), "transcriptPath": str(tp), "fullyIdle": True}

            with mock.patch.dict(os.environ, env, clear=True):
                # 1. fullyIdle=False and continuationActive=True return {} immediately.
                self.assertEqual(guard_mod.evaluate_hook({**payload, "fullyIdle": False}, runner=fake_runner), {})
                self.assertEqual(guard_mod.evaluate_hook({**payload, "continuationActive": True}, runner=fake_runner), {})
                self.assertEqual(seen_cmds, [])

                # 2. Unreachable orchestrator fails open ({}).
                def _fail_runner(cmd: list[str], **_kw: Any):
                    raise subprocess.TimeoutExpired(cmd, 3)

                self.assertEqual(guard_mod.evaluate_hook(payload, runner=_fail_runner), {})
                self.assertEqual(
                    guard_mod.evaluate_hook(payload, runner=lambda c, **_kw: subprocess.CompletedProcess(c, 1, "", "down")),
                    {},
                )

                # 3. Active slot returns decision="continue" (never "block") 3 times with 0600 retry persistence, then {}.
                for attempt in (1, 2, 3):
                    res = guard_mod.evaluate_hook(payload, runner=fake_runner)
                    self.assertEqual(res.get("decision"), "continue", f"attempt {attempt}: {res}")
                    self.assertIn(f"({attempt}/3)", res.get("reason", ""))
                self.assertEqual(seen_cmds[0][1], 3)
                self.assertIn("operator", seen_cmds[0][0])
                self.assertIn("status", seen_cmds[0][0])

                retry_files = list((state_dir / "stop-retries").glob("*--slot-1.json"))
                self.assertEqual(len(retry_files), 1)
                self.assertEqual(stat.S_IMODE(retry_files[0].stat().st_mode), 0o600)
                self.assertEqual(guard_mod.evaluate_hook(payload, runner=fake_runner), {})

                # 4. New head_sha grants a fresh 3-retry budget; matching by session_sha256 also works.
                head_ref[0] = "b" * 40
                res_new_head = guard_mod.evaluate_hook(payload, runner=fake_runner)
                self.assertEqual(res_new_head.get("decision"), "continue")
                self.assertIn("(1/3)", res_new_head.get("reason", ""))

                # 5. Parked/released slot or foreign holder returns {}.
                slot_state[0] = "parked"
                self.assertEqual(guard_mod.evaluate_hook(payload, runner=fake_runner), {})
                slot_state[0] = "released"
                self.assertEqual(guard_mod.evaluate_hook(payload, runner=fake_runner), {})
                slot_state[0] = "active"
                sha_sess = hashlib.sha256(b"sha-sess-2").hexdigest()
                sha_runner = lambda c, **_kw: subprocess.CompletedProcess(
                    c, 0, json.dumps({"slots": [{"slot_id": "slot-2", "holder": "alias", "session_sha256": sha_sess, "state": "active"}]}), ""
                )
                sha_res = guard_mod.evaluate_hook({"conversationId": "sha-sess-2", "cwd": str(repo), "fullyIdle": True}, runner=sha_runner)
                self.assertEqual(sha_res.get("decision"), "continue")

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

            # Direct ssh / docker exec targeting dev-engine or devcontainer-orchestrator is denied with agent-mcp hint.
            for direct_eng in (
                'ssh -T dev-engine "echo ok"',
                'ssh user@devcontainer-orchestrator "ls"',
                "docker exec -i devcontainer-orchestrator sh",
                "docker exec -it dev-engine bash",
            ):
                res_eng = guard_mod.evaluate_hook(
                    {"conversationId": "s-1", "cwd": str(repo), "toolCall": {"name": "run_command", "args": {"CommandLine": direct_eng}}},
                )
                self.assertEqual(res_eng["decision"], "deny", f"{direct_eng} -> {res_eng}")
                self.assertIn("agent-mcp", res_eng.get("reason", ""))

            # Unrelated ssh / docker exec remains allowed without BypassSandbox rewrite.
            ok_ssh = guard_mod.evaluate_hook(
                {"conversationId": "s-1", "cwd": str(repo), "toolCall": {"name": "run_command", "args": {"CommandLine": 'ssh -T other-host "echo ok"'}}},
                host_os="nt",
            )
            self.assertEqual(ok_ssh, {"decision": "allow"})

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

    def test_layer_a_secrets_host_tracked_files_repair_tools_and_session_binding(self) -> None:
        """Layer A is always active independent of .delivery-gate/config.json."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            # Repo WITHOUT .delivery-gate/config.json, WITH .devcontainer/agent-devcontainer/
            dc_repo = _init_git_repo(tmp / "IdeaProjects" / "dc-repo", with_config=False)
            (dc_repo / ".devcontainer" / "agent-devcontainer").mkdir(parents=True)
            (dc_repo / ".devcontainer" / "agent-devcontainer" / ".gitignore").write_text("agent.env\n", encoding="utf-8")
            _git(dc_repo, "add", ".devcontainer/agent-devcontainer/.gitignore")
            _git(dc_repo, "commit", "-m", "chore: add devcontainer gitignore")
            plain_repo = _init_git_repo(tmp / "IdeaProjects" / "plain-repo", with_config=False)
            state_dir = tmp / "state"
            brain = tmp / "brain"
            root_id, worker_id = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
            for uid, line0 in (
                (root_id, {"step_index": 0, "source": "USER_EXPLICIT", "content": "go"}),
                (worker_id, {"step_index": 0, "source": "SYSTEM", "content": f"The following is a <SYSTEM_MESSAGE> preamble.\n\n<SYSTEM_MESSAGE>\n[Message] timestamp=2026-01-01T00:00:00Z sender={root_id} content=work"}),
            ):
                lp = brain / uid / ".system_generated" / "logs" / "transcript.jsonl"
                lp.parent.mkdir(parents=True, exist_ok=True)
                lp.write_text(json.dumps(line0) + "\n", encoding="utf-8")
            worker_tp = brain / worker_id / ".system_generated" / "logs" / "transcript.jsonl"
            guard_mod = _load_module("ag_guard_layer_a", GUARD_PY)
            env = _clean_env(state_dir, tmp / "IdeaProjects")

            def _eval(name: str, args: dict[str, Any], *, cwd: Path = dc_repo, sid: str = worker_id, tp: Path = worker_tp) -> dict[str, Any]:
                with mock.patch.dict(os.environ, env, clear=True):
                    return guard_mod.evaluate_hook({"conversationId": sid, "cwd": str(cwd), "transcriptPath": str(tp), "toolCall": {"name": name, "args": args}})

            # 1. Host secrets denied on BOTH read AND write AND run_command.
            for tool, args in (
                ("read_file", {"Path": "~/.ssh/id_rsa"}),
                ("write_file", {"Path": "/home/user/.ssh/config"}),
                ("read_file", {"Path": str(dc_repo / ".devcontainer" / "agent-devcontainer" / "agent.env")}),
                ("read_file", {"Path": "/etc/certs/server.pem"}),
                ("write_file", {"Path": "/tmp/tls.key"}),
                ("read_file", {"Path": str(dc_repo / ".env")}),
                ("write_file", {"Path": str(dc_repo / ".env.local")}),
                ("read_file", {"Path": "/run/devcontainer-orchestrator/orchestrator.sock"}),
                ("read_file", {"Path": "/tmp/state/agent-devcontainers-tokens/slot-1.token"}),
                ("read_file", {"Path": "/state/signing/x/container_signing"}),
                ("run_command", {"CommandLine": "cat ~/.ssh/id_ed25519"}),
                ("run_command", {"CommandLine": "cat .env"}),
                ("mcp_agent-mcp_slot_exec", {"slot": "s1", "command": ["ls"], "lease_token": "abc"}),
            ):
                with self.subTest(secret=(tool, args)):
                    self.assertEqual(_eval(tool, args)["decision"], "deny")

            # Safe .env.example and reading ~/.gemini/config allowed.
            self.assertEqual(_eval("read_file", {"Path": str(dc_repo / ".env.example")})["decision"], "allow")
            self.assertEqual(_eval("read_file", {"Path": "~/.gemini/config/settings.json"})["decision"], "allow")

            # 2. Tracked host files in devcontainer repo denied; untracked files, new folders, and plain repos allowed.
            for mut_tool, arg_key in (
                ("write_file", "Path"),
                ("edit_file", "Path"),
                ("write_to_file", "TargetFile"),
                ("replace_file_content", "TargetFile"),
                ("multi_replace_file_content", "TargetFile"),
                ("delete_file", "Path"),
                ("move_file", "source"),
                ("create_file", "Path"),
            ):
                with self.subTest(host_mut=mut_tool):
                    res = _eval(mut_tool, {arg_key: str(dc_repo / "README.md")})
                    self.assertEqual(res["decision"], "deny", res)
                    self.assertIn("slot_write", res.get("reason", ""))

            self.assertEqual(_eval("write_file", {"Path": str(dc_repo / "untracked-note.txt")})["decision"], "allow")
            self.assertEqual(_eval("write_file", {"Path": str(tmp / "IdeaProjects" / "brand-new-folder" / "README.md")})["decision"], "allow")
            self.assertEqual(_eval("write_file", {"Path": str(plain_repo / "README.md")}, cwd=plain_repo)["decision"], "allow")

            # 3. force_ask on installers, host repair tools, and .devcontainer/agent-devcontainer/.gitignore (including slot_exec redirects).
            for ask_tool, ask_args in (
                ("run_command", {"CommandLine": "python3 scripts/install.py --target /tmp/x"}),
                ("run_command", {"CommandLine": "sudo apt update"}),
                ("run_command", {"CommandLine": "winget install git"}),
                ("run_command", {"CommandLine": "choco install jq"}),
                ("edit_file", {"Path": str(dc_repo / ".devcontainer" / "agent-devcontainer" / ".gitignore")}),
                ("mcp_agent-mcp_slot_exec", {"slot": "s1", "command": ["sh", "-c", "echo '{}' > .devcontainer/agent-devcontainer/.gitignore"]}),
            ):
                with self.subTest(ask=(ask_tool, ask_args)):
                    self.assertEqual(_eval(ask_tool, ask_args)["decision"], "force_ask")

            # slot_exec shell redirect into ~/.gemini/config/** is denied; quoted '>' and direct argv '>' stay allowed.
            self.assertEqual(
                _eval("mcp_agent-mcp_slot_exec", {"slot": "s1", "command": "echo '{}' > ~/.gemini/config/settings.json"})["decision"],
                "deny",
            )
            self.assertEqual(
                _eval("mcp_agent-mcp_slot_exec", {"slot": "s1", "command": ["grep", ">", ".devcontainer/agent-devcontainer/.gitignore"]})["decision"],
                "allow",
            )
            self.assertEqual(
                _eval("run_command", {"CommandLine": "echo hi > /tmp/ok && grep '>' ~/.gemini/config/settings.json"})["decision"],
                "allow",
            )

            # 4. Session binding via overwrite on agent-mcp lifecycle tools and delivery-gate tools.
            acq_direct = _eval("mcp_agent-mcp_acquire", {"project": "acme/example"})
            self.assertEqual(acq_direct, {"decision": "allow", "overwrite": {"holder": root_id, "session_id": root_id}})

            acq_nested = _eval("call_mcp_tool", {"ToolName": "acquire", "Arguments": {"project": "acme/example"}})
            self.assertEqual(acq_nested, {"decision": "allow", "overwrite": {"Arguments": {"project": "acme/example", "holder": root_id, "session_id": root_id}}})

            res_direct = _eval("mcp_agent-mcp_resume", {"slot": "slot-1"})
            self.assertEqual(res_direct, {"decision": "allow", "overwrite": {"holder": root_id, "session_id": root_id}})

            park_direct = _eval("mcp_agent-mcp_park", {"slot": "slot-1"})
            self.assertEqual(park_direct, {"decision": "allow", "overwrite": {"holder": root_id}})

            rel_direct = _eval("mcp_agent-mcp_release", {"slot": "slot-1"})
            self.assertEqual(rel_direct, {"decision": "allow", "overwrite": {"holder": root_id}})

            # Foreign holder or session_id denied (including worker's own id when root_id differs).
            for bad_bind in (
                ("mcp_agent-mcp_acquire", {"project": "x", "holder": "foreign"}),
                ("mcp_agent-mcp_acquire", {"project": "x", "holder": worker_id}),
                ("mcp_agent-mcp_acquire", {"project": "x", "holder": root_id, "session_id": "foreign"}),
                ("mcp_agent-mcp_resume", {"slot": "s1", "session_id": worker_id}),
                ("mcp_agent-mcp_park", {"slot": "s1", "holder": "foreign"}),
                ("mcp_agent-mcp_release", {"slot": "s1", "holder": "foreign"}),
                ("mcp_delivery-gate-rw_gate_override_set", {"override": {}, "session": "foreign"}),
                ("mcp_delivery-gate-rw_gate_merge", {"pr": 1, "session": worker_id}),
            ):
                with self.subTest(bad_bind=bad_bind):
                    self.assertEqual(_eval(*bad_bind)["decision"], "deny")

            # Valid matching holder + session_id allowed without redundant overwrite.
            self.assertEqual(_eval("mcp_agent-mcp_acquire", {"project": "x", "holder": root_id, "session_id": root_id}), {"decision": "allow"})

    def test_layer_b_strict_opt_in_unified_commands_coordinator_and_gate_merge(self) -> None:
        """Layer B strictly opts in by target project config and enforces unified commands, coordinator barrier, and gate_merge."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj_root = tmp / "projects"
            cfg_repo = _init_git_repo(proj_root / "acme" / "configured")
            unconf_repo = _init_git_repo(proj_root / "acme" / "unconfigured", with_config=False)
            state_dir = tmp / "state"
            StateStore(state_dir).save_staging(StagingRecord(1, "acme/example", "feat/stage-1", "main", "a" * 40, "a" * 40))

            coord_tp = tmp / "coord.jsonl"
            sub_tp = tmp / "sub.jsonl"
            coord_tp.write_text(json.dumps({"step_index": 0, "source": "USER_EXPLICIT"}) + "\n", encoding="utf-8")
            sub_tp.write_text(json.dumps({"step_index": 0, "source": "SYSTEM"}) + "\n", encoding="utf-8")
            guard_mod = _load_module("ag_guard_layer_b", GUARD_PY)
            env = _clean_env(state_dir, proj_root)

            def _eval(name: str, args: dict[str, Any], *, cwd: Path = cfg_repo, tp: Path = sub_tp, sid: str = "sub-1") -> dict[str, Any]:
                with mock.patch.dict(os.environ, env, clear=True):
                    return guard_mod.evaluate_hook({"conversationId": sid, "cwd": str(cwd), "transcriptPath": str(tp), "toolCall": {"name": name, "args": args}})

            # 1. Strict target project resolution: editing unconfigured repo while cwd is configured repo disables Layer B.
            self.assertEqual(_eval("write_file", {"Path": str(unconf_repo / "README.md")}, cwd=cfg_repo, tp=coord_tp, sid="coord-1")["decision"], "allow")
            self.assertEqual(_eval("run_command", {"CommandLine": "git push origin main"}, cwd=unconf_repo)["decision"], "allow")

            # Resolving via --repo or repo arg enables Layer B even when cwd is outside configured repo.
            self.assertEqual(
                _eval("run_command", {"CommandLine": "gh pr merge 5 --repo acme/example"}, cwd=unconf_repo)["decision"],
                "deny",
            )

            # 2. Coordinator barrier denies slot_write, slot_edit, slot_put, and host code edits.
            for tool, args in (
                ("slot_write", {"slot": "s1", "path": "a.py", "content": "x"}),
                ("slot_edit", {"slot": "s1", "path": "a.py", "edits": []}),
                ("slot_put", {"slot": "s1", "path": "a.py", "content": "x"}),
                ("write_file", {"Path": str(cfg_repo / "a.py")}),
            ):
                with self.subTest(coord_deny=tool):
                    self.assertEqual(_eval(tool, args, tp=coord_tp, sid="coord-1")["decision"], "deny")

            # 3. Unified Layer B command guard on BOTH run_command and slot_exec (list and string commands).
            for tool, args in (
                ("run_command", {"CommandLine": "gh pr merge 1 --admin"}),
                ("run_command", {"CommandLine": f"gh pr merge 1 --match-head-commit {'a' * 40}"}),
                ("run_command", {"CommandLine": "git push origin main"}),
                ("run_command", {"CommandLine": "git push origin HEAD:feat/stage-1"}),
                ("mcp_agent-mcp_slot_exec", {"slot": "s1", "command": ["gh", "pr", "merge", "1", "--admin"]}),
                ("mcp_agent-mcp_slot_exec", {"slot": "s1", "command": ["gh", "pr", "merge", "1", "--match-head-commit", "a" * 40]}),
                ("mcp_agent-mcp_slot_exec", {"slot": "s1", "command": ["git", "push", "origin", "main"]}),
                ("mcp_agent-mcp_slot_exec", {"slot": "s1", "command": "git push origin feat/stage-1"}),
            ):
                with self.subTest(unified_deny=(tool, args)):
                    self.assertEqual(_eval(tool, args)["decision"], "deny")

            self.assertEqual(_eval("mcp_agent-mcp_slot_exec", {"slot": "s1", "command": ["git", "push", "-u", "origin", "feat/slice2"]})["decision"], "allow")

            # 4. force_ask on .delivery-gate/** edits, gate_config_set, gate_override_set (with session overwrite preserved).
            self.assertEqual(_eval("slot_write", {"slot": "s1", "path": ".delivery-gate/config.json", "content": "{}"})["decision"], "force_ask")
            self.assertEqual(_eval("gate_config_set", {"config": {}})["decision"], "force_ask")
            ovr_res = _eval("mcp_delivery-gate-rw_gate_override_set", {"override": {"id": "o1"}})
            self.assertEqual(ovr_res["decision"], "force_ask")
            self.assertEqual(ovr_res.get("overwrite"), {"session": "sub-1"})

            # 5. gate_merge rules: confirm_owner=True -> deny for non-coordinator, force_ask with NEEDS_OWNER + overwrite for coordinator.
            self.assertEqual(_eval("mcp_delivery-gate-rw_gate_merge", {"pr": 42, "confirm_owner": True}, tp=sub_tp, sid="sub-1")["decision"], "deny")
            gm_co = _eval("mcp_delivery-gate-rw_gate_merge", {"pr": 42, "confirm_owner": True}, tp=coord_tp, sid="coord-1")
            self.assertEqual(gm_co["decision"], "force_ask")
            self.assertIn("NEEDS_OWNER", gm_co.get("reason", ""))
            self.assertEqual(gm_co.get("overwrite"), {"session": "coord-1"})

            gm_co_nested = _eval("call_mcp_tool", {"ToolName": "gate_merge", "Arguments": {"pr": 42, "confirm_owner": True}}, tp=coord_tp, sid="coord-1")
            self.assertEqual(gm_co_nested["decision"], "force_ask")
            self.assertEqual(gm_co_nested.get("overwrite"), {"Arguments": {"pr": 42, "confirm_owner": True, "session": "coord-1"}})

            # confirm_owner=False/omitted: force_ask without valid OK receipt, allow (with overwrite) when valid OK receipt exists and merge_policy=="auto".
            sha = "e" * 40
            self.assertEqual(_eval("mcp_delivery-gate-rw_gate_merge", {"pr": 42, "expected_head_sha": sha})["decision"], "force_ask")
            StateStore(state_dir).save_receipt(GateReceipt(1, True, "OK", "acme/example", 42, sha, "main"))
            gm_ok = _eval("mcp_delivery-gate-rw_gate_merge", {"pr": 42, "expected_head_sha": sha}, cwd=unconf_repo, sid="sub-1")
            # Without repo arg and cwd=unconf_repo, Layer B isn't active; with repo arg it resolves configured repo and validates OK receipt!
            gm_ok_repo = _eval("mcp_delivery-gate-rw_gate_merge", {"pr": 42, "repo": "acme/example", "expected_head_sha": sha}, cwd=unconf_repo, sid="sub-1")
            self.assertEqual(gm_ok_repo, {"decision": "allow", "overwrite": {"session": "sub-1"}})
            self.assertEqual(gm_ok["decision"], "allow")

            # Wrong PR or manual merge_policy -> force_ask.
            self.assertEqual(_eval("mcp_delivery-gate-rw_gate_merge", {"pr": 99, "expected_head_sha": sha})["decision"], "force_ask")
            cfg_p = cfg_repo / ".delivery-gate" / "config.json"
            cfg_d = json.loads(cfg_p.read_text(encoding="utf-8"))
            cfg_d["gates"]["merge_policy"] = "manual"
            cfg_p.write_text(json.dumps(cfg_d), encoding="utf-8")
            self.assertEqual(_eval("mcp_delivery-gate-rw_gate_merge", {"pr": 42, "expected_head_sha": sha})["decision"], "force_ask")

    def test_gh_guard_slot_exec_vs_run_command_end_to_end(self) -> None:
        """End-to-end guard.py resolves pr_create_slot for call_mcp_tool slot_exec and pr_create for run_command."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = _init_git_repo(tmp / "projects" / "acme" / "repo")
            state_dir = tmp / "state"
            sub_tp = tmp / "sub.jsonl"
            sub_tp.write_text(json.dumps({"step_index": 0, "source": "SYSTEM"}) + "\n", encoding="utf-8")
            guard_mod = _load_module("ag_guard_gh_policy", GUARD_PY)
            env = _clean_env(state_dir, tmp / "projects")

            def _eval(name: str, args: dict[str, Any]) -> dict[str, Any]:
                with mock.patch.dict(os.environ, env, clear=True):
                    return guard_mod.evaluate_hook({"conversationId": "sub-1", "cwd": str(repo), "transcriptPath": str(sub_tp), "toolCall": {"name": name, "args": args}})

            slot_call = {
                "ToolName": "slot_exec",
                "Arguments": {"slot": "slot-1", "argv": ["gh", "pr", "create", "--title", "slice", "--body", "ok"]},
            }
            mcp_slot_args = {"slot": "slot-1", "command": ["gh", "pr", "create", "--title", "slice", "--body", "ok"]}
            host_cmd = {"CommandLine": "gh pr create --title slice --body ok"}

            # Default policy: pr_create_slot="allow", pr_create="ask" -> force_ask.
            self.assertEqual(_eval("call_mcp_tool", slot_call)["decision"], "allow")
            self.assertEqual(_eval("mcp_agent-mcp_slot_exec", mcp_slot_args)["decision"], "allow")
            self.assertEqual(_eval("run_command", host_cmd)["decision"], "force_ask")

            # Custom forge.gh_guard overrides slot vs host independently.
            cfg_p = repo / ".delivery-gate" / "config.json"
            cfg_d = json.loads(cfg_p.read_text(encoding="utf-8"))
            cfg_d["forge"]["gh_guard"] = {"pr_create_slot": "deny", "pr_create": "allow"}
            cfg_p.write_text(json.dumps(cfg_d), encoding="utf-8")

            self.assertEqual(_eval("call_mcp_tool", slot_call)["decision"], "deny")
            self.assertEqual(_eval("mcp_agent-mcp_slot_exec", mcp_slot_args)["decision"], "deny")
            self.assertEqual(_eval("run_command", host_cmd)["decision"], "allow")

    def test_layer_b_pr_merge_admin_respects_gh_guard_policy(self) -> None:
        """Layer B delegates gh pr merge --admin (without --auto) to forge.gh_guard while denying non-admin and --auto merges."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = _init_git_repo(tmp / "projects" / "acme" / "repo")
            state_dir = tmp / "state"
            sub_tp = tmp / "sub.jsonl"
            sub_tp.write_text(json.dumps({"step_index": 0, "source": "SYSTEM"}) + "\n", encoding="utf-8")
            guard_mod = _load_module("ag_guard_merge_admin", GUARD_PY)
            env = _clean_env(state_dir, tmp / "projects")
            cfg_p = repo / ".delivery-gate" / "config.json"

            def _eval(name: str, args: dict[str, Any]) -> dict[str, Any]:
                with mock.patch.dict(os.environ, env, clear=True):
                    return guard_mod.evaluate_hook({
                        "conversationId": "sub-1",
                        "cwd": str(repo),
                        "transcriptPath": str(sub_tp),
                        "toolCall": {"name": name, "args": args},
                    })

            admin_host = ("run_command", {"CommandLine": "gh pr merge 1 --admin"})
            admin_slot = ("mcp_agent-mcp_slot_exec", {"slot": "slot-1", "command": ["gh", "pr", "merge", "1", "--admin"]})
            plain_host = ("run_command", {"CommandLine": "gh pr merge 1"})
            plain_match = ("run_command", {"CommandLine": f"gh pr merge 1 --match-head-commit {SHA_HEAD}"})
            admin_auto_host = ("run_command", {"CommandLine": "gh pr merge 1 --admin --auto"})
            admin_auto_slot = ("mcp_agent-mcp_slot_exec", {"slot": "slot-1", "command": ["gh", "pr", "merge", "1", "--admin", "--auto"]})

            # Default gh_guard keeps gh pr merge --admin strictly denied.
            for tool, args in (admin_host, admin_slot, plain_host, plain_match, admin_auto_host, admin_auto_slot):
                self.assertEqual(_eval(tool, args)["decision"], "deny")

            # pr_merge_admin="ask" returns force_ask for --admin while keeping non-admin and --auto denied.
            cfg_d = json.loads(cfg_p.read_text(encoding="utf-8"))
            cfg_d["forge"]["gh_guard"] = {"pr_merge_admin": "ask"}
            cfg_p.write_text(json.dumps(cfg_d), encoding="utf-8")

            self.assertEqual(_eval(*admin_host)["decision"], "force_ask")
            self.assertEqual(_eval(*admin_slot)["decision"], "force_ask")
            for tool, args in (plain_host, plain_match, admin_auto_host, admin_auto_slot):
                self.assertEqual(_eval(tool, args)["decision"], "deny")

            # pr_merge_admin="allow" allows --admin while keeping non-admin and --auto denied.
            cfg_d["forge"]["gh_guard"] = {"pr_merge_admin": "allow"}
            cfg_p.write_text(json.dumps(cfg_d), encoding="utf-8")

            self.assertEqual(_eval(*admin_host)["decision"], "allow")
            self.assertEqual(_eval(*admin_slot)["decision"], "allow")
            for tool, args in (plain_host, plain_match, admin_auto_host, admin_auto_slot):
                self.assertEqual(_eval(tool, args)["decision"], "deny")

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

            # 6. Hardened lineage: transcript_full.jsonl step-0 fallback, multiline <SYSTEM_MESSAGE>, and preserving intermediate ancestor on missing deeper hop.
            compact_tp = brain / "compact-w" / ".system_generated" / "logs" / "transcript.jsonl"
            compact_tp.parent.mkdir(parents=True, exist_ok=True)
            compact_tp.write_text(json.dumps({"step_index": 5, "source": "MODEL", "content": "later"}) + "\n", encoding="utf-8")
            compact_tp.with_name("transcript_full.jsonl").write_text(
                json.dumps({
                    "step_index": 0,
                    "source": "SYSTEM",
                    "content": f"The following is a <SYSTEM_MESSAGE> not sent by user.\n\n<SYSTEM_MESSAGE>\n[Message] timestamp=2026-01-01T00:00:00Z sender={chain[0]} priority=HIGH content=go",
                }) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(guard_mod.resolve_session_lineage(compact_tp, "compact-w", state_dir=state_dir, ls_address=""), (chain[0], False))

            _write_tp("mid-ok", "SYSTEM", "missing-root")
            leaf_tp = _write_tp("leaf-ok", "SYSTEM", "mid-ok")
            self.assertEqual(guard_mod.resolve_session_lineage(leaf_tp, "leaf-ok", state_dir=state_dir, ls_address=""), ("mid-ok", False))

            # 7. handle_stop matches active slots by root_session_id and returns "continue".
            repo = _init_git_repo(tmp / "stop_repo")
            fake_runner = lambda cmd, **_kw: subprocess.CompletedProcess(
                cmd, 0, json.dumps({"slots": [{"slot_id": "slot-9", "holder": chain[0], "state": "active"}]}), ""
            )
            with mock.patch.dict(os.environ, _clean_env(state_dir, tmp), clear=True):
                stop_res = guard_mod.evaluate_hook({"conversationId": chain[8], "cwd": str(repo), "transcriptPath": str(tp_cur), "fullyIdle": True}, runner=fake_runner)
            self.assertEqual(stop_res.get("decision"), "continue")
            r_hash = hashlib.sha256(chain[0].encode()).hexdigest()
            self.assertTrue((state_dir / "stop-retries" / f"{r_hash}--slot-9.json").is_file())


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

                # Local .delivery-gate/** edit in Layer B prompts with force_ask.
                ask_cfg = guard_mod.evaluate_hook({
                    "conversationId": "sub-wf-1",
                    "cwd": str(repo),
                    "transcriptPath": str(sub_tp),
                    "toolCall": {"name": "mcp_delivery-gate-rw_slot_write", "args": {"slot": "slot-1", "path": ".delivery-gate/config.json", "content": "{}"}},
                })
                self.assertEqual(ask_cfg["decision"], "force_ask", ask_cfg)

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

                from runtime import cli as core_cli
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
