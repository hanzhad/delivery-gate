"""Black-box acceptance and regression tests for Slice S6 guard and MCP engines."""
from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from adapters.forges.github import GitHubForge
from adapters.workspaces.dev_slots import DevSlotsWorkspace
from adapters.workspaces.local_worktree import LocalWorktreeWorkspace
from core import config as cfg_mod, guard_engine as ge, mcp_engine as mcp
from core.models import (
    ChangedFile,
    CheckResult,
    CodeownersSnapshot,
    CommandGuardRule,
    ForgeConfig,
    GateOverride,
    GatePolicy,
    GuardDecision,
    PRSnapshot,
    ProjectConfig,
    ReviewerConfig,
    ReviewRecord,
    SizePolicy,
    StagingRecord,
    WorkspaceConfig,
    WorkspaceLease,
)
from core.state_store import StateStore, StateStoreError

SHA_40 = "a" * 40
SHA_64 = "ab" * 32
ALT_64 = "cd" * 32
FILE_SHA = "11" * 32
NEW_SHA = "22" * 32


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _future_iso(hours: int = 2) -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat().replace("+00:00", "Z")


def _past_iso(hours: int = 2) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat().replace("+00:00", "Z")


def _make_config(
    root: Path,
    *,
    pr_gate_required: bool = True,
    size: SizePolicy | None = None,
    overrides: tuple[GateOverride, ...] = (),
    reviewers: tuple[ReviewerConfig, ...] = (),
    workspace_options: dict[str, str] | None = None,
) -> ProjectConfig:
    return ProjectConfig(
        version=1,
        kind="repo",
        project_root=root,
        workspace=WorkspaceConfig(kind="local-worktree", options=workspace_options or {}),
        forge=ForgeConfig(kind="github", repo="acme/example", default_branch="main"),
        gates=GatePolicy(
            pr_gate_required=pr_gate_required,
            ci_required=False,
            linter_required=False,
            reviewers=reviewers,
            size=size or SizePolicy(),
        ),
        overrides=overrides,
    )


class _FakeWorkspace:
    def __init__(
        self,
        *,
        diff_text: str = "",
        files: dict[str, dict[str, str]] | None = None,
        leases: tuple[WorkspaceLease, ...] = (),
        raise_on_write: Exception | None = None,
    ) -> None:
        self.diff_text = diff_text
        self.files: dict[str, dict[str, str]] = files or {"@main": {}, "slot-1": {}}
        self.leases = leases
        self.raise_on_write = raise_on_write
        self.calls: list[tuple[str, tuple[object, ...]]] = []

    def fs_read(self, project_root: Path, workspace_id: str, path: str, *, offset_line: int = 1, limit_lines: int = 400) -> dict[str, object]:
        self.calls.append(("fs_read", (workspace_id, path)))
        bucket = self.files.get(workspace_id, {})
        if path not in bucket:
            raise FileNotFoundError(path)
        content = bucket[path]
        return {
            "ok": True,
            "path": path,
            "content": content,
            "sha256": _sha256(content),
            "total_lines": len(content.splitlines()),
        }

    def fs_grep(self, project_root: Path, workspace_id: str, pattern: str, *, path: str | None = None) -> dict[str, object]:
        self.calls.append(("fs_grep", (workspace_id, pattern, path)))
        return {"ok": True, "matches": [{"path": "src/app.py", "line": 1, "text": pattern}], "truncated": False}

    def fs_glob(self, project_root: Path, workspace_id: str, pattern: str) -> dict[str, object]:
        self.calls.append(("fs_glob", (workspace_id, pattern)))
        return {"ok": True, "paths": ["src/app.py"], "truncated": False}

    def fs_diff(self, project_root: Path, workspace_id: str, *, base_ref: str | None = None) -> dict[str, object]:
        self.calls.append(("fs_diff", (workspace_id, base_ref)))
        return {"ok": True, "diff": self.diff_text, "truncated": False}

    def fs_write(self, project_root: Path, workspace_id: str, path: str, content: str, *, expected_sha256: str | None = None) -> dict[str, object]:
        self.calls.append(("fs_write", (workspace_id, path, expected_sha256)))
        if self.raise_on_write is not None:
            raise self.raise_on_write
        self.files.setdefault(workspace_id, {})[path] = content
        return {"ok": True, "path": path, "sha256": _sha256(content), "bytes": len(content.encode("utf-8"))}

    def fs_edit(self, project_root: Path, workspace_id: str, path: str, edits: list[dict[str, object]], *, expected_sha256: str | None = None) -> dict[str, object]:
        self.calls.append(("fs_edit", (workspace_id, path, expected_sha256)))
        if self.raise_on_write is not None:
            raise self.raise_on_write
        cur = self.files.get(workspace_id, {}).get(path, "")
        for item in edits:
            old, new = str(item["old_string"]), str(item["new_string"])
            cur = cur.replace(old, new) if item.get("replace_all") else cur.replace(old, new, 1)
        self.files.setdefault(workspace_id, {})[path] = cur
        return {"ok": True, "path": path, "sha256": _sha256(cur), "replacements": len(edits)}

    def status(self, project_root: Path, workspace_id: str | None = None) -> tuple[WorkspaceLease, ...]:
        self.calls.append(("status", (workspace_id,)))
        if not workspace_id:
            return self.leases
        return tuple(w for w in self.leases if w.workspace_id == workspace_id)

    def verify_session_lease(self, project_root: Path, head_ref: str, session_id: str) -> bool:
        return True


class _FakeForge:
    def __init__(self, snapshot: PRSnapshot) -> None:
        self._snapshot = snapshot

    def fetch_pr_snapshot(self, repo: str, pr_number: int) -> PRSnapshot:
        return self._snapshot

    def find_open_prs_by_head(self, repo: str, head_ref: str) -> tuple[PRSnapshot, ...]:
        return ()

    def fetch_codeowners(self, repo: str, default_branch: str) -> CodeownersSnapshot:
        return CodeownersSnapshot("ok", ())


class GuardEngineTests(unittest.TestCase):
    def test_guard_unwraps_positional_interpreters(self) -> None:
        cases = (
            ("bash pr-gate.sh 42", ("pr-gate", "42")),
            ("sh -e /usr/local/bin/pr-gate.sh --version", ("/usr/local/bin/pr-gate", "--version")),
            ("dash -- pr-gate.cmd status", ("pr-gate", "status")),
            ("zsh -x script.ps1 arg", ("script", "arg")),
            ("python3 scripts/install-antigravity.py --check", ("scripts/install-antigravity", "--check")),
            ("python3.11 /opt/tools/install-antigravity.py --dry-run", ("/opt/tools/install-antigravity", "--dry-run")),
            ("env FOO=1 -u BAR -C /tmp bash -c 'gh.exe pr merge 1'", ("gh", "pr", "merge", "1")),
            ("env -S 'python3 -m core.cli diff-check'", ("pr-gate", "diff-check")),
            ("pwsh -NoProfile -Command 'gh pr merge 1'", ("gh", "pr", "merge", "1")),
            ("powershell -ExecutionPolicy Bypass -File tool.bat --flag", ("tool", "--flag")),
            ("cmd /c gh.exe pr close 5", ("gh", "pr", "close", "5")),
        )
        for cmd, expected in cases:
            with self.subTest(cmd=cmd):
                self.assertEqual(ge.unwrap_command_tokens(cmd), expected)

        seen_views: list[tuple[str, ...]] = []

        def _capture_install(_tool: str, tokens) -> GuardDecision | None:
            seen_views.append(tuple(tokens))
            if any(t.endswith("scripts/install-antigravity.py") for t in tokens):
                return GuardDecision("ask", "installer matched full path")
            return None

        dec = ge.evaluate_pre_tool(
            "run_command",
            {"CommandLine": "env DEBUG=1 python3.11 scripts/install-antigravity.py --check"},
            ge.GuardContext(session_id="sess-1"),
            adapter_rules=(CommandGuardRule("installer-path", _capture_install),),
        )
        self.assertEqual(dec.action, "ask")
        self.assertIn("installer matched full path", dec.reason)
        self.assertTrue(any("scripts/install-antigravity.py" in v for v in seen_views))

    def test_integration_with_real_forge_and_workspace_guard_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "projects" / "ws" / "repo"
            state_dir = Path(tmp) / "state"
            wt_dir = state_dir / "worktrees"
            root.mkdir(parents=True)
            cfg = _make_config(root, workspace_options={"worktrees_dir": str(wt_dir)})
            forge = GitHubForge()
            dev_slots = DevSlotsWorkspace(projects_root=str(Path(tmp)/"projects"))
            local_wt = LocalWorktreeWorkspace(config=cfg, state_dir=state_dir, worktrees_dir=wt_dir)
            rules = (*forge.guard_rules(), *dev_slots.guard_rules(), *local_wt.guard_rules())
            ctx = ge.GuardContext(session_id="sess-xyz", project_root=root, state_dir=state_dir)

            for blocked_merge in (
                "bash -c 'gh pr merge 1'",
                "pwsh -Command 'echo ok; gh pr merge 1'",
                'powershell -Command "echo ok; gh pr merge 1"',
            ):
                with self.subTest(blocked_merge=blocked_merge):
                    self.assertEqual(
                        ge.evaluate_pre_tool("run_command", {"CommandLine": blocked_merge}, ctx, adapter_rules=rules).action,
                        "deny",
                    )
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "run_command",
                    {"CommandLine": f"pwsh -Command 'gh.exe pr merge 1 --match-head-commit {SHA_40}'"},
                    ctx,
                    adapter_rules=rules,
                ).action,
                "ask",
            )
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "run_command",
                    {"CommandLine": f"gh pr merge 1 --match-head-commit {SHA_40} --admin"},
                    ctx,
                    adapter_rules=rules,
                ).action,
                "deny",
            )
            with mock.patch.dict(os.environ, {"PR_GATE_SESSION_ID": "sess-xyz"}, clear=False):
                acq = ge.evaluate_pre_tool(
                    "run_command",
                    {"CommandLine": "env FOO=1 dev-container acquire --for s6-test"},
                    ctx,
                    adapter_rules=rules,
                )
            self.assertEqual(acq.action, "rewrite")
            self.assertIn("--as 's6-test [sess-xyz]'", acq.rewritten_command or "")
            self.assertEqual(
                ge.evaluate_pre_tool("run_command", {"CommandLine": "dev-container release slot-1 --for a --discard"}, ctx, adapter_rules=rules).action,
                "ask",
            )
            self.assertEqual(
                ge.evaluate_pre_tool("write_file", {"TargetFile": str(root / "core" / "x.py")}, ctx, adapter_rules=rules).action,
                "deny",
            )
            self.assertEqual(
                ge.evaluate_pre_tool("write_file", {"Path": str(root / "core" / "x.py")}, ctx, adapter_rules=rules).action,
                "deny",
            )
            self.assertEqual(
                ge.evaluate_pre_tool("write_file", {"TargetFile": str(wt_dir / "wt-1" / "core" / "x.py")}, ctx, adapter_rules=rules).action,
                "allow",
            )

    def test_asymmetric_overrides_and_session_ownership(self) -> None:
        ctx = ge.GuardContext(session_id="owner-sess-1")
        rewrite_cmds = (
            "pr-gate 42",
            "delivery-gate 42",
            "bash delivery-gate.sh config get --format json",
            "bash pr-gate.sh config get --format json",
            "python3 -m core.cli workspace acquire --holder dev",
            "pr-gate workspace resume --slot slot-1 --holder dev",
        )
        for cmd in rewrite_cmds:
            with self.subTest(rewrite=cmd):
                dec = ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx)
                self.assertEqual(dec.action, "rewrite")
                self.assertTrue((dec.rewritten_command or "").endswith("--session owner-sess-1"))

        for foreign_cmd in (
            "pr-gate 42 --session foreign-sess",
            "delivery-gate 42 --session foreign-sess",
            "pr-gate config get --session=foreign-sess",
            "pr-gate override add --session foreign-sess --id o1",
            "pr-gate workspace acquire --holder dev --session foreign-sess",
        ):
            with self.subTest(foreign=foreign_cmd):
                dec = ge.evaluate_pre_tool("run_command", {"CommandLine": foreign_cmd}, ctx)
                self.assertEqual(dec.action, "deny")
                self.assertIn("foreign --session", dec.reason)

        own_ok = ge.evaluate_pre_tool("run_command", {"CommandLine": "pr-gate 42 --session owner-sess-1"}, ctx)
        self.assertEqual(own_ok.action, "allow")

        for ask_cmd in (
            "pr-gate config set --key gates.ci_required --value false",
            "delivery-gate config set --key gates.ci_required --value false",
            "pr-gate override add --id ovr1 --session owner-sess-1 --gates '{}' --reason fix",
            "pr-gate override clear --id ovr1",
            "pr-gate breaker clear --repo acme/example --pr 1",
        ):
            with self.subTest(ask_cmd=ask_cmd):
                self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": ask_cmd}, ctx).action, "ask")

        for mcp_tool in ("gate_config_set", "gate_override_set", "mcp_pr-gate-rw__gate_override_set", "mcp_delivery-gate-rw__gate_override_set"):
            with self.subTest(mcp_tool=mcp_tool):
                self.assertEqual(ge.evaluate_pre_tool(mcp_tool, {}, ctx).action, "ask")

    def test_perimeter_and_nested_workspace_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "gate-state"
            root = Path(tmp) / "ws" / "repo"
            root.mkdir(parents=True)
            StateStore(state_dir).save_staging(
                StagingRecord(1, "acme/example", "feat/wave-s6", "main", SHA_40, SHA_40)
            )
            home_dir = Path(tmp) / "dg-home"
            dg_state = home_dir / "state"
            ctx = ge.GuardContext(
                session_id="sess-p",
                project_root=root,
                state_dir=state_dir,
                staging_branches=("feat/direct-stage",),
                protected_paths=(".github/workflows/**", "secrets/prod.key"),
                home_dir=home_dir,
            )

            deny_cases = (
                ("write_file", {"TargetFile": str(root / ".handbook" / "config.json")}),
                ("write_file", {"TargetFile": str(root / ".delivery-gate" / "config.json")}),
                ("slot_write", {"path": ".delivery-gate/config.json"}),
                ("run_command", {"CommandLine": "rm -f .delivery-gate/config.json"}),
                ("write_file", {"TargetFile": str(home_dir / "apps" / "custom.py")}),
                ("write_file", {"TargetFile": str(home_dir / "presets" / "p.json")}),
                ("run_command", {"CommandLine": "touch $DELIVERY_GATE_HOME/apps/evil.py"}),
                ("write_file", {"TargetFile": "~/.delivery-gate/presets/p.json"}),
                ("slot_write", {"path": ".handbook/override.json"}),
                ("run_command", {"CommandLine": "rm -f .handbook/config.json"}),
                ("run_command", {"CommandLine": "echo '{}' > .handbook/config.json"}),
                ("write_file", {"TargetFile": str(state_dir / "gate-receipts" / "r.json")}),
                ("run_command", {"CommandLine": "touch $PR_GATE_STATE_DIR/tamper.json"}),
                ("edit_file", {"TargetFile": "~/.ssh/authorized_keys"}),
                ("run_command", {"CommandLine": "cp /tmp/k /home/user/.ssh/id_rsa"}),
                ("write_file", {"Path": str(root / ".handbook" / "config.json")}),
                ("edit_file", {"Path": str(root / ".handbook" / "config.json")}),
                ("write_file", {"TargetFile": str(root / ".github" / "workflows" / "ci.yml")}),
                ("write_file", {"Path": str(root / ".github" / "workflows" / "ci.yml")}),
                ("edit_file", {"Path": str(root / ".github" / "workflows" / "ci.yml")}),
                ("write_file", {"TargetFile": str(state_dir / "worktrees" / "acme__example" / "wt-1" / ".github" / "workflows" / "ci.yml")}),
                ("edit_file", {"Path": str(state_dir / "worktrees" / "acme__example" / "wt-1" / ".github" / "workflows" / "ci.yml")}),
                ("run_command", {"CommandLine": "chmod 600 secrets/prod.key"}),
                ("run_command", {"CommandLine": "git push origin feat/direct-stage"}),
                ("run_command", {"CommandLine": "git push origin HEAD:feat/wave-s6"}),
                ("run_command", {"CommandLine": "git push -u origin +HEAD:refs/heads/feat/wave-s6"}),
                ("run_command", {"CommandLine": "git -C /tmp/wt push -u origin feat/direct-stage"}),
            )
            for tool, args in deny_cases:
                with self.subTest(tool=tool, args=args):
                    self.assertEqual(ge.evaluate_pre_tool(tool, args, ctx).action, "deny")

            allow_cases = (
                ("slot_read", {"path": ".handbook/config.json"}),
                ("slot_read", {"path": ".delivery-gate/config.json"}),
                ("run_command", {"CommandLine": "cat ~/.ssh/known_hosts"}),
                ("run_command", {"CommandLine": "git push -u origin feat/worker-branch"}),
                ("write_file", {"Path": str(state_dir / "worktrees" / "acme__example" / "wt-1" / "core" / "app.py")}),
            )
            for tool, args in allow_cases:
                with self.subTest(allow_tool=tool, args=args):
                    self.assertEqual(ge.evaluate_pre_tool(tool, args, ctx).action, "allow")
            ctx_n = ge.GuardContext(session_id="sess-n", project_root=root, state_dir=dg_state, home_dir=home_dir)
            self.assertEqual(ge.evaluate_pre_tool("write_file", {"Path": str(dg_state / "worktrees" / "acme__example" / "wt-1" / "core" / "app.py")}, ctx_n).action, "allow")
            self.assertEqual(ge.evaluate_pre_tool("write_file", {"Path": str(dg_state / "worktrees" / "acme__example" / "wt-1" / ".delivery-gate" / "config.json")}, ctx_n).action, "deny")

    def test_staging_push_implicit_refspecs_and_branch_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            for args in (
                ("init", "-b", "feat/direct-stage"),
                ("config", "user.name", "Test User"),
                ("config", "user.email", "user@example.com"),
            ):
                subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
            (repo / "README.md").write_text("hi\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

            ctx_stage = ge.GuardContext(session_id="sess-push", cwd=repo, staging_branches=("feat/direct-stage",))
            for cmd in (
                "git push",
                "git push origin",
                "git push -u origin",
                "git push origin HEAD",
                "git push --all origin",
                "git push --mirror origin",
                "git push --tags origin",
                f"git -C {repo} push origin",
            ):
                with self.subTest(stage_deny=cmd):
                    self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx_stage).action, "deny")

            subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/worker"], check=True, capture_output=True)
            for cmd in ("git push origin", "git push origin HEAD"):
                with self.subTest(worker_allow=cmd):
                    self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx_stage).action, "allow")
            for cmd in (
                "git push --all origin",
                "git push origin HEAD:feat/direct-stage",
                "git push origin :",
                "git push origin 'refs/heads/*:refs/heads/*'",
                "git push origin '+refs/heads/*:refs/heads/*'",
                "git push origin 'feat/direct-?'",
                "git push origin 'feat/direct-[s]tage'",
            ):
                with self.subTest(worker_deny=cmd):
                    self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx_stage).action, "deny")

            ctx_no_cwd = ge.GuardContext(session_id="sess-push", cwd=None, staging_branches=("feat/direct-stage",))
            for cmd in ("git push", "git push origin"):
                with self.subTest(no_cwd_ask=cmd):
                    self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx_no_cwd).action, "ask")

    def test_coordinator_barrier_and_15s_config_cache_ttl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            state_dir = Path(tmp) / "state"
            wt_dir = Path(tmp) / "worktrees"
            root.mkdir(parents=True)
            cfg_locked = _make_config(root, pr_gate_required=True, workspace_options={"worktrees_dir": str(wt_dir)})
            sess_hash = _sha256("coord-sess")
            cfg_unlocked = _make_config(
                root,
                pr_gate_required=True,
                overrides=(
                    GateOverride(
                        id="ovr-coord",
                        scope={"session": "coord-sess"},
                        gates={"pr_gate_required": False},
                        reason="owner unlocked",
                        expires_at=_future_iso(),
                        session_sha256=sess_hash,
                    ),
                ),
            )
            cfg_expired = _make_config(
                root,
                pr_gate_required=True,
                overrides=(
                    GateOverride(
                        id="ovr-old",
                        scope={"session": "coord-sess"},
                        gates={"pr_gate_required": False},
                        reason="expired",
                        expires_at=_past_iso(),
                        session_sha256=sess_hash,
                    ),
                ),
            )

            ctx = ge.GuardContext(
                session_id="coord-sess",
                is_coordinator=True,
                project_root=root,
                state_dir=state_dir,
                config_cache_ttl=15.0,
            )

            blocked_calls = (
                ("slot_write", {"slot": "slot-1", "path": "src/a.py", "content": "x"}),
                ("slot_edit", {"slot": "slot-1", "path": "src/a.py", "edits": []}),
                ("call_mcp_tool", {"ToolName": "slot_write", "Arguments": {"slot": "slot-1", "path": "a.py", "content": "x"}}),
                ("run_command", {"CommandLine": "pr-gate workspace run --slot slot-1 -- rm -f src/a.py"}),
                ("run_command", {"CommandLine": "pr-gate workspace run --slot slot-1 -- git commit -m x"}),
                ("write_file", {"TargetFile": str(root / "src" / "a.py")}),
                ("write_file", {"Path": str(root / "src" / "a.py")}),
                ("edit_file", {"TargetFile": str(wt_dir / "wt-1" / "src" / "a.py")}),
                ("edit_file", {"Path": str(wt_dir / "wt-1" / "src" / "a.py")}),
                ("write_to_file", {"AbsolutePath": str(root / "src" / "a.py")}),
                ("replace_file_content", {"TargetFile": str(root / "src" / "a.py")}),
                ("multi_replace_file_content", {"TargetFile": str(root / "src" / "a.py")}),
            )
            def _load_locked(_r: Path) -> ProjectConfig:
                return cfg_locked

            def _load_unlocked(_r: Path) -> ProjectConfig:
                return cfg_unlocked

            def _load_expired(_r: Path) -> ProjectConfig:
                return cfg_expired

            for tool, args in blocked_calls:
                with self.subTest(blocked=tool):
                    dec = ge.evaluate_pre_tool(tool, args, ctx, config_loader=_load_locked)
                    self.assertEqual(dec.action, "deny")
                    self.assertEqual(dec.reason, "coordinator barrier")

            self.assertEqual(
                ge.evaluate_pre_tool(
                    "run_command",
                    {"CommandLine": "pr-gate workspace run --slot slot-1 -- python3 -m unittest"},
                    ctx,
                    config_loader=_load_locked,
                ).action,
                "allow",
            )
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "write_file",
                    {"TargetFile": str(Path(tmp) / "scratch.txt")},
                    ctx,
                    config_loader=_load_locked,
                ).action,
                "allow",
            )
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "write_file",
                    {"TargetFile": str(root / "src" / "a.py")},
                    ctx,
                    config_loader=_load_expired,
                ).action,
                "deny",
            )
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "slot_write",
                    {"slot": "slot-1", "path": "src/a.py", "content": "x"},
                    ge.GuardContext(session_id="other-sess", is_coordinator=True, project_root=root, state_dir=state_dir),
                    config_loader=_load_unlocked,
                ).action,
                "deny",
            )
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "slot_write",
                    {"slot": "slot-1", "path": "src/a.py", "content": "x"},
                    ctx,
                    config_loader=_load_unlocked,
                ).action,
                "allow",
            )

            configs = [cfg_locked, cfg_unlocked]
            loads = 0

            def _ttl_loader(_root: Path) -> ProjectConfig:
                nonlocal loads
                loads += 1
                return configs[min(loads - 1, len(configs) - 1)]

            now_box = [1000.0]
            with mock.patch("core.guard_engine.time.monotonic", side_effect=lambda: now_box[0]):
                self.assertEqual(ge.evaluate_pre_tool("slot_write", {"path": "a.py"}, ctx, config_loader=_ttl_loader).action, "deny")
                now_box[0] = 1010.0
                self.assertEqual(ge.evaluate_pre_tool("slot_write", {"path": "a.py"}, ctx, config_loader=_ttl_loader).action, "deny")
                self.assertEqual(loads, 1)
                now_box[0] = 1016.0
                self.assertEqual(ge.evaluate_pre_tool("slot_write", {"path": "a.py"}, ctx, config_loader=_ttl_loader).action, "allow")
                self.assertEqual(loads, 2)

    def test_evaluate_stop_open_lease_retry_cap_and_exemptions(self) -> None:
        retries: dict[tuple[str, str], int] = {}
        open_events = (ge.SessionLeaseEvent("slot-1", "acquire"),)

        for attempt in (1, 2, 3):
            dec = ge.evaluate_stop("sess-1", open_events, retry_counts=retries, head_sha=SHA_40, max_retries=3)
            self.assertEqual(dec.action, "deny")
            self.assertIn(f"({attempt}/3)", dec.reason)
        self.assertEqual(retries[("slot-1", SHA_40)], 3)

        fourth = ge.evaluate_stop("sess-1", open_events, retry_counts=retries, head_sha=SHA_40, max_retries=3)
        self.assertEqual(fourth.action, "allow")

        new_sha_dec = ge.evaluate_stop("sess-1", open_events, retry_counts=retries, head_sha="b" * 40, max_retries=3)
        self.assertEqual(new_sha_dec.action, "deny")

        exempt_streams = (
            (),
            (ge.SessionLeaseEvent("slot-1", "acquire"), ge.SessionLeaseEvent("slot-1", "release")),
            (ge.SessionLeaseEvent("slot-2", "resume"), ge.SessionLeaseEvent("slot-2", "park")),
            (ge.SessionLeaseEvent("slot-3", "acquire", stop_status="CIRCUIT_BREAKER"),),
            (ge.SessionLeaseEvent("slot-4", "resume", stop_status="SLICE_TOO_LARGE"),),
            (ge.SessionLeaseEvent("slot-5", "acquire"), ge.SessionLeaseEvent("slot-5", "status", stop_status="NEEDS_META")),
        )
        for idx, evs in enumerate(exempt_streams):
            with self.subTest(case=idx):
                local_retries: dict[tuple[str, str], int] = {}
                dec = ge.evaluate_stop("sess-1", evs, retry_counts=local_retries, head_sha=SHA_40)
                self.assertEqual(dec.action, "allow")
                self.assertEqual(local_retries, {})

    def test_root_session_id_context_and_session_root_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            state_dir = Path(tmp) / "state"
            root.mkdir()
            # effective_root = root_session_id or session_id in _cpg and _cblk.
            ctx = ge.GuardContext(session_id="worker-1", root_session_id="root-1", is_coordinator=True, project_root=root, state_dir=state_dir)
            rw_pg = ge.evaluate_pre_tool("run_command", {"CommandLine": "pr-gate 42"}, ctx)
            self.assertEqual(rw_pg.action, "rewrite")
            self.assertTrue((rw_pg.rewritten_command or "").endswith("--session root-1"))
            self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": "pr-gate 42 --session root-1"}, ctx).action, "allow")
            self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": "pr-gate 42 --session worker-1"}, ctx).action, "deny")

            cfg_worker_only = _make_config(root, overrides=(GateOverride(id="o-w", scope={"repo": "acme/example"}, gates={"pr_gate_required": False}, reason="w", expires_at=_future_iso(), session_sha256=_sha256("worker-1")),))
            cfg_root_ok = _make_config(root, overrides=(GateOverride(id="o-r", scope={"repo": "acme/example"}, gates={"pr_gate_required": False}, reason="r", expires_at=_future_iso(), session_sha256=_sha256("root-1")),))
            self.assertEqual(ge.evaluate_pre_tool("write_file", {"TargetFile": str(root / "a.py")}, ctx, config_loader=lambda _: cfg_worker_only).action, "deny")
            self.assertEqual(ge.evaluate_pre_tool("write_file", {"TargetFile": str(root / "a.py")}, ctx, config_loader=lambda _: cfg_root_ok).action, "allow")

            # CommandGuardRule supports both 2-arg and 3-arg matchers.
            seen_calls: list[tuple[str, str]] = []
            r2 = CommandGuardRule("two-arg", lambda t, v: seen_calls.append(("2", t)) or None)
            r3 = CommandGuardRule("three-arg", lambda t, v, c: seen_calls.append(("3", c.root_session_id)) or GuardDecision("ask", c.root_session_id) if "probe" in v else None)
            dec3 = ge.evaluate_pre_tool("run_command", {"CommandLine": "probe"}, ctx, adapter_rules=(r2, r3))
            self.assertEqual(dec3.action, "ask")
            self.assertEqual(dec3.reason, "root-1")
            self.assertIn(("2", "run_command"), seen_calls)
            self.assertIn(("3", "root-1"), seen_calls)

            # StateStore session-roots cache: 0600, sha256 key, corrupt & symlink rejection.
            store = StateStore(state_dir)
            saved = store.save_session_root("worker-1", "root-1")
            self.assertEqual(saved.name, f"{_sha256('worker-1')}.json")
            self.assertEqual(os.stat(saved).st_mode & 0o777, 0o600)
            self.assertEqual(store.read_session_root("worker-1"), "root-1")
            with self.assertRaises(StateStoreError):
                store.save_session_root("", "root-1")
            bad = store.session_root_path("worker-2")
            bad.write_text("{bad", encoding="utf-8")
            with self.assertRaises(StateStoreError):
                store.read_session_root("worker-2")
            bad.unlink()
            outside = Path(tmp) / "outside.json"
            outside.write_text('{"root_session_id": "evil"}', encoding="utf-8")
            bad.symlink_to(outside)
            with self.assertRaises(StateStoreError):
                store.read_session_root("worker-2")


class McpEngineTests(unittest.TestCase):
    def test_zero_lease_token_exposure_and_redaction(self) -> None:
        self.assertEqual(
            [t["name"] for t in mcp.RO_TOOLS],
            ["slot_read", "slot_grep", "slot_glob", "slot_diff", "slot_status", "pr_gate_status", "gate_config_get"],
        )
        self.assertEqual(
            [t["name"] for t in mcp.RW_TOOLS],
            ["slot_write", "slot_edit", "gate_config_set", "gate_override_set"],
        )

        for mode in ("ro", "rw"):
            srv = mcp.McpServer(mode=mode)
            schema_dump = json.dumps(srv.list_tools()).lower()
            self.assertNotIn("lease_token", schema_dump)

        ws = _FakeWorkspace(raise_on_write=RuntimeError(f"boom lease_token=rawtok secret={SHA_64}"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg = cfg_mod.write_config(
                root,
                {"version": 1, "kind": "repo", "workspace": {"kind": "local-worktree"}, "forge": {"kind": "github", "repo": "acme/example"}},
            )
            srv = mcp.McpServer(mode="rw", project_root=root, config=cfg, workspace=ws, session_id="sess-rw")

            for bad_args in (
                {"slot": "slot-1", "path": "a.py", "content": "x", "lease_token": "secret"},
                {"slot": "slot-1", "path": "a.py", "edits": [{"old_string": "a", "new_string": "b", "lease_token": "secret"}]},
                {"config": {"nested": {"LEASE_TOKEN": "secret"}}},
            ):
                res = srv.call_tool("slot_write", bad_args)
                self.assertFalse(res["ok"])
                self.assertEqual(res["code"], "FORBIDDEN_ARG")
            self.assertEqual(ws.calls, [])

            err_res = srv.call_tool("slot_write", {"slot": "slot-1", "path": "a.py", "content": "hi\n"})
            self.assertFalse(err_res["ok"])
            self.assertNotIn("rawtok", err_res["error"])
            self.assertNotIn(SHA_64, err_res["error"])
            self.assertIn("[REDACTED]", err_res["error"])

            ok_ws = _FakeWorkspace(files={"@main": {}, "slot-1": {"a.py": "hello\n"}})
            ok_srv = mcp.McpServer(mode="rw", project_root=root, config=cfg, workspace=ok_ws, session_id="sess-rw")
            read_srv = mcp.McpServer(mode="ro", project_root=root, config=cfg, workspace=ok_ws, session_id="sess-rw")
            r_res = read_srv.call_tool("slot_read", {"slot": "slot-1", "path": "a.py"})
            w_res = ok_srv.call_tool("slot_write", {"slot": "slot-1", "path": "b.py", "content": "bye\n"})
            o_res = ok_srv.call_tool(
                "gate_override_set",
                {"override": {"id": "ovr-s", "scope": {"session": "sess-rw"}, "gates": {"task_required": False}, "reason": "ok", "expires_at": _future_iso()}},
            )
            self.assertRegex(r_res["sha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(w_res["sha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(o_res["override"]["session_sha256"], r"^[0-9a-f]{64}$")

    def test_slice_too_large_guard_and_tool_dispatch(self) -> None:
        base_diff = "\n".join([
            "diff --git a/src/app.py b/src/app.py",
            "--- a/src/app.py",
            "+++ b/src/app.py",
            "@@ -1 +1,6 @@",
            " line0",
            "+line1",
            "+line2",
            "+line3",
            "+line4",
            "+line5",
        ]) + "\n"
        existing = "line0\nline1\nline2\nline3\nline4\nline5\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            state_dir = Path(tmp) / "state"
            root.mkdir()
            size = SizePolicy(max_prod_lines=5, max_prod_bytes=4096, max_test_lines=20, max_test_bytes=4096)
            cfg = _make_config(root, size=size)
            ws = _FakeWorkspace(
                diff_text=base_diff,
                files={"@main": {"src/app.py": "line0\n"}, "slot-1": {"src/app.py": existing}},
                leases=(WorkspaceLease("slot-1", root, "agent", _sha256("s1"), "feat/s6"),),
            )
            rw = mcp.McpServer(mode="rw", project_root=root, config=cfg, workspace=ws, session_id="s1")

            blocked_write = rw.call_tool(
                "slot_write",
                {"slot": "slot-1", "path": "src/new.py", "content": "a = 1\nb = 2\n"},
            )
            self.assertFalse(blocked_write["ok"])
            self.assertEqual(blocked_write["code"], "SLICE_TOO_LARGE")
            self.assertEqual(blocked_write["bucket"], "prod")
            self.assertEqual(blocked_write["current_lines"], 5)
            self.assertEqual(blocked_write["attempted_delta_lines"], 2)
            self.assertEqual(blocked_write["limit_lines"], 5)
            self.assertTrue(any(f["path"] == "src/app.py" for f in blocked_write["top_files"]))
            self.assertFalse(any(c[0] == "fs_write" for c in ws.calls))

            blocked_edit = rw.call_tool(
                "slot_edit",
                {"slot": "slot-1", "path": "src/app.py", "edits": [{"old_string": "line5", "new_string": "line5\nline6"}]},
            )
            self.assertFalse(blocked_edit["ok"])
            self.assertEqual(blocked_edit["code"], "SLICE_TOO_LARGE")
            self.assertFalse(any(c[0] == "fs_edit" for c in ws.calls))

            reduced = rw.call_tool(
                "slot_edit",
                {"slot": "slot-1", "path": "src/app.py", "edits": [{"old_string": "line3\nline4\nline5\n", "new_string": "line3\n"}]},
            )
            self.assertTrue(reduced["ok"])
            self.assertTrue(any(c[0] == "fs_edit" for c in ws.calls))

            test_bucket_ok = rw.call_tool(
                "slot_write",
                {"slot": "slot-1", "path": "tests/test_ok.py", "content": "def test_x():\n    assert True\n"},
            )
            self.assertTrue(test_bucket_ok["ok"])

            main_deny = rw.call_tool("slot_write", {"slot": "@main", "path": "src/app.py", "content": "x\n"})
            self.assertFalse(main_deny["ok"])
            self.assertIn("read-only", main_deny["error"])

            snap = PRSnapshot(
                repo="acme/example",
                number=7,
                state="OPEN",
                is_draft=False,
                mergeable="MERGEABLE",
                head_ref="feat/s6",
                head_sha=SHA_40,
                base_ref="main",
                base_sha="0" * 40,
                title="s6",
                body="<!-- EXECUTORS:START -->\n- implementer: s6 [a]\n<!-- EXECUTORS:END -->",
                author="alice",
                changed_files=(ChangedFile("src/app.py", 1, 0, 8),),
                checks=(CheckResult("unit", "completed", "success"),),
            )
            ro = mcp.McpServer(
                mode="ro",
                project_root=root,
                config=cfg,
                workspace=ws,
                forge=_FakeForge(snap),
                state=StateStore(state_dir),
                session_id="s1",
            )
            self.assertEqual(next(t for t in ro.list_tools() if t["name"] == "slot_diff")["inputSchema"]["properties"]["slot"]["default"], "@main")
            diff_res = ro.call_tool("slot_diff", {})
            self.assertTrue(diff_res["ok"])
            self.assertEqual(ws.calls[-1], ("fs_diff", ("@main", None)))
            self.assertTrue(ro.call_tool("slot_grep", {"pattern": "line"})["ok"])
            self.assertTrue(ro.call_tool("slot_glob", {"pattern": "*.py"})["ok"])
            self.assertTrue(ro.call_tool("slot_status", {})["ok"])
            self.assertTrue(ro.call_tool("gate_config_get", {})["ok"])
            pr_res = ro.call_tool("pr_gate_status", {"pr": 7})
            self.assertEqual(pr_res["status"], "OK")

            cfg_set = rw.call_tool(
                "gate_config_set",
                {"config": {"version": 1, "kind": "repo", "workspace": {"kind": "local-worktree"}, "forge": {"kind": "github", "repo": "acme/example"}}},
            )
            self.assertTrue(cfg_set["ok"])

    def test_serve_stdio_content_length_and_ndjson(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg = _make_config(root)
            ws = _FakeWorkspace(files={"@main": {"README.md": "hi\n"}, "slot-1": {}})
            srv = mcp.McpServer(mode="ro", project_root=root, config=cfg, workspace=ws)

            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "slot_read", "arguments": {"path": "README.md"}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "slot_read", "arguments": {"path": "README.md", "lease_token": "bad"}}},
                {"jsonrpc": "2.0", "id": 6, "method": "unknown/method"},
            ]

            framed_in = io.BytesIO(
                b"".join(
                    f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
                    for body in (json.dumps(r).encode("utf-8") for r in reqs)
                )
            )
            framed_out = io.BytesIO()
            self.assertEqual(mcp.serve_stdio("ro", server=srv, stdin=framed_in, stdout=framed_out), 0)

            framed_out.seek(0)
            parsed_framed: list[dict[str, object]] = []
            while True:
                line = framed_out.readline()
                if not line:
                    break
                if not line.strip():
                    continue
                self.assertTrue(line.startswith(b"Content-Length:"))
                n = int(line.split(b":", 1)[1].strip())
                self.assertEqual(framed_out.readline(), b"\r\n")
                parsed_framed.append(json.loads(framed_out.read(n).decode("utf-8")))
            self.assertEqual([m["id"] for m in parsed_framed], [1, 2, 3, 4, 5, 6])
            self.assertEqual(parsed_framed[0]["result"]["serverInfo"]["name"], "delivery-gate-ro")
            self.assertEqual(len(parsed_framed[2]["result"]["tools"]), 7)
            self.assertFalse(parsed_framed[3]["result"]["isError"])
            self.assertTrue(parsed_framed[4]["result"]["isError"])
            self.assertEqual(parsed_framed[5]["error"]["code"], -32601)

            nd_in = io.StringIO("".join(json.dumps(r) + "\n" for r in reqs[:4]))
            nd_out = io.StringIO()
            self.assertEqual(mcp.serve_stdio("ro", server=srv, stdin=nd_in, stdout=nd_out), 0)
            nd_msgs = [json.loads(line) for line in nd_out.getvalue().splitlines() if line.strip()]
            self.assertEqual([m["id"] for m in nd_msgs], [1, 2, 3])
            self.assertEqual(nd_msgs[1]["result"], {})


if __name__ == "__main__":
    unittest.main()
