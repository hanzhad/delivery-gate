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
    MergeOutcome,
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
    def __init__(
        self,
        snapshot: PRSnapshot,
        *,
        codeowners: CodeownersSnapshot | None = None,
        merge_outcome: MergeOutcome | None = None,
        fetch_error: Exception | None = None,
    ) -> None:
        self._snapshot = snapshot
        self._codeowners = codeowners or CodeownersSnapshot("ok", ())
        self._merge_outcome = merge_outcome or MergeOutcome(True, SHA_40)
        self._fetch_error = fetch_error
        self.calls: list[tuple[str, tuple[object, ...]]] = []
        self.merge_calls: list[tuple[str, int, str]] = []

    def fetch_pr_snapshot(self, repo: str, pr_number: int) -> PRSnapshot:
        self.calls.append(("fetch_pr_snapshot", (repo, pr_number)))
        if self._fetch_error is not None:
            raise self._fetch_error
        return self._snapshot

    def find_open_prs_by_head(self, repo: str, head_ref: str) -> tuple[PRSnapshot, ...]:
        return ()

    def compare_commits(self, repo: str, base_oid: str, head_oid: str) -> tuple[ChangedFile, ...]:
        return ()

    def fetch_codeowners(self, repo: str, default_branch: str) -> CodeownersSnapshot:
        return self._codeowners

    def post_comment(self, repo: str, pr_number: int, body: str) -> None:
        self.calls.append(("post_comment", (repo, pr_number, body)))

    def squash_merge(self, repo: str, pr_number: int, expected_head_sha: str) -> MergeOutcome:
        self.merge_calls.append((repo, pr_number, expected_head_sha))
        return self._merge_outcome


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


    def test_structured_mcp_unwrapping_and_json_arguments(self) -> None:
        """GuardEngine unwraps call_mcp_tool (dict/JSON string) and mcp_* names without losing args."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg = _make_config(root, pr_gate_required=True)
            rules = DevSlotsWorkspace(projects_root="/home/user/Projects").guard_rules()
            worker_ctx = ge.GuardContext(session_id="w-1", root_session_id="r-1", is_coordinator=False, project_root=root)
            coord_ctx = ge.GuardContext(session_id="r-1", root_session_id="r-1", is_coordinator=True, project_root=root)

            # call_mcp_tool with JSON string Arguments and direct mcp_* names preserve structured args for adapter rules.
            for tool_name, tool_args in (
                ("call_mcp_tool", {"ToolName": "slot_acquire", "Arguments": json.dumps({"holder": "dev"})}),
                ("mcp_agent-dev-slots_slot_acquire", {"holder": "dev"}),
                ("mcp_agent-dev-slots__slot_acquire", {"holder": "dev"}),
            ):
                rw = ge.evaluate_pre_tool(tool_name, tool_args, worker_ctx, adapter_rules=rules)
                self.assertEqual(rw.action, "rewrite", (tool_name, rw))
                self.assertIn("r-1", rw.rewritten_command or "")

            for tool_name, tool_args in (
                ("call_mcp_tool", {"ToolName": "slot_acquire", "Arguments": json.dumps({"holder": "dev", "session": "spoof"})}),
                ("mcp_agent-dev-slots_slot_acquire", {"holder": "dev", "session": "spoof"}),
                ("mcp_agent-dev-slots__slot_acquire", {"holder": "dev", "as_owner": "dev [spoof]"}),
            ):
                self.assertEqual(ge.evaluate_pre_tool(tool_name, tool_args, worker_ctx, adapter_rules=rules).action, "deny", tool_name)

            for tool_name, tool_args in (
                ("call_mcp_tool", {"ToolName": "slot_limit_set", "Arguments": json.dumps({"session": "r-1", "limit": 2})}),
                ("mcp_agent-dev-slots_slot_evict", {"slot": "slot-1"}),
                ("mcp_agent-dev-slots__slot_release", {"slot": "slot-1", "holder": "dev", "discard": True}),
                ("call_mcp_tool", {"ToolName": "gate_config_set", "Arguments": json.dumps({"config": {}})}),
                ("mcp_delivery-gate-rw_gate_override_set", {"override": {}}),
            ):
                self.assertEqual(ge.evaluate_pre_tool(tool_name, tool_args, worker_ctx, adapter_rules=rules).action, "ask", tool_name)

            for tool_name, tool_args in (
                ("call_mcp_tool", {"ToolName": "slot_write", "Arguments": json.dumps({"slot": "slot-1", "path": "core/a.py", "content": "x"})}),
                ("mcp_agent-dev-slots_slot_write", {"slot": "slot-1", "path": "core/a.py", "content": "x"}),
                ("mcp_agent-dev-slots__slot_edit", {"slot": "slot-1", "path": "core/a.py", "edits": []}),
            ):
                self.assertEqual(
                    ge.evaluate_pre_tool(tool_name, tool_args, coord_ctx, adapter_rules=rules, config_loader=lambda _: cfg).action,
                    "deny",
                    tool_name,
                )
                self.assertEqual(
                    ge.evaluate_pre_tool(tool_name, tool_args, worker_ctx, adapter_rules=rules, config_loader=lambda _: cfg).action,
                    "allow",
                    tool_name,
                )


    def test_mcp_underscore_server_and_malformed_json_regression(self) -> None:
        """Underscore MCP server names and malformed JSON Arguments must not bypass guard rules."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg = _make_config(root, pr_gate_required=True)
            rules = DevSlotsWorkspace(projects_root="/home/user/Projects").guard_rules()
            worker_ctx = ge.GuardContext(session_id="w-1", root_session_id="r-1", is_coordinator=False, project_root=root)
            coord_ctx = ge.GuardContext(session_id="r-1", root_session_id="r-1", is_coordinator=True, project_root=root)

            # Single-underscore mcp_<server_with_underscores>_<tool> must still normalize tool name.
            self.assertEqual(
                ge.evaluate_pre_tool("mcp_agent_dev_slots_slot_write", {"slot": "slot-1", "path": "core/a.py", "content": "x"}, coord_ctx, adapter_rules=rules, config_loader=lambda _: cfg).action,
                "deny",
            )
            self.assertEqual(
                ge.evaluate_pre_tool("mcp_agent_dev_slots_slot_acquire", {"holder": "dev", "session": "spoof"}, worker_ctx, adapter_rules=rules).action,
                "deny",
            )
            self.assertEqual(
                ge.evaluate_pre_tool("mcp_delivery_gate_gate_config_set", {"config": {}}, worker_ctx, adapter_rules=rules).action,
                "ask",
            )

            # Malformed JSON Arguments string in call_mcp_tool must fail closed instead of defaulting to {}.
            self.assertEqual(
                ge.evaluate_pre_tool("call_mcp_tool", {"ToolName": "slot_release", "Arguments": '{"slot":"s1","discard":true'}, worker_ctx, adapter_rules=rules).action,
                "deny",
            )
            self.assertEqual(
                ge.evaluate_pre_tool("call_mcp_tool", {"ToolName": "slot_acquire", "Arguments": "{bad json"}, worker_ctx, adapter_rules=rules).action,
                "deny",
            )


class McpEngineTests(unittest.TestCase):
    @staticmethod
    def _git(repo: Path, *args: str) -> str:
        proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True)
        return proc.stdout.strip()

    def _init_git_repo(self, root: Path, *, max_prod_lines: int = 5) -> Path:
        subprocess.run(["git", "init", "-b", "main", str(root)], capture_output=True, text=True, check=True)
        self._git(root, "config", "user.name", "Test User")
        self._git(root, "config", "user.email", "test@example.com")
        (root / "README.md").write_text("hello\n", encoding="utf-8")
        (root / ".delivery-gate").mkdir(parents=True, exist_ok=True)
        (root / ".delivery-gate" / "config.json").write_text(
            json.dumps({
                "version": 1,
                "kind": "repo",
                "workspace": {"kind": "local-worktree"},
                "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
                "gates": {
                    "pr_gate_required": True,
                    "ci_required": False,
                    "linter_required": False,
                    "size": {"max_prod_lines": max_prod_lines, "max_prod_bytes": 4096, "max_test_lines": 20, "max_test_bytes": 4096},
                },
            }),
            encoding="utf-8",
        )
        self._git(root, "add", ".")
        self._git(root, "commit", "-m", "init")
        return root

    @staticmethod
    def _frame(reqs: list[dict[str, object]]) -> bytes:
        return b"".join(
            f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
            for body in (json.dumps(r).encode("utf-8") for r in reqs)
        )

    @staticmethod
    def _unframe(raw: bytes) -> list[dict[str, object]]:
        pos, out = 0, []
        while pos < len(raw):
            hdr_end = raw.find(b"\r\n\r\n", pos)
            assert hdr_end != -1, f"missing header terminator in {raw[pos:]!r}"
            hdr = raw[pos:hdr_end].decode("ascii")
            n = int(next(ln.split(":", 1)[1].strip() for ln in hdr.splitlines() if ln.lower().startswith("content-length:")))
            start = hdr_end + 4
            out.append(json.loads(raw[start:start + n].decode("utf-8")))
            pos = start + n
        return out

    def test_zero_lease_token_exposure_and_redaction(self) -> None:
        ro_names = [t["name"] for t in mcp.RO_TOOLS]
        rw_names = [t["name"] for t in mcp.RW_TOOLS]
        self.assertEqual(set(ro_names), {"pr_gate_status", "diff_check", "gate_config_get", "gate_app_list"})
        self.assertEqual(len(ro_names), 4)
        self.assertEqual(set(rw_names), {"pr_gate_merge", "gate_config_set", "gate_override_set"})
        self.assertEqual(len(rw_names), 3)
        self.assertFalse(any(n.startswith("slot_") for n in ro_names + rw_names))

        for mode in ("ro", "rw"):
            srv = mcp.McpServer(mode=mode)
            schema_dump = json.dumps(srv.list_tools()).lower()
            self.assertNotIn("lease_token", schema_dump)

        snap = PRSnapshot(
            repo="acme/example", number=7, state="OPEN", is_draft=False, mergeable="MERGEABLE",
            head_ref="feat/d1", head_sha=SHA_40, base_ref="main", base_sha="0" * 40,
            title="d1", body="<!-- EXECUTORS:START -->\n- a\n<!-- EXECUTORS:END -->", author="alice",
        )
        boom_forge = _FakeForge(snap, fetch_error=RuntimeError(f"boom lease_token=rawtok secret={SHA_64}"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg = cfg_mod.write_config(
                root,
                {"version": 1, "kind": "repo", "workspace": {"kind": "local-worktree"}, "forge": {"kind": "github", "repo": "acme/example"}},
            )
            ro_boom = mcp.McpServer(mode="ro", project_root=root, config=cfg, forge=boom_forge, session_id="sess-ro")
            rw_srv = mcp.McpServer(mode="rw", project_root=root, config=cfg, forge=boom_forge, session_id="sess-rw")

            for bad_args in (
                {"pr": 7, "lease_token": "secret"},
                {"config": {"nested": {"LEASE_TOKEN": "secret"}}},
                {"override": [{"lease_token": "secret"}]},
            ):
                res = rw_srv.call_tool("gate_config_set", bad_args)
                self.assertFalse(res["ok"])
                self.assertEqual(res["code"], "FORBIDDEN_ARG")
                res_ro = ro_boom.call_tool("gate_config_get", bad_args)
                self.assertFalse(res_ro["ok"])
                self.assertEqual(res_ro["code"], "FORBIDDEN_ARG")
            self.assertEqual(boom_forge.calls, [])

            # Removed slot_* tools are unknown in pure gate MCP servers.
            self.assertEqual(ro_boom.call_tool("slot_read", {"path": "README.md"})["code"], "UNKNOWN_TOOL")
            self.assertEqual(rw_srv.call_tool("slot_write", {"slot": "s1", "path": "a.py", "content": "x"})["code"], "UNKNOWN_TOOL")

            err_res = ro_boom.call_tool("pr_gate_status", {"pr": 7})
            self.assertFalse(err_res["ok"])
            self.assertNotIn("rawtok", err_res["error"])
            self.assertNotIn(SHA_64, err_res["error"])
            self.assertIn("[REDACTED]", err_res["error"])

            o_res = rw_srv.call_tool(
                "gate_override_set",
                {"override": {"id": "ovr-s", "scope": {"session": "sess-rw"}, "gates": {"task_required": False}, "reason": "ok", "expires_at": _future_iso()}},
            )
            self.assertTrue(o_res["ok"])
            self.assertRegex(o_res["override"]["session_sha256"], r"^[0-9a-f]{64}$")

    def test_pure_gate_tools_diff_check_app_list_and_pr_gate_merge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._init_git_repo(Path(tmp) / "repo", max_prod_lines=5)
            state_dir = Path(tmp) / "state"
            dg_home = Path(tmp) / "dg_home"
            dg_home.mkdir()
            cfg = cfg_mod.load_config(root)

            # Build small branch commit (3 lines <= 5) without [test-writer], then oversize commit (+4 = 7 > 5).
            self._git(root, "checkout", "-b", "feat/d1")
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")
            self._git(root, "add", "src/app.py")
            self._git(root, "commit", "-m", "feat: small change")
            small_sha = self._git(root, "rev-parse", "HEAD")

            (root / "src" / "app.py").write_text("a = 1\nb = 2\nc = 3\nd = 4\ne = 5\nf = 6\ng = 7\n", encoding="utf-8")
            self._git(root, "add", "src/app.py")
            self._git(root, "commit", "-m", "feat: exceed limit")

            ro = mcp.McpServer(mode="ro", project_root=root, config=cfg, state=StateStore(state_dir), session_id="s1")

            dc_ok = ro.call_tool("diff_check", {"project_root": str(root), "cwd": str(root), "range": f"main..{small_sha}"})
            self.assertTrue(dc_ok["ok"], dc_ok)
            self.assertEqual(dc_ok["status"], "OK")
            self.assertIsNone(dc_ok["exceeded_bucket"])
            self.assertEqual(dc_ok["buckets"]["prod"]["lines"], 3)

            dc_tw = ro.call_tool("diff_check", {"project_root": str(root), "cwd": str(root), "range": f"main..{small_sha}", "check_test_writer": True})
            self.assertFalse(dc_tw["ok"])
            self.assertEqual(dc_tw["status"], "FIX_CONTRACT")

            dc_big = ro.call_tool("diff_check", {"project_root": str(root), "cwd": str(root), "range": "main..HEAD"})
            self.assertFalse(dc_big["ok"])
            self.assertEqual(dc_big["status"], "PR_TOO_LARGE")
            self.assertEqual(dc_big["exceeded_bucket"], "prod")
            self.assertTrue(any(f["path"] == "src/app.py" for f in dc_big["top_files"]))

            # gate_app_list via serve_stdio wires ExtensionRegistry apps/preset_providers/harnesses.
            list_req = self._frame([{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "gate_app_list", "arguments": {"project_root": str(root)}}}])
            list_out = io.BytesIO()
            with mock.patch.dict(os.environ, {"DELIVERY_GATE_HOME": str(dg_home), "PR_GATE_STATE_DIR": str(state_dir)}, clear=False):
                self.assertEqual(mcp.serve_stdio("ro", stdin=io.BytesIO(list_req), stdout=list_out), 0)
            app_res = self._unframe(list_out.getvalue())[0]["result"]["structuredContent"]
            self.assertTrue(app_res["ok"], app_res)
            self.assertIsInstance(app_res["apps"], list)
            self.assertIsInstance(app_res["preset_providers"], list)
            self.assertIsInstance(app_res["harnesses"], list)

            snap = PRSnapshot(
                repo="acme/example",
                number=7,
                state="OPEN",
                is_draft=False,
                mergeable="MERGEABLE",
                head_ref="feat/d1",
                head_sha=SHA_40,
                base_ref="main",
                base_sha="0" * 40,
                title="d1",
                body="<!-- EXECUTORS:START -->\n- implementer: d1 [a]\n<!-- EXECUTORS:END -->",
                author="alice",
                changed_files=(ChangedFile("src/app.py", 1, 0, 8),),
                checks=(CheckResult("unit", "completed", "success"),),
            )

            ro_fg = mcp.McpServer(mode="ro", project_root=root, config=cfg, forge=_FakeForge(snap), state=StateStore(state_dir), session_id="s1")
            self.assertTrue(ro_fg.call_tool("gate_config_get", {})["ok"])
            self.assertEqual(ro_fg.call_tool("pr_gate_status", {"pr": 7})["status"], "OK")

            # pr_gate_merge: head drift -> exit_code 6, HEAD_DRIFTED without merging.
            fg_drift = _FakeForge(snap)
            rw_drift = mcp.McpServer(mode="rw", project_root=root, config=cfg, forge=fg_drift, state=StateStore(state_dir), session_id="s1")
            m_drift = rw_drift.call_tool("pr_gate_merge", {"pr": 7, "expected_head_sha": "b" * 40})
            self.assertFalse(m_drift["ok"])
            self.assertEqual(m_drift["exit_code"], 6)
            self.assertEqual(m_drift["status"], "HEAD_DRIFTED")
            self.assertEqual(fg_drift.merge_calls, [])

            # pr_gate_merge: blocked verdict returns ok=False + exit_code without merging.
            fg_blk = _FakeForge(snap, codeowners=CodeownersSnapshot("ok", ("src/ @owner",)))
            rw_blk = mcp.McpServer(mode="rw", project_root=root, config=cfg, forge=fg_blk, state=StateStore(state_dir), session_id="s1")
            m_blk = rw_blk.call_tool("pr_gate_merge", {"pr": 7, "expected_head_sha": SHA_40})
            self.assertFalse(m_blk["ok"])
            self.assertEqual(m_blk["exit_code"], 5)
            self.assertEqual(m_blk["status"], "NEEDS_OWNER")
            self.assertEqual(m_blk["merge_policy"], "auto")
            self.assertEqual(fg_blk.merge_calls, [])

            # pr_gate_merge: OK -> MERGED with merge_policy.
            fg_ok = _FakeForge(snap, merge_outcome=MergeOutcome(True, "f" * 40))
            rw_ok = mcp.McpServer(mode="rw", project_root=root, config=cfg, forge=fg_ok, state=StateStore(state_dir), session_id="s1")
            m_ok = rw_ok.call_tool("pr_gate_merge", {"pr": 7, "expected_head_sha": SHA_40})
            self.assertTrue(m_ok["ok"], m_ok)
            self.assertEqual(m_ok["exit_code"], 0)
            self.assertEqual(m_ok["status"], "MERGED")
            self.assertEqual(m_ok["merge_policy"], "auto")
            self.assertEqual(fg_ok.merge_calls, [("acme/example", 7, SHA_40)])

            cfg_set = rw_ok.call_tool(
                "gate_config_set",
                {"config": {"version": 1, "kind": "repo", "workspace": {"kind": "local-worktree"}, "forge": {"kind": "github", "repo": "acme/example"}}},
            )
            self.assertTrue(cfg_set["ok"])

    def test_serve_stdio_content_length_and_ndjson(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._init_git_repo(Path(tmp) / "repo")
            cfg = cfg_mod.load_config(root)
            srv = mcp.McpServer(mode="ro", project_root=root, config=cfg)

            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "gate_config_get", "arguments": {"project_root": str(root)}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "gate_config_get", "arguments": {"project_root": str(root), "lease_token": "bad"}}},
                {"jsonrpc": "2.0", "id": 6, "method": "unknown/method"},
            ]

            framed_out = io.BytesIO()
            self.assertEqual(mcp.serve_stdio("ro", server=srv, stdin=io.BytesIO(self._frame(reqs)), stdout=framed_out), 0)
            parsed_framed = self._unframe(framed_out.getvalue())
            self.assertEqual([m["id"] for m in parsed_framed], [1, 2, 3, 4, 5, 6])
            self.assertEqual(parsed_framed[0]["result"]["serverInfo"]["name"], "delivery-gate-ro")
            self.assertEqual(len(parsed_framed[2]["result"]["tools"]), 4)
            self.assertFalse(parsed_framed[3]["result"]["isError"])
            self.assertTrue(parsed_framed[4]["result"]["isError"])
            self.assertEqual(parsed_framed[4]["result"]["structuredContent"]["code"], "FORBIDDEN_ARG")
            self.assertEqual(parsed_framed[5]["error"]["code"], -32601)

            nd_in = io.StringIO("".join(json.dumps(r) + "\n" for r in reqs[:4]))
            nd_out = io.StringIO()
            self.assertEqual(mcp.serve_stdio("ro", server=srv, stdin=nd_in, stdout=nd_out), 0)
            nd_msgs = [json.loads(line) for line in nd_out.getvalue().splitlines() if line.strip()]
            self.assertEqual([m["id"] for m in nd_msgs], [1, 2, 3])
            self.assertEqual(nd_msgs[1]["result"], {})

            # Verify `delivery-gate mcp --mode ro` CLI subcommand over stdio.
            repo_root = Path(__file__).resolve().parents[1]
            cli_reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "gate_config_get", "arguments": {"project_root": str(root)}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "gate_app_list", "arguments": {"project_root": str(root)}}},
            ]
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            env["DELIVERY_GATE_HOME"] = str(Path(tmp) / "dg_home")
            env["PR_GATE_STATE_DIR"] = str(Path(tmp) / "state")
            proc = subprocess.run(
                [str(repo_root / "bin" / "delivery-gate"), "mcp", "--mode", "ro"],
                input=self._frame(cli_reqs),
                capture_output=True,
                cwd=str(root),
                env=env,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors="replace"))
            cli_resps = self._unframe(proc.stdout)
            self.assertEqual(cli_resps[0]["result"]["serverInfo"]["name"], "delivery-gate-ro")
            self.assertEqual({t["name"] for t in cli_resps[1]["result"]["tools"]}, {"pr_gate_status", "diff_check", "gate_config_get", "gate_app_list"})
            self.assertFalse(cli_resps[2]["result"]["isError"])
            self.assertFalse(cli_resps[3]["result"]["isError"])


    def test_diff_check_relative_cwd_without_project_root_does_not_double_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._init_git_repo(Path(tmp) / "repo")
            outside = self._init_git_repo(Path(tmp) / "outside_repo")
            sub = root / "sub"
            sub.mkdir()
            (sub / "app.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "feat: add sub"], check=True, capture_output=True)
            srv = mcp.McpServer(mode="ro", project_root=root)
            res = srv.call_tool("diff_check", {"cwd": "sub"})
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["status"], "OK", res)

            for bad_cwd in ("../outside_repo", str(outside)):
                with self.subTest(bad_cwd=bad_cwd):
                    trav = srv.call_tool("diff_check", {"project_root": str(root), "cwd": bad_cwd})
                    self.assertFalse(trav["ok"], trav)

    def test_serve_stdio_invalid_content_length_returns_parse_error(self) -> None:
        srv = mcp.McpServer(mode="ro")
        out = io.BytesIO()
        rc = mcp.serve_stdio("ro", server=srv, stdin=io.BytesIO(b"Content-Length: abc\r\n\r\n{}"), stdout=out)
        self.assertEqual(rc, 0)
        msgs = self._unframe(out.getvalue())
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["error"]["code"], -32700)

        nd_out = io.BytesIO()
        rc_nd = mcp.serve_stdio("ro", server=srv, stdin=io.BytesIO(b"not-json\n"), stdout=nd_out)
        self.assertEqual(rc_nd, 0)
        raw_nd = nd_out.getvalue()
        self.assertFalse(raw_nd.startswith(b"Content-Length:"), raw_nd)
        self.assertEqual(json.loads(raw_nd.decode("utf-8"))["error"]["code"], -32700)

    def test_diff_check_rejects_range_flags_and_omitted_project_root_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._init_git_repo(Path(tmp) / "repo")
            sibling = self._init_git_repo(Path(tmp) / "sibling_repo")
            pwn_path = Path(tmp) / "pwn"

            srv_ro = mcp.McpServer(mode="ro", project_root=repo)
            res_out = srv_ro.call_tool("diff_check", {"project_root": str(repo), "range": f"--output={pwn_path}"})
            self.assertFalse(res_out["ok"], res_out)
            self.assertFalse(pwn_path.exists())

            res_tw = srv_ro.call_tool("diff_check", {"project_root": str(repo), "range": "--x..HEAD", "check_test_writer": True})
            self.assertFalse(res_tw["ok"], res_tw)

            srv_no_root = mcp.McpServer(mode="ro")
            prev_cwd = os.getcwd()
            try:
                os.chdir(repo)
                res_sib = srv_no_root.call_tool("diff_check", {"cwd": str(sibling)})
            finally:
                os.chdir(prev_cwd)
            self.assertFalse(res_sib["ok"], res_sib)
            self.assertIn("outside project_root", res_sib["error"])


if __name__ == "__main__":
    unittest.main()
