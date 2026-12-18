"""Black-box acceptance and regression tests for Slice S6 guard and MCP engines."""
from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from runtime import app_host, cli as _cli, marketplace as mkt, trust
from core import config as cfg_mod, guard_engine as ge, mcp_engine as mcp
from core.models import (
    AppBinding,
    ChangedFile,
    CheckResult,
    CommandGuardRule,
    GateOverride,
    GatePolicy,
    GateVerdict,
    GuardDecision,
    MergeOutcome,
    PRSnapshot,
    ProjectConfig,
    ReviewRecord,
    ReviewerVerdict,
    StagingRecord,
    WorkspaceLease,
)
from core.state_store import StateStore, StateStoreError

SHA_40 = "a" * 40
SHA_64 = "ab" * 32
ALT_64 = "cd" * 32
FILE_SHA = "11" * 32
NEW_SHA = "22" * 32

_V3_MANIFESTS: dict[str, dict[str, object]] = {
    "local-worktree": {"provides": ["workspace", "guard"], "singleton": True, "priority": 50},
    "github": {"provides": ["forge", "guard"], "singleton": True, "priority": 60},
    "check-app": {
        "provides": ["reviewer"],
        "priority": 20,
        "option_weakening": {"require_ci": "false", "require_lint": "false"},
    },
    "budget-app": {
        "provides": ["reviewer", "hooks"],
        "priority": 10,
        "option_weakening": {"max_prod_lines": "increase"},
    },
    "policy-app": {
        "provides": ["reviewer", "hooks"],
        "priority": 950,
        "run_last": True,
        "evaluates_on_findings": True,
        "option_weakening": {"max_review_rejections": "increase", "merge_policy": "any_change"},
    },
}


def _v3_manifest_loader(app_name: str) -> dict[str, object] | None:
    return _V3_MANIFESTS.get(app_name)


def _v3_config(repo: str = "acme/example", *, max_prod_lines: int = 5) -> dict[str, object]:
    return {
        "version": 3,
        "kind": "repo",
        "repo": repo,
        "default_branch": "main",
        "pr_gate_required": True,
        "apps": {
            "ws": {"app": "local-worktree"},
            "forge": {"app": "github"},
            "budget": {"app": "budget-app", "max_prod_lines": max_prod_lines},
            "ci": {"app": "check-app", "require_ci": False},
            "policy": {"app": "policy-app", "merge_policy": "auto"},
        },
    }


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
    overrides: tuple[GateOverride, ...] = (),
    workspace_options: dict[str, str] | None = None,
) -> ProjectConfig:
    return ProjectConfig(
        version=3,
        kind="repo",
        project_root=root,
        repo="acme/example",
        default_branch="main",
        gates=GatePolicy(pr_gate_required=pr_gate_required),
        apps=(
            AppBinding("ws", "local-worktree", provides=("workspace", "guard"), options=workspace_options or {}),
            AppBinding("forge", "github", provides=("forge", "guard")),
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
        protected_path_globs: tuple[str, ...] = (),
        merge_outcome: MergeOutcome | None = None,
        fetch_error: Exception | None = None,
    ) -> None:
        self._snapshot = snapshot
        self.protected_path_globs = protected_path_globs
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
            ("python3 scripts/install_tool.py --check", ("scripts/install_tool", "--check")),
            ("python3.11 /opt/tools/install_tool.py --dry-run", ("/opt/tools/install_tool", "--dry-run")),
            ("env FOO=1 -u BAR -C /tmp bash -c 'gh.exe pr merge 1'", ("gh", "pr", "merge", "1")),
            ("pwsh -NoProfile -Command 'gh pr merge 1'", ("gh", "pr", "merge", "1")),
            ("powershell -ExecutionPolicy Bypass -File tool.bat --flag", ("tool", "--flag")),
            ("cmd /c gh.exe pr close 5", ("gh", "pr", "close", "5")),
        )
        for cmd, expected in cases:
            with self.subTest(cmd=cmd):
                self.assertEqual(ge.unwrap_command_tokens(cmd), expected)
        for cmd in ("env -S 'python3 -m core.cli diff-check'", "env -S 'python3 -m runtime.cli diff-check'"):
            self.assertEqual(
                ge.unwrap_command_tokens(cmd, cli_module_aliases=("core.cli", "runtime.cli")),
                ("pr-gate", "diff-check"),
            )

        seen_views: list[tuple[str, ...]] = []

        def _capture_install(_tool: str, tokens) -> GuardDecision | None:
            seen_views.append(tuple(tokens))
            if any(t.endswith("scripts/install_tool.py") for t in tokens):
                return GuardDecision("ask", "installer matched full path")
            return None

        dec = ge.evaluate_pre_tool(
            "run_command",
            {"CommandLine": "env DEBUG=1 python3.11 scripts/install_tool.py --check"},
            ge.GuardContext(session_id="sess-1"),
            adapter_rules=(CommandGuardRule("installer-path", _capture_install),),
        )
        self.assertEqual(dec.action, "ask")
        self.assertIn("installer matched full path", dec.reason)
        self.assertTrue(any("scripts/install_tool.py" in v for v in seen_views))

    def test_integration_with_stdio_app_guard_rules(self) -> None:
        from tests._helpers import install_fake_app as _install_fake_app
        import hashlib
        from runtime import trust
        lw_py = """import json, pathlib, sys
for line in sys.stdin:
  if not line.strip(): continue
  req = json.loads(line)
  rid, m, p = req["id"], req["method"], req.get("params") or {}
  if m == "initialize":
    res = {"name": "local-worktree", "version": "1.0.0", "provides": ["workspace", "guard"]}
  elif m == "shutdown":
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}), flush=True); break
  elif m == "guard.eval":
    args = p.get("args") or {}
    c = p.get("context") or {}
    fp = args.get("TargetFile") or args.get("Path") if isinstance(args, dict) else None
    pr = c.get("project_root")
    st = c.get("state_dir")
    if isinstance(fp, str) and pr:
      fp_r = pathlib.Path(fp).resolve(strict=False).as_posix()
      pr_r = pathlib.Path(pr).resolve(strict=False).as_posix()
      wt_r = (pathlib.Path(st) / "worktrees").resolve(strict=False).as_posix() if st else ""
      if (fp_r == pr_r or fp_r.startswith(pr_r + "/")) and not (wt_r and (fp_r == wt_r or fp_r.startswith(wt_r + "/"))):
        res = {"decision": {"action": "deny", "reason": "edit inside worktree only"}}
      else:
        res = {"decision": None}
    else:
      res = {"decision": None}
  else:
    res = {"ok": True}
  print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}), flush=True)
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "projects" / "ws" / "repo"
            state_dir = Path(tmp) / "state"
            wt_dir = state_dir / "worktrees"
            home = Path(tmp) / "dg_home"
            root.mkdir(parents=True)
            _install_fake_app(home, "github", ["forge", "guard"])
            _install_fake_app(home, "local-worktree", ["workspace", "guard"])
            ad = home / "apps" / "local-worktree"
            trust.clear_readonly(ad / "main.py")
            trust.clear_readonly(ad / "app.json")
            sb = lw_py.encode("utf-8")
            (ad / "main.py").write_bytes(sb)
            man = json.loads((ad / "app.json").read_text(encoding="utf-8"))
            man["files"]["main.py"] = hashlib.sha256(sb).hexdigest()
            mb = json.dumps(man, sort_keys=True).encode("utf-8")
            (ad / "app.json").write_bytes(mb)
            trust.set_readonly(ad / "main.py", executable=True)
            trust.set_readonly(ad / "app.json")
            trust.update_apps_lock(home, lambda d: d["apps"]["local-worktree"].__setitem__("files", {"app.json": hashlib.sha256(mb).hexdigest(), "main.py": hashlib.sha256(sb).hexdigest()}))
            with app_host.AppHost(home, project_root=root, state_dir=state_dir) as host:
                fg = host.forge_adapter("github")
                ws = host.workspace_adapter("local-worktree", {"worktrees_dir": str(wt_dir)})
                rules = (*fg.guard_rules(), *ws.guard_rules())
                ctx = ge.GuardContext(session_id="sess-xyz", project_root=root, state_dir=state_dir)
                for blocked_merge in ("bash -c 'gh pr merge 1'", "pwsh -Command 'echo ok; gh pr merge 1'"):
                    self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": blocked_merge}, ctx, adapter_rules=rules).action, "deny")
                self.assertEqual(ge.evaluate_pre_tool("write_file", {"TargetFile": str(root / "core" / "x.py")}, ctx, adapter_rules=rules).action, "deny")
                self.assertEqual(ge.evaluate_pre_tool("write_file", {"TargetFile": str(wt_dir / "wt-1" / "core" / "x.py")}, ctx, adapter_rules=rules).action, "allow")

    def test_asymmetric_overrides_and_session_ownership(self) -> None:
        ctx = ge.GuardContext(session_id="owner-sess-1", cli_module_aliases=("core.cli", "runtime.cli"))
        if _cli is not None:
            cli_rules = (_cli.build_cli_guard_rule(),)
            rewrite_cmds = (
                "pr-gate 42",
                "delivery-gate 42",
                "bash delivery-gate.sh config get --format json",
                "bash pr-gate.sh config get --format json",
                "python3 -m core.cli workspace acquire --holder dev",
                "pr-gate workspace resume --workspace-id slot-1 --holder dev",
            )
            for cmd in rewrite_cmds:
                with self.subTest(rewrite=cmd):
                    dec = ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, adapter_rules=cli_rules)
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
                    dec = ge.evaluate_pre_tool("run_command", {"CommandLine": foreign_cmd}, ctx, adapter_rules=cli_rules)
                    self.assertEqual(dec.action, "deny")
                    self.assertIn("foreign --session", dec.reason)

            own_ok = ge.evaluate_pre_tool("run_command", {"CommandLine": "pr-gate 42 --session owner-sess-1"}, ctx, adapter_rules=cli_rules)
            self.assertEqual(own_ok.action, "allow")

            for ask_cmd in (
                "pr-gate config set --key gates.ci_required --value false",
                "delivery-gate config set --key gates.ci_required --value false",
                "pr-gate override add --id ovr1 --session owner-sess-1 --gates '{}' --reason fix",
                "pr-gate override clear --id ovr1",
                "pr-gate breaker clear --repo acme/example --pr 1",
            ):
                with self.subTest(ask_cmd=ask_cmd):
                    self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": ask_cmd}, ctx, adapter_rules=cli_rules).action, "ask")

        for mcp_tool in ("gate_config_set", "gate_override_set", "mcp_pr-gate-rw__gate_override_set", "mcp_delivery-gate-rw__gate_override_set"):
            with self.subTest(mcp_tool=mcp_tool):
                dec = ge.evaluate_pre_tool(mcp_tool, {}, ctx)
                self.assertEqual(dec.action, "ask")
                if mcp_tool != "gate_config_set":
                    self.assertEqual(dec.rewritten_args, {"session": "owner-sess-1"})

        # Layer B session binding on gate_override_set & gate_merge (using root_session_id or session_id).
        root_ctx = ge.GuardContext(session_id="worker-1", root_session_id="root-sess-1")
        ov_bind = ge.evaluate_pre_tool("mcp_delivery-gate-rw_gate_override_set", {"override": {"id": "o1"}}, root_ctx)
        self.assertEqual(ov_bind.action, "ask")
        self.assertEqual(ov_bind.rewritten_args, {"session": "root-sess-1"})

        ov_own = ge.evaluate_pre_tool(
            "gate_override_set",
            {"session": "root-sess-1", "override": {"id": "o1", "scope": {"session": "root-sess-1"}}},
            root_ctx,
        )
        self.assertEqual(ov_own.action, "ask")
        self.assertIsNone(ov_own.rewritten_args)

        for bad_ov in (
            {"session": "foreign-sess", "override": {"id": "o1"}},
            {"override": {"id": "o1", "scope": {"session": "foreign-sess"}}},
            {"override": {"id": "o1", "scope": {"session_sha256": _sha256("foreign-sess")}}},
        ):
            with self.subTest(bad_ov=bad_ov):
                self.assertEqual(ge.evaluate_pre_tool("gate_override_set", bad_ov, root_ctx).action, "deny")

        gm_bind = ge.evaluate_pre_tool("mcp_delivery-gate-rw_gate_merge", {"pr": 7}, root_ctx)
        self.assertEqual(gm_bind.action, "rewrite")
        self.assertEqual(gm_bind.rewritten_args, {"session": "root-sess-1"})
        self.assertEqual(ge.evaluate_pre_tool("gate_merge", {"pr": 7, "session": "root-sess-1"}, root_ctx).action, "allow")
        self.assertEqual(ge.evaluate_pre_tool("gate_merge", {"pr": 7, "session": "foreign-sess"}, root_ctx).action, "deny")
        self.assertEqual(ge.evaluate_pre_tool("gate_merge", {"pr": 7, "session": "foreign-sess"}, root_ctx, enforce_layer_b=False).action, "allow")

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
            sandbox_root = state_dir / "sandboxes"
            tier2_rules = Path(tmp) / "tier2-rules" / "acme__example"
            ctx = ge.GuardContext(
                session_id="sess-p",
                project_root=root,
                state_dir=state_dir,
                staging_branches=("feat/direct-stage", "feat/wave-s6"),
                protected_paths=(".github/workflows/**", "secrets/prod.key", "~/.ssh/**", "**/.ssh/**", ".agents/rules/**", str(tier2_rules)),
                home_dir=home_dir,
                mutating_tools=("write_file", "edit_file", "slot_write"),
                writable_roots=(str(sandbox_root),),
                protected_env_vars=("DELIVERY_GATE_HOME", "PR_GATE_STATE_DIR"),
            )

            ask_cases = (
                ("write_file", {"TargetFile": str(root / ".delivery-gate" / "config.json")}),
                ("slot_write", {"path": ".delivery-gate/config.json"}),
                ("run_command", {"CommandLine": "rm -f .delivery-gate/config.json"}),
            )
            for tool, args in ask_cases:
                with self.subTest(ask=(tool, args)):
                    dec = ge.evaluate_pre_tool(tool, args, ctx)
                    self.assertEqual(dec.action, "ask")
                    self.assertIn("gate_config_set", dec.reason)

            deny_cases = (
                ("write_file", {"TargetFile": str(root / ".delivery-gate" / "rules" / "dg-github.md")}),
                ("slot_write", {"path": ".delivery-gate/.gitignore"}),
                ("run_command", {"CommandLine": "rm -rf .delivery-gate"}),
                ("write_file", {"TargetFile": str(root / ".agents" / "rules" / "dg-github.md")}),
                ("write_file", {"TargetFile": str(tier2_rules / "dg-github.md")}),
                ("write_file", {"TargetFile": str(home_dir / "apps" / "custom.py")}),
                ("write_file", {"TargetFile": str(home_dir / "presets" / "p.json")}),
                ("run_command", {"CommandLine": "touch $DELIVERY_GATE_HOME/apps/evil.py"}),
                ("write_file", {"TargetFile": "~/.delivery-gate/presets/p.json"}),
                ("write_file", {"TargetFile": str(state_dir / "gate-receipts" / "r.json")}),
                ("run_command", {"CommandLine": "touch $PR_GATE_STATE_DIR/tamper.json"}),
                ("edit_file", {"TargetFile": "~/.ssh/authorized_keys"}),
                ("run_command", {"CommandLine": "cp /tmp/k /home/user/.ssh/id_rsa"}),
                ("write_file", {"TargetFile": str(root / ".github" / "workflows" / "ci.yml")}),
                ("write_file", {"Path": str(root / ".github" / "workflows" / "ci.yml")}),
                ("edit_file", {"Path": str(root / ".github" / "workflows" / "ci.yml")}),
                ("write_file", {"TargetFile": str(sandbox_root / "acme__example" / "s-1" / ".github" / "workflows" / "ci.yml")}),
                ("edit_file", {"Path": str(sandbox_root / "acme__example" / "s-1" / ".github" / "workflows" / "ci.yml")}),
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
                ("slot_read", {"path": ".delivery-gate/config.json"}),
                ("write_file", {"TargetFile": str(root / ".delivery-gate" / "apps" / "local-hook" / "main.py")}),
                ("slot_write", {"path": ".delivery-gate/apps/local-hook/app.json"}),
                ("run_command", {"CommandLine": "cat ~/.ssh/known_hosts"}),
                ("run_command", {"CommandLine": "git push -u origin feat/worker-branch"}),
                ("write_file", {"Path": str(sandbox_root / "acme__example" / "s-1" / "core" / "app.py")}),
            )
            for tool, args in allow_cases:
                with self.subTest(allow_tool=tool, args=args):
                    self.assertEqual(ge.evaluate_pre_tool(tool, args, ctx).action, "allow")
            ctx_n = ge.GuardContext(
                session_id="sess-n",
                project_root=root,
                state_dir=dg_state,
                home_dir=home_dir,
                mutating_tools=("write_file",),
                writable_roots=(str(dg_state / "sandboxes"),),
            )
            self.assertEqual(ge.evaluate_pre_tool("write_file", {"Path": str(dg_state / "sandboxes" / "acme__example" / "s-1" / "core" / "app.py")}, ctx_n).action, "allow")
            self.assertEqual(ge.evaluate_pre_tool("write_file", {"Path": str(dg_state / "sandboxes" / "acme__example" / "s-1" / ".delivery-gate" / "config.json")}, ctx_n).action, "ask")
            self.assertEqual(ge.evaluate_pre_tool("write_file", {"Path": str(dg_state / "sandboxes" / "acme__example" / "s-1" / ".delivery-gate" / ".gitignore")}, ctx_n).action, "deny")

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

            ctx_stage = ge.GuardContext(
                session_id="sess-push",
                cwd=repo,
                staging_branches=("feat/direct-stage",),
                resolve_head_branch=lambda gd: subprocess.check_output(
                    ["git", "-C", str(gd), "rev-parse", "--abbrev-ref", "HEAD"], text=True
                ).strip() if gd else "",
            )
            for cmd in (
                "git push",
                "git push origin",
                "git push -u origin",
                "git push origin HEAD",
                "git push --all origin",
                "git push --mirror origin",
                f"git -C {repo} push origin",
            ):
                with self.subTest(stage_deny=cmd):
                    self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx_stage).action, "deny")
            self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": "git push --tags origin"}, ctx_stage).action, "allow")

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
            self.assertEqual(
                ge.unwrap_command_tokens(r"git -C D:\work\tmp\repo push origin"),
                ("git", "-C", r"D:\work\tmp\repo", "push", "origin"),
            )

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
                        pr_gate_required=False,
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
                        pr_gate_required=False,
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
                mutating_tools=("write_file", "edit_file", "write_to_file", "replace_file_content", "multi_replace_file_content", "slot_write", "slot_edit"),
                coordinator_blocked_tools=("slot_write", "slot_edit", "slot_put"),
                mcp_tool_suffixes=("slot_write", "slot_edit", "slot_put"),
                writable_roots=(str(wt_dir),),
            )

            blocked_calls = [
                ("slot_write", {"slot": "slot-1", "path": "src/a.py", "content": "x"}),
                ("slot_edit", {"slot": "slot-1", "path": "src/a.py", "edits": []}),
                ("call_mcp_tool", {"ToolName": "slot_write", "Arguments": {"slot": "slot-1", "path": "a.py", "content": "x"}}),
                ("write_file", {"TargetFile": str(root / "src" / "a.py")}),
                ("write_file", {"Path": str(root / "src" / "a.py")}),
                ("edit_file", {"TargetFile": str(wt_dir / "wt-1" / "src" / "a.py")}),
                ("edit_file", {"Path": str(wt_dir / "wt-1" / "src" / "a.py")}),
                ("write_to_file", {"AbsolutePath": str(root / "src" / "a.py")}),
                ("replace_file_content", {"TargetFile": str(root / "src" / "a.py")}),
                ("multi_replace_file_content", {"TargetFile": str(root / "src" / "a.py")}),
            ]
            def _load_locked(_r: Path) -> ProjectConfig:
                return cfg_locked

            def _load_unlocked(_r: Path) -> ProjectConfig:
                return cfg_unlocked

            def _load_expired(_r: Path) -> ProjectConfig:
                return cfg_expired

            cli_rules = (_cli.build_cli_guard_rule(config_loader=_load_locked),) if _cli is not None else ()
            if _cli is not None:
                blocked_calls.extend([
                    ("run_command", {"CommandLine": "pr-gate workspace run --workspace-id slot-1 -- rm -f src/a.py"}),
                    ("run_command", {"CommandLine": "pr-gate workspace run --workspace-id slot-1 -- git commit -m x"}),
                ])
            for tool, args in blocked_calls:
                with self.subTest(blocked=tool):
                    dec = ge.evaluate_pre_tool(tool, args, ctx, adapter_rules=cli_rules, config_loader=_load_locked)
                    self.assertEqual(dec.action, "deny")
                    self.assertEqual(dec.reason, "coordinator barrier")

            if _cli is not None:
                self.assertEqual(
                    ge.evaluate_pre_tool(
                        "run_command",
                        {"CommandLine": "pr-gate workspace run --workspace-id slot-1 -- python3 -m unittest"},
                        ctx,
                        adapter_rules=cli_rules,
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
                    ge.GuardContext(session_id="other-sess", is_coordinator=True, project_root=root, state_dir=state_dir, coordinator_blocked_tools=("slot_write",)),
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
            (ge.SessionLeaseEvent("slot-5", "acquire"), ge.SessionLeaseEvent("slot-5", "status", stop_status="READY_NO_MERGE")),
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
            # effective_root = root_session_id or session_id in build_cli_guard_rule and _cblk.
            ctx = ge.GuardContext(session_id="worker-1", root_session_id="root-1", is_coordinator=True, project_root=root, state_dir=state_dir, mutating_tools=("write_file",))
            if _cli is not None:
                cli_rules = (_cli.build_cli_guard_rule(),)
                rw_pg = ge.evaluate_pre_tool("run_command", {"CommandLine": "pr-gate 42"}, ctx, adapter_rules=cli_rules)
                self.assertEqual(rw_pg.action, "rewrite")
                self.assertTrue((rw_pg.rewritten_command or "").endswith("--session root-1"))
                self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": "pr-gate 42 --session root-1"}, ctx, adapter_rules=cli_rules).action, "allow")
                self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": "pr-gate 42 --session worker-1"}, ctx, adapter_rules=cli_rules).action, "deny")

            cfg_worker_only = _make_config(root, overrides=(GateOverride(id="o-w", scope={"repo": "acme/example"}, pr_gate_required=False, reason="w", expires_at=_future_iso(), session_sha256=_sha256("worker-1")),))
            cfg_root_ok = _make_config(root, overrides=(GateOverride(id="o-r", scope={"repo": "acme/example"}, pr_gate_required=False, reason="r", expires_at=_future_iso(), session_sha256=_sha256("root-1")),))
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
            if os.name != "nt":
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


    def test_mcp_unwrapping_structured_matcher_slot_exec_and_quoted_ops(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            ctx = ge.GuardContext(
                session_id="w-1",
                root_session_id="root-1",
                project_root=root,
                staging_branches=("feat/stage", "main"),
                mcp_tool_suffixes=("acquire", "slot_exec", "slot_put"),
                exec_tools=("slot_exec",),
                mutating_tools=("slot_write", "slot_edit", "slot_put"),
            )

            # Fail-closed call_mcp_tool validation on malformed JSON, non-dict Arguments/arguments, missing ToolName.
            for bad_args in (
                {"ToolName": "acquire", "Arguments": "{not-json"},
                {"ToolName": "acquire", "Arguments": "[1, 2]"},
                {"ToolName": "acquire", "Arguments": "123"},
                {"ToolName": "acquire", "Arguments": ["bad"]},
                {"ToolName": "acquire", "arguments": 42},
                {"Arguments": {"project": "x"}},
            ):
                with self.subTest(bad_args=bad_args):
                    dec = ge.evaluate_pre_tool("call_mcp_tool", bad_args, ctx)
                    self.assertEqual(dec.action, "deny")

            # Normalize mcp_* tool names and merge rewritten_args alongside ask decision.
            self.assertEqual(ge.normalize_mcp_tool_name("mcp_agent-mcp_acquire", mcp_tool_suffixes=("acquire",)), "acquire")
            self.assertEqual(ge.normalize_mcp_tool_name("mcp_delivery-gate-rw_gate_merge"), "gate_merge")
            self.assertEqual(ge.normalize_mcp_tool_name("mcp_delivery-gate-rw__gate_override_set"), "gate_override_set")
            self.assertEqual(ge.normalize_mcp_tool_name("mcp_agent-mcp_slot_exec", mcp_tool_suffixes=("slot_exec",)), "slot_exec")

            bind_rule = CommandGuardRule(
                "bind",
                mcp_matcher=lambda t, a, c: GuardDecision("rewrite", "bind", rewritten_args={"session": c.root_session_id})
                if t == "gate_merge" and not a.get("session")
                else None,
            )
            ask_rule = CommandGuardRule(
                "ask-merge",
                mcp_matcher=lambda t, _a: GuardDecision("ask", "confirm merge") if t == "gate_merge" else None,
            )
            merged = ge.evaluate_pre_tool(
                "call_mcp_tool",
                {"ToolName": "mcp_delivery-gate-rw_gate_merge", "arguments": '{"pr": 7}'},
                ctx,
                adapter_rules=(bind_rule, ask_rule),
            )
            self.assertEqual(merged.action, "ask")
            self.assertEqual(merged.rewritten_args, {"session": "root-1"})

            # slot_exec supports both list-of-strings and string command schemas.
            forge_rules = (CommandGuardRule("forge:guard", lambda _tn, toks, _ctx=None: ge.GuardDecision("deny", "forbidden") if [x.lower() for x in toks[:3]] == ["gh", "pr", "merge"] or (len(toks) >= 4 and toks[0].lower() == "git" and toks[1].lower() == "push" and toks[2].lower() == "origin" and toks[3].startswith("feat/stage")) else None),)
            for cmd_val in (
                ["git", "push", "origin", "feat/stage"],
                "git push origin feat/stage",
                ["sh", "-c", "gh pr merge 1"],
                "gh pr merge 1",
            ):
                with self.subTest(slot_exec_deny=cmd_val):
                    dec = ge.evaluate_pre_tool(
                        "mcp_agent-mcp_slot_exec",
                        {"slot": "slot-1", "command": cmd_val},
                        ctx,
                        adapter_rules=forge_rules,
                    )
                    self.assertEqual(dec.action, "deny")
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "mcp_agent-mcp_slot_exec",
                    {"slot": "slot-1", "command": ["git", "push", "-u", "origin", "feat/ok"]},
                    ctx,
                    adapter_rules=forge_rules,
                ).action,
                "allow",
            )

            # Quoted operators and fd duplications do not falsely trigger _mut; real unquoted redirects do.
            for safe_tool, safe_args in (
                ("run_command", {"CommandLine": "grep '>' .delivery-gate/config.json"}),
                ("run_command", {"CommandLine": 'grep ">" .delivery-gate/config.json'}),
                ("run_command", {"CommandLine": "cat .delivery-gate/config.json 2>&1"}),
                ("slot_exec", {"slot": "s1", "command": ["grep", ">", ".delivery-gate/config.json"]}),
                ("slot_exec", {"slot": "s1", "command": ["sh", "-c", "grep '>' .delivery-gate/config.json"]}),
            ):
                with self.subTest(safe_op=safe_args):
                    self.assertEqual(ge.evaluate_pre_tool(safe_tool, safe_args, ctx).action, "allow")

            for mut_tool, mut_args in (
                ("run_command", {"CommandLine": "echo '{}' > .delivery-gate/config.json"}),
                ("run_command", {"CommandLine": "echo '{}' >>.delivery-gate/config.json"}),
                ("slot_exec", {"slot": "s1", "command": ["sh", "-c", "echo '{}' > .delivery-gate/config.json"]}),
            ):
                with self.subTest(mut_op=mut_args):
                    self.assertEqual(ge.evaluate_pre_tool(mut_tool, mut_args, ctx).action, "ask")

            for deny_op, deny_args in (
                ("run_command", {"CommandLine": "echo '*' > .delivery-gate/.gitignore"}),
                ("slot_exec", {"slot": "s1", "command": ["sh", "-c", "echo 'x' > .delivery-gate/rules/dg-a.md"]}),
            ):
                with self.subTest(deny_op=deny_args):
                    self.assertEqual(ge.evaluate_pre_tool(deny_op, deny_args, ctx).action, "deny")

            self.assertEqual(
                ge.evaluate_pre_tool("run_command", {"CommandLine": "echo '{}' > .delivery-gate/apps/my-app/app.json"}, ctx).action,
                "allow",
            )

            # Coordinator barrier also denies slot_put via coordinator_blocked_tools.
            coord_ctx = ge.GuardContext(session_id="c1", is_coordinator=True, project_root=root, coordinator_blocked_tools=("slot_put",))
            cfg_locked = _make_config(root, pr_gate_required=True)
            self.assertEqual(
                ge.evaluate_pre_tool("slot_put", {"slot": "s1", "path": "a.py"}, coord_ctx, config_loader=lambda _: cfg_locked).action,
                "deny",
            )

    def test_split_delivery_gate_and_lease_token_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            state_dir = Path(tmp) / "state"
            home_dir = Path(tmp) / "dg-home"
            sandbox_root = Path(tmp) / "sandboxes" / "s1"
            tier2_rules = Path(tmp) / "custom-rules" / "acme__repo"
            root.mkdir()
            ctx = ge.GuardContext(
                session_id="sess-1",
                project_root=root,
                state_dir=state_dir,
                home_dir=home_dir,
                writable_roots=(str(sandbox_root),),
                protected_paths=(".agents/rules/**", ".claude/rules/**", ".cursor/rules/**", str(tier2_rules)),
                mutating_tools=("write_file", "edit_file", "slot_write"),
                sensitive_keys=("lease_token", "api_secret"),
                read_only_tools=("slot_read", "slot_grep", "slot_glob"),
            )

            # Split .delivery-gate/ perimeter
            cfg_dec = ge.evaluate_pre_tool("write_file", {"TargetFile": str(root / ".delivery-gate" / "config.json")}, ctx)
            self.assertEqual(cfg_dec.action, "ask")
            self.assertIn("gate_config_set", cfg_dec.reason)
            self.assertEqual(ge.evaluate_pre_tool("write_file", {"TargetFile": str(root / ".delivery-gate" / "apps" / ".." / "config.json")}, ctx).action, "ask")
            for denied in (
                str(root / ".delivery-gate" / "rules" / "dg-github.md"),
                str(root / ".delivery-gate" / ".gitignore"),
                str(root / ".delivery-gate"),
                str(root / ".agents" / "rules" / "dg-github.md"),
                str(root / ".claude" / "rules" / "dg-github.md"),
                str(root / ".cursor" / "rules" / "dg-github.mdc"),
                str(tier2_rules / "dg-github.md"),
            ):
                with self.subTest(denied=denied):
                    self.assertEqual(ge.evaluate_pre_tool("write_file", {"TargetFile": denied}, ctx).action, "deny")
            for allowed in (
                str(root / ".delivery-gate" / "apps" / "my-hook" / "main.py"),
                str(sandbox_root / "core" / "feature.py"),
            ):
                with self.subTest(allowed=allowed):
                    self.assertEqual(ge.evaluate_pre_tool("write_file", {"TargetFile": allowed}, ctx).action, "allow")

            # Structured sensitive_keys always denied, even on RO tools
            for tool, args in (
                ("read_file", {"TargetFile": "a.py", "lease_token": "tok"}),
                ("slot_read", {"path": "a.py", "nested": [{"LEASE_TOKEN": "tok"}]}),
                ("run_command", {"CommandLine": "python3 -m unittest", "api_secret": "x"}),
            ):
                with self.subTest(sens_key=(tool, args)):
                    self.assertEqual(ge.evaluate_pre_tool(tool, args, ctx).action, "deny")

            # RO search/list tools and test commands mentioning lease_token in strings are allowed
            for tool, args in (
                ("read_file", {"TargetFile": str(root / "core" / "guard_engine.py")}),
                ("read_file", {"TargetFile": str(root / "tests" / "test_lease.py")}),
                ("grep_search", {"Query": "lease_token", "SearchPath": str(root)}),
                ("find_by_name", {"Pattern": "*lease_token*", "SearchDirectory": str(root)}),
                ("list_dir", {"DirectoryPath": str(root)}),
                ("slot_read", {"path": "core/auth.py"}),
                ("slot_grep", {"pattern": "lease_token", "path": "core/"}),
                ("slot_glob", {"pattern": "*lease*"}),
                ("run_command", {"CommandLine": "python3 -m unittest tests/test_guard_and_mcp.py -k lease_token"}),
                ("run_command", {"CommandLine": "pytest -k lease_token"}),
            ):
                with self.subTest(ro_allow=(tool, args)):
                    self.assertEqual(ge.evaluate_pre_tool(tool, args, ctx).action, "allow")

            # Socket / signing / lease / auth / agent.env paths remain guarded even on RO tools
            for tool, args in (
                ("read_file", {"TargetFile": "/run/user/1000/agent.env"}),
                ("slot_read", {"path": "agent.env"}),
                ("read_file", {"TargetFile": "/tmp/orch.sock"}),
                ("read_file", {"TargetFile": "/tmp/signing.key"}),
                ("read_file", {"TargetFile": "/tmp/lease.json"}),
                ("read_file", {"TargetFile": "/tmp/auth.json"}),
                ("run_command", {"CommandLine": "cat /tmp/agent.env"}),
            ):
                with self.subTest(sens_path=(tool, args)):
                    self.assertEqual(ge.evaluate_pre_tool(tool, args, ctx).action, "deny")

            # 64-hex token values are redacted from GuardDecision.reason
            red_dec = ge.evaluate_pre_tool(
                "write_file",
                {"TargetFile": str(root / ".delivery-gate" / "rules" / SHA_64)},
                ctx,
                adapter_rules=(CommandGuardRule("leak", lambda _t, _v: GuardDecision("deny", f"bad token {SHA_64} lease_token=rawtok")),),
            )
            self.assertEqual(red_dec.action, "deny")
            self.assertNotIn(SHA_64, red_dec.reason)
            self.assertNotIn("rawtok", red_dec.reason)
            self.assertIn("[REDACTED]", red_dec.reason)

    def test_layer_a_home_dir_and_trust_cli_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home_dir = Path(tmp) / "dg-home"
            ctx = ge.GuardContext(
                session_id="sess-a",
                home_dir=home_dir,
                mutating_tools=("write_file", "edit_file", "slot_write"),
                writable_roots=(str(home_dir / "state" / "worktrees"),),
                protected_env_vars=("DELIVERY_GATE_HOME", "PR_GATE_STATE_DIR"),
                cli_module_aliases=("core.cli", "runtime.cli"),
            )

            # Layer A denies writes to $DELIVERY_GATE_HOME/** even when enforce_layer_b=False.
            for tool, args in (
                ("write_file", {"TargetFile": str(home_dir / "apps" / "evil.py")}),
                ("edit_file", {"Path": str(home_dir / "apps.lock.json")}),
                ("slot_write", {"path": str(home_dir / "sources.json")}),
                ("run_command", {"CommandLine": "touch $DELIVERY_GATE_HOME/apps/evil.py"}),
                ("run_command", {"CommandLine": "touch $DELIVERY_GATE_HOME/apps/worktrees/evil.py"}),
                ("write_file", {"Path": str(home_dir / "state" / "worktrees" / ".." / ".." / "apps.lock.json")}),
            ):
                with self.subTest(deny=(tool, args)):
                    self.assertEqual(ge.evaluate_pre_tool(tool, args, ctx, enforce_layer_b=False).action, "deny")

            # Reads and writable_roots writes remain allowed in Layer A.
            for tool, args in (
                ("read_file", {"Path": str(home_dir / "apps.lock.json")}),
                ("write_file", {"Path": str(home_dir / "state" / "worktrees" / "acme" / "wt-1" / "app.py")}),
                ("run_command", {"CommandLine": "touch $DELIVERY_GATE_HOME/state/worktrees/acme/wt-1/app.py"}),
            ):
                with self.subTest(allow=(tool, args)):
                    self.assertEqual(ge.evaluate_pre_tool(tool, args, ctx, enforce_layer_b=False).action, "allow")

            if _cli is not None:
                cli_rules = (_cli.build_cli_guard_rule(enforce_layer_b=False),)
                # Layer A forces ask on trust-mutating delivery-gate CLI commands.
                for cmd in (
                    "delivery-gate setup --source https://github.com/org/apps",
                    "delivery-gate setup --source=org/apps",
                    "delivery-gate app source add https://github.com/org/apps --name priv",
                    "delivery-gate app source remove priv",
                    "delivery-gate app install agent-devcontainers-orchestrator",
                    "delivery-gate app update",
                    "delivery-gate app remove agent-devcontainers-orchestrator",
                    "delivery-gate preset import custom.json --name custom",
                    "delivery-gate upgrade",
                    "python3 -m runtime.cli app install agent-devcontainers-orchestrator",
                ):
                    with self.subTest(trust_ask=cmd):
                        self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, adapter_rules=cli_rules, enforce_layer_b=False).action, "ask")

                # Read-only or non-source subcommands stay allowed without --session rewrite.
                for cmd in (
                    "delivery-gate setup --json",
                    "delivery-gate doctor --json",
                    "delivery-gate app list --json",
                    "delivery-gate app source list --json",
                    "delivery-gate preset list --json",
                ):
                    with self.subTest(trust_allow=cmd):
                        self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, adapter_rules=cli_rules, enforce_layer_b=False).action, "allow")

    def test_local_app_and_preset_update_require_owner_approval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            home_dir = Path(tmp) / "dg-home"
            ctx = ge.GuardContext(session_id="sess-local", project_root=root, home_dir=home_dir, cli_module_aliases=("core.cli", "runtime.cli"))
            cli_rules = (_cli.build_cli_guard_rule(enforce_layer_b=False),)

            ask_commands = (
                "delivery-gate app register ./my-hook",
                "delivery-gate app register ./my-hook --confirm-owner",
                "delivery-gate app register ./my-hook --name custom --force --confirm-owner",
                "pr-gate app register ./my-hook --confirm-owner",
                "delivery-gate app update",
                "delivery-gate app update agent-devcontainers-orchestrator",
                "delivery-gate app remove my-hook",
                "delivery-gate app remove my-hook --confirm-owner",
                "delivery-gate preset update",
                "delivery-gate preset update python-std --source official",
                "pr-gate preset update local/custom",
                "python3 -m runtime.cli app register ./my-hook --confirm-owner",
                "python -m runtime.cli preset update --source official",
                "bash -c 'delivery-gate app register ./my-hook --confirm-owner'",
                'env FOO=1 bash -c "delivery-gate preset update"',
                "pwsh -NoProfile -Command 'delivery-gate app remove my-hook --confirm-owner'",
            )
            for enforce_layer_b in (False, True):
                for cmd in ask_commands:
                    with self.subTest(enforce_layer_b=enforce_layer_b, cmd=cmd):
                        dec = ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, adapter_rules=cli_rules, enforce_layer_b=enforce_layer_b)
                        self.assertEqual(dec.action, "ask")

                for slot_cmd in (
                    ["delivery-gate", "app", "register", "./my-hook", "--confirm-owner"],
                    "delivery-gate preset update --source official",
                    ["bash", "-c", "delivery-gate app update"],
                ):
                    with self.subTest(enforce_layer_b=enforce_layer_b, slot_cmd=slot_cmd):
                        dec = ge.evaluate_pre_tool("slot_exec", {"slot": "s1", "command": slot_cmd}, ctx, adapter_rules=cli_rules, enforce_layer_b=enforce_layer_b)
                        self.assertEqual(dec.action, "ask")

            for allow_cmd in (
                "delivery-gate app list --json",
                "delivery-gate preset list --json",
            ):
                with self.subTest(allow_cmd=allow_cmd):
                    self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": allow_cmd}, ctx, adapter_rules=cli_rules, enforce_layer_b=False).action, "allow")

    def test_blocks_dotenv_and_delivery_gate_env_but_allows_templates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            state_dir = Path(tmp) / "state"
            home_dir = Path(tmp) / "dg-home"
            sandbox_root = Path(tmp) / "sandboxes" / "s1"
            root.mkdir()
            ctx = ge.GuardContext(
                session_id="sess-env",
                project_root=root,
                state_dir=state_dir,
                home_dir=home_dir,
                writable_roots=(str(sandbox_root),),
                mutating_tools=("write_file", "edit_file", "slot_write"),
                read_only_tools=("read_file", "view_file", "slot_read"),
            )

            denied_paths = (
                ".env",
                str(root / ".env"),
                ".env.local",
                ".env.production",
                str(root / ".env.test"),
                ".delivery-gate/.env",
                str(root / ".delivery-gate" / ".env"),
                str(sandbox_root / ".delivery-gate" / ".env"),
                str(home_dir / ".env"),
            )
            for enforce_layer_b in (True, False):
                for target in denied_paths:
                    for tool, args in (
                        ("read_file", {"TargetFile": target}),
                        ("view_file", {"AbsolutePath": target}),
                        ("slot_read", {"path": target}),
                        ("write_file", {"TargetFile": target}),
                        ("edit_file", {"Path": target}),
                        ("slot_write", {"path": target}),
                    ):
                        with self.subTest(enforce_layer_b=enforce_layer_b, tool=tool, target=target):
                            dec = ge.evaluate_pre_tool(tool, args, ctx, enforce_layer_b=enforce_layer_b)
                            self.assertEqual(dec.action, "deny")

                for cmd_tool, cmd_args in (
                    ("run_command", {"CommandLine": "cat .env"}),
                    ("run_command", {"CommandLine": "echo SECRET=1 > .env.local"}),
                    ("run_command", {"CommandLine": "cat .delivery-gate/.env"}),
                    ("slot_exec", {"slot": "s1", "command": ["cat", ".delivery-gate/.env"]}),
                ):
                    with self.subTest(enforce_layer_b=enforce_layer_b, cmd=cmd_args):
                        self.assertEqual(ge.evaluate_pre_tool(cmd_tool, cmd_args, ctx, enforce_layer_b=enforce_layer_b).action, "deny")

            for tpl in (".env.example", ".env.sample", ".env.template", str(root / ".env.example"), str(root / ".env.sample"), str(root / ".env.template")):
                for tool, args in (
                    ("read_file", {"TargetFile": tpl}),
                    ("slot_read", {"path": tpl}),
                    ("write_file", {"TargetFile": tpl}),
                    ("slot_write", {"path": tpl}),
                ):
                    with self.subTest(tpl_tool=tool, tpl=tpl):
                        self.assertEqual(ge.evaluate_pre_tool(tool, args, ctx).action, "allow")

    def test_layer_a_protects_delivery_gate_env_and_gitignore_without_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            state_dir = Path(tmp) / "state"
            home_dir = Path(tmp) / "dg-home"
            sandbox_root = Path(tmp) / "sandboxes" / "s1"
            root.mkdir()
            ctx = ge.GuardContext(
                session_id="sess-1a",
                project_root=root,
                state_dir=state_dir,
                home_dir=home_dir,
                writable_roots=(str(sandbox_root),),
                mutating_tools=("write_file", "edit_file", "slot_write", "slot_edit", "slot_put"),
                exec_tools=("run_command", "slot_exec"),
                read_only_tools=("read_file", "view_file", "grep_search", "find_by_name", "list_dir", "slot_read", "slot_grep", "slot_glob"),
                mcp_tool_suffixes=("slot_read", "slot_grep", "slot_glob", "slot_write", "slot_edit", "slot_put", "slot_exec"),
            )

            dg_dir = str(root / ".delivery-gate")
            dg_env = str(root / ".delivery-gate" / ".env")
            dg_env_local = str(root / ".delivery-gate" / ".env.local")
            dg_gi = str(root / ".delivery-gate" / ".gitignore")

            deny_read_cases = (
                ("read_file", {"TargetFile": dg_env}),
                ("read_file", {"TargetFile": dg_env_local}),
                ("read_file", {"TargetFile": dg_gi}),
                ("view_file", {"AbsolutePath": dg_env}),
                ("view_file", {"AbsolutePath": dg_env_local}),
                ("view_file", {"AbsolutePath": dg_gi}),
                ("grep_search", {"SearchPath": dg_env, "Query": "TOKEN"}),
                ("grep_search", {"SearchPath": dg_gi, "Query": "*"}),
                ("grep_search", {"SearchPath": dg_dir, "Query": "TOKEN"}),
                ("grep_search", {"SearchPath": str(root), "Includes": [".delivery-gate/.env"], "Query": "TOKEN"}),
                ("grep_search", {"SearchPath": str(root), "Includes": [".delivery-gate/.gitignore"], "Query": "*"}),
                ("find_by_name", {"SearchDirectory": dg_dir, "Pattern": "*"}),
                ("find_by_name", {"SearchDirectory": str(root), "Includes": [".delivery-gate/.env"]}),
                ("find_by_name", {"SearchDirectory": str(root), "Includes": [".delivery-gate/.gitignore"]}),
                ("slot_read", {"path": ".delivery-gate/.env"}),
                ("slot_read", {"path": ".delivery-gate/.env.local"}),
                ("slot_read", {"path": ".delivery-gate/.gitignore"}),
                ("slot_grep", {"path": ".delivery-gate/.env", "pattern": "TOKEN"}),
                ("slot_grep", {"path": ".delivery-gate/.gitignore", "pattern": "*"}),
                ("slot_grep", {"subdir": ".delivery-gate", "pattern": "TOKEN"}),
                ("slot_glob", {"subdir": ".delivery-gate", "pattern": "*"}),
                ("slot_glob", {"pattern": ".delivery-gate/.env"}),
                ("slot_glob", {"pattern": ".delivery-gate/.gitignore"}),
                ("call_mcp_tool", {"ToolName": "slot_read", "Arguments": {"path": ".delivery-gate/.gitignore"}}),
                ("call_mcp_tool", {"ToolName": "slot_grep", "Arguments": {"subdir": ".delivery-gate", "pattern": "TOKEN"}}),
                ("call_mcp_tool", {"ToolName": "slot_glob", "Arguments": {"pattern": ".delivery-gate/.env"}}),
                ("run_command", {"CommandLine": "cat .delivery-gate/.env"}),
                ("run_command", {"CommandLine": "cat .delivery-gate/.gitignore"}),
                ("run_command", {"CommandLine": "Get-Content .delivery-gate/.env"}),
                ("run_command", {"CommandLine": "Get-Content .delivery-gate/.gitignore"}),
                ("run_command", {"CommandLine": "Get-Content -Path:.delivery-gate/.env"}),
                ("run_command", {"CommandLine": "pwsh -NoProfile -Command 'Get-Content -Path:.delivery-gate/.env'"}),
                ("run_command", {"CommandLine": "cat --file=.delivery-gate/.gitignore"}),
                ("run_command", {"CommandLine": "python3 -c \"open('.delivery-gate/.env').read()\""}),
                ("run_command", {"CommandLine": "python3 -c \"open('.delivery-gate/.gitignore').read()\""}),
                ("slot_exec", {"slot_id": "slot-1", "command": ["python3", "-c", "open('.delivery-gate/.env')"]}),
                ("slot_exec", {"slot_id": "slot-1", "command": ["Get-Content", "-Path:.delivery-gate/.env"]}),
                ("slot_exec", {"slot_id": "slot-1", "command": ["cat", "--file=.delivery-gate/.gitignore"]}),
            )

            write_targets = (
                ".delivery-gate/.env",
                ".delivery-gate/.env.local",
                ".delivery-gate/.gitignore",
                dg_env,
                dg_env_local,
                dg_gi,
                str(sandbox_root / ".delivery-gate" / ".env"),
                str(sandbox_root / ".delivery-gate" / ".env.local"),
                str(sandbox_root / ".delivery-gate" / ".gitignore"),
            )
            deny_write_cases = [
                (tool, args)
                for tgt in write_targets
                for tool, args in (
                    ("write_file", {"TargetFile": tgt}),
                    ("edit_file", {"Path": tgt}),
                    ("slot_write", {"path": tgt}),
                    ("slot_edit", {"path": tgt}),
                    ("slot_put", {"path": tgt}),
                )
            ] + [
                ("run_command", {"CommandLine": "echo SECRET=1 > .delivery-gate/.env"}),
                ("run_command", {"CommandLine": "echo SECRET=1 > .delivery-gate/.env.local"}),
                ("run_command", {"CommandLine": "echo '*' > .delivery-gate/.gitignore"}),
            ]

            allow_cases = (
                ("read_file", {"TargetFile": str(root / ".delivery-gate" / "config.json")}),
                ("view_file", {"AbsolutePath": str(root / ".delivery-gate" / "config.json")}),
                ("slot_read", {"path": ".delivery-gate/config.json"}),
                ("grep_search", {"SearchPath": str(root / ".delivery-gate" / "config.json"), "Query": "apps"}),
                ("run_command", {"CommandLine": "cat .delivery-gate/config.json"}),
                ("run_command", {"CommandLine": "python3 -c \"from pathlib import Path; print(Path('.delivery-gate/config.json').read_text())\""}),
                ("read_file", {"TargetFile": str(root / ".gitignore")}),
                ("view_file", {"AbsolutePath": str(root / ".gitignore")}),
                ("slot_read", {"path": ".gitignore"}),
                ("write_file", {"TargetFile": str(root / ".gitignore")}),
                ("edit_file", {"Path": str(root / ".gitignore")}),
                ("slot_write", {"path": ".gitignore"}),
                ("run_command", {"CommandLine": "cat .gitignore"}),
                ("run_command", {"CommandLine": "echo '*.pyc' >> .gitignore"}),
                ("grep_search", {"Query": ".delivery-gate/.env", "SearchPath": "core/"}),
                ("grep_search", {"Query": ".delivery-gate/.gitignore", "SearchPath": str(root / "tests")}),
                ("invoke_subagent", {"Prompt": "Protect .delivery-gate/.env and .delivery-gate/.gitignore in guard_engine.py"}),
                ("run_command", {"CommandLine": 'git commit -m "protect .delivery-gate/.env"'}),
                ("run_command", {"CommandLine": 'git commit --message="protect .delivery-gate/.gitignore"'}),
                ("slot_exec", {"slot_id": "slot-1", "command": ["git", "commit", "-m", "protect .delivery-gate/.env"]}),
                ("write_file", {"TargetFile": str(root / "tests" / "test_note.py"), "CodeContent": "# protects .delivery-gate/.env and .delivery-gate/.gitignore\n"}),
                ("edit_file", {"TargetFile": str(root / "README.md"), "old_text": "old", "new_text": "protects .delivery-gate/.env"}),
            )

            for enforce_layer_b in (False, True):
                for tool, args in (*deny_read_cases, *deny_write_cases):
                    with self.subTest(enforce_layer_b=enforce_layer_b, deny_tool=tool, args=args):
                        self.assertEqual(ge.evaluate_pre_tool(tool, args, ctx, enforce_layer_b=enforce_layer_b).action, "deny")

                for tool, args in allow_cases:
                    with self.subTest(enforce_layer_b=enforce_layer_b, allow_tool=tool, args=args):
                        self.assertEqual(ge.evaluate_pre_tool(tool, args, ctx, enforce_layer_b=enforce_layer_b).action, "allow")

            cfg_write_args = {"TargetFile": str(root / ".delivery-gate" / "config.json")}
            dec_ask = ge.evaluate_pre_tool("write_file", cfg_write_args, ctx, enforce_layer_b=True)
            self.assertEqual(dec_ask.action, "ask")
            self.assertIn("gate_config_set", dec_ask.reason)
            self.assertEqual(
                ge.evaluate_pre_tool("write_file", cfg_write_args, ctx, enforce_layer_b=True, delivery_gate_action="deny").action,
                "deny",
            )
            self.assertEqual(
                ge.evaluate_pre_tool("write_file", cfg_write_args, ctx, enforce_layer_b=True, delivery_gate_action="allow").action,
                "allow",
            )

            # Regression: .. traversal back into .delivery-gate and inline -m<msg> ending in 'm'.
            trav_gi = str(root / ".delivery-gate" / ".." / ".delivery-gate" / ".gitignore")
            trav_cfg = str(root / ".delivery-gate" / ".." / ".delivery-gate" / "config.json")
            trav_root_gi = str(root / ".delivery-gate" / ".." / ".gitignore")
            for enforce_layer_b in (False, True):
                self.assertEqual(ge.evaluate_pre_tool("read_file", {"TargetFile": trav_gi}, ctx, enforce_layer_b=enforce_layer_b).action, "deny")
                self.assertEqual(ge.evaluate_pre_tool("write_file", {"TargetFile": trav_gi}, ctx, enforce_layer_b=enforce_layer_b).action, "deny")
                self.assertEqual(ge.evaluate_pre_tool("read_file", {"TargetFile": ".delivery-gate/../.delivery-gate/.gitignore"}, ctx, enforce_layer_b=enforce_layer_b).action, "deny")
                self.assertEqual(ge.evaluate_pre_tool("write_file", {"TargetFile": ".delivery-gate/../.delivery-gate/.gitignore"}, ctx, enforce_layer_b=enforce_layer_b).action, "deny")
                self.assertEqual(ge.evaluate_pre_tool("read_file", {"TargetFile": trav_cfg}, ctx, enforce_layer_b=enforce_layer_b).action, "allow")
                self.assertEqual(ge.evaluate_pre_tool("read_file", {"TargetFile": trav_root_gi}, ctx, enforce_layer_b=enforce_layer_b).action, "allow")
                self.assertEqual(ge.evaluate_pre_tool("write_file", {"TargetFile": trav_root_gi}, ctx, enforce_layer_b=enforce_layer_b).action, "allow")
                self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": 'git commit -m"fix problem" .delivery-gate/.env'}, ctx, enforce_layer_b=enforce_layer_b).action, "deny")
                self.assertEqual(ge.evaluate_pre_tool("slot_exec", {"slot_id": "slot-1", "command": ["git", "commit", "-mfix problem", ".delivery-gate/.env"]}, ctx, enforce_layer_b=enforce_layer_b).action, "deny")
                self.assertEqual(ge.evaluate_pre_tool("run_command", {"CommandLine": 'git commit -m"fix problem"'}, ctx, enforce_layer_b=enforce_layer_b).action, "allow")
            self.assertEqual(ge.evaluate_pre_tool("write_file", {"TargetFile": trav_cfg}, ctx, enforce_layer_b=True).action, "ask")

    def test_fr02_home_env_forbidden_and_guard_repo_env_isolation(self) -> None:
        from runtime import cli_env
        from tests._helpers import install_fake_app as _install_fake_app

        guard_py = """import json, os, sys
for line in sys.stdin:
  if not line.strip():
    continue
  req = json.loads(line)
  rid, m = req["id"], req["method"]
  if m == "initialize":
    res = {"name": "guard-env-app", "version": "1.0.0", "provides": ["guard"]}
  elif m == "shutdown":
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}), flush=True)
    break
  elif m == "guard.eval":
    payload = {
      "GH_TOKEN": os.environ.get("GH_TOKEN"),
      "GUARD_APP_API_KEY": os.environ.get("GUARD_APP_API_KEY"),
      "has_unlisted": "UNLISTED_SECRET" in os.environ,
    }
    res = {"decision": {"action": "ask", "reason": json.dumps(payload)}}
  else:
    res = {"ok": True}
  print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}), flush=True)
"""
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            state_dir = home / "state"
            repo_dir = Path(tmp) / "repo"
            dg_dir = repo_dir / ".delivery-gate"
            dg_dir.mkdir(parents=True)

            _install_fake_app(home, "guard-env-app", ["guard"])
            ad = home / "apps" / "guard-env-app"
            trust.clear_readonly(ad / "main.py")
            trust.clear_readonly(ad / "app.json")
            sb = guard_py.encode("utf-8")
            (ad / "main.py").write_bytes(sb)
            man = json.loads((ad / "app.json").read_text(encoding="utf-8"))
            man["env_allowlist"] = ["GH_TOKEN"]
            man["env_prefixes"] = ["GUARD_APP_"]
            man["files"]["main.py"] = hashlib.sha256(sb).hexdigest()
            mb = json.dumps(man, sort_keys=True).encode("utf-8")
            (ad / "app.json").write_bytes(mb)
            trust.set_readonly(ad / "main.py", executable=True)
            trust.set_readonly(ad / "app.json")
            trust.update_apps_lock(
                home,
                lambda d: d["apps"]["guard-env-app"].__setitem__(
                    "files", {"app.json": hashlib.sha256(mb).hexdigest(), "main.py": hashlib.sha256(sb).hexdigest()}
                ),
            )

            (dg_dir / ".env").write_text(
                "GH_TOKEN=repo-gh-secret\nGUARD_APP_API_KEY=repo-prefixed-secret\nUNLISTED_SECRET=must-not-leak\n",
                encoding="utf-8",
            )
            cfg = ProjectConfig(
                version=3,
                kind="repo",
                project_root=repo_dir,
                repo="acme/example",
                default_branch="main",
                gates=GatePolicy(pr_gate_required=True),
                apps=(AppBinding("guard-env", "guard-env-app", provides=("guard",)),),
            )

            home_env = home / ".env"
            home_env.write_text("GH_TOKEN=global-leak\n", encoding="utf-8")
            with self.assertRaises(trust.TrustError) as ctx_trust:
                trust.verify_home_env_clean(home)
            self.assertEqual(ctx_trust.exception.code, "CONFIG_ERROR")
            self.assertIn("global .env forbidden", str(ctx_trust.exception))

            with self.assertRaises(trust.TrustError) as ctx_build:
                cli_env.build_runtime_adapters(cfg, env=cli_env.CliEnv(state_dir, home), ensure_apps=False)
            self.assertEqual(ctx_build.exception.code, "CONFIG_ERROR")

            with app_host.AppHost(home, project_root=repo_dir, state_dir=state_dir) as host:
                with self.assertRaises(app_host.AppHostError) as ctx_host:
                    host.guard_rules("guard-env-app")
                self.assertEqual(ctx_host.exception.code, "CONFIG_ERROR")

            home_env.unlink()
            adapters = cli_env.build_runtime_adapters(cfg, env=cli_env.CliEnv(state_dir, home), ensure_apps=False)
            try:
                dec = ge.evaluate_pre_tool(
                    "run_command",
                    {"CommandLine": "echo check"},
                    ge.GuardContext(session_id="sess-fr02", project_root=repo_dir, state_dir=state_dir, home_dir=home),
                    adapter_rules=adapters.guard_rules,
                )
            finally:
                adapters.close()
            self.assertEqual(dec.action, "ask")
            seen = json.loads(dec.reason)
            self.assertEqual(seen["GH_TOKEN"], "repo-gh-secret")
            self.assertEqual(seen["GUARD_APP_API_KEY"], "repo-prefixed-secret")
            self.assertFalse(seen["has_unlisted"])

    def test_non_mcp_exec_tools_blocked_by_host_barrier_while_slot_exec_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir(parents=True)
            cfg = _make_config(root, pr_gate_required=True)
            ctx = ge.GuardContext(
                session_id="worker-1",
                is_coordinator=False,
                project_root=root,
                cwd=root,
                exec_tools=("run_command", "slot_exec"),
                mcp_tool_suffixes=("slot_exec", "slot_write"),
            )

            for cmd_args in (
                {"CommandLine": "touch README.md"},
                {"CommandLine": "echo hi > README.md"},
            ):
                with self.subTest(tool="run_command", args=cmd_args):
                    dec = ge.evaluate_pre_tool(
                        "run_command",
                        cmd_args,
                        ctx,
                        config_loader=lambda _r: cfg,
                        enforce_layer_b=True,
                    )
                    self.assertEqual(dec.action, "deny")
                    self.assertIn("host-checkout write blocked", dec.reason)

            for tool, args in (
                ("slot_exec", {"slot_id": "s1", "command": ["touch", "README.md"]}),
                (
                    "call_mcp_tool",
                    {
                        "ServerName": "agent-devcontainers-orchestrator_mcp",
                        "ToolName": "slot_exec",
                        "Arguments": {"slot_id": "s1", "command": ["sh", "-c", "echo hi > README.md"]},
                    },
                ),
            ):
                with self.subTest(tool=tool, args=args):
                    dec = ge.evaluate_pre_tool(
                        tool,
                        args,
                        ctx,
                        config_loader=lambda _r: cfg,
                        enforce_layer_b=True,
                    )
                    self.assertEqual(dec.action, "allow")


class _V3Reviewer:
    def __init__(self, verdict: ReviewerVerdict, *, id: str = "rev", evaluates_on_findings: bool = False, priority: int = 100) -> None:
        self._v = verdict
        self.id = id
        self.evaluates_on_findings = evaluates_on_findings
        self.priority = priority
        self.run_last = evaluates_on_findings
        self.counts_toward_breaker = True

    def evaluate(self, _pr: PRSnapshot, _context: object) -> ReviewerVerdict:
        return self._v

    def format_rollup_bypass_marker(self, _head_sha: str, _slice_count: int) -> str | None:
        return None


def _bundle(forge: object, *reviewers: object) -> object:
    class _B:
        workspace = None
        trackers = ()
        action_resolver = None

        def __init__(self) -> None:
            self.forge = forge
            self.reviewers = reviewers

        def collect_reviewer_health(self, _c: object) -> dict[str, object]:
            return {}

        def close(self) -> None:
            pass

    return _B()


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
            json.dumps(_v3_config(max_prod_lines=max_prod_lines)),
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
        self.assertEqual(set(ro_names), {"pr_gate_status", "gate_config_get"})
        self.assertEqual(len(ro_names), 2)
        self.assertEqual(set(rw_names), {"gate_merge", "gate_config_set", "gate_override_set"})
        self.assertEqual(len(rw_names), 3)
        self.assertFalse(any(n.startswith("slot_") for n in ro_names + rw_names))
        gm_props = next(t for t in mcp.RW_TOOLS if t["name"] == "gate_merge")["inputSchema"]["properties"]
        pg_props = next(t for t in mcp.RO_TOOLS if t["name"] == "pr_gate_status")["inputSchema"]["properties"]
        self.assertEqual(gm_props["confirm_owner"], {"type": "boolean", "default": False})
        self.assertIn("workspace_id", gm_props)
        self.assertIn("workspace_id", pg_props)
        self.assertNotIn("slot", gm_props)
        self.assertNotIn("slot", pg_props)

        for mode in ("ro", "rw"):
            srv = mcp.McpServer(mode=mode)
            schema_dump = json.dumps(srv.list_tools()).lower()
            self.assertNotIn("lease_token", schema_dump)

        snap = PRSnapshot(
            repo="acme/example", number=7, state="OPEN", is_draft=False, mergeable="MERGEABLE",
            head_ref="feat/d1", head_sha=SHA_40, base_ref="main", base_sha="0" * 40,
            title="d1", body="summary", author="alice",
        )
        boom_forge = _FakeForge(snap, fetch_error=RuntimeError(f"boom lease_token=rawtok secret={SHA_64}"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg = cfg_mod.write_config(root, _v3_config(), app_manifest_loader=_v3_manifest_loader)
            ro_boom = mcp.McpServer(mode="ro", project_root=root, config=cfg, forge=boom_forge, session_id="sess-ro", sensitive_keys=("lease_token",), app_manifest_loader=_v3_manifest_loader)
            rw_srv = mcp.McpServer(mode="rw", project_root=root, config=cfg, forge=boom_forge, session_id="sess-rw", sensitive_keys=("lease_token",), app_manifest_loader=_v3_manifest_loader)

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

            # Removed slot_*, diff_check, gate_app_list, and pr_gate_merge tools are unknown in pure gate MCP servers.
            self.assertEqual(ro_boom.call_tool("slot_read", {"path": "README.md"})["code"], "UNKNOWN_TOOL")
            self.assertEqual(ro_boom.call_tool("diff_check", {"project_root": str(root)})["code"], "UNKNOWN_TOOL")
            self.assertEqual(ro_boom.call_tool("gate_app_list", {"project_root": str(root)})["code"], "UNKNOWN_TOOL")
            self.assertEqual(rw_srv.call_tool("slot_write", {"slot": "s1", "path": "a.py", "content": "x"})["code"], "UNKNOWN_TOOL")
            self.assertEqual(rw_srv.call_tool("pr_gate_merge", {"pr": 7})["code"], "UNKNOWN_TOOL")

            err_res = ro_boom.call_tool("pr_gate_status", {"pr": 7})
            self.assertFalse(err_res["ok"])
            self.assertNotIn("rawtok", err_res["error"])
            self.assertNotIn(SHA_64, err_res["error"])
            self.assertIn("[REDACTED]", err_res["error"])

            leak_snap = PRSnapshot(
                repo="acme/example", number=7, state="OPEN", is_draft=False, mergeable="MERGEABLE",
                head_ref="feat/d1", head_sha=SHA_40, base_ref="main", base_sha="0" * 40,
                title="d1", body="summary", author="alice",
                changed_files=(ChangedFile(f"secret/lease_token=rawtok/{SHA_64}.py", 1, 0),),
                checks=(CheckResult("ci", "completed", "success"), CheckResult("lint", "completed", "success")),
            )
            leak_rev = _V3Reviewer(ReviewerVerdict("NEEDS_OWNER", f"secret/lease_token=rawtok/{SHA_64}.py", owner_causes=("protected_paths",)))
            ro_leak = mcp.McpServer(
                mode="ro", project_root=root, config=cfg,
                forge=_FakeForge(leak_snap),
                adapter_factory=lambda _c: _bundle(_FakeForge(leak_snap), leak_rev),
                state=StateStore(Path(tmp) / "state-leak"), session_id="sess-ro",
                sensitive_keys=("lease_token",),
            )
            st_res = ro_leak.call_tool("pr_gate_status", {"pr": 7})
            self.assertEqual(st_res["status"], "NEEDS_OWNER")
            st_dump = json.dumps(st_res)
            self.assertNotIn("rawtok", st_dump)
            self.assertNotIn(SHA_64, st_dump)
            self.assertIn("[REDACTED]", st_res["reason"])
            with mock.patch.object(
                mcp._ge,
                "decide_pr_gate",
                return_value=GateVerdict(5, "NEEDS_OWNER", False, f"lease_token=rawtok {SHA_64}", {"nested": [f"lease_token=rawtok {SHA_64}"]}),
            ):
                det_res = ro_leak.call_tool("pr_gate_status", {"pr": 7})
                self.assertNotIn("rawtok", json.dumps(det_res))
                self.assertNotIn(SHA_64, json.dumps(det_res))
                self.assertIn("[REDACTED]", det_res["details"]["nested"][0])

            o_res = rw_srv.call_tool(
                "gate_override_set",
                {"override": {"id": "ovr-s", "scope": {"session": "sess-rw"}, "apps": {"ci": {"options": {"require_ci": False}}}, "reason": "ok", "expires_at": _future_iso()}},
            )
            self.assertTrue(o_res["ok"], o_res)
            self.assertRegex(o_res["override"]["session_sha256"], r"^[0-9a-f]{64}$")

    def test_pure_gate_tools_confirm_owner_and_post_merge_sync(self) -> None:
        from runtime.local_sync import sync_local_checkout

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bare = tmp_path / "remote.git"
            subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
            root = self._init_git_repo(tmp_path / "repo", max_prod_lines=5)
            self._git(root, "remote", "add", "origin", str(bare))
            self._git(root, "push", "-u", "origin", "main")
            state_dir = tmp_path / "state"
            cfg = cfg_mod.load_config(root, app_manifest_loader=_v3_manifest_loader)

            # Create a second clone to push an upstream commit onto origin/main (simulating GitHub squash-merge).
            peer = tmp_path / "peer"
            subprocess.run(["git", "clone", "-b", "main", str(bare), str(peer)], check=True, capture_output=True)
            self._git(peer, "config", "user.name", "Test")
            self._git(peer, "config", "user.email", "test@example.com")
            (peer / "merged.txt").write_text("merged on remote\n", encoding="utf-8")
            self._git(peer, "add", "merged.txt")
            self._git(peer, "commit", "-m", "feat: merged commit")
            self._git(peer, "push", "origin", "main")
            remote_head = self._git(peer, "rev-parse", "HEAD")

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
                body="summary",
                author="alice",
                changed_files=(ChangedFile("src/app.py", 1, 0, 8),),
                checks=(CheckResult("unit", "completed", "success"),),
            )

            ro_fg = mcp.McpServer(mode="ro", project_root=root, config=cfg, forge=_FakeForge(snap), state=StateStore(state_dir), session_id="s1")
            self.assertTrue(ro_fg.call_tool("gate_config_get", {})["ok"])
            self.assertEqual(ro_fg.call_tool("pr_gate_status", {"pr": 7})["status"], "OK")

            # gate_merge: head drift -> exit_code 6, HEAD_DRIFTED without merging or leaving override.
            st = StateStore(state_dir)
            s1_sha = _sha256("s1")
            ovr_path = st.owner_override_path("acme/example", 7, SHA_40, s1_sha)
            fg_drift = _FakeForge(snap)
            rw_drift = mcp.McpServer(mode="rw", project_root=root, config=cfg, forge=fg_drift, state=st, session_id="s1")
            m_drift = rw_drift.call_tool("gate_merge", {"pr": 7, "expected_head_sha": "b" * 40, "confirm_owner": True})
            self.assertFalse(m_drift["ok"])
            self.assertEqual(m_drift["exit_code"], 6)
            self.assertEqual(m_drift["status"], "HEAD_DRIFTED")
            self.assertEqual(fg_drift.merge_calls, [])
            self.assertFalse(ovr_path.exists())

            owner_rev = _V3Reviewer(ReviewerVerdict("NEEDS_OWNER", "protected src", owner_causes=("protected_paths",)))

            # gate_merge(confirm_owner=True) without session -> fails safely without override or merge.
            fg_nosess = _FakeForge(snap)
            rw_nosess = mcp.McpServer(mode="rw", project_root=root, config=cfg, adapter_factory=lambda _c: _bundle(fg_nosess, owner_rev), state=st)
            m_nosess = rw_nosess.call_tool("gate_merge", {"pr": 7, "expected_head_sha": SHA_40, "confirm_owner": True})
            self.assertFalse(m_nosess["ok"])
            self.assertEqual(m_nosess["code"], "MISSING_SESSION")
            self.assertEqual(fg_nosess.merge_calls, [])
            self.assertFalse(st.owner_overrides_dir.exists())

            # gate_merge(confirm_owner=False): blocked NEEDS_OWNER without merging.
            fg_blk = _FakeForge(snap)
            rw_blk = mcp.McpServer(mode="rw", project_root=root, config=cfg, adapter_factory=lambda _c: _bundle(fg_blk, owner_rev), state=st, session_id="s1", post_merge_sync=sync_local_checkout)
            m_blk = rw_blk.call_tool("gate_merge", {"pr": 7, "expected_head_sha": SHA_40})
            self.assertFalse(m_blk["ok"])
            self.assertEqual(m_blk["exit_code"], 5)
            self.assertEqual(m_blk["status"], "NEEDS_OWNER")
            self.assertNotIn("merge_policy", m_blk)
            self.assertEqual(fg_blk.merge_calls, [])

            # gate_merge(confirm_owner=True): records scoped (repo, pr, head_sha, session) override, clears NEEDS_OWNER, merges, consumes override, and fast-forwards clean main.
            observed_overrides: list[str] = []
            orig_merge = fg_blk.squash_merge

            def _spy_merge(repo_slug: str, pr_num: int, sha: str) -> MergeOutcome:
                rec = st.read_owner_override(repo_slug, pr_num, sha, s1_sha)
                if rec is not None:
                    observed_overrides.append(rec.id)
                return orig_merge(repo_slug, pr_num, sha)

            fg_blk.squash_merge = _spy_merge  # type: ignore[method-assign]
            m_conf = rw_blk.call_tool("gate_merge", {"pr": 7, "expected_head_sha": SHA_40, "confirm_owner": True})
            self.assertTrue(m_conf["ok"], m_conf)
            self.assertEqual(m_conf["exit_code"], 0)
            self.assertEqual(m_conf["status"], "MERGED")
            self.assertNotIn("sync_warning", m_conf)
            self.assertEqual(len(observed_overrides), 1)
            self.assertIsNone(st.read_owner_override("acme/example", 7, SHA_40, s1_sha))
            self.assertFalse(ovr_path.exists())  # one-time override consumed
            rcpt = st.read_receipt("acme/example", SHA_40)
            self.assertIsNotNone(rcpt)
            assert rcpt is not None
            self.assertEqual(rcpt.override_session_sha256, s1_sha)
            self.assertEqual(self._git(root, "rev-parse", "HEAD"), remote_head)

            # gate_merge(confirm_owner=True) when branch protection still rejects merge -> exact forge error, no stale override.
            bp_err = "GraphQL: At least 1 approving review is required by reviewers with write access."
            fg_bp = _FakeForge(snap, merge_outcome=MergeOutcome(False, "", error=bp_err))
            rw_bp = mcp.McpServer(mode="rw", project_root=root, config=cfg, adapter_factory=lambda _c: _bundle(fg_bp, owner_rev), state=st, session_id="s1")
            m_bp = rw_bp.call_tool("gate_merge", {"pr": 7, "expected_head_sha": SHA_40, "confirm_owner": True})
            self.assertFalse(m_bp["ok"])
            self.assertEqual(m_bp["exit_code"], 1)
            self.assertEqual(m_bp["status"], "ERROR")
            self.assertEqual(m_bp["reason"], bp_err)
            self.assertFalse(ovr_path.exists())

            # gate_merge(confirm_owner=True) with mid-merge drift -> HEAD_DRIFTED and zero stale overrides.
            class _DriftingForge(_FakeForge):
                def __init__(self, first: PRSnapshot, second: PRSnapshot) -> None:
                    super().__init__(first)
                    self._seq = [first, first, second]
                    self._idx = 0

                def fetch_pr_snapshot(self, repo: str, pr_number: int) -> PRSnapshot:
                    s = self._seq[min(self._idx, len(self._seq) - 1)]
                    self._idx += 1
                    return s

            snap_drifted = PRSnapshot(
                repo="acme/example", number=7, state="OPEN", is_draft=False, mergeable="MERGEABLE",
                head_ref="feat/d1", head_sha="c" * 40, base_ref="main", base_sha="0" * 40,
                title="d1", body=snap.body, author="alice", changed_files=snap.changed_files, checks=snap.checks,
            )
            rw_mid = mcp.McpServer(mode="rw", project_root=root, config=cfg, adapter_factory=lambda _c: _bundle(_DriftingForge(snap, snap_drifted), owner_rev), state=st, session_id="s1")
            m_mid = rw_mid.call_tool("gate_merge", {"pr": 7, "expected_head_sha": SHA_40, "confirm_owner": True})
            self.assertFalse(m_mid["ok"])
            self.assertEqual(m_mid["status"], "HEAD_DRIFTED")
            self.assertFalse(ovr_path.exists())
            self.assertFalse(st.owner_override_path("acme/example", 7, "c" * 40, s1_sha).exists())

            # Post-merge sync on dirty tree or non-default branch skips with sync_warning without failing merge.
            (root / "dirty.txt").write_text("uncommitted\n", encoding="utf-8")
            fg_ok = _FakeForge(snap, merge_outcome=MergeOutcome(True, "f" * 40))
            rw_ok = mcp.McpServer(mode="rw", project_root=root, config=cfg, forge=fg_ok, state=st, session_id="s1", post_merge_sync=sync_local_checkout, app_manifest_loader=_v3_manifest_loader)
            m_dirty = rw_ok.call_tool("gate_merge", {"pr": 7, "expected_head_sha": SHA_40})
            self.assertTrue(m_dirty["ok"], m_dirty)
            self.assertEqual(m_dirty["status"], "MERGED")
            self.assertIn("dirty", m_dirty.get("sync_warning", ""))
            (root / "dirty.txt").unlink()

            self._git(root, "checkout", "-b", "feat/other")
            m_branch = rw_ok.call_tool("gate_merge", {"pr": 7, "expected_head_sha": SHA_40})
            self.assertTrue(m_branch["ok"], m_branch)
            self.assertEqual(m_branch["status"], "MERGED")
            self.assertIn("feat/other", m_branch.get("sync_warning", ""))
            self._git(root, "checkout", "main")

            # gate_merge(confirm_owner=True) never bypasses non-owner failures (e.g. FIX_CI) and leaves no override.
            cfg_ci = cfg_mod.load_config(root, app_manifest_loader=_v3_manifest_loader)
            snap_ci_fail = PRSnapshot(
                repo="acme/example", number=7, state="OPEN", is_draft=False, mergeable="MERGEABLE",
                head_ref="feat/d1", head_sha=SHA_40, base_ref="main", base_sha="0" * 40,
                title="d1", body=snap.body, author="alice", changed_files=snap.changed_files,
                checks=(CheckResult("unit", "completed", "failure"),),
            )
            fg_ci = _FakeForge(snap_ci_fail)
            ci_rev = _V3Reviewer(ReviewerVerdict("FINDINGS", "ci failed", verdict_status="FIX_CI"))
            rw_ci = mcp.McpServer(mode="rw", project_root=root, config=cfg_ci, adapter_factory=lambda _c: _bundle(fg_ci, ci_rev, owner_rev), state=st, session_id="s1")
            m_ci = rw_ci.call_tool("gate_merge", {"pr": 7, "expected_head_sha": SHA_40, "confirm_owner": True})
            self.assertFalse(m_ci["ok"])
            self.assertEqual(m_ci["status"], "FIX_CI")
            self.assertEqual(fg_ci.merge_calls, [])
            self.assertFalse(ovr_path.exists())

            # Verify sync_local_checkout passes GIT_TERMINAL_PROMPT=0, timeout=10, handles timeouts/non-git/redaction safely.
            seen_calls: list[tuple[list[str], dict[str, Any]]] = []

            def _fake_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                seen_calls.append((list(cmd), kw))
                if cmd[-1] == "HEAD":
                    return subprocess.CompletedProcess(cmd, 0, "main\n", "")
                if "--porcelain" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                raise subprocess.TimeoutExpired(cmd, kw["timeout"])

            warn_to = sync_local_checkout(root, "main", runner=_fake_run)
            self.assertIsNotNone(warn_to)
            assert warn_to is not None
            self.assertIn("timed out", warn_to)
            pull_cmd, pull_kw = seen_calls[-1]
            self.assertEqual(pull_cmd, ["git", "-C", str(root), "pull", "--ff-only"])
            self.assertEqual(pull_kw["env"]["GIT_TERMINAL_PROMPT"], "0")
            self.assertEqual(pull_kw["timeout"], 10.0)
            self.assertIn("not a git checkout", sync_local_checkout(tmp_path / "state", "main") or "")
            self.assertIn("not found", sync_local_checkout(tmp_path / "missing", "main") or "")
            def _fake_err(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd[-1] == "HEAD": return subprocess.CompletedProcess(cmd, 0, "main\n", "")
                if "--porcelain" in cmd: return subprocess.CompletedProcess(cmd, 0, "", "")
                return subprocess.CompletedProcess(cmd, 1, "", f"fatal: auth failed lease_token=rawtok {SHA_64}")
            warn_err = sync_local_checkout(root, "main", runner=_fake_err, sensitive_keys=("lease_token",)) or ""
            self.assertIn("[REDACTED]", warn_err)
            self.assertNotIn("rawtok", warn_err)
            self.assertNotIn(SHA_64, warn_err)

            cfg_set = rw_ok.call_tool("gate_config_set", {"config": _v3_config()})
            self.assertTrue(cfg_set["ok"], cfg_set)

    def test_serve_stdio_content_length_and_ndjson(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._init_git_repo(Path(tmp) / "repo")
            cfg = cfg_mod.load_config(root, app_manifest_loader=_v3_manifest_loader)
            srv = mcp.McpServer(mode="ro", project_root=root, config=cfg, sensitive_keys=("lease_token",), app_manifest_loader=_v3_manifest_loader)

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
            self.assertEqual(len(parsed_framed[2]["result"]["tools"]), 2)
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

            if _cli is not None:
                # Verify `delivery-gate mcp --mode ro` CLI subcommand over stdio.
                repo_root = Path(__file__).resolve().parents[1]
                cli_reqs = [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "gate_config_get", "arguments": {"project_root": str(root)}}},
                ]
                env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
                from tests._helpers import install_fake_app as _install_fake_app
                _install_fake_app(Path(tmp) / "dg_home", "local-worktree", ["workspace"])
                _install_fake_app(Path(tmp) / "dg_home", "github", ["forge"])
                _install_fake_app(Path(tmp) / "dg_home", "budget-app", ["reviewer", "hooks"])
                _install_fake_app(Path(tmp) / "dg_home", "check-app", ["reviewer"])
                _install_fake_app(Path(tmp) / "dg_home", "policy-app", ["reviewer", "hooks"])
                env["DELIVERY_GATE_HOME"] = str(Path(tmp) / "dg_home")
                env["PR_GATE_STATE_DIR"] = str(Path(tmp) / "state")
                if os.name == "nt":
                    env["PYTHONPATH"] = str(repo_root)
                    dg_cmd = [sys.executable, "-m", "runtime.cli"]
                else:
                    dg_cmd = [str(repo_root / "bin" / "delivery-gate")]
                proc = subprocess.run(
                    [*dg_cmd, "mcp", "--mode", "ro"],
                    input=self._frame(cli_reqs),
                    capture_output=True,
                    cwd=str(root),
                    env=env,
                    timeout=10,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors="replace"))
                cli_resps = self._unframe(proc.stdout)
                self.assertEqual(cli_resps[0]["result"]["serverInfo"]["name"], "delivery-gate-ro")
                self.assertEqual({t["name"] for t in cli_resps[1]["result"]["tools"]}, {"pr_gate_status", "gate_config_get"})
                self.assertFalse(cli_resps[2]["result"]["isError"])

                # CLI `delivery-gate app list` and `delivery-gate diff-check` remain intact.
                app_proc = subprocess.run(
                    [*dg_cmd, "app", "list", "--format", "json"],
                    capture_output=True,
                    text=True,
                    cwd=str(root),
                    env=env,
                    timeout=10,
                )
                self.assertEqual(app_proc.returncode, 0, app_proc.stderr)
                self.assertTrue(json.loads(app_proc.stdout)["ok"])
                dc_fail = subprocess.run(
                    [*dg_cmd, "diff-check", "--format", "json"],
                    input="",
                    capture_output=True,
                    text=True,
                    cwd=str(root),
                    env=env,
                    timeout=10,
                )
                self.assertEqual(dc_fail.returncode, 7, dc_fail.stderr)
                self.assertEqual(json.loads(dc_fail.stdout)["code"], "BLOCKED_INFRA")

                dg_home = Path(tmp) / "dg_home"
                b_dir = dg_home / "apps" / "budget-app"
                b_main, b_man = b_dir / "main.py", b_dir / "app.json"
                trust.clear_readonly(b_main); trust.clear_readonly(b_man)
                b_sc = (
                    "import json, sys\n"
                    "for line in sys.stdin:\n"
                    "  if not line.strip(): continue\n"
                    "  r = json.loads(line); rid, m = r['id'], r['method']\n"
                    "  if m == 'initialize': res = {'name': 'budget-app', 'version': '1.0', 'provides': ['reviewer', 'hooks'], 'capabilities': ['diff_check'], 'actions': {'check': {'read_only': True}}}\n"
                    "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
                    "  elif m == 'action.run': res = {'decision': 'continue', 'verdict': {'exit_code': 0, 'status': 'OK', 'reason': 'ok'}}\n"
                    "  else: res = {'ok': True}\n"
                    "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
                ).encode("utf-8")
                b_main.write_bytes(b_sc)
                b_mf = json.loads(b_man.read_text("utf-8"))
                b_mf["capabilities"] = ["diff_check"]
                b_mf["actions"] = {"check": {"read_only": True, "mutating": False}}
                b_mf["files"]["main.py"] = hashlib.sha256(b_sc).hexdigest()
                b_mb = json.dumps(b_mf, sort_keys=True).encode("utf-8")
                b_man.write_bytes(b_mb)
                trust.set_readonly(b_main, executable=True); trust.set_readonly(b_man)
                trust.update_apps_lock(
                    dg_home,
                    lambda d: d["apps"]["budget-app"].__setitem__(
                        "files", {"app.json": hashlib.sha256(b_mb).hexdigest(), "main.py": hashlib.sha256(b_sc).hexdigest()}
                    ),
                )
                dc_proc = subprocess.run(
                    [*dg_cmd, "diff-check", "--format", "json"],
                    input="",
                    capture_output=True,
                    text=True,
                    cwd=str(root),
                    env=env,
                    timeout=10,
                )
                self.assertEqual(dc_proc.returncode, 0, dc_proc.stderr)
                self.assertEqual(json.loads(dc_proc.stdout)["status"], "OK")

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

    def test_serve_stdio_requires_injected_server(self) -> None:
        with self.assertRaises(ValueError):
            mcp.serve_stdio("ro")

    def test_mcp_call_tool_closes_adapter_bundle_on_success_and_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg = _make_config(root)
            closed: list[str] = []

            class _ClosableBundle:
                workspace = None
                trackers = ()
                reviewers = ()
                action_resolver = None

                def __init__(self, fail_forge: bool = False) -> None:
                    self.forge = mock.MagicMock()
                    if fail_forge:
                        self.forge.fetch_pr_snapshot.side_effect = RuntimeError("boom")
                    else:
                        self.forge.fetch_pr_snapshot.return_value = PRSnapshot("acme/example", 42, "OPEN", False, "MERGEABLE", "feat/x", "a" * 40, "main", "b" * 40, "t", "summary", "u")

                def collect_reviewer_health(self, _c: object) -> dict[str, object]:
                    return {}

                def close(self) -> None:
                    closed.append("closed")

            bundles = [_ClosableBundle(False), _ClosableBundle(False), _ClosableBundle(True)]
            srv = mcp.McpServer(mode="ro", project_root=root, config=cfg, state=StateStore(Path(tmp) / "st"), adapter_factory=lambda _c: bundles.pop(0))
            self.assertTrue(srv.call_tool("gate_config_get", {})["ok"])
            self.assertTrue(srv.call_tool("pr_gate_status", {"pr": 42})["ok"])
            self.assertFalse(srv.call_tool("pr_gate_status", {"pr": 42})["ok"])
            self.assertEqual(len(closed), 3)

    def test_mcp_requires_project_root_and_rejects_repo_mismatch(self) -> None:
        ro_tools = mcp.McpServer(mode="ro").list_tools()
        rw_tools = mcp.McpServer(mode="rw").list_tools()
        all_tools = ro_tools + rw_tools
        self.assertEqual(len(all_tools), 5)
        for tool in all_tools:
            schema = tool["inputSchema"]
            self.assertIn("project_root", schema["required"], tool["name"])
            self.assertIn("description", schema["properties"]["project_root"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "custom-dir" / "anywhere-repo"
            root.mkdir(parents=True)
            cfg_mod.write_config(root, _v3_config(), app_manifest_loader=_v3_manifest_loader)
            ro_srv = mcp.McpServer(mode="ro", app_manifest_loader=_v3_manifest_loader)
            rw_srv = mcp.McpServer(mode="rw", app_manifest_loader=_v3_manifest_loader)

            # Missing project_root without injected self._root -> CONFIG_ERROR.
            for srv, name, args in (
                (ro_srv, "gate_config_get", {}),
                (ro_srv, "pr_gate_status", {"pr": 1}),
                (rw_srv, "gate_merge", {"pr": 1}),
                (rw_srv, "gate_config_set", {"config": {}}),
                (rw_srv, "gate_override_set", {"override": {}}),
            ):
                res = srv.call_tool(name, args)
                self.assertFalse(res["ok"], name)
                self.assertEqual(res["code"], "CONFIG_ERROR", name)

            # Explicit project_root works anywhere on disk.
            ok_res = ro_srv.call_tool("gate_config_get", {"project_root": str(root)})
            self.assertTrue(ok_res["ok"], ok_res)
            self.assertEqual(ok_res["repo"], "acme/example")

            # Explicit project_root with matching repo succeeds.
            ok_match = ro_srv.call_tool("gate_config_get", {"project_root": str(root), "repo": "acme/example"})
            self.assertTrue(ok_match["ok"], ok_match)

            # Explicit project_root with mismatched repo -> CONFIG_ERROR.
            bad_res = ro_srv.call_tool("gate_config_get", {"project_root": str(root), "repo": "acme/other"})
            self.assertFalse(bad_res["ok"])
            self.assertEqual(bad_res["code"], "CONFIG_ERROR")
            self.assertIn("repo mismatch", bad_res["error"])

    def test_mcp_gate_key_aliases_and_circuit_breaker_payload(self) -> None:
        from core.models import CircuitBreakerRecord

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            st = StateStore(Path(tmp) / "state")
            snap = PRSnapshot(
                repo="acme/example", number=9, state="OPEN", is_draft=False, mergeable="MERGEABLE",
                head_ref="feat/cb", head_sha=SHA_40, base_ref="main", base_sha="0" * 40,
                title="cb", body="summary", author="alice",
                changed_files=(ChangedFile("src/app.py", 1, 0, 8),),
                checks=(CheckResult("unit", "completed", "success"),),
            )
            fg = _FakeForge(snap)
            rw = mcp.McpServer(
                mode="rw",
                project_root=root,
                forge=fg,
                state=st,
                session_id="sess-cb",
                app_manifest_loader=_v3_manifest_loader,
            )
            ro = mcp.McpServer(
                mode="ro",
                project_root=root,
                forge=fg,
                state=st,
                session_id="sess-cb",
                app_manifest_loader=_v3_manifest_loader,
            )

            set_res = rw.call_tool(
                "gate_config_set",
                {
                    "config": {
                        "version": 2,
                        "kind": "repo",
                        "workspace": {"kind": "local-worktree"},
                        "forge": {"kind": "github", "repo": "acme/example"},
                        "gates": {"ci_required": False, "linter_required": False, "task_required": False, "max_auto_review_rejections": 4},
                    }
                },
            )
            self.assertFalse(set_res["ok"], set_res)
            self.assertEqual(set_res["code"], "CONFIG_ERROR")

            cfg_v3 = _v3_config()
            self.assertTrue(rw.call_tool("gate_config_set", {"config": cfg_v3})["ok"])
            get_res = ro.call_tool("gate_config_get", {})
            self.assertTrue(get_res["ok"], get_res)
            self.assertNotIn("effective_gates", get_res)
            self.assertIn("effective_apps", get_res)

            ovr_res = rw.call_tool(
                "gate_override_set",
                {"override": {"id": "ovr-cb", "scope": {"pr": 9}, "expires_at": _future_iso(), "apps": {"policy": {"options": {"max_review_rejections": 5}}}, "reason": "more rounds"}},
            )
            self.assertTrue(ovr_res["ok"], ovr_res)
            self.assertEqual(ovr_res["override"]["apps"]["policy"]["options"], {"max_review_rejections": 5})

            st.save_circuit_breaker(CircuitBreakerRecord(1, "acme/example", 9, "feat/cb", "slot-1", "", "", 5, "2026-12-16T00:00:00Z"))
            st_cb = ro.call_tool("pr_gate_status", {"pr": 9, "workspace_id": "slot-1"})
            self.assertEqual((st_cb["exit_code"], st_cb["status"]), (5, "CIRCUIT_BREAKER"))
            self.assertEqual(st_cb["details"]["classification_required"], ["implementation_bug", "requirements_gap"])
            self.assertEqual(len(st_cb["details"]["next_actions"]), 3)

            mg_cb = rw.call_tool("gate_merge", {"pr": 9, "expected_head_sha": SHA_40, "workspace_id": "slot-1", "confirm_owner": True})
            self.assertFalse(mg_cb["ok"])
            self.assertEqual((mg_cb["exit_code"], mg_cb["status"]), (5, "CIRCUIT_BREAKER"))
            self.assertEqual(mg_cb["details"]["classification_required"], ["implementation_bug", "requirements_gap"])
            self.assertEqual(fg.merge_calls, [])

    def test_mcp_enforces_session_binding_and_confirms_owner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            st = StateStore(Path(tmp) / "state")
            cfg = cfg_mod.write_config(
                root,
                {
                    "version": 3,
                    "kind": "repo",
                    "repo": "acme/example",
                    "default_branch": "main",
                    "pr_gate_required": True,
                    "apps": {"ws": {"app": "local-worktree"}, "forge": {"app": "github"}},
                },
                app_manifest_loader=_v3_manifest_loader,
            )
            snap = PRSnapshot(
                repo="acme/example",
                number=7,
                state="OPEN",
                is_draft=False,
                mergeable="MERGEABLE",
                head_ref="feat/sb",
                head_sha=SHA_40,
                base_ref="main",
                base_sha="0" * 40,
                title="sb",
                body="summary",
                author="alice",
                changed_files=(ChangedFile("src/app.py", 1, 0, 8),),
                checks=(CheckResult("unit", "completed", "success"),),
            )
            owner_rev = _V3Reviewer(ReviewerVerdict("NEEDS_OWNER", "protected src", owner_causes=("protected_paths",)))
            fg = _FakeForge(snap)
            rw_bound = mcp.McpServer(
                mode="rw",
                project_root=root,
                config=cfg,
                adapter_factory=lambda _c: _bundle(fg, owner_rev),
                state=st,
                session_id="sess-owner",
            )

            # Foreign arguments["session"] is rejected directly in mcp_engine without merging or saving overrides.
            for gm_args in (
                {"pr": 7, "expected_head_sha": SHA_40, "session": "foreign-sess"},
                {"pr": 7, "expected_head_sha": SHA_40, "session": "foreign-sess", "confirm_owner": True},
            ):
                with self.subTest(gm_args=gm_args):
                    res = rw_bound.call_tool("gate_merge", gm_args)
                    self.assertFalse(res["ok"])
                    self.assertEqual(fg.merge_calls, [])
                    self.assertFalse(st.owner_overrides_dir.exists())

            for ovr_args in (
                {"session": "foreign-sess", "override": {"id": "o1", "scope": {"pr": 7}, "pr_gate_required": False, "reason": "x", "expires_at": _future_iso()}},
                {"override": {"id": "o2", "scope": {"session": "foreign-sess"}, "pr_gate_required": False, "reason": "x", "expires_at": _future_iso()}},
                {"override": {"id": "o3", "scope": {"session_sha256": _sha256("foreign-sess")}, "pr_gate_required": False, "reason": "x", "expires_at": _future_iso()}},
            ):
                with self.subTest(ovr_args=ovr_args):
                    res = rw_bound.call_tool("gate_override_set", ovr_args)
                    self.assertFalse(res["ok"])
                    self.assertNotEqual(res.get("code"), "CONFIG_ERROR")
            self.assertEqual(cfg_mod.load_config(root, app_manifest_loader=_v3_manifest_loader).overrides, ())

            # Missing self.session_id and missing arguments["session"] fails confirm_owner check.
            rw_unbound = mcp.McpServer(mode="rw", project_root=root, config=cfg, adapter_factory=lambda _c: _bundle(fg, owner_rev), state=st)
            res_nosess = rw_unbound.call_tool("gate_merge", {"pr": 7, "expected_head_sha": SHA_40, "confirm_owner": True})
            self.assertFalse(res_nosess["ok"])
            self.assertEqual(res_nosess["code"], "MISSING_SESSION")
            self.assertEqual(fg.merge_calls, [])

            # Omitted or matching session binds to self.session_id and succeeds.
            for match_args in (
                {"pr": 7, "expected_head_sha": SHA_40, "confirm_owner": True},
                {"pr": 7, "expected_head_sha": SHA_40, "session": "sess-owner", "confirm_owner": True},
            ):
                with self.subTest(match_args=match_args):
                    res_ok = rw_bound.call_tool("gate_merge", match_args)
                    self.assertTrue(res_ok["ok"], res_ok)
                    self.assertEqual(res_ok["status"], "MERGED")
            rcpt = st.read_receipt("acme/example", SHA_40)
            assert rcpt is not None
            self.assertEqual(rcpt.override_session_sha256, _sha256("sess-owner"))

    def test_gate_config_get_exposes_tracker_health_alongside_reviewer_health(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg = _make_config(root)

            class _HealthBundle:
                workspace = None
                forge = None
                trackers = ()
                reviewers = ()
                action_resolver = None

                def collect_reviewer_health(self, _c: object) -> dict[str, object]:
                    return {"ci": {"ok": True}}

                def collect_tracker_health(self, _c: object) -> dict[str, object]:
                    return {"issues": {"ok": True, "repos": ["acme/example"]}}

                def close(self) -> None:
                    pass

            ro_with_bundle = mcp.McpServer(mode="ro", project_root=root, config=cfg, adapter_factory=lambda _c: _HealthBundle())
            res = ro_with_bundle.call_tool("gate_config_get", {})
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["reviewer_health"], {"ci": {"ok": True}})
            self.assertEqual(res["tracker_health"], {"issues": {"ok": True, "repos": ["acme/example"]}})

            ro_no_bundle = mcp.McpServer(mode="ro", project_root=root, config=cfg)
            res_empty = ro_no_bundle.call_tool("gate_config_get", {})
            self.assertTrue(res_empty["ok"], res_empty)
            self.assertEqual(res_empty["reviewer_health"], {})
            self.assertEqual(res_empty["tracker_health"], {})


if __name__ == "__main__":
    unittest.main()
