"""Unit tests for core guard over-protection and config fixes."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import mock

from core import config as cfg_mod
from core import guard_engine as ge
from core.models import AppBinding, CommandGuardRule, GatePolicy, GuardDecision, ProjectConfig

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)


def _manifest_loader(name: str) -> dict[str, Any] | None:
    if name == "gh-forge":
        return {"provides": ["forge"], "singleton": True}
    if name == "budget":
        return {
            "provides": ["reviewer"],
            "option_weakening": {"max_lines": "increase"},
        }
    return None


def _v3_repo_cfg(repo: str = "acme/demo", **extra: Any) -> dict[str, Any]:
    return {
        "version": 3,
        "repo": repo,
        "default_branch": "main",
        "apps": {
            "gh-forge": {"enabled": True},
            "budget": {"enabled": True, "options": {"max_lines": 600}},
        },
        **extra,
    }


def _make_project_config(root: Path, *, pr_gate_required: bool = True) -> ProjectConfig:
    return ProjectConfig(
        version=3,
        kind="repo",
        project_root=root,
        repo="acme/demo",
        default_branch="main",
        gates=GatePolicy(pr_gate_required=pr_gate_required),
        apps=(
            AppBinding(
                id="gh-forge",
                app="gh-forge",
                enabled=True,
                options={},
                hooks=(),
                provides=("forge",),
                priority=100,
                run_last=False,
                evaluates_on_findings=False,
                singleton=True,
                option_weakening={},
            ),
        ),
        path_rules=(),
        overrides=(),
        presets=(),
        roles={},
    )


def _write_v3_repo(root: Path, repo: str = "acme/demo") -> None:
    dg = root / ".delivery-gate"
    dg.mkdir(parents=True, exist_ok=True)
    (dg / "config.json").write_text(json.dumps(_v3_repo_cfg(repo), indent=2), encoding="utf-8")


class GuardDedupeAndMcpRoutingTests(unittest.TestCase):
    """A-05: deduplicate matcher views and scope mcp_matcher invocations."""

    def test_evaluate_pre_tool_by_targets_deduplicates_identical_views(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _write_v3_repo(repo)
            seen_views: list[tuple[str, ...]] = []

            def _record(_ts: str, toks: Any) -> GuardDecision | None:
                seen_views.append(tuple(toks))
                return None

            rule = CommandGuardRule("rec", matcher=_record)
            ctx = ge.GuardContext(session_id="s1", project_root=repo, cwd=repo, exec_tools=("run_command",))
            args = {"CommandLine": "git status"}
            plan = ge.extract_guard_targets("run_command", args, cwd=repo, project_root=repo)
            dec = ge.evaluate_pre_tool_by_targets(
                "run_command",
                args,
                plan,
                lambda _rt: (ctx, (rule,), lambda _r: _make_project_config(repo), True),
                cwd=repo,
            )
            self.assertEqual(dec.action, "allow")
            self.assertEqual(seen_views, [("git", "status")])

    def test_mcp_matcher_skips_local_tools_and_runs_for_mcp_and_swarm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _write_v3_repo(repo)
            mcp_calls: list[str] = []

            def _rec_mcp(ts: str, _a: Any) -> GuardDecision | None:
                mcp_calls.append(ts)
                return None

            rule = CommandGuardRule("mcp-rec", mcp_matcher=_rec_mcp)
            ctx = ge.GuardContext(
                session_id="s1",
                project_root=repo,
                cwd=repo,
                exec_tools=("run_command",),
                mutating_tools=("write_file", "edit_file"),
                read_only_tools=("read_file", "grep_search", "list_dir"),
                mcp_tool_suffixes=("slot_exec", "slot_write"),
            )

            for tn, args in (
                ("run_command", {"CommandLine": "git status"}),
                ("read_file", {"TargetFile": str(repo / "README.md")}),
                ("grep_search", {"SearchPath": str(repo), "Query": "hello"}),
                ("write_file", {"TargetFile": str(repo / "src/a.py")}),
            ):
                plan = ge.extract_guard_targets(tn, args, cwd=repo, project_root=repo)
                ge.evaluate_pre_tool_by_targets(
                    tn,
                    args,
                    plan,
                    lambda _rt: (ctx, (rule,), lambda _r: _make_project_config(repo, pr_gate_required=False), True),
                    cwd=repo,
                )
            self.assertEqual(mcp_calls, [])

            for tn, args, expected in (
                ("call_mcp_tool", {"ToolName": "slot_exec", "Arguments": {"command": ["git", "status"]}}, "slot_exec"),
                ("mcp_dg_gate_merge", {"pr": 1}, "gate_merge"),
                ("swarm", {"action": "add", "name": "worker"}, "swarm"),
            ):
                plan = ge.extract_guard_targets(
                    tn,
                    args,
                    cwd=repo,
                    project_root=repo,
                    mcp_tool_suffixes=ctx.mcp_tool_suffixes,
                )
                ge.evaluate_pre_tool_by_targets(
                    tn,
                    args,
                    plan,
                    lambda _rt: (ctx, (rule,), lambda _r: _make_project_config(repo, pr_gate_required=False), True),
                    cwd=repo,
                )
                self.assertIn(expected, mcp_calls)


class GuardNullSinksDryRunAndSensPathTests(unittest.TestCase):
    """Null sinks, redirects, dry-run git, and _sens_path checks."""

    def test_null_sinks_are_non_mutating(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _write_v3_repo(repo)
            ctx = ge.GuardContext(session_id="s1", project_root=repo, cwd=repo, exec_tools=("run_command",))
            cfg = _make_project_config(repo, pr_gate_required=True)

            for cmd in (
                "git status 2>/dev/null",
                "git status > /dev/null",
            ):
                with self.subTest(posix_allow=cmd):
                    pairs = ge._tokenize_shell(cmd)
                    self.assertFalse(ge._has_redir(pairs))
                    dec = ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, config_loader=lambda _: cfg)
                    self.assertEqual(dec.action, "allow", dec.reason)

            with mock.patch.object(ge, "_is_win", return_value=True):
                for cmd in (
                    "git status 2>/dev/null",
                    "git status > /dev/null",
                    "git status 2>NUL",
                    "git status > nul:",
                    "git status > $null",
                    "git status 2>$null",
                ):
                    with self.subTest(win_allow=cmd):
                        pairs = ge._tokenize_shell(cmd)
                        self.assertFalse(ge._has_redir(pairs))
                        dec = ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, config_loader=lambda _: cfg)
                        self.assertEqual(dec.action, "allow", dec.reason)
                for cmd in ("echo x > '$null'", "echo x > 'NUL'"):
                    with self.subTest(win_quoted_deny=cmd):
                        self.assertTrue(ge._has_redir(ge._tokenize_shell(cmd)))
                        dec = ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, config_loader=lambda _: cfg)
                        self.assertEqual(dec.action, "deny", dec.reason)

            with mock.patch.object(ge, "_is_win", return_value=False):
                for cmd in (
                    "echo x > '$null'",
                    "null=core/config.py; echo x > $null",
                    "echo x > nul",
                    "echo x > nul:",
                ):
                    with self.subTest(posix_deny=cmd):
                        dec = ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, config_loader=lambda _: cfg)
                        self.assertEqual(dec.action, "deny", dec.reason)

    def test_redirection_in_by_targets_does_not_taint_readonly_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            home = Path(tmp) / "dg-home"
            out_file = Path(tmp) / "out.txt"
            _write_v3_repo(repo)
            home.mkdir()
            ctx = ge.GuardContext(
                session_id="s1",
                project_root=repo,
                cwd=repo,
                home_dir=home,
                exec_tools=("run_command",),
            )
            cfg = _make_project_config(repo, pr_gate_required=False)

            args_ro = {"CommandLine": f"cat .delivery-gate/config.json > {out_file}"}
            plan_ro = ge.extract_guard_targets("run_command", args_ro, cwd=repo, project_root=repo)
            dec_ro = ge.evaluate_pre_tool_by_targets(
                "run_command",
                args_ro,
                plan_ro,
                lambda rt: (ctx, (), lambda _r: cfg, rt is not None),
                cwd=repo,
            )
            self.assertEqual(dec_ro.action, "allow", dec_ro.reason)

            args_rw = {"CommandLine": "echo '{}' > .delivery-gate/config.json"}
            plan_rw = ge.extract_guard_targets("run_command", args_rw, cwd=repo, project_root=repo)
            dec_rw = ge.evaluate_pre_tool_by_targets(
                "run_command",
                args_rw,
                plan_rw,
                lambda rt: (ctx, (), lambda _r: cfg, rt is not None),
                cwd=repo,
            )
            self.assertEqual(dec_rw.action, "ask", dec_rw.reason)

    def test_safe_dry_run_git_flags_are_non_mutating(self) -> None:
        for tokens in (
            ("git", "clean", "-nd"),
            ("git", "clean", "--dry-run", "-fd"),
            ("git", "add", "-n", "."),
            ("git", "add", "--dry-run", "."),
            ("git", "push", "--dry-run", "origin", "feat/x"),
            ("git", "push", "-n", "origin", "feat/x"),
            ("git", "apply", "--check", "p.patch"),
            ("git", "apply", "--stat", "p.patch"),
            ("git", "apply", "--summary", "p.patch"),
        ):
            with self.subTest(tokens=tokens):
                self.assertFalse(ge._mut(tokens, has_redirect=False))

        for tokens in (
            ("git", "commit", "-n", "-m", "msg"),
            ("git", "apply", "--stat", "--apply", "p.patch"),
            ("git", "clean", "-fd"),
            ("git", "add", "."),
        ):
            with self.subTest(mut_tokens=tokens):
                self.assertTrue(ge._mut(tokens, has_redirect=False))

    def test_sens_path_allows_list_dir_rules_and_text_patterns_but_blocks_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _write_v3_repo(repo)
            ctx = ge.GuardContext(
                session_id="s1",
                project_root=repo,
                cwd=repo,
                exec_tools=("run_command",),
                mutating_tools=("write_file", "edit_file"),
                read_only_tools=("read_file", "list_dir", "grep_search"),
            )
            cfg = _make_project_config(repo, pr_gate_required=False)

            allow_cases = (
                ("list_dir", {"DirectoryPath": str(repo / ".delivery-gate")}),
                ("run_command", {"CommandLine": "ls .delivery-gate"}),
                ("run_command", {"CommandLine": "ls -la .delivery-gate"}),
                ("read_file", {"TargetFile": str(repo / ".delivery-gate" / "rules" / "dg-a.md")}),
                ("run_command", {"CommandLine": "cat .delivery-gate/rules/dg-a.md"}),
                ("run_command", {"CommandLine": 'rg "lease_token" core/ tests/'}),
                ("run_command", {"CommandLine": 'rg ".delivery-gate" core/ tests/'}),
                ("run_command", {"CommandLine": 'grep -rn "lease_token" core/'}),
                ("run_command", {"CommandLine": 'grep -e ".delivery-gate/.env" core/'}),
            )
            for tn, args in allow_cases:
                with self.subTest(allow=(tn, args)):
                    dec = ge.evaluate_pre_tool(tn, args, ctx, config_loader=lambda _: cfg)
                    self.assertEqual(dec.action, "allow", f"{tn} {args}: {dec.reason}")

            deny_cases = (
                ("read_file", {"TargetFile": str(repo / ".delivery-gate" / ".env")}),
                ("read_file", {"TargetFile": str(repo / ".delivery-gate" / ".env.local")}),
                ("run_command", {"CommandLine": "ls -R .delivery-gate"}),
                ("run_command", {"CommandLine": "rg TOKEN .delivery-gate"}),
                ("run_command", {"CommandLine": "grep -r TOKEN .delivery-gate"}),
                ("run_command", {"CommandLine": "grep -f .delivery-gate/.env core/"}),
                ("write_file", {"TargetFile": str(repo / ".delivery-gate" / "rules" / "dg-a.md")}),
                ("run_command", {"CommandLine": "echo x > .delivery-gate/rules/dg-a.md"}),
            )
            for tn, args in deny_cases:
                with self.subTest(deny=(tn, args)):
                    dec = ge.evaluate_pre_tool(tn, args, ctx, config_loader=lambda _: cfg)
                    self.assertEqual(dec.action, "deny", f"{tn} {args}: {dec.reason}")


class GuardWriteTargetsAndSymlinkBarrierTests(unittest.TestCase):
    """Write target precision and symlink-safe coordinator barrier."""

    def test_cp_dd_ln_install_copy_item_mktemp_only_check_write_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            outside = Path(tmp) / "outside"
            _write_v3_repo(repo)
            outside.mkdir()
            ctx = ge.GuardContext(session_id="s1", project_root=repo, cwd=repo, exec_tools=("run_command",))
            cfg = _make_project_config(repo, pr_gate_required=True)

            for cmd in (
                f"cp .delivery-gate/config.json {outside / 'c.json'}",
                f"dd if=.delivery-gate/config.json of={outside / 'd.json'}",
                f"ln -s .delivery-gate/config.json {outside / 'l.json'}",
                f"install -m 644 .delivery-gate/config.json {outside / 'i.json'}",
                f"Copy-Item -Path .delivery-gate/config.json -Destination {outside / 'p.json'}",
                "mktemp -d",
            ):
                with self.subTest(allow_cmd=cmd):
                    dec = ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, config_loader=lambda _: cfg)
                    self.assertEqual(dec.action, "allow", f"{cmd}: {dec.reason}")

            for cmd in (
                f"cp {outside / 'c.json'} .delivery-gate/config.json",
                f"dd if={outside / 'd.json'} of=.delivery-gate/config.json",
            ):
                with self.subTest(ask_or_deny_cmd=cmd):
                    dec = ge.evaluate_pre_tool("run_command", {"CommandLine": cmd}, ctx, config_loader=lambda _: cfg)
                    self.assertIn(dec.action, ("ask", "deny"), f"{cmd}: {dec.reason}")

            # Reading .env as cp source MUST still be denied by _sens_path.
            dec_env = ge.evaluate_pre_tool(
                "run_command",
                {"CommandLine": f"cp .delivery-gate/.env {outside / 'leak.env'}"},
                ctx,
                config_loader=lambda _: cfg,
            )
            self.assertEqual(dec_env.action, "deny")

    def test_coordinator_outside_host_write_allowed_but_symlink_into_repo_and_slot_write_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            outside = Path(tmp) / "outside"
            _write_v3_repo(repo)
            (repo / "src").mkdir()
            outside.mkdir()
            link_to_sub = outside / "link-src"
            os.symlink(repo / "src", link_to_sub)

            cfg = _make_project_config(repo, pr_gate_required=True)
            coord_ctx = ge.GuardContext(
                session_id="coord-1",
                is_coordinator=True,
                project_root=repo,
                cwd=repo,
                mutating_tools=("write_file", "edit_file"),
                coordinator_blocked_tools=("slot_write", "slot_edit"),
                mcp_tool_suffixes=("slot_write", "slot_edit"),
            )

            # Outside absolute path for local write_file is allowed.
            dec_out = ge.evaluate_pre_tool(
                "write_file",
                {"TargetFile": str(outside / "notes.md")},
                coord_ctx,
                config_loader=lambda _: cfg,
            )
            self.assertEqual(dec_out.action, "allow", dec_out.reason)

            # Symlink pointing into repo/src is denied in BOTH legacy and target-resolved evaluators.
            dec_sym_legacy = ge.evaluate_pre_tool(
                "write_file",
                {"TargetFile": str(link_to_sub / "a.py")},
                coord_ctx,
                config_loader=lambda _: cfg,
            )
            self.assertEqual(dec_sym_legacy.action, "deny")

            args_sym = {"TargetFile": str(link_to_sub / "a.py")}
            plan_sym = ge.extract_guard_targets("write_file", args_sym, cwd=repo, project_root=repo)
            dec_sym_tgt = ge.evaluate_pre_tool_by_targets(
                "write_file",
                args_sym,
                plan_sym,
                lambda rt: (coord_ctx, (), lambda _r: cfg, rt is not None),
                cwd=repo,
            )
            self.assertEqual(dec_sym_tgt.action, "deny")

            # Invariant #2: coordinator barrier for slot_write/slot_edit is NEVER weakened.
            for slot_tool in ("slot_write", "slot_edit"):
                dec_slot = ge.evaluate_pre_tool(
                    slot_tool,
                    {"target": "slot-1", "path": "src/a.py"},
                    coord_ctx,
                    config_loader=lambda _: cfg,
                )
                self.assertEqual(dec_slot.action, "deny")

            # Invariant #1: python -c / node -e remain mutating.
            self.assertTrue(ge._mut(("python3", "-c", "open('a.txt','w').write('x')"), has_redirect=False))
            self.assertTrue(ge._mut(("node", "-e", "require('fs').writeFileSync('a','b')"), has_redirect=False))


class GuardPushBindAndStopTests(unittest.TestCase):
    """Push branch fallback, session binding, and multi-lease stop evaluation."""

    def test_cpush_ctx_branch_fallback_and_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            ctx_feat = ge.GuardContext(
                session_id="s1",
                project_root=repo,
                cwd=repo,
                staging_branches=("main", "staging/s1"),
                branch="feat/my-change",
            )
            ctx_stage = ge.GuardContext(
                session_id="s1",
                project_root=repo,
                cwd=repo,
                staging_branches=("main", "staging/s1"),
                branch="staging/s1",
            )
            # Fallback to ctx.branch when -C is empty.
            self.assertIsNone(ge._cpush(("git", "push", "origin", "HEAD"), ctx_feat, allow_host_git=False))
            dec_stage = ge._cpush(("git", "push", "origin", "HEAD"), ctx_stage, allow_host_git=False)
            self.assertIsNotNone(dec_stage)
            self.assertEqual(dec_stage.action, "deny")

            # When -C is provided, do NOT blindly trust ctx.branch.
            dec_c = ge._cpush(("git", "-C", str(repo), "push", "origin", "HEAD"), ctx_feat, allow_host_git=False)
            self.assertIsNotNone(dec_c)
            self.assertEqual(dec_c.action, "ask")

            # Allow --tags, keep --all and --mirror blocked, and block --tags with staging refspec.
            self.assertIsNone(ge._cpush(("git", "push", "origin", "--tags"), ctx_stage, allow_host_git=False))
            self.assertEqual(ge._cpush(("git", "push", "--all"), ctx_feat).action, "deny")
            self.assertEqual(ge._cpush(("git", "push", "--mirror"), ctx_feat).action, "deny")
            self.assertEqual(ge._cpush(("git", "push", "origin", "--tags", "main"), ctx_feat).action, "deny")

    def test_bind_dg_mcp_rewrites_own_subagent_session_to_root(self) -> None:
        ctx = ge.GuardContext(session_id="sub-1", root_session_id="root-1")
        dec = ge._bind_dg_mcp("gate_merge", {"pr": 10, "session": "sub-1"}, ctx)
        self.assertIsNotNone(dec)
        self.assertEqual(dec.action, "rewrite")
        self.assertEqual(dec.rewritten_args, {"session": "root-1"})

        dec_foreign = ge._bind_dg_mcp("gate_merge", {"pr": 10, "session": "other-99"}, ctx)
        self.assertIsNotNone(dec_foreign)
        self.assertEqual(dec_foreign.action, "deny")

    def test_evaluate_stop_reports_all_open_leases(self) -> None:
        events = (
            ge.SessionLeaseEvent("slot-1", "acquire"),
            ge.SessionLeaseEvent("slot-2", "acquire"),
        )
        retries: dict[tuple[str, str], int] = {}
        dec = ge.evaluate_stop("sess-1", events, retry_counts=retries, head_sha="abc", max_retries=3)
        self.assertEqual(dec.action, "deny")
        self.assertIn("slot-1", dec.reason)
        self.assertIn("slot-2", dec.reason)


class ConfigFixes101Tests(unittest.TestCase):
    """Override reason URLs, home glob patterns, schema errors, and pruning."""

    def test_allows_url_in_override_reason_and_glob_home_pattern(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            exp = (NOW + timedelta(hours=2)).isoformat().replace("+00:00", "Z")
            raw = _v3_repo_cfg(
                path_rules=[
                    {
                        "name": "home-docs",
                        "when_all_files_match": ["**/home/**", "**/Users/**"],
                        "apps": {"budget": {"enabled": False}},
                    }
                ],
                overrides=[
                    {
                        "id": "ovr-url",
                        "scope": {"repo": "acme/demo", "pr": 101},
                        "apps": {"budget": {"enabled": False}},
                        "reason": "Approved in https://example.com/issues/101",
                        "expires_at": exp,
                    }
                ],
            )
            cfg = cfg_mod.parse_config(raw, root, now=NOW, require_unexpired=True, app_manifest_loader=_manifest_loader)
            self.assertEqual(len(cfg.overrides), 1)
            self.assertIn("https://example.com/issues/101", cfg.overrides[0].reason)

            # Still reject URLs outside override.reason and absolute home paths.
            bad_url = _v3_repo_cfg(apps={"gh-forge": {"enabled": True, "options": {"note": "https://evil.example/x"}}})
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.parse_config(bad_url, root, now=NOW, app_manifest_loader=_manifest_loader)

            bad_home = _v3_repo_cfg(apps={"gh-forge": {"enabled": True, "options": {"p": "/" + "home/alice/secret"}}})
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.parse_config(bad_home, root, now=NOW, app_manifest_loader=_manifest_loader)

    def test_clarifies_bad_override_apps_schema_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg_mod.write_config(root, _v3_repo_cfg(), now=NOW, app_manifest_loader=_manifest_loader)
            exp = (NOW + timedelta(hours=2)).isoformat().replace("+00:00", "Z")
            with self.assertRaises(cfg_mod.ConfigError) as cm:
                cfg_mod.add_override(
                    root,
                    {
                        "id": "ovr-bad",
                        "scope": {"repo": "acme/demo", "pr": 1},
                        "apps": {"budget": False},
                        "reason": "test",
                        "expires_at": exp,
                    },
                    now=NOW,
                    app_manifest_loader=_manifest_loader,
                )
            self.assertIn("override.apps", str(cm.exception))
            self.assertIn("expected", str(cm.exception))

    def test_prunes_expired_overrides_on_write_and_add(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            past = (NOW - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
            future = (NOW + timedelta(hours=2)).isoformat().replace("+00:00", "Z")
            expired_ovr = {
                "id": "ovr-old",
                "scope": {"repo": "acme/demo", "pr": 1},
                "apps": {"budget": {"enabled": False}},
                "reason": "old",
                "expires_at": past,
            }
            active_ovr = {
                "id": "ovr-live",
                "scope": {"repo": "acme/demo", "pr": 2},
                "apps": {"budget": {"enabled": False}},
                "reason": "live",
                "expires_at": future,
            }

            # write_config prunes expired overrides instead of failing.
            written = cfg_mod.write_config(
                root,
                _v3_repo_cfg(overrides=[expired_ovr, active_ovr]),
                now=NOW,
                app_manifest_loader=_manifest_loader,
            )
            self.assertEqual([o.id for o in written.overrides], ["ovr-live"])
            stored = json.loads((root / ".delivery-gate" / "config.json").read_text(encoding="utf-8"))
            self.assertEqual([o["id"] for o in stored["overrides"]], ["ovr-live"])

            # add_override prunes expired overrides already on disk.
            stored["overrides"].append(expired_ovr)
            (root / ".delivery-gate" / "config.json").write_text(json.dumps(stored, indent=2), encoding="utf-8")
            cfg_mod.add_override(
                root,
                {
                    "id": "ovr-new",
                    "scope": {"repo": "acme/demo", "pr": 3},
                    "apps": {"budget": {"enabled": False}},
                    "reason": "Approved in https://example.com/pr/3",
                    "expires_at": future,
                },
                now=NOW,
                app_manifest_loader=_manifest_loader,
            )
            after_add = json.loads((root / ".delivery-gate" / "config.json").read_text(encoding="utf-8"))
            self.assertEqual([o["id"] for o in after_add["overrides"]], ["ovr-live", "ovr-new"])


if __name__ == "__main__":
    unittest.main()
