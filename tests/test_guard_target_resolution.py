"""Black-box acceptance, core unit, and CLI tests for dynamic target_root guard resolution."""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Sequence
from unittest import mock

from core import config as cfg_mod, guard_engine as ge
from core.models import CommandGuardRule, GateOverride, GatePolicy, GuardDecision, ProjectConfig
from core.state_store import StateStore
from runtime import app_host, cli, cli_env
from tests._helpers import install_fake_app


def _write_v3_repo(
    root: Path,
    repo_slug: str,
    *,
    default_branch: str = "main",
    pr_gate_required: bool = True,
    guard_protected_paths: Sequence[str] = (),
    include_workspace: bool = True,
    workspace_options: dict[str, Any] | None = None,
) -> Path:
    (root / ".delivery-gate").mkdir(parents=True, exist_ok=True)
    forge_cfg: dict[str, Any] = {"app": "github"}
    if guard_protected_paths:
        forge_cfg["guard_protected_paths"] = list(guard_protected_paths)
    apps: dict[str, Any] = {"forge": forge_cfg}
    if include_workspace:
        ws_cfg: dict[str, Any] = {"app": "agent-devcontainers-orchestrator"}
        if workspace_options:
            ws_cfg["options"] = dict(workspace_options)
        apps["ws"] = ws_cfg
    cfg_path = root / ".delivery-gate" / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "version": 3,
                "kind": "repo",
                "repo": repo_slug,
                "default_branch": default_branch,
                "pr_gate_required": pr_gate_required,
                "apps": apps,
            }
        ),
        encoding="utf-8",
    )
    return cfg_path


def _install_guard_apps(home: Path) -> None:
    install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
    install_fake_app(home, "github", ["forge", "guard"])
    install_fake_app(
        home,
        "harness-x",
        ["harness"],
        guard={
            "mutating_tools": ["write_file", "edit_file", "delete_file", "move_file", "slot_write"],
            "read_only_tools": ["read_file", "view_file"],
            "exec_tools": ["run_command"],
            "sensitive_keys": ["lease_token"],
        },
    )


def _run_cli(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    stdin_text: str = "",
) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    old_stdin = sys.stdin
    try:
        sys.stdin = io.StringIO(stdin_text)
        with mock.patch.dict(os.environ, env or {}, clear=False):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(argv)
    finally:
        sys.stdin = old_stdin
    return rc, out.getvalue(), err.getvalue()


def _make_ctx(
    root: Path | None,
    *,
    cwd: Path | None = None,
    home_dir: Path | None = None,
    state_dir: Path | None = None,
    is_coordinator: bool = False,
    staging_branches: tuple[str, ...] = ("main",),
    protected_paths: tuple[str, ...] = (),
    writable_roots: tuple[str, ...] = (),
    session_id: str = "sess-1",
    resolve_head_branch: Any = None,
) -> ge.GuardContext:
    return ge.GuardContext(
        session_id=session_id,
        is_coordinator=is_coordinator,
        project_root=root,
        state_dir=state_dir,
        cwd=cwd,
        staging_branches=staging_branches,
        protected_paths=protected_paths,
        home_dir=home_dir,
        mutating_tools=("write_file", "edit_file", "delete_file", "move_file", "slot_write"),
        read_only_tools=("read_file", "view_file"),
        coordinator_blocked_tools=("slot_write",),
        exec_tools=("run_command",),
        cli_module_aliases=("core.cli", "runtime.cli"),
        writable_roots=writable_roots,
        protected_env_vars=("DELIVERY_GATE_HOME", "PR_GATE_STATE_DIR"),
        resolve_head_branch=resolve_head_branch,
        sensitive_keys=("lease_token",),
    )


def _make_project_config(root: Path, repo: str = "acme/repo", *, pr_gate_required: bool = True) -> ProjectConfig:
    return ProjectConfig(
        version=3,
        kind="repo",
        project_root=root,
        repo=repo,
        default_branch="main",
        gates=GatePolicy(pr_gate_required=pr_gate_required),
        apps=(),
        overrides=(),
    )


class CoreExtractionAndTokenizerTests(unittest.TestCase):
    def setUp(self) -> None:
        ge._CC.clear()

    def test_tokenizer_windows_paths_and_drive_roots(self) -> None:
        self.assertEqual(
            ge._tokenize_shell(r"cat ..\repoB\file.py .\dir\sub.py"),
            [("cat", False), (r"..\repoB\file.py", False), (r".\dir\sub.py", False)],
        )
        self.assertEqual(
            ge._tokenize_shell(r'cd "C:\path\to\repoB\"; git push origin main'),
            [("cd", False), ("C:\\path\\to\\repoB\\", True), (";", False), ("git", False), ("push", False), ("origin", False), ("main", False)],
        )
        self.assertEqual(ge._strip_trailing_sep("/"), "/")
        self.assertEqual(ge._strip_trailing_sep("D:\\"), "D:\\")
        self.assertEqual(ge._strip_trailing_sep("D:/"), "D:/")
        self.assertEqual(ge._root_key(Path("C:\\RepoB\\")), ge._root_key(Path("c:/RepoB")))
        self.assertEqual(ge._gsub(["git", "-C", "a", "-Cb", "push", "origin"]), ("push", ["origin"], ("a", "b")))
        self.assertIsNone(ge.find_target_root(r"D:\nonexistent_drive_path\file.py"))

    def test_find_target_root_nonexistent_parent_relative_without_cwd_and_writable_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo_b = base / "repoB"
            repo_c = base / "repoC"
            wt_b = base / "worktrees" / "repoB" / "slot-1"
            _write_v3_repo(repo_b, "acme/repo-b")
            repo_c.mkdir(parents=True)
            wt_b.mkdir(parents=True)

            self.assertEqual(ge.find_target_root(repo_b / "new_dir" / "deep" / "file.py"), repo_b)
            self.assertIsNone(ge.find_target_root(repo_c / "README.md"))
            self.assertIsNone(ge.find_target_root("relative/file.py", cwd=None))
            self.assertIsNone(ge.find_target_root("https://github.com/acme/repoB/blob/main/a.py", cwd=repo_b))
            self.assertIsNone(ge.find_target_root("git+ssh://git@example.com/acme/repoB.git", cwd=repo_b))
            self.assertEqual(
                ge.find_target_root(
                    wt_b / "src" / "app.py",
                    writable_roots=(wt_b.parent,),
                    fallback_root=repo_b,
                ),
                repo_b,
            )

    def test_extract_guard_targets_file_tool_argument_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cwd_dir = base / "scratch"
            repo_b = base / "repoB"
            cwd_dir.mkdir()
            _write_v3_repo(repo_b, "acme/repo-b")

            target = str(repo_b / "src" / "mod.py")
            key_cases = (
                ("edit_file", {"Path": target}),
                ("write_file", {"TargetFile": target}),
                ("edit_file", {"target_file": target}),
                ("edit_file", {"file_path": target}),
                ("write_file", {"AbsolutePath": target}),
                ("list_dir", {"DirectoryPath": str(repo_b / "src")}),
                ("move_file", {"destination": target}),
                ("move_file", {"dest": target}),
                ("move_file", {"source": target}),
                ("move_file", {"src": target}),
                ("delete_file", {"paths": [target]}),
                ("call_mcp_tool", {"ToolName": "slot_write", "Arguments": {"path": target}}),
            )
            for tool, args in key_cases:
                with self.subTest(tool=tool, keys=list(args)):
                    plan = ge.extract_guard_targets(tool, args, cwd=cwd_dir, mcp_tool_suffixes=("slot_write",))
                    self.assertEqual(plan.target_roots, (repo_b,))
                    self.assertTrue(plan.enforce_layer_b)
                    self.assertTrue(plan.has_explicit_paths)

            # `project` accepts filesystem paths, ignores owner/repo slugs
            slug_plan = ge.extract_guard_targets("acquire", {"project": "acme/repo-b"}, cwd=cwd_dir)
            self.assertEqual(slug_plan.target_roots, ())
            self.assertFalse(slug_plan.has_explicit_paths)

            path_proj_plan = ge.extract_guard_targets("acquire", {"project": str(repo_b)}, cwd=cwd_dir)
            self.assertEqual(path_proj_plan.target_roots, (repo_b,))

    def test_shell_unwrapping_directory_commands_and_non_path_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cwd_dir = base / "scratch"
            repo_a = base / "repoA"
            repo_b = base / "repoB"
            repo_c = base / "repoC"
            cwd_dir.mkdir()
            repo_c.mkdir()
            _write_v3_repo(repo_a, "acme/repo-a")
            _write_v3_repo(repo_b, "acme/repo-b")

            wrappers = (
                f"bash -c 'touch {repo_b}/f.py'",
                f"sh -c 'cat {repo_b}/f.py'",
                f"pwsh -Command 'Set-Location {repo_b}; git status'",
                f"cmd /c type {repo_b}\\f.py",
                f"env -C {repo_b} git status",
                f"env --chdir={repo_b} git status",
                f"env --chdir {repo_b} git status",
            )
            for cmd in wrappers:
                with self.subTest(wrapper=cmd):
                    plan = ge.extract_guard_targets("run_command", {"CommandLine": cmd}, cwd=cwd_dir)
                    self.assertEqual(plan.target_roots, (repo_b,))
                    self.assertTrue(plan.enforce_layer_b)

            dir_cmds = (
                f"cd {repo_b} && git status",
                f"pushd {repo_a} && cd ../repoB && popd",
                f"Set-Location -Path:{repo_b}; git status",
                f"sl -LiteralPath:{repo_b}; git status",
                f"Push-Location {repo_b}; git status",
            )
            for cmd in dir_cmds:
                with self.subTest(dir_cmd=cmd):
                    plan = ge.extract_guard_targets("run_command", {"CommandLine": cmd}, cwd=cwd_dir)
                    self.assertIn(repo_b, plan.target_roots)

            # Non-path exclusion inside gated cwd (Row 4 fallback, never treated as local paths)
            non_path_cmds = (
                "gh pr merge -R some/non-gated-repo",
                "pip install git+https://github.com/acme/pkg.git",
            )
            for cmd in non_path_cmds:
                with self.subTest(non_path=cmd):
                    plan = ge.extract_guard_targets("run_command", {"CommandLine": cmd}, cwd=repo_a)
                    self.assertFalse(plan.has_explicit_paths)
                    self.assertEqual(plan.target_roots, (repo_a,))

            # sed/grep pattern with slash is ignored; target file in repoC is extracted (Row 3)
            for cmd in (
                "sed -i 's/a/b/g' ../repoC/f.txt",
                "grep 'a/b' ../repoC/f.txt",
            ):
                with self.subTest(pattern_cmd=cmd):
                    plan = ge.extract_guard_targets("run_command", {"CommandLine": cmd}, cwd=repo_a)
                    self.assertTrue(plan.has_explicit_paths)
                    self.assertTrue(plan.has_ungated_paths)
                    self.assertEqual(plan.target_roots, ())
                    self.assertFalse(plan.enforce_layer_b)

            # Input redirection `<` extracts target without marking segment mutating; `>` marks mutating
            in_plan = ge.extract_guard_targets("run_command", {"CommandLine": f"cat < {repo_b}/in.txt"}, cwd=cwd_dir)
            self.assertEqual(in_plan.target_roots, (repo_b,))
            self.assertFalse(in_plan.segments[0].has_redirect)

            out_plan = ge.extract_guard_targets("run_command", {"CommandLine": f"echo hi > {repo_b}/out.txt"}, cwd=cwd_dir)
            self.assertEqual(out_plan.target_roots, (repo_b,))
            self.assertTrue(out_plan.segments[0].has_redirect)


class CoreContextMatrixTests(unittest.TestCase):
    def setUp(self) -> None:
        ge._CC.clear()

    def test_context_selection_matrix_all_five_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            scratch = base / "scratch"
            repo_a = base / "repoA"
            repo_b = base / "repoB"
            repo_c = base / "repoC"
            home = base / "dg-home"
            state = base / "dg-state"
            scratch.mkdir()
            repo_c.mkdir()
            _write_v3_repo(repo_a, "acme/repo-a", default_branch="develop")
            _write_v3_repo(repo_b, "acme/repo-b", default_branch="main")

            cfg_a = _make_project_config(repo_a, "acme/repo-a")
            cfg_b = _make_project_config(repo_b, "acme/repo-b")

            def _factory_for(
                *,
                coord_a: bool = False,
                coord_b: bool = False,
                prot_a: tuple[str, ...] = (".github/workflows/**",),
                prot_b: tuple[str, ...] = ("secrets/**",),
                wr_b: tuple[str, ...] = (),
                calls_log: list[Path | None] | None = None,
            ):
                def _factory(rt: Path | None):
                    if calls_log is not None:
                        calls_log.append(rt)
                    if rt == repo_a:
                        return (
                            _make_ctx(
                                repo_a,
                                home_dir=home,
                                state_dir=state,
                                is_coordinator=coord_a,
                                staging_branches=("develop",),
                                protected_paths=prot_a,
                            ),
                            (),
                            lambda _p: cfg_a,
                            True,
                        )
                    if rt == repo_b:
                        return (
                            _make_ctx(
                                repo_b,
                                home_dir=home,
                                state_dir=state,
                                is_coordinator=coord_b,
                                staging_branches=("main",),
                                protected_paths=prot_b,
                                writable_roots=wr_b,
                            ),
                            (),
                            lambda _p: cfg_b,
                            True,
                        )
                    return (_make_ctx(None, home_dir=home, state_dir=state), (), None, False)

                return _factory

            # Row 1: Non-gated cwd, target in Repo B (gated) -> Repo B context, enforce_layer_b=True
            plan1 = ge.extract_guard_targets("write_file", {"TargetFile": str(repo_b / "secrets" / "k.txt")}, cwd=scratch)
            self.assertIsNone(plan1.cwd_root)
            self.assertEqual(plan1.target_roots, (repo_b,))
            self.assertTrue(plan1.enforce_layer_b)
            dec1 = ge.evaluate_pre_tool_by_targets("write_file", {"TargetFile": str(repo_b / "secrets" / "k.txt")}, plan1, _factory_for(), cwd=scratch)
            self.assertEqual(dec1.action, "deny")
            self.assertIn(repo_b.name, dec1.reason)
            self.assertIn("delivery-gate", dec1.reason)

            # Row 2: Gated cwd (Repo A), target in Repo B (gated) -> Repo B rules apply (not Repo A) + external guidance
            wf_in_b = str(repo_b / ".github" / "workflows" / "ci.yml")
            plan2 = ge.extract_guard_targets("write_file", {"TargetFile": wf_in_b}, cwd=repo_a)
            self.assertEqual(plan2.cwd_root, repo_a)
            self.assertEqual(plan2.target_roots, (repo_b,))
            self.assertTrue(plan2.enforce_layer_b)
            seen_roots: list[Path | None] = []
            dec2 = ge.evaluate_pre_tool_by_targets(
                "write_file",
                {"TargetFile": wf_in_b},
                plan2,
                _factory_for(coord_a=True, coord_b=False, prot_a=(".github/workflows/**",), prot_b=("secrets/**",), wr_b=(str(repo_b),), calls_log=seen_roots),
                cwd=repo_a,
            )
            self.assertEqual(dec2.action, "allow")
            self.assertEqual(seen_roots, [repo_b])

            # Row 2 external block guidance on Repo B denial (reason includes name, path, delivery-gate, next steps)
            sec_in_b = str(repo_b / "secrets" / "k.txt")
            plan2_blk = ge.extract_guard_targets("write_file", {"TargetFile": sec_in_b}, cwd=repo_a)
            dec2_blk = ge.evaluate_pre_tool_by_targets(
                "write_file",
                {"TargetFile": sec_in_b},
                plan2_blk,
                _factory_for(coord_a=False, coord_b=False, prot_b=("secrets/**",)),
                cwd=repo_a,
            )
            self.assertEqual(dec2_blk.action, "deny")
            self.assertIn(repo_b.name, dec2_blk.reason)
            self.assertIn(str(repo_b), dec2_blk.reason)
            self.assertIn("delivery-gate", dec2_blk.reason)
            self.assertIn("gate_config_get", dec2_blk.reason)
            self.assertIn("gate_merge", dec2_blk.reason)

            # Row 3: Gated cwd (Repo A coordinator + protected_paths), all paths in Repo C (ungated) -> Layer A only
            c_wf = str(repo_c / ".github" / "workflows" / "ci.yml")
            plan3 = ge.extract_guard_targets("edit_file", {"Path": c_wf}, cwd=repo_a)
            self.assertEqual(plan3.cwd_root, repo_a)
            self.assertEqual(plan3.target_roots, ())
            self.assertTrue(plan3.has_ungated_paths)
            self.assertFalse(plan3.enforce_layer_b)
            seen3: list[Path | None] = []
            dec3 = ge.evaluate_pre_tool_by_targets(
                "edit_file",
                {"Path": c_wf},
                plan3,
                _factory_for(coord_a=True, prot_a=(".github/workflows/**",), calls_log=seen3),
                cwd=repo_a,
            )
            self.assertEqual(dec3.action, "allow")
            self.assertEqual(seen3, [None])

            # Row 4: No explicit paths or relative path inside cwd -> fallback to cwd_root
            plan4_no_path = ge.extract_guard_targets("run_command", {"CommandLine": "git status"}, cwd=repo_a)
            self.assertFalse(plan4_no_path.has_explicit_paths)
            self.assertEqual(plan4_no_path.target_roots, (repo_a,))
            self.assertTrue(plan4_no_path.enforce_layer_b)

            plan4_rel = ge.extract_guard_targets("edit_file", {"Path": "src/main.py"}, cwd=repo_a)
            self.assertEqual(plan4_rel.target_roots, (repo_a,))
            self.assertTrue(plan4_rel.enforce_layer_b)

            plan4_ungated = ge.extract_guard_targets("run_command", {"CommandLine": "git status"}, cwd=scratch)
            self.assertEqual(plan4_ungated.target_roots, ())
            self.assertFalse(plan4_ungated.enforce_layer_b)

            # Row 4 fallback_root must NOT override explicit ungated cwd, only applies when cwd is None
            plan4_stale = ge.extract_guard_targets("run_command", {"CommandLine": "git status"}, cwd=scratch, fallback_root=repo_a)
            self.assertEqual(plan4_stale.target_roots, ())
            plan4_no_cwd = ge.extract_guard_targets("run_command", {"CommandLine": "git status"}, cwd=None, fallback_root=repo_a)
            self.assertEqual(plan4_no_cwd.target_roots, (repo_a,))

            # Row 5: Multiple distinct repos touched -> evaluate each unique target_root and pick strictest
            cmd_ab = f"cp {repo_a}/src/a.py {repo_b}/secrets/b.py"
            plan5 = ge.extract_guard_targets("run_command", {"CommandLine": cmd_ab}, cwd=scratch)
            self.assertEqual(plan5.target_roots, (repo_a, repo_b))
            seen5: list[Path | None] = []
            dec5 = ge.evaluate_pre_tool_by_targets(
                "run_command",
                {"CommandLine": cmd_ab},
                plan5,
                _factory_for(calls_log=seen5),
                cwd=scratch,
            )
            self.assertEqual(seen5, [repo_a, repo_b])
            self.assertEqual(dec5.action, "deny")
            self.assertIn("secrets", dec5.reason)

            # Row 5 mixed gated + ungated: Repo A protected_paths must NOT block Repo C path
            cmd_ac = f"cp {repo_a}/src/a.py {repo_c}/.github/workflows/ci.yml"
            plan5_mix = ge.extract_guard_targets("run_command", {"CommandLine": cmd_ac}, cwd=repo_a)
            self.assertEqual(plan5_mix.target_roots, (repo_a,))
            dec5_mix = ge.evaluate_pre_tool_by_targets(
                "run_command",
                {"CommandLine": cmd_ac},
                plan5_mix,
                _factory_for(coord_a=False, prot_a=(".github/workflows/**",)),
                cwd=repo_a,
            )
            self.assertEqual(dec5_mix.action, "allow")


class RequiredEdgeCasesAndLayerATests(unittest.TestCase):
    def setUp(self) -> None:
        ge._CC.clear()

    def test_all_six_required_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            scratch = base / "scratch"
            repo_a = base / "repoA"
            repo_b = base / "repoB"
            repo_c = base / "repoC"
            wt_b = base / "worktrees" / "repoB" / "slot-1"
            scratch.mkdir()
            repo_c.mkdir()
            wt_b.mkdir(parents=True)
            _write_v3_repo(repo_a, "acme/repo-a", default_branch="develop")
            _write_v3_repo(repo_b, "acme/repo-b", default_branch="main")

            cfg_a = _make_project_config(repo_a, "acme/repo-a")
            cfg_b = _make_project_config(repo_b, "acme/repo-b")

            def _factory(rt: Path | None):
                if rt == repo_a:
                    return (
                        _make_ctx(repo_a, is_coordinator=True, staging_branches=("develop",), protected_paths=(".github/workflows/**",), writable_roots=(str(repo_a),)),
                        (CommandGuardRule("cli", lambda _t, tk: GuardDecision("rewrite", "--session", " ".join([*tk, "--session", "s1"])) if tk and tk[0] == "pr-gate" and "--session" not in tk else None),),
                        lambda _p: cfg_a,
                        True,
                    )
                if rt == repo_b:
                    return (
                        _make_ctx(
                            repo_b,
                            is_coordinator=False,
                            staging_branches=("main",),
                            protected_paths=("secrets/**",),
                            writable_roots=(str(wt_b.parent),),
                        ),
                        (),
                        lambda _p: cfg_b,
                        True,
                    )
                return (_make_ctx(None), (), None, False)

            # Edge case 1: write_file to non-existent repoB/new_dir/file.py finds repoB/.delivery-gate/config.json
            new_file = repo_b / "new_dir" / "sub" / "file.py"
            plan_e1 = ge.extract_guard_targets("write_file", {"TargetFile": str(new_file)}, cwd=scratch)
            self.assertEqual(plan_e1.target_roots, (repo_b,))
            self.assertTrue(plan_e1.enforce_layer_b)

            # Edge case 2: cd repoB; git push origin main (Windows quoted trailing slash & POSIX forms)
            for cmd in (
                f'cd "{repo_b}\\"; git push origin main',
                f"cd {repo_b}; git push origin main",
            ):
                with self.subTest(edge2=cmd):
                    plan_e2 = ge.extract_guard_targets("run_command", {"CommandLine": cmd}, cwd=repo_a)
                    self.assertEqual(plan_e2.target_roots, (repo_b,))
                    dec_e2 = ge.evaluate_pre_tool_by_targets("run_command", {"CommandLine": cmd}, plan_e2, _factory, cwd=repo_a)
                    self.assertEqual(dec_e2.action, "deny")
                    self.assertIn("main", dec_e2.reason)
                    self.assertIn(repo_b.name, dec_e2.reason)

            # Edge case 3: git -C ../repoB commit -m "..." plus chained -C and --work-tree
            plan_e3_commit = ge.extract_guard_targets(
                "run_command",
                {"CommandLine": 'git -C ../repoB commit -m "wip"'},
                cwd=repo_a,
            )
            self.assertEqual(plan_e3_commit.target_roots, (repo_b,))
            self.assertTrue(plan_e3_commit.enforce_layer_b)

            cmd_e3_chain = "git -C .. -C repoB push origin main"
            plan_e3_chain = ge.extract_guard_targets("run_command", {"CommandLine": cmd_e3_chain}, cwd=repo_a)
            self.assertEqual(plan_e3_chain.target_roots, (repo_b,))
            dec_e3_chain = ge.evaluate_pre_tool_by_targets("run_command", {"CommandLine": cmd_e3_chain}, plan_e3_chain, _factory, cwd=repo_a)
            self.assertEqual(dec_e3_chain.action, "deny")

            plan_e3_wt = ge.extract_guard_targets(
                "run_command",
                {"CommandLine": "git --work-tree ../repoB status"},
                cwd=repo_a,
            )
            self.assertEqual(plan_e3_wt.target_roots, (repo_b,))

            # Edge case 4: cd repoA; echo x > a; cd ../repoB; echo y > b (segment cwd + rewrite splicing)
            cmd_e4 = "cd repoA; echo x > a; cd ../repoB; echo y > secrets/b"
            plan_e4 = ge.extract_guard_targets("run_command", {"CommandLine": cmd_e4}, cwd=base)
            self.assertEqual(len(plan_e4.segments), 4)
            self.assertEqual(plan_e4.segments[1].seg_dir, repo_a)
            self.assertTrue(plan_e4.segments[1].has_redirect)
            self.assertEqual(plan_e4.segments[3].seg_dir, repo_b)
            self.assertTrue(plan_e4.segments[3].has_redirect)
            dec_e4 = ge.evaluate_pre_tool_by_targets("run_command", {"CommandLine": cmd_e4}, plan_e4, _factory, cwd=base)
            self.assertEqual(dec_e4.action, "deny")
            self.assertIn("secrets", dec_e4.reason)

            # Segment rewrite splicing preserves other segments and joiners
            cmd_e4_rw = f"cd {repo_a} && pr-gate 42 && cd ../repoB && echo ok"
            plan_e4_rw = ge.extract_guard_targets("run_command", {"CommandLine": cmd_e4_rw}, cwd=base)
            dec_e4_rw = ge.evaluate_pre_tool_by_targets("run_command", {"CommandLine": cmd_e4_rw}, plan_e4_rw, _factory, cwd=base)
            self.assertEqual(dec_e4_rw.action, "rewrite")
            self.assertIn("pr-gate 42 --session s1", dec_e4_rw.rewritten_command or "")
            self.assertIn("&& echo ok", dec_e4_rw.rewritten_command or "")

            # Edge case 5: edit_file on repoC/README.md (no .delivery-gate/) from coordinator session in repoA -> allow
            plan_e5 = ge.extract_guard_targets("edit_file", {"Path": str(repo_c / "README.md")}, cwd=repo_a)
            self.assertEqual(plan_e5.target_roots, ())
            self.assertFalse(plan_e5.enforce_layer_b)
            dec_e5 = ge.evaluate_pre_tool_by_targets("edit_file", {"Path": str(repo_c / "README.md")}, plan_e5, _factory, cwd=repo_a)
            self.assertEqual(dec_e5.action, "allow")

            # Edge case 6: editing inside allowed writable_roots / worktree of target repo is NOT falsely blocked
            wt_file = wt_b / "src" / "feature.py"
            plan_e6 = ge.extract_guard_targets(
                "write_file",
                {"TargetFile": str(wt_file)},
                cwd=repo_a,
                writable_roots=(base / "worktrees" / "repoA",),
                fallback_root=repo_b,
            )
            self.assertTrue(plan_e6.has_ungated_paths)
            self.assertEqual(plan_e6.target_roots, ())

            plan_e6_in_b = ge.extract_guard_targets(
                "write_file",
                {"TargetFile": str(wt_file)},
                cwd=repo_b,
                writable_roots=(wt_b.parent,),
            )
            self.assertEqual(plan_e6_in_b.target_roots, (repo_b,))
            dec_e6 = ge.evaluate_pre_tool_by_targets(
                "write_file",
                {"TargetFile": str(wt_file)},
                plan_e6_in_b,
                _factory,
                cwd=repo_b,
            )
            self.assertEqual(dec_e6.action, "allow")

    def test_layer_a_always_active_regardless_of_cwd_and_target_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / "dg-home"
            state = base / "dg-state"
            repo_a = base / "repoA"
            repo_c = base / "repoC"
            repo_c.mkdir()
            _write_v3_repo(repo_a, "acme/repo-a")

            def _factory(_rt: Path | None):
                return (_make_ctx(None, home_dir=home, state_dir=state), (), None, False)

            layer_a_cases = (
                ("write_file", {"TargetFile": str(home / "apps.lock.json")}),
                ("write_file", {"TargetFile": str(state / "leases" / "slot-1.json")}),
                ("edit_file", {"Path": str(repo_c / ".env")}),
                ("edit_file", {"Path": str(repo_c / ".env.prod")}),
                ("write_file", {"TargetFile": str(repo_c / "agent.env")}),
                ("run_command", {"CommandLine": f"rm -f {repo_c}/daemon.sock"}),
                ("edit_file", {"Path": str(repo_c / "README.md"), "lease_token": "secret-tok"}),
            )
            for tool, args in layer_a_cases:
                with self.subTest(layer_a=(tool, args)):
                    plan = ge.extract_guard_targets(tool, args, cwd=repo_a)
                    dec = ge.evaluate_pre_tool_by_targets(tool, args, plan, _factory, cwd=repo_a)
                    self.assertEqual(dec.action, "deny")

            # .env.example in ungated repoC remains allowed
            tpl_plan = ge.extract_guard_targets("edit_file", {"Path": str(repo_c / ".env.example")}, cwd=repo_a)
            self.assertEqual(
                ge.evaluate_pre_tool_by_targets("edit_file", {"Path": str(repo_c / ".env.example")}, tpl_plan, _factory, cwd=repo_a).action,
                "allow",
            )


class CliGuardTargetResolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        ge._CC.clear()
        with cli._G_LK:
            cli._G_CFG.clear()
            cli._G_WR.clear()

    def test_cli_guard_resolve_root_matrix_and_no_apphost(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / "home"
            state = base / "state"
            scratch = base / "scratch"
            repo_a = base / "repoA"
            repo_b = base / "repoB"
            repo_c = base / "repoC"
            scratch.mkdir()
            repo_c.mkdir()
            _install_guard_apps(home)
            _write_v3_repo(repo_a, "acme/repo-a", default_branch="develop")
            _write_v3_repo(repo_b, "acme/repo-b", default_branch="main")
            env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(state)}

            with mock.patch("runtime.cli_env.build_runtime_adapters", side_effect=AssertionError("must not spawn AppHost")):
                # Row 1: non-gated cwd, target in repoB
                rc, out, err = _run_cli(
                    ["guard", "resolve-root", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps({"cwd": str(scratch), "tool_name": "write_file", "args": {"TargetFile": str(repo_b / "new" / "f.py")}}),
                )
                self.assertEqual(rc, 0, err or out)
                p1 = json.loads(out)
                self.assertTrue(p1["ok"])
                self.assertEqual(p1["project_root"], str(repo_b))
                self.assertEqual(p1["target_roots"], [str(repo_b)])
                self.assertIsNone(p1["cwd_root"])
                self.assertTrue(p1["enforce_layer_b"])
                self.assertEqual(p1["mode"], "layer_b")

                # Row 2: gated cwd repoA, target in repoB
                rc, out, err = _run_cli(
                    ["guard", "resolve-root", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps({"cwd": str(repo_a), "tool_name": "run_command", "args": {"CommandLine": "git -C ../repoB commit -m x"}}),
                )
                self.assertEqual(rc, 0, err or out)
                p2 = json.loads(out)
                self.assertEqual(p2["cwd_root"], str(repo_a))
                self.assertEqual(p2["project_root"], str(repo_b))
                self.assertEqual(p2["target_roots"], [str(repo_b)])
                self.assertTrue(p2["enforce_layer_b"])

                # Row 3: gated cwd repoA, target in ungated repoC
                rc, out, err = _run_cli(
                    ["guard", "resolve-root", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps({"cwd": str(repo_a), "tool_name": "edit_file", "args": {"Path": str(repo_c / "README.md")}}),
                )
                self.assertEqual(rc, 0, err or out)
                p3 = json.loads(out)
                self.assertEqual(p3["cwd_root"], str(repo_a))
                self.assertIsNone(p3["project_root"])
                self.assertEqual(p3["target_roots"], [])
                self.assertFalse(p3["enforce_layer_b"])
                self.assertEqual(p3["mode"], "layer_a_only")

                # Row 4: no explicit paths -> fallback to cwd_root
                rc, out, err = _run_cli(
                    ["guard", "resolve-root", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps({"cwd": str(repo_a), "tool_name": "run_command", "args": {"CommandLine": "gh pr merge -R some/non-gated-repo"}}),
                )
                self.assertEqual(rc, 0, err or out)
                p4 = json.loads(out)
                self.assertEqual(p4["project_root"], str(repo_a))
                self.assertFalse(p4["has_explicit_paths"])
                self.assertTrue(p4["enforce_layer_b"])

                # Row 5: multiple repos -> project_root=None, multi_root=True
                rc, out, err = _run_cli(
                    ["guard", "resolve-root", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps({"cwd": str(scratch), "tool_name": "run_command", "args": {"CommandLine": f"cp {repo_a}/a.py {repo_b}/b.py"}}),
                )
                self.assertEqual(rc, 0, err or out)
                p5 = json.loads(out)
                self.assertIsNone(p5["project_root"])
                self.assertTrue(p5["multi_root"])
                self.assertEqual(p5["target_roots"], [str(repo_a), str(repo_b)])

    def test_cli_guard_check_matrix_edge_cases_and_ttl_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / "home"
            state = base / "state"
            scratch = base / "scratch"
            repo_a = base / "repoA"
            repo_b = base / "repoB"
            repo_c = base / "repoC"
            repo_no_ws = base / "repoNoWs"
            wt_b = base / "worktrees" / "repoB" / "slot-1"
            scratch.mkdir()
            repo_c.mkdir()
            wt_b.mkdir(parents=True)
            _install_guard_apps(home)
            _write_v3_repo(repo_a, "acme/repo-a", default_branch="develop", guard_protected_paths=(".github/workflows/**",))
            _write_v3_repo(repo_no_ws, "acme/repo-nows", default_branch="develop", guard_protected_paths=(".github/workflows/**",), include_workspace=False)
            cfg_b_path = _write_v3_repo(
                repo_b,
                "acme/repo-b",
                default_branch="main",
                guard_protected_paths=("secrets/**",),
            )
            env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(state)}

            # Row 3 via CLI (no workspace binding): coordinator in repoNoWs editing repoC/README.md -> allow, zero spawns
            with mock.patch("runtime.cli_env.build_runtime_adapters", side_effect=AssertionError("Row 3 without workspace must not spawn adapters")):
                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "cwd": str(repo_no_ws),
                            "session_id": "coord-nows",
                            "is_coordinator": True,
                            "tool_name": "edit_file",
                            "args": {"Path": str(repo_c / "README.md")},
                        }
                    ),
                )
                self.assertEqual(rc, 0, err or out)
                self.assertEqual(json.loads(out)["decision"], "allow")

                # Layer A still denies inside ungated repoC
                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "cwd": str(repo_no_ws),
                            "tool_name": "write_file",
                            "args": {"TargetFile": str(repo_c / ".env")},
                        }
                    ),
                )
                self.assertEqual(rc, 0, err or out)
                self.assertEqual(json.loads(out)["decision"], "deny")

                # guard stop with ungated cwd ignores stale project_root and spawns zero adapters
                rc, out, err = _run_cli(
                    ["guard", "stop", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps({"cwd": str(repo_c), "project_root": str(repo_a), "session_id": "s1", "head_sha": "sha1"}),
                )
                self.assertEqual(rc, 0, err or out)
                self.assertEqual(json.loads(out)["decision"], "allow")

            # Row 3 via CLI (enabled workspace binding, cold cache): AppHostError degrades to allow (no BLOCKED_INFRA)
            with mock.patch("runtime.cli_env.build_runtime_adapters", side_effect=app_host.AppHostError("missing app", code="BLOCKED_INFRA")):
                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "cwd": str(repo_a),
                            "session_id": "coord-a",
                            "is_coordinator": True,
                            "tool_name": "edit_file",
                            "args": {"Path": str(repo_c / "README.md")},
                        }
                    ),
                )
                self.assertEqual(rc, 0, err or out)
                self.assertEqual(json.loads(out)["decision"], "allow")

            # Row 3 via CLI (enabled workspace binding): probes once on cold cache, then hits _GUARD_WR_CACHE with zero spawns
            probe_calls: list[Path] = []

            def _probe_unrelated(cfg: ProjectConfig, _env: cli_env.CliEnv, *, offline: bool = False):
                probe_calls.append(cfg.project_root)
                ws = mock.MagicMock()
                ws.guard_rules.return_value = ()
                ws.status.return_value = ()
                ws.writable_roots.return_value = (base / "worktrees" / "repoA",)
                fg = mock.MagicMock()
                fg.guard_rules.return_value = ()
                return cli_env.RuntimeAdapters(workspace=ws, forge=fg)

            with mock.patch("runtime.cli_env.build_runtime_adapters", side_effect=_probe_unrelated):
                pay_r3 = json.dumps(
                    {
                        "cwd": str(repo_a),
                        "session_id": "coord-a",
                        "is_coordinator": True,
                        "tool_name": "edit_file",
                        "args": {"Path": str(repo_c / "README.md")},
                    }
                )
                rc1, out1, err1 = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=pay_r3)
                self.assertEqual(rc1, 0, err1 or out1)
                self.assertEqual(json.loads(out1)["decision"], "allow")
                self.assertEqual(probe_calls, [repo_a])

                rc2, out2, err2 = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=pay_r3)
                self.assertEqual(rc2, 0, err2 or out2)
                self.assertEqual(json.loads(out2)["decision"], "allow")
                self.assertEqual(probe_calls, [repo_a])

            # Row 2 & Edge cases via CLI using mocked RuntimeAdapters per target_root
            built_roots: list[Path] = []

            def _fake_build(cfg: ProjectConfig, _env: cli_env.CliEnv, *, offline: bool = False):
                built_roots.append(cfg.project_root)
                ws = mock.MagicMock()
                ws.guard_rules.return_value = ()
                ws.status.return_value = ()
                ws.writable_roots.return_value = (wt_b.parent,) if cfg.project_root == repo_b else ()
                fg = mock.MagicMock()
                fg.guard_rules.return_value = ()
                return cli_env.RuntimeAdapters(workspace=ws, forge=fg)

            with mock.patch("runtime.cli_env.build_runtime_adapters", side_effect=_fake_build):
                # Row 1 via CLI: non-gated cwd, target in repoB -> repoB rules + external guidance
                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "cwd": str(scratch),
                            "tool_name": "write_file",
                            "args": {"TargetFile": str(repo_b / "secrets" / "k.txt")},
                        }
                    ),
                )
                self.assertEqual(rc, 0, err or out)
                res1 = json.loads(out)
                self.assertEqual(res1["decision"], "deny")
                self.assertIn(repo_b.name, res1["reason"])
                self.assertEqual(built_roots[-1], repo_b)

                # Row 2: cd repoB; git push origin main from repoA triggers repoB staging branch policy + external guidance
                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "cwd": str(repo_a),
                            "tool_name": "run_command",
                            "args": {"CommandLine": f"cd {repo_b}; git push origin main"},
                        }
                    ),
                )
                self.assertEqual(rc, 0, err or out)
                res_push = json.loads(out)
                self.assertEqual(res_push["decision"], "deny")
                self.assertIn(repo_b.name, res_push["reason"])
                self.assertIn("delivery-gate", res_push["reason"])
                self.assertEqual(built_roots[-1], repo_b)

                # Row 4 via CLI: no local path (-R non-gated) or relative path inside repoA falls back to repoA
                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "cwd": str(repo_a),
                            "tool_name": "run_command",
                            "args": {"CommandLine": "gh pr view -R some/non-gated-repo"},
                        }
                    ),
                )
                self.assertEqual(rc, 0, err or out)
                self.assertEqual(json.loads(out)["decision"], "allow")
                self.assertEqual(built_roots[-1], repo_a)

                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "cwd": str(repo_a),
                            "tool_name": "edit_file",
                            "args": {"Path": ".github/workflows/ci.yml"},
                        }
                    ),
                )
                self.assertEqual(rc, 0, err or out)
                self.assertEqual(json.loads(out)["decision"], "deny")

                # Row 5 mixed gated + ungated via CLI: repoA protected_paths does not block repoC
                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "cwd": str(repo_a),
                            "tool_name": "run_command",
                            "args": {"CommandLine": f"cp {repo_a}/src/a.py {repo_c}/.github/workflows/ci.yml"},
                        }
                    ),
                )
                self.assertEqual(rc, 0, err or out)
                self.assertEqual(json.loads(out)["decision"], "allow")

                # Edge case 3 via CLI: git -C ../repoB push origin main
                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "cwd": str(repo_a),
                            "tool_name": "run_command",
                            "args": {"CommandLine": "git -C ../repoB push origin main"},
                        }
                    ),
                )
                self.assertEqual(rc, 0, err or out)
                self.assertEqual(json.loads(out)["decision"], "deny")

                # Edge case 4 via CLI: multi-segment cd across repoA and repoB
                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "cwd": str(base),
                            "tool_name": "run_command",
                            "args": {"CommandLine": "cd repoA; echo x > a; cd ../repoB; echo y > secrets/b"},
                        }
                    ),
                )
                self.assertEqual(rc, 0, err or out)
                self.assertEqual(json.loads(out)["decision"], "deny")

                # guard stop backward compat when cwd is None and project_root is gated
                rc, out, err = _run_cli(
                    ["guard", "stop", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps({"project_root": str(repo_a), "session_id": "s1", "head_sha": "sha1", "events": []}),
                )
                self.assertEqual(rc, 0, err or out)
                self.assertEqual(json.loads(out)["decision"], "allow")

                # Edge case 6: worker write inside repoB's writable_roots is allowed
                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "cwd": str(repo_b),
                            "session_id": "worker-b",
                            "is_coordinator": False,
                            "tool_name": "write_file",
                            "args": {"TargetFile": str(wt_b / "src" / "ok.py")},
                        }
                    ),
                )
                self.assertEqual(rc, 0, err or out)
                self.assertEqual(json.loads(out)["decision"], "allow")

                # TTL cache reuse + mtime/size invalidation on config edit
                orig_load = cli_env.load_project_config
                with mock.patch("runtime.cli_env.load_project_config", side_effect=orig_load) as load_spy:
                    pay_b = json.dumps(
                        {
                            "cwd": str(repo_b),
                            "tool_name": "write_file",
                            "args": {"TargetFile": str(wt_b / "extra" / "f.py")},
                        }
                    )
                    rc1, out1, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=pay_b)
                    self.assertEqual(rc1, 0, out1)
                    self.assertEqual(json.loads(out1)["decision"], "allow")
                    calls_after_first = load_spy.call_count

                    rc2, out2, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=pay_b)
                    self.assertEqual(rc2, 0, out2)
                    self.assertEqual(load_spy.call_count, calls_after_first)

                    # Edit repoB config on disk to protect extra/** -> immediate invalidation & deny
                    _write_v3_repo(
                        repo_b,
                        "acme/repo-b",
                        default_branch="main",
                        guard_protected_paths=("secrets/**", "extra/**"),
                    )
                    st_b = cfg_b_path.stat()
                    os.utime(cfg_b_path, ns=(st_b.st_atime_ns, st_b.st_mtime_ns + 1_000_000_000))
                    rc3, out3, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=pay_b)
                    self.assertEqual(rc3, 0, out3)
                    self.assertGreater(load_spy.call_count, calls_after_first)
                    self.assertEqual(json.loads(out3)["decision"], "deny")

            # Row 5 via CLI: touch both repoA and repoB -> strictest decision wins
            with mock.patch("runtime.cli_env.build_runtime_adapters", side_effect=_fake_build):
                built_roots.clear()
                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "cwd": str(scratch),
                            "tool_name": "run_command",
                            "args": {"CommandLine": f"cp {repo_a}/src/a.py {repo_b}/secrets/b.py"},
                        }
                    ),
                )
                self.assertEqual(rc, 0, err or out)
                res5 = json.loads(out)
                self.assertEqual(res5["decision"], "deny")
                self.assertEqual(built_roots, [repo_a, repo_b])


class AdversarialRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        ge._CC.clear()

    def test_git_c_push_head_does_not_double_apply_c_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo_b = base / "repoB"
            sub_deep = base / "deep" / "sub"
            sub_deep.mkdir(parents=True)
            _write_v3_repo(repo_b, "acme/repo-b", default_branch="main")
            cfg_b = _make_project_config(repo_b, "acme/repo-b")
            seen_gd: list[Path | None] = []

            def _rhead(gd: Path | None) -> str:
                seen_gd.append(gd)
                return "main" if (gd is not None and ge._root_key(gd) == ge._root_key(repo_b)) else ""

            def _factory(rt: Path | None):
                if rt == repo_b:
                    return (
                        _make_ctx(repo_b, staging_branches=("main",), resolve_head_branch=_rhead),
                        (),
                        lambda _p: cfg_b,
                        True,
                    )
                return (_make_ctx(None), (), None, False)

            for cwd, cmd in (
                (base, "git -C repoB push origin HEAD"),
                (sub_deep, "git -C ../../repoB push origin HEAD"),
            ):
                with self.subTest(cwd=cwd, cmd=cmd):
                    seen_gd.clear()
                    plan = ge.extract_guard_targets("bash", {"CommandLine": cmd}, cwd=cwd)
                    dec = ge.evaluate_pre_tool_by_targets("bash", {"CommandLine": cmd}, plan, _factory, cwd=cwd)
                    self.assertEqual(seen_gd, [repo_b])
                    self.assertEqual(dec.action, "deny")
                    self.assertIn("main", dec.reason)

    def test_wrapped_bash_c_rewrite_with_outer_segment_preserves_joiner_and_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            scratch = base / "scratch"
            repo_a = base / "repoA"
            scratch.mkdir()
            _write_v3_repo(repo_a, "acme/repo-a")
            cfg_a = _make_project_config(repo_a, "acme/repo-a")
            rule = CommandGuardRule(
                "cli",
                lambda _t, tk: GuardDecision("rewrite", "--session", " ".join([*tk, "--session", "s1"]))
                if tk and tk[0] == "pr-gate" and "--session" not in tk
                else None,
            )

            def _factory(rt: Path | None):
                if rt == repo_a:
                    return (_make_ctx(repo_a), (rule,), lambda _p: cfg_a, True)
                return (_make_ctx(None), (rule,), None, False)

            cmd = f"bash -c 'cd {repo_a} && pr-gate 42 && echo ok' && echo done"
            plan = ge.extract_guard_targets("run_command", {"CommandLine": cmd}, cwd=scratch)
            dec = ge.evaluate_pre_tool_by_targets("run_command", {"CommandLine": cmd}, plan, _factory, cwd=scratch)
            self.assertEqual(dec.action, "rewrite")
            rw = dec.rewritten_command or ""
            self.assertIn("bash -c", rw)
            self.assertNotIn("echo okecho done", rw)
            self.assertIn("&& echo done", rw)

            # Single inner segment (k == 1) inside shell/env wrapper alongside another outer segment preserves prefix.
            for wrapped_cmd, expected_pfx in (
                ("bash -c 'pr-gate 42' && echo done", "bash -c"),
                ("env FOO=1 bash -c 'pr-gate 42' && echo done", "env FOO=1 bash -c"),
            ):
                with self.subTest(wrapped_cmd=wrapped_cmd):
                    pl_s = ge.extract_guard_targets("run_command", {"CommandLine": wrapped_cmd}, cwd=repo_a)
                    dec_s = ge.evaluate_pre_tool_by_targets("run_command", {"CommandLine": wrapped_cmd}, pl_s, _factory, cwd=repo_a)
                    self.assertEqual(dec_s.action, "rewrite")
                    rw_s = dec_s.rewritten_command or ""
                    self.assertIn(expected_pfx, rw_s)
                    self.assertIn("pr-gate 42 --session s1", rw_s)
                    self.assertIn("&& echo done", rw_s)

    def test_attached_redirection_in_argv_and_no_space_input_redirection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            scratch = base / "scratch"
            repo_b = base / "repoB"
            scratch.mkdir()
            _write_v3_repo(repo_b, "acme/repo-b")
            cfg_b = _make_project_config(repo_b, "acme/repo-b")

            def _factory(rt: Path | None):
                if rt == repo_b:
                    return (_make_ctx(repo_b, protected_paths=("secrets/**",)), (), lambda _p: cfg_b, True)
                return (_make_ctx(None), (), None, False)

            argv_args = {"argv": ["echo", "hi", f">{repo_b}/secrets/k.txt"]}
            plan_argv = ge.extract_guard_targets("run_command", argv_args, cwd=scratch)
            dec_argv = ge.evaluate_pre_tool_by_targets("run_command", argv_args, plan_argv, _factory, cwd=scratch)
            self.assertEqual(dec_argv.action, "deny")

            plan_lt = ge.extract_guard_targets("run_command", {"CommandLine": f"cat<{repo_b}/in.txt"}, cwd=scratch)
            self.assertEqual(plan_lt.target_roots, (repo_b,))
            self.assertFalse(plan_lt.segments[0].has_redirect)

    def test_multi_segment_mcp_call_invokes_mcp_matcher(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            scratch = base / "scratch"
            repo_a = base / "repoA"
            scratch.mkdir()
            _write_v3_repo(repo_a, "acme/repo-a")
            mcp_rule = CommandGuardRule(
                "mcp-block",
                mcp_matcher=lambda ts, _a: GuardDecision("deny", "mcp blocked") if ts == "slot_exec" else None,
            )
            args = {"ToolName": "slot_exec", "Arguments": {"CommandLine": f"cd {repo_a} && echo hi"}}
            plan = ge.extract_guard_targets("call_mcp_tool", args, cwd=scratch, mcp_tool_suffixes=("slot_exec",))
            dec = ge.evaluate_pre_tool_by_targets(
                "call_mcp_tool",
                args,
                plan,
                lambda rt: (_make_ctx(rt), (mcp_rule,), None, rt is not None),
                cwd=scratch,
            )
            self.assertEqual(dec.action, "deny")

    def test_pwsh_value_flags_before_command_and_unc_tokenizer(self) -> None:
        self.assertEqual(
            ge._tokenize_shell(r"cat \\server\share\repoB\file.py"),
            [("cat", False), (r"\\server\share\repoB\file.py", False)],
        )
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            scratch = base / "scratch"
            repo_b = base / "repoB"
            scratch.mkdir()
            _write_v3_repo(repo_b, "acme/repo-b", default_branch="main")
            cfg_b = _make_project_config(repo_b, "acme/repo-b")

            def _factory(rt: Path | None):
                if rt == repo_b:
                    return (_make_ctx(repo_b, staging_branches=("main",)), (), lambda _p: cfg_b, True)
                return (_make_ctx(None), (), None, False)

            cmd = f"pwsh -NoProfile -WindowStyle Hidden -Command 'git -C {repo_b} push origin main'"
            plan = ge.extract_guard_targets("run_command", {"CommandLine": cmd}, cwd=scratch)
            dec = ge.evaluate_pre_tool_by_targets("run_command", {"CommandLine": cmd}, plan, _factory, cwd=scratch)
            self.assertEqual(dec.action, "deny")

    def test_mk_rhead_falls_back_to_git_when_workspace_status_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            ws = mock.MagicMock()
            ws.status.side_effect = RuntimeError("adapter down")
            pts = mock.MagicMock(workspace=ws)
            rhead = cli._mk_rhead(repo, pts)
            fake_proc = cli.subprocess.CompletedProcess(["git"], 0, stdout="feat/fallback\n", stderr="")
            with mock.patch.object(cli.subprocess, "run", return_value=fake_proc) as run_mock:
                self.assertEqual(rhead(repo), "feat/fallback")
            ws.status.assert_called_once_with(repo)
            run_mock.assert_called_once()


if __name__ == "__main__":
    unittest.main()
