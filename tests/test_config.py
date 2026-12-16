"""Tests for config v1, workspace inheritance, path_rules, overrides, discovery, and CLI."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from runtime import cli_env, trust
from core import config as cfg_mod, mcp_engine
from runtime import cli

NOW = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)


def _iso(delta: timedelta) -> str:
    return (NOW + delta).isoformat().replace("+00:00", "Z")


def _sample_repo_config(repo: str = "acme/example", **extra: object) -> dict:
    base = {
        "version": 1,
        "kind": "repo",
        "workspace": {"kind": "local-worktree"},
        "forge": {"kind": "git-forge", "repo": repo, "default_branch": "main"},
        "trackers": [{"kind": "issues", "repos": [repo]}],
        "gates": {
            "pr_gate_required": True,
            "ci_required": True,
            "linter_required": True,
            "lint_check": None,
            "task_required": True,
            "test_agent_required": False,
            "merge_policy": "auto",
            "allow_commit_status": False,
            "reviewers": [{"kind": "auto-review"}],
            "size": {"max_prod_lines": 600, "max_prod_bytes": 24576},
        },
        "path_rules": [
            {
                "name": "docs-only",
                "when_all_files_match": ["docs/**", "**/*.md", "CHANGELOG*"],
                "gates": {
                    "task_required": False,
                    "ci_required": False,
                    "linter_required": False,
                    "docs_only": True,
                },
            }
        ],
        "overrides": [],
    }
    base.update(extra)
    return base


class _FakeWorkspace:
    def __init__(self, leases: dict[tuple[Path, str], str]) -> None:
        self._leases = leases

    def verify_session_lease(self, project_root: Path, head_ref: str, session_id: str) -> bool:
        return self._leases.get((project_root, head_ref)) == session_id


class _FakeReviewer:
    def __init__(self, health_data: dict) -> None:
        self._health = health_data

    def health(self, _config: object) -> dict:
        return self._health


def _run_cli(argv: list[str], *, stdin_text: str = "", env_patch: dict[str, str] | None = None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.ExitStack() as stack:
        stack.enter_context(contextlib.redirect_stdout(out))
        stack.enter_context(contextlib.redirect_stderr(err))
        stack.enter_context(mock.patch("sys.stdin", io.StringIO(stdin_text)))
        if env_patch is not None:
            stack.enter_context(mock.patch.dict(os.environ, env_patch, clear=False))
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


class ConfigAndInheritanceTests(unittest.TestCase):
    def test_write_and_load_config_atomic_with_gitignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            written = cfg_mod.write_config(root, _sample_repo_config(), now=NOW)
            self.assertEqual(written.forge.repo, "acme/example")
            self.assertEqual((root / ".delivery-gate" / ".gitignore").read_text(encoding="utf-8"), "*\n")
            loaded = cfg_mod.load_config(root, now=NOW)
            self.assertEqual(loaded.version, 1)
            self.assertEqual(loaded.forge.default_branch, "main")
            self.assertTrue(loaded.gates.task_required)
            self.assertEqual(cfg_mod.write_config(root, _sample_repo_config(version=2), now=NOW).version, 2)
            self.assertEqual(cfg_mod.load_config(root, now=NOW).version, 2)

    def test_schema_validation_rejects_bad_types(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            bad_cases = [
                {**_sample_repo_config(), "version": True},
                {**_sample_repo_config(), "version": 3},
                {**_sample_repo_config(), "version": 0},
                {**_sample_repo_config(), "kind": "unknown"},
                {**_sample_repo_config(), "forge": {"kind": "git-forge", "repo": "no-slash"}},
                {**_sample_repo_config(), "gates": {"unknown_key": True}},
                {**_sample_repo_config(), "gates": {"ci_required": "yes"}},
                {**_sample_repo_config(), "gates": {"merge_policy": "fast"}},
                {**_sample_repo_config(), "gates": {"size": {"max_prod_lines": True}}},
                {**_sample_repo_config(), "gates": {"size": {"max_prod_lines": -1}}},
                {**_sample_repo_config(), "shell_cmd": "echo nope"},
            ]
            for payload in bad_cases:
                with self.subTest(payload=payload):
                    with self.assertRaises(cfg_mod.ConfigError):
                        cfg_mod.parse_config(payload, root, now=NOW)

    def test_umbrella_workspace_exact_one_level_inherit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "product"
            child = ws / "api"
            grandchild = child / "nested"
            grandchild.mkdir(parents=True)
            ws_cfg = {
                "version": 1,
                "kind": "workspace",
                "workspace": {"kind": "local-worktree"},
                "gates": {"task_required": True, "linter_required": True},
                "path_rules": _sample_repo_config()["path_rules"],
                "overrides": [
                    {
                        "id": "ws-freeze",
                        "scope": {"repo": "*"},
                        "expires_at": _iso(timedelta(days=2)),
                        "gates": {"merge_policy": "manual"},
                        "reason": "Release freeze",
                    }
                ],
                "repos": {
                    "api": {
                        "forge": {"kind": "git-forge", "repo": "acme/api", "default_branch": "main"},
                        "gates": {"test_agent_required": True},
                    }
                },
            }
            cfg_mod.write_config(ws, ws_cfg, now=NOW)
            cfg_mod.write_config(child, {"version": 1, "inherit": True}, now=NOW)
            loaded = cfg_mod.load_config(child, now=NOW)
            self.assertEqual(loaded.kind, "repo")
            self.assertEqual(loaded.forge.repo, "acme/api")
            self.assertTrue(loaded.gates.task_required)
            self.assertTrue(loaded.gates.test_agent_required)
            self.assertEqual(len(loaded.overrides), 1)
            self.assertEqual(loaded.overrides[0].id, "ws-freeze")

            # 2-level inherit must be rejected
            (grandchild / ".delivery-gate").mkdir()
            (grandchild / ".delivery-gate" / "config.json").write_text(
                json.dumps({"version": 1, "inherit": True}), encoding="utf-8"
            )
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.load_config(grandchild, now=NOW)

            # Undeclared sibling repo must be rejected
            other = ws / "undeclared"
            (other / ".delivery-gate").mkdir(parents=True)
            (other / ".delivery-gate" / "config.json").write_text(
                json.dumps({"version": 1, "inherit": True}), encoding="utf-8"
            )
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.load_config(other, now=NOW)

    def test_path_rules_evaluation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg = cfg_mod.write_config(root, _sample_repo_config(), now=NOW)

            docs_gates, docs_meta = cfg_mod.resolve_effective_gates(
                cfg, changed_files=["README.md", "docs/guide/intro.md", "CHANGELOG.md"], now=NOW
            )
            self.assertTrue(docs_gates.docs_only)
            self.assertFalse(docs_gates.ci_required)
            self.assertEqual(docs_meta["matched_path_rules"], ["docs-only"])

            mixed_gates, mixed_meta = cfg_mod.resolve_effective_gates(
                cfg, changed_files=["README.md", "core/cli.py"], now=NOW
            )
            self.assertFalse(mixed_gates.docs_only)
            self.assertTrue(mixed_gates.ci_required)
            self.assertEqual(mixed_meta["matched_path_rules"], [])

            empty_gates, empty_meta = cfg_mod.resolve_effective_gates(cfg, changed_files=[], now=NOW)
            self.assertFalse(empty_gates.docs_only)
            self.assertEqual(empty_meta["matched_path_rules"], [])

            # Dot-prefixed and parent-prefixed paths must never collide with docs/**
            self.assertFalse(cfg_mod._glob_match(".docs/run.py", "docs/**"))
            self.assertFalse(cfg_mod._glob_match("../docs/a.md", "docs/**"))
            self.assertFalse(cfg_mod._glob_match(".github/workflows/ci.yml", "github/**"))
            self.assertTrue(cfg_mod._glob_match("./docs/a.md", "docs/**"))
            hidden_gates, hidden_meta = cfg_mod.resolve_effective_gates(cfg, changed_files=[".docs/run.py"], now=NOW)
            self.assertFalse(hidden_gates.docs_only)
            self.assertTrue(hidden_gates.ci_required)
            self.assertEqual(hidden_meta["matched_path_rules"], [])

    def test_symlink_rejection_on_read_and_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real = base / "real"
            real.mkdir()
            cfg_mod.write_config(real, _sample_repo_config(), now=NOW)

            # Symlinked project_root
            link_root = base / "link-root"
            link_root.symlink_to(real)
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.load_config(link_root, now=NOW)
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.write_config(link_root, _sample_repo_config(), now=NOW)

            # Symlinked .delivery-gate directory
            repo_hb = base / "repo-hb"
            repo_hb.mkdir()
            (repo_hb / ".delivery-gate").symlink_to(real / ".delivery-gate")
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.load_config(repo_hb, now=NOW)
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.write_config(repo_hb, _sample_repo_config(), now=NOW)

            # Symlinked config.json
            repo_cfg = base / "repo-cfg"
            (repo_cfg / ".delivery-gate").mkdir(parents=True)
            (repo_cfg / ".delivery-gate" / "config.json").symlink_to(real / ".delivery-gate" / "config.json")
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.load_config(repo_cfg, now=NOW)

            # Symlinked .gitignore on write
            repo_gi = base / "repo-gi"
            (repo_gi / ".delivery-gate").mkdir(parents=True)
            (repo_gi / ".delivery-gate" / ".gitignore").symlink_to(real / ".delivery-gate" / ".gitignore")
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.write_config(repo_gi, _sample_repo_config(), now=NOW)

    def test_repo_discovery_depth_1_2_workspace_symlink_and_collision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projs = Path(tmp) / "Projects"
            projs.mkdir()

            # Depth 1 repo
            d1 = projs / "alpha"
            d1.mkdir()
            cfg_mod.write_config(d1, _sample_repo_config("acme/alpha"), now=NOW)
            self.assertEqual(cfg_mod.discover_project_root_by_repo(projs, "acme/alpha"), d1)

            # Depth 2 standalone repo
            d2 = projs / "group" / "beta"
            d2.mkdir(parents=True)
            cfg_mod.write_config(d2, _sample_repo_config("acme/beta"), now=NOW)
            self.assertEqual(cfg_mod.discover_project_root_by_repo(projs, "acme/beta"), d2)

            # Depth 2 inherited workspace child (no false collision)
            ws = projs / "umbrella"
            ws_child = ws / "gamma"
            ws_child.mkdir(parents=True)
            cfg_mod.write_config(
                ws,
                {
                    "version": 1,
                    "kind": "workspace",
                    "workspace": {"kind": "local-worktree"},
                    "repos": {"gamma": {"forge": {"kind": "git-forge", "repo": "acme/gamma"}}},
                },
                now=NOW,
            )
            cfg_mod.write_config(ws_child, {"version": 1, "inherit": True}, now=NOW)
            self.assertEqual(cfg_mod.discover_project_root_by_repo(projs, "acme/gamma"), ws_child)

            # Missing -> NEEDS_OWNER
            with self.assertRaises(cfg_mod.ConfigError) as ctx_missing:
                cfg_mod.discover_project_root_by_repo(projs, "acme/missing")
            self.assertEqual(ctx_missing.exception.code, "NEEDS_OWNER")

            # Collision -> NEEDS_OWNER
            dup = projs / "alpha-copy"
            dup.mkdir()
            cfg_mod.write_config(dup, _sample_repo_config("acme/alpha"), now=NOW)
            with self.assertRaises(cfg_mod.ConfigError) as ctx_dup:
                cfg_mod.discover_project_root_by_repo(projs, "acme/alpha")
            self.assertEqual(ctx_dup.exception.code, "NEEDS_OWNER")

            # Symlink -> NEEDS_OWNER
            outside = Path(tmp) / "outside-delta"
            outside.mkdir()
            cfg_mod.write_config(outside, _sample_repo_config("acme/delta"), now=NOW)
            (projs / "delta-link").symlink_to(outside)
            with self.assertRaises(cfg_mod.ConfigError) as ctx_sym:
                cfg_mod.discover_project_root_by_repo(projs, "acme/delta")
            self.assertEqual(ctx_sym.exception.code, "NEEDS_OWNER")

    def test_multi_level_relative_inherit_and_repo_lookup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "acme"
            direct = ws / "crm"
            nested_exact = ws / "platform" / "crm"
            nested_fallback = ws / "services" / "crm"
            deep_fallback = ws / "a" / "b" / "deep"
            deep_exact = ws / "x" / "y" / "exact"
            for d in (direct, nested_exact, nested_fallback, deep_fallback, deep_exact):
                d.mkdir(parents=True)

            ws_cfg = {
                "version": 1,
                "kind": "workspace",
                "workspace": {"kind": "local-worktree", "shared": "yes"},
                "gates": {"task_required": True, "linter_required": True},
                "repos": {
                    "crm": {
                        "forge": {"kind": "git-forge", "repo": "acme/crm", "default_branch": "main"},
                        "gates": {"test_agent_required": True},
                    },
                    "platform/crm": {
                        "forge": {"kind": "git-forge", "repo": "acme/platform-crm", "default_branch": "main"},
                        "gates": {"linter_required": False},
                    },
                    "deep": {
                        "forge": {"kind": "git-forge", "repo": "acme/deep", "default_branch": "main"},
                    },
                    "x/y/exact": {
                        "forge": {"kind": "git-forge", "repo": "acme/exact", "default_branch": "main"},
                    },
                },
            }
            cfg_mod.write_config(ws, ws_cfg, now=NOW)

            # Depth 1 via ".."
            cfg_mod.write_config(direct, {"version": 1, "inherit": ".."}, now=NOW)
            loaded_direct = cfg_mod.load_config(direct, now=NOW)
            self.assertEqual(loaded_direct.forge.repo, "acme/crm")
            self.assertTrue(loaded_direct.gates.test_agent_required)
            self.assertTrue(loaded_direct.gates.linter_required)

            # Depth 2 via "../..": exact subpath "platform/crm" wins over "crm" fallback
            cfg_mod.write_config(
                nested_exact,
                {"version": 1, "inherit": "../..", "workspace": {"remote_project_root": "~/Projects/acme/crm"}},
                now=NOW,
            )
            loaded_exact = cfg_mod.load_config(nested_exact, now=NOW)
            self.assertEqual(loaded_exact.forge.repo, "acme/platform-crm")
            self.assertFalse(loaded_exact.gates.linter_required)
            self.assertEqual(loaded_exact.workspace.options.get("shared"), "yes")
            self.assertEqual(loaded_exact.workspace.options.get("remote_project_root"), "~/Projects/acme/crm")

            # Depth 2 via "../..": missing "services/crm" falls back to root.name ("crm")
            cfg_mod.write_config(nested_fallback, {"version": 1, "inherit": "../.."}, now=NOW)
            loaded_fallback = cfg_mod.load_config(nested_fallback, now=NOW)
            self.assertEqual(loaded_fallback.forge.repo, "acme/crm")
            self.assertTrue(loaded_fallback.gates.test_agent_required)

            # Depth 3 via "../../..": fallback and exact subpath
            cfg_mod.write_config(deep_fallback, {"version": 1, "inherit": "../../.."}, now=NOW)
            self.assertEqual(cfg_mod.load_config(deep_fallback, now=NOW).forge.repo, "acme/deep")
            cfg_mod.write_config(deep_exact, {"version": 1, "inherit": "../../.."}, now=NOW)
            self.assertEqual(cfg_mod.load_config(deep_exact, now=NOW).forge.repo, "acme/exact")

            # Explicit inherit=False remains standalone
            standalone = ws / "standalone"
            standalone.mkdir()
            cfg_mod.write_config(standalone, _sample_repo_config("acme/standalone", inherit=False), now=NOW)
            self.assertEqual(cfg_mod.load_config(standalone, now=NOW).forge.repo, "acme/standalone")

    def test_multi_level_inherit_rejects_invalid_values_parents_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws = base / "ws"
            child = ws / "platform" / "crm"
            child.mkdir(parents=True)
            ws_cfg = {
                "version": 1,
                "kind": "workspace",
                "workspace": {"kind": "local-worktree"},
                "repos": {"crm": {"forge": {"kind": "git-forge", "repo": "acme/crm"}}},
            }
            cfg_mod.write_config(ws, ws_cfg, now=NOW)

            invalid_inherits = (
                "../../../..",
                "../other",
                "/abs/path",
                "/..",
                "../",
                "..\\..",
                "",
                ".. ",
                ".",
                1,
                0,
                None,
                [".."],
            )
            for bad in invalid_inherits:
                with self.subTest(bad_inherit=bad):
                    (child / ".delivery-gate").mkdir(exist_ok=True)
                    (child / ".delivery-gate" / "config.json").write_text(
                        json.dumps({"version": 1, "inherit": bad}), encoding="utf-8"
                    )
                    with self.assertRaises(cfg_mod.ConfigError):
                        cfg_mod.load_config(child, now=NOW)
                    with self.assertRaises(cfg_mod.ConfigError):
                        cfg_mod.parse_config({**_sample_repo_config(), "inherit": bad}, child, now=NOW)

            # Workspace cannot inherit via relative path
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.write_config(ws, {**ws_cfg, "inherit": ".."}, now=NOW)

            # Parent workspace with inherit enabled must be rejected
            chained = ws / "subws"
            chained_child = chained / "pkg" / "crm"
            chained_child.mkdir(parents=True)
            (chained / ".delivery-gate").mkdir(parents=True)
            (chained / ".delivery-gate" / "config.json").write_text(
                json.dumps({**ws_cfg, "inherit": ".."}), encoding="utf-8"
            )
            (chained_child / ".delivery-gate").mkdir(parents=True)
            (chained_child / ".delivery-gate" / "config.json").write_text(
                json.dumps({"version": 1, "inherit": "../.."}), encoding="utf-8"
            )
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.load_config(chained_child, now=NOW)

            # Symlinked intermediate directory must be rejected
            outside_mid = base / "outside-mid"
            outside_crm = outside_mid / "crm"
            (outside_crm / ".delivery-gate").mkdir(parents=True)
            (outside_crm / ".delivery-gate" / "config.json").write_text(
                json.dumps({"version": 1, "inherit": "../.."}), encoding="utf-8"
            )
            (ws / "linked-mid").symlink_to(outside_mid)
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.load_config(ws / "linked-mid" / "crm", now=NOW)

            # Symlinked parent workspace directory must be rejected
            ws_link = base / "ws-link"
            ws_link.symlink_to(ws)
            cfg_mod.write_config(child, {"version": 1, "inherit": "../.."}, now=NOW)
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.load_config(ws_link / "platform" / "crm", now=NOW)

    def test_discover_project_root_by_repo_nested_workspace_and_inherit_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projs = Path(tmp) / "Projects"
            ws = projs / "acme"
            crm_nested = ws / "platform" / "crm"
            web_exact = ws / "apps" / "web"
            deep_exact = ws / "x" / "y" / "deep"
            for d in (crm_nested, web_exact, deep_exact):
                d.mkdir(parents=True)

            cfg_mod.write_config(
                ws,
                {
                    "version": 1,
                    "kind": "workspace",
                    "workspace": {"kind": "local-worktree"},
                    "repos": {
                        "crm": {"forge": {"kind": "git-forge", "repo": "acme/crm"}},
                        "apps/web": {"forge": {"kind": "git-forge", "repo": "acme/web"}},
                        "x/y/deep": {"forge": {"kind": "git-forge", "repo": "acme/deep"}},
                    },
                },
                now=NOW,
            )
            cfg_mod.write_config(crm_nested, {"version": 1, "inherit": "../.."}, now=NOW)
            cfg_mod.write_config(web_exact, {"version": 1, "inherit": "../.."}, now=NOW)
            cfg_mod.write_config(deep_exact, {"version": 1, "inherit": "../../.."}, now=NOW)

            # Depth 3 child using "../.."+fallback key "crm" (acme/crm does not exist)
            self.assertEqual(cfg_mod.discover_project_root_by_repo(projs, "acme/crm"), crm_nested)
            # Multi-segment key "apps/web" + child "../..": no false collision
            self.assertEqual(cfg_mod.discover_project_root_by_repo(projs, "acme/web"), web_exact)
            # Multi-segment key "x/y/deep" at depth 4 under projects_root
            self.assertEqual(cfg_mod.discover_project_root_by_repo(projs, "acme/deep"), deep_exact)

            # Disambiguation between root.name and nested subpath
            dis = projs / "dis"
            dis_top = dis / "svc"
            dis_nested = dis / "team" / "svc"
            dis_top.mkdir(parents=True)
            dis_nested.mkdir(parents=True)
            cfg_mod.write_config(
                dis,
                {
                    "version": 1,
                    "kind": "workspace",
                    "workspace": {"kind": "local-worktree"},
                    "repos": {
                        "svc": {"forge": {"kind": "git-forge", "repo": "org/svc"}},
                        "team/svc": {"forge": {"kind": "git-forge", "repo": "org/team-svc"}},
                    },
                },
                now=NOW,
            )
            cfg_mod.write_config(dis_top, {"version": 1, "inherit": ".."}, now=NOW)
            cfg_mod.write_config(dis_nested, {"version": 1, "inherit": "../.."}, now=NOW)
            self.assertEqual(cfg_mod.discover_project_root_by_repo(projs, "org/svc"), dis_top)
            self.assertEqual(cfg_mod.discover_project_root_by_repo(projs, "org/team-svc"), dis_nested)

            # Reject bad workspace repos keys (traversal, absolute, empty segment, backslash, dot)
            for idx, bad_key in enumerate(("../escape", "/abs/crm", "a//b", "", "a\\b", "./sub")):
                with self.subTest(bad_key=bad_key):
                    bad_projs = Path(tmp) / f"bad-key-{idx}"
                    bad_ws = bad_projs / "ws"
                    (bad_ws / ".delivery-gate").mkdir(parents=True)
                    (bad_ws / ".delivery-gate" / "config.json").write_text(
                        json.dumps({
                            "version": 1,
                            "kind": "workspace",
                            "workspace": {"kind": "local-worktree"},
                            "repos": {bad_key: {"forge": {"kind": "git-forge", "repo": "org/bad"}}},
                        }),
                        encoding="utf-8",
                    )
                    with self.assertRaises(cfg_mod.ConfigError) as ctx_bad:
                        cfg_mod.discover_project_root_by_repo(bad_projs, "org/bad")
                    self.assertEqual(ctx_bad.exception.code, "NEEDS_OWNER")

            # Reject symlinked intermediate directory referenced by workspace repos key
            sym_projs = Path(tmp) / "sym-projs"
            sym_ws = sym_projs / "ws"
            sym_ws.mkdir(parents=True)
            ext_mid = Path(tmp) / "ext-mid"
            ext_repo = ext_mid / "crm"
            (ext_repo / ".delivery-gate").mkdir(parents=True)
            (ext_repo / ".delivery-gate" / "config.json").write_text(
                json.dumps({"version": 1, "inherit": "../.."}), encoding="utf-8"
            )
            (sym_ws / "link-mid").symlink_to(ext_mid)
            cfg_mod.write_config(
                sym_ws,
                {
                    "version": 1,
                    "kind": "workspace",
                    "workspace": {"kind": "local-worktree"},
                    "repos": {"link-mid/crm": {"forge": {"kind": "git-forge", "repo": "org/sym-crm"}}},
                },
                now=NOW,
            )
            with self.assertRaises(cfg_mod.ConfigError) as ctx_sym_mid:
                cfg_mod.discover_project_root_by_repo(sym_projs, "org/sym-crm")
            self.assertEqual(ctx_sym_mid.exception.code, "NEEDS_OWNER")


class AsymmetricOverridesAndSecurityScarTests(unittest.TestCase):
    def test_asymmetric_overrides_and_session_ownership(self) -> None:
        """Security scar #6: deny weaken on repo='*', PR text/label weaken, and foreign session."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg_mod.write_config(root, _sample_repo_config(), now=NOW)

            # 1. Weaken on scope.repo == "*" is ALWAYS forbidden
            for weaken_gates in (
                {"task_required": False},
                {"ci_required": False},
                {"merge_policy": "auto"},
                {"docs_only": True},
                {"allow_commit_status": True},
                {"size": {"max_prod_lines": 900}},
                {"reviewers": []},
                {"reviewers": [{"kind": "other-bot"}]},
            ):
                with self.subTest(weaken_gates=weaken_gates):
                    with self.assertRaises(cfg_mod.ConfigError):
                        cfg_mod.add_override(
                            root,
                            {
                                "id": "bad-wild",
                                "scope": {"repo": "*"},
                                "expires_at": _iso(timedelta(days=1)),
                                "gates": weaken_gates,
                                "reason": "attempt wildcard weaken",
                            },
                            now=NOW,
                        )

            # 2. Strengthen on scope.repo == "*" requires non-expired expires_at <= 7d UTC
            for bad_exp in (None, _iso(timedelta(minutes=-1)), _iso(timedelta(days=8)), "2026-12-14T12:00:00"):
                with self.subTest(wild_strengthen_exp=bad_exp):
                    ovr = {"id": "wild-str", "scope": {"repo": "*"}, "gates": {"merge_policy": "manual"}, "reason": "freeze"}
                    if bad_exp is not None:
                        ovr["expires_at"] = bad_exp
                    with self.assertRaises(cfg_mod.ConfigError):
                        cfg_mod.add_override(root, ovr, now=NOW)

            strong = cfg_mod.add_override(
                root,
                {
                    "id": "wild-freeze",
                    "scope": {"repo": "*"},
                    "expires_at": _iso(timedelta(days=3)),
                    "gates": {"merge_policy": "manual"},
                    "reason": "Release freeze",
                },
                now=NOW,
            )
            self.assertEqual(strong.id, "wild-freeze")

            # 3. PR text/labels can ONLY strengthen, never weaken
            self.assertEqual(
                cfg_mod.extract_pr_strengthen_directives("<!-- gate: ci_required=false --> <!-- gate: merge=auto -->", ["skip-ci"]),
                {},
            )
            self.assertEqual(
                cfg_mod.extract_pr_strengthen_directives("<!-- gate: merge=manual -->", []),
                {"merge_policy": "manual"},
            )
            self.assertEqual(
                cfg_mod.extract_pr_strengthen_directives("normal body", ["hold"]),
                {"merge_policy": "manual"},
            )

            # 4. Weaken on scope.session requires non-expired expires_at <= 7d UTC and exposes ONLY session_sha256
            raw_session = "secret-session-token-42"
            expected_sha = cfg_mod.hash_session_id(raw_session)
            for bad_exp in (None, _iso(timedelta(seconds=-10)), _iso(timedelta(days=7, minutes=1))):
                ovr = {"id": "bad-sess", "scope": {"session": raw_session}, "gates": {"task_required": False}, "reason": "hotfix"}
                if bad_exp is not None:
                    ovr["expires_at"] = bad_exp
                with self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.add_override(root, ovr, now=NOW)

            added = cfg_mod.add_override(
                root,
                {
                    "id": "ovr-hotfix",
                    "scope": {"session": raw_session},
                    "expires_at": _iso(timedelta(hours=12)),
                    "gates": {"task_required": False},
                    "reason": "Owner-approved hotfix",
                },
                now=NOW,
            )
            self.assertEqual(added.session_sha256, expected_sha)
            self.assertNotIn("session", added.scope)
            disk_text = (root / ".delivery-gate" / "config.json").read_text(encoding="utf-8")
            self.assertNotIn(raw_session, disk_text)
            self.assertIn(expected_sha, disk_text)

            # 5. Session ownership check via WorkspacePort.verify_session_lease
            cfg = cfg_mod.load_config(root, now=NOW)
            ws_owned = _FakeWorkspace({(root, "feat/hotfix"): raw_session})
            ws_foreign = _FakeWorkspace({(root, "feat/hotfix"): "other-session-99"})

            # Legitimate owner session -> weakening override applies
            eff_ok, meta_ok = cfg_mod.resolve_effective_gates(
                cfg, session_id=raw_session, head_ref="feat/hotfix", workspace=ws_owned, now=NOW
            )
            self.assertFalse(eff_ok.task_required)
            self.assertEqual(eff_ok.merge_policy, "manual")
            self.assertEqual(meta_ok["rejected_overrides"], [])
            for item in meta_ok["applied_overrides"]:
                self.assertNotIn(raw_session, json.dumps(item))

            # Missing workspace verifier or head_ref -> fail-closed
            eff_noverify, meta_noverify = cfg_mod.resolve_effective_gates(
                cfg, session_id=raw_session, pr_number=7, now=NOW
            )
            self.assertTrue(eff_noverify.task_required)
            self.assertEqual(meta_noverify["rejected_overrides"], [{"id": "ovr-hotfix", "reason": "session_lease_mismatch"}])

            # Foreign workspace lease -> weakening session override DENIED
            eff_denied, meta_denied = cfg_mod.resolve_effective_gates(
                cfg, session_id=raw_session, head_ref="feat/hotfix", workspace=ws_foreign, now=NOW
            )
            self.assertTrue(eff_denied.task_required)
            self.assertEqual(meta_denied["rejected_overrides"], [{"id": "ovr-hotfix", "reason": "session_lease_mismatch"}])

            # Different --session -> does not match session_sha256
            eff_other, _ = cfg_mod.resolve_effective_gates(
                cfg, session_id="other-session-99", head_ref="feat/hotfix", workspace=ws_foreign, now=NOW
            )
            self.assertTrue(eff_other.task_required)

            # Expired override does not apply
            eff_exp, _ = cfg_mod.resolve_effective_gates(
                cfg, session_id=raw_session, head_ref="feat/hotfix", workspace=ws_owned, now=NOW + timedelta(days=1)
            )
            self.assertTrue(eff_exp.task_required)


class CliEnvAndWiringTests(unittest.TestCase):
    def test_cli_env_fallbacks_and_adapter_factory(self) -> None:
        self.assertEqual(cli_env.resolve_state_dir({"PR_GATE_STATE_DIR": "/tmp/pg", "DELIVERY_GATE_HOME": "/tmp/dg", "DEV_CONTAINER_HOME": "/tmp/dc"}), Path("/tmp/pg"))
        self.assertEqual(cli_env.resolve_state_dir({"PR_GATE_STATE_DIR": "  ", "DELIVERY_GATE_HOME": "/tmp/dg", "DEV_CONTAINER_HOME": "/tmp/dc"}), Path("/tmp/dg/state"))
        self.assertEqual(cli_env.resolve_state_dir({"DEV_CONTAINER_HOME": "/tmp/dc"}), Path.home() / ".delivery-gate" / "state")
        self.assertEqual(cli_env.resolve_state_dir({}), Path.home() / ".delivery-gate" / "state")
        eo = cli_env.resolve_cli_env({"DELIVERY_GATE_HOME": "/tmp/dg-h"})
        self.assertEqual((eo.home_dir, eo.state_dir, eo.apps_dir, eo.presets_dir), (Path("/tmp/dg-h"), Path("/tmp/dg-h/state"), Path("/tmp/dg-h/apps"), Path("/tmp/dg-h/presets")))
        self.assertEqual(
            cli_env.resolve_projects_root({"PR_GATE_PROJECTS_ROOT": "/tmp/p1", "DEV_CONTAINER_PROJECTS_ROOT": "/tmp/p2"}),
            Path("/tmp/p1"),
        )
        self.assertEqual(
            cli_env.resolve_projects_root({"DEV_CONTAINER_PROJECTS_ROOT": "/tmp/p2"}),
            Path("/tmp/p2"),
        )
        self.assertEqual(cli_env.resolve_projects_root({}), Path.home() / "Projects")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            cfg = cfg_mod.write_config(root, _sample_repo_config(), now=NOW)
            reg_default = cli_env.RuntimeAdapters(reviewers=())
            self.assertEqual(
                reg_default.collect_reviewer_health(cfg)["auto_review"],
                {"registered": False, "enabled": False, "paused": False},
            )
            reg_custom = cli_env.RuntimeAdapters(reviewers=(_FakeReviewer({"auto_review": {"registered": True, "enabled": True, "paused": False}}),))
            self.assertEqual(
                reg_custom.collect_reviewer_health(cfg)["auto_review"],
                {"registered": True, "enabled": True, "paused": False},
            )

    def test_cli_config_and_override_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projs = Path(tmp) / "Projects"
            root = projs / "example"
            root.mkdir(parents=True)
            env_patch = {"PR_GATE_PROJECTS_ROOT": str(projs), "PR_GATE_STATE_DIR": str(Path(tmp) / "state"), "DELIVERY_GATE_HOME": str(Path(tmp) / "dg_home")}
            _p_ba = mock.patch.object(cli, "build_adapters", lambda _c, _e, **_k: cli_env.RuntimeAdapters())
            _p_ba.start()
            self.addCleanup(_p_ba.stop)

            # config set
            rc, out, err = _run_cli(
                ["--format", "json", "config", "set", "--project-root", str(root), "--stdin-json"],
                stdin_text=json.dumps(_sample_repo_config()),
                env_patch=env_patch,
            )
            self.assertEqual(rc, 0, err)
            self.assertTrue(json.loads(out)["ok"])

            # config get with --format before/after and --repo discovery + --files-stdin
            for argv in (
                ["--format", "json", "config", "get", "--repo", "acme/example", "--files-stdin"],
                ["config", "--format", "json", "get", "--repo", "acme/example", "--files-stdin"],
                ["config", "get", "--repo", "acme/example", "--files-stdin", "--format", "json"],
                ["config", "get", "--repo", "acme/example", "--files-stdin", "--format=json"],
            ):
                with self.subTest(argv=argv):
                    rc, out, err = _run_cli(argv, stdin_text="README.md\ndocs/a.md\n", env_patch=env_patch)
                    self.assertEqual(rc, 0, err)
                    data = json.loads(out)
                    self.assertTrue(data["ok"])
                    self.assertTrue(data["effective_gates"]["docs_only"])
                    self.assertIn("auto_review", data)

            # override add with --session and future UTC expires_at
            future = (datetime.now(timezone.utc) + timedelta(hours=6)).isoformat().replace("+00:00", "Z")
            raw_sess = "cli-session-xyz"
            rc, out, err = _run_cli(
                ["config", "get", "--repo", "acme/missing", "--format", "json"],
                env_patch=env_patch,
            )
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out)["code"], "NEEDS_OWNER")

            rc, out, err = _run_cli(
                ["override", "add", "--project-root", str(root), "--session", raw_sess, "--stdin-json", "--format", "json"],
                stdin_text=json.dumps(
                    {"id": "ovr-cli", "scope": {}, "expires_at": future, "gates": {"task_required": False}, "reason": "cli test"}
                ),
                env_patch=env_patch,
            )
            self.assertEqual(rc, 0, err)
            self.assertNotIn(raw_sess, out)
            self.assertEqual(json.loads(out)["override"]["session_sha256"], cfg_mod.hash_session_id(raw_sess))

            # config get with --session never leaks raw session and fails closed without workspace lease verifier
            rc, out, err = _run_cli(
                ["config", "get", "--project-root", str(root), "--session", raw_sess, "--format", "json"],
                env_patch=env_patch,
            )
            self.assertEqual(rc, 0, err)
            self.assertNotIn(raw_sess, out)
            data = json.loads(out)
            self.assertTrue(data["effective_gates"]["task_required"])
            self.assertEqual(data["rejected_overrides"], [{"id": "ovr-cli", "reason": "session_lease_mismatch"}])

            # override clear
            rc, out, err = _run_cli(
                ["override", "clear", "--project-root", str(root), "--id", "ovr-cli", "--format", "json"],
                env_patch=env_patch,
            )
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["cleared_id"], "ovr-cli")

            # clearing again returns NOT_FOUND
            rc, out, err = _run_cli(
                ["override", "clear", "--project-root", str(root), "--id", "ovr-cli", "--format", "json"],
                env_patch=env_patch,
            )
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out)["code"], "NOT_FOUND")



class V2PresetsAndLayerTests(unittest.TestCase):
    def test_presets_forbid_overrides_cycles_and_depth_overflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            base_repo = {
                "version": 2,
                "kind": "repo",
                "presets": [{"app": "core-presets", "name": "p1"}],
                "forge": {"repo": "acme/app"},
            }
            for bad_key in ("overrides", "kind", "repos", "inherit", "apps"):
                bad_preset = {
                    "workspace": {"kind": "local-worktree"},
                    "forge": {"kind": "git-forge"},
                    bad_key: [] if bad_key == "overrides" else ({} if bad_key in ("repos", "apps") else ("repo" if bad_key == "kind" else True)),
                }
                with self.subTest(bad_key=bad_key):
                    with self.assertRaises(cfg_mod.ConfigError):
                        cfg_mod.parse_config(base_repo, root, preset_loader=lambda _a, _n: bad_preset)

            # Direct cycle and 2-hop cycle rejected; diamond DAG allowed
            cyc_map = {
                ("core-presets", "self"): {"presets": [{"app": "core-presets", "name": "self"}]},
                ("core-presets", "a"): {"presets": [{"app": "core-presets", "name": "b"}]},
                ("core-presets", "b"): {"presets": [{"app": "core-presets", "name": "a"}]},
                ("core-presets", "base"): {"workspace": {"kind": "local-worktree"}, "forge": {"kind": "git-forge"}},
                ("core-presets", "left"): {"presets": [{"app": "core-presets", "name": "base"}], "gates": {"ci_required": True}},
                ("core-presets", "right"): {"presets": [{"app": "core-presets", "name": "base"}], "gates": {"linter_required": True}},
            }
            for cname in ("self", "a"):
                with self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.parse_config(
                        {"version": 2, "kind": "repo", "presets": [{"app": "core-presets", "name": cname}], "forge": {"repo": "acme/app"}},
                        root,
                        preset_loader=lambda a, n: cyc_map[(a, n)],
                    )
            diamond = cfg_mod.parse_config(
                {"version": 2, "kind": "repo", "presets": [{"app": "core-presets", "name": "left"}, {"app": "core-presets", "name": "right"}], "forge": {"repo": "acme/app"}},
                root,
                preset_loader=lambda a, n: cyc_map[(a, n)],
            )
            self.assertEqual(diamond.workspace.kind, "local-worktree")

            # Depth <= 3 allowed (repo -> l1 -> l2 -> l3), depth 4 rejected
            depth_map = {
                ("p", "l3"): {"workspace": {"kind": "local-worktree"}, "forge": {"kind": "git-forge"}},
                ("p", "l2"): {"presets": [{"app": "p", "name": "l3"}]},
                ("p", "l1"): {"presets": [{"app": "p", "name": "l2"}]},
                ("p", "l0"): {"presets": [{"app": "p", "name": "l1"}]},
            }
            ok3 = cfg_mod.parse_config(
                {"version": 2, "kind": "repo", "presets": [{"app": "p", "name": "l1"}], "forge": {"repo": "acme/app"}},
                root,
                preset_loader=lambda a, n: depth_map[(a, n)],
            )
            self.assertEqual(len(ok3.presets), 3)
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.parse_config(
                    {"version": 2, "kind": "repo", "presets": [{"app": "p", "name": "l0"}], "forge": {"repo": "acme/app"}},
                    root,
                    preset_loader=lambda a, n: depth_map[(a, n)],
                )

    def test_v2_presets_composition_and_layer_merge_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "umbrella"
            child = ws / "api"
            child.mkdir(parents=True)

            # Reject flat apps dict, string hook DSL, and v1 with presets/hooks
            for bad in (
                {**_sample_repo_config(version=2), "apps": {}},
                {**_sample_repo_config(version=2), "hooks": ["tracker:set_status"]},
                {**_sample_repo_config(version=1), "presets": []},
                {**_sample_repo_config(version=1), "hooks": []},
                {**_sample_repo_config(version=2), "hooks": [{"id": "missing-hook", "enabled": False}]},
            ):
                with self.subTest(bad=bad):
                    with self.assertRaises(cfg_mod.ConfigError):
                        cfg_mod.parse_config(bad, child, preset_loader=lambda _a, _n: {})

            # Preset without id on hook must fail
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.parse_config(
                    {"version": 2, "kind": "repo", "presets": [{"app": "p", "name": "noid"}], "forge": {"repo": "acme/api"}},
                    child,
                    preset_loader=lambda _a, _n: {
                        "workspace": {"kind": "local-worktree"},
                        "forge": {"kind": "git-forge"},
                        "hooks": [{"stage": "implement", "when": "before", "mode": "sync", "app": "tracker", "action": "ping"}],
                    },
                )

            presets = {
                ("p", "base"): {
                    "workspace": {"kind": "local-worktree", "base_opt": 1},
                    "forge": {"kind": "git-forge", "default_branch": "main", "api_url": "https://example.com"},
                    "trackers": [{"kind": "tracker-a"}],
                    "gates": {"ci_required": True, "linter_required": True, "reviewers": [{"kind": "rev-a"}], "size": {"max_prod_lines": 500, "generated_globs": ["dist/**"]}},
                    "path_rules": [
                        {"name": "docs-only", "when_all_files_match": ["docs/**"], "gates": {"ci_required": False}},
                        {"name": "assets", "when_all_files_match": ["assets/**"], "gates": {"linter_required": False}},
                    ],
                    "hooks": [
                        {"id": "h-start", "stage": "implement", "when": "before", "mode": "sync", "app": "tracker", "action": "set_status", "timeout_sec": 10, "options": {"status": "Started", "notify": True}},
                        {"id": "h-drop", "stage": "open_pr", "when": "before", "mode": "sync", "app": "rev", "action": "check"},
                    ],
                },
                ("p", "overlay"): {
                    "workspace": {"kind": "agent-devcontainers", "transport": "docker"},
                    "forge": {"default_branch": "trunk"},
                    "trackers": [{"kind": "tracker-b"}],
                    "gates": {"task_required": True, "reviewers": [{"kind": "rev-b"}], "size": {"max_prod_bytes": 20000}},
                    "path_rules": [{"name": "assets", "enabled": False}],
                    "hooks": [{"id": "h-start", "timeout_sec": 20, "options": {"status": "In Progress"}}],
                },
            }
            ws_cfg = {
                "version": 2,
                "kind": "workspace",
                "presets": [{"app": "p", "name": "base"}, {"app": "p", "name": "overlay"}],
                "gates": {"test_agent_required": True},
                "repos": {
                    "api": {
                        "forge": {"repo": "acme/api"},
                        "gates": {"linter_required": False},
                    }
                },
            }
            # Workspace presets resolve before validating workspace/repos
            parsed_ws = cfg_mod.write_config(ws, ws_cfg, now=NOW, preset_loader=lambda a, n: presets[(a, n)])
            self.assertEqual(parsed_ws.workspace.kind, "agent-devcontainers")
            self.assertNotIn("base_opt", parsed_ws.workspace.options)  # workspace kind change replaced dict

            child_raw = {
                "version": 2,
                "inherit": True,
                "hooks": [
                    {"id": "h-drop", "enabled": False},
                    {"stage": "release", "when": "after", "mode": "async", "app": "notifier", "action": "send"},
                ],
            }
            cfg_mod.write_config(child, child_raw, now=NOW, preset_loader=lambda a, n: presets[(a, n)])
            loaded = cfg_mod.load_config(child, now=NOW, preset_loader=lambda a, n: presets[(a, n)])
            self.assertEqual(loaded.workspace.kind, "agent-devcontainers")
            self.assertEqual(loaded.workspace.options, {"transport": "docker"})
            self.assertEqual(loaded.forge.kind, "git-forge")
            self.assertEqual(loaded.forge.default_branch, "trunk")
            self.assertEqual(loaded.forge.options.get("api_url"), "https://example.com")
            self.assertEqual([t.kind for t in loaded.trackers], ["tracker-b"])
            self.assertEqual([r.kind for r in loaded.gates.reviewers], ["rev-b"])
            self.assertTrue(loaded.gates.ci_required)
            self.assertTrue(loaded.gates.task_required)
            self.assertTrue(loaded.gates.test_agent_required)
            self.assertFalse(loaded.gates.linter_required)
            self.assertEqual(loaded.gates.size.max_prod_lines, 500)
            self.assertEqual(loaded.gates.size.max_prod_bytes, 20000)
            self.assertEqual([r.name for r in loaded.path_rules], ["docs-only"])
            self.assertEqual([h.id for h in loaded.hooks], ["h-start", "h-drop", ""])
            self.assertEqual(loaded.hooks[0].timeout_sec, 20)
            self.assertEqual(loaded.hooks[0].options, {"status": "In Progress", "notify": True})
            self.assertFalse(loaded.hooks[1].enabled)
            self.assertEqual(loaded.hooks[2].mode, "async")

            # Invalid patched hook field fails deferred validation
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.parse_config(
                    {"version": 2, "kind": "repo", "presets": [{"app": "p", "name": "base"}], "forge": {"repo": "acme/api"}, "hooks": [{"id": "h-start", "stage": "not-a-stage"}]},
                    child,
                    preset_loader=lambda a, n: presets[(a, n)],
                )

    def test_cli_and_mcp_return_resolved_preset_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            (home / "presets" / "team").mkdir(parents=True)
            (home / "presets" / "local").mkdir(parents=True)
            p_team = home / "presets" / "team" / "base.json"
            p_loc = home / "presets" / "local" / "local-patch.json"
            b_team = json.dumps({
                "workspace": {"kind": "local-worktree"},
                "forge": {"kind": "git-forge", "default_branch": "main"},
                "gates": {"task_required": True},
                "hooks": [{"id": "h1", "stage": "implement", "when": "before", "mode": "sync", "app": "linear", "action": "start"}],
            }).encode("utf-8")
            b_loc = json.dumps({"hooks": [{"id": "h1", "enabled": False}]}).encode("utf-8")
            p_team.write_bytes(b_team)
            p_loc.write_bytes(b_loc)
            trust.set_readonly(p_team)
            trust.set_readonly(p_loc)
            trust.save_sources(home, [{"name": "team", "url": "https://github.com/acme/presets", "repo": "acme/presets", "ref": "main", "auth": "auto"}])
            trust.update_apps_lock(home, lambda d: d["presets"].update({
                "team/base": {"path": "presets/team/base.json", "sha256": trust.sha256_file(p_team), "source": "team", "installed_at": "2026-01-01T00:00:00Z"},
                "local/local-patch": {"path": "presets/local/local-patch.json", "sha256": trust.sha256_file(p_loc), "source": "local", "installed_at": "2026-01-01T00:00:00Z"},
            }))
            repo = Path(tmp) / "repo"
            repo.mkdir()
            env_patch = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(Path(tmp) / "state")}
            _p_ba2 = mock.patch.object(cli, "build_adapters", lambda _c, _e, **_k: cli_env.RuntimeAdapters())
            _p_ba2.start()
            self.addCleanup(_p_ba2.stop)
            raw = {
                "version": 2,
                "kind": "repo",
                "presets": [{"app": "team", "name": "base"}, {"name": "local-patch"}],
                "forge": {"repo": "acme/resolved"},
            }
            rc, out, err = _run_cli(["config", "set", "--project-root", str(repo), "--stdin-json", "--format", "json"], stdin_text=json.dumps(raw), env_patch=env_patch)
            self.assertEqual(rc, 0, err)
            rc, out, err = _run_cli(["config", "get", "--project-root", str(repo), "--resolved", "--format", "json"], env_patch=env_patch)
            self.assertEqual(rc, 0, err)
            data = json.loads(out)
            self.assertTrue(data["resolved"])
            self.assertEqual(data["config"]["workspace"]["kind"], "local-worktree")
            self.assertEqual(data["config"]["presets"], [{"app": "team", "name": "base"}, {"app": "local", "name": "local-patch"}])
            self.assertFalse(data["config"]["hooks"][0]["enabled"])

            ce = cli_env.resolve_cli_env(env_patch)
            srv = mcp_engine.McpServer(mode="ro", project_root=repo, preset_loader=lambda a, n: cli_env.load_preset(ce, a, n))
            res = srv.call_tool("gate_config_get", {"project_root": str(repo)})
            self.assertTrue(res["ok"])
            self.assertTrue(res["resolved"])
            self.assertEqual(res["config"]["forge"]["repo"], "acme/resolved")
            self.assertFalse(res["config"]["hooks"][0]["enabled"])



    def test_untrusted_config_guardrails_before_preset_expansion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            base = _sample_repo_config(version=2)

            # Reject URL schemes and machine-specific home paths recursively.
            bad_strings = (
                "http://example.com/app",
                "https://example.com/index.json",
                "ssh://git@example.com/repo.git",
                "git://example.com/repo.git",
                "file:///tmp/app.py",
                "/home/user/Projects/repo",
                "/Users/user/Projects/repo",
                r"C:\Users\user\Projects",
                r"D:\tools\script.py",
                "C:/Projects/repo",
            )
            for bad_val in bad_strings:
                with self.subTest(bad_val=bad_val):
                    raw = {**base, "workspace": {"kind": "local-worktree", "nested": [{"x": bad_val}]}}
                    with self.assertRaises(cfg_mod.ConfigError):
                        cfg_mod.parse_config(raw, root)

            # Reject forbidden keys in raw config sections.
            for bad_key in ("apps", "sources", "command", "artifacts", "source_url", "download_url", "url"):
                with self.subTest(bad_key=bad_key):
                    with self.assertRaises(cfg_mod.ConfigError):
                        cfg_mod.parse_config({**base, bad_key: "x"}, root)
                    with self.assertRaises(cfg_mod.ConfigError):
                        cfg_mod.parse_config({**base, "forge": {**base["forge"], bad_key: "x"}}, root)

            # Reject invalid identifier characters (/, \, .., whitespace) on identifier fields.
            bad_idents = ("a/b", r"a\b", "..", ".", "a..b", "bad id")
            for bad_id in bad_idents:
                with self.subTest(bad_id=bad_id):
                    for raw in (
                        {**base, "workspace": {"kind": bad_id}},
                        {**base, "forge": {**base["forge"], "kind": bad_id}},
                        {**base, "trackers": [{"kind": bad_id}]},
                        {**base, "gates": {"reviewers": [{"kind": bad_id}]}},
                        {**base, "hooks": [{"stage": "implement", "when": "before", "mode": "sync", "app": bad_id, "action": "run"}]},
                        {**base, "hooks": [{"stage": "implement", "when": "before", "mode": "sync", "app": "my-app", "action": bad_id}]},
                        {**base, "presets": [{"app": bad_id, "name": "p1"}]},
                        {**base, "presets": [{"app": "official", "name": bad_id}]},
                    ):
                        with self.assertRaises(cfg_mod.ConfigError):
                            cfg_mod.parse_config(raw, root, preset_loader=lambda _a, _n: {})

            # Allow / in repo, default_branch, path_rules, size globs, protected_path_globs; reject leading / and ..
            good_slash = {
                **base,
                "forge": {
                    "kind": "github",
                    "repo": "acme/example",
                    "default_branch": "feat/v2",
                    "protected_path_globs": [".github/workflows/**"],
                },
                "gates": {
                    "size": {"test_globs": ["tests/**/*.py"], "generated_globs": ["dist/**"], "fixture_globs": ["fixtures/**"]},
                },
                "path_rules": [{"name": "docs", "when_all_files_match": ["docs/**/*.md"], "gates": {"ci_required": False}}],
            }
            parsed = cfg_mod.parse_config(good_slash, root)
            self.assertEqual(parsed.forge.default_branch, "feat/v2")

            for bad_rel in ("/etc/passwd", "../escape", "a/../b", r"a\b", "feat..v2"):
                with self.subTest(bad_rel=bad_rel):
                    for raw in (
                        {**base, "forge": {**base["forge"], "repo": f"acme/{bad_rel}"}},
                        {**base, "forge": {**base["forge"], "default_branch": bad_rel}},
                        {**base, "forge": {**base["forge"], "protected_path_globs": [bad_rel]}},
                        {**base, "gates": {"size": {"test_globs": [bad_rel]}}},
                        {**base, "path_rules": [{"name": "r", "when_all_files_match": [bad_rel], "gates": {"ci_required": False}}]},
                    ):
                        with self.assertRaises(cfg_mod.ConfigError):
                            cfg_mod.parse_config(raw, root)


    def test_nested_options_repos_cannot_bypass_forbidden_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            for fk in ("url", "command", "source_url"):
                bad = {
                    "version": 2,
                    "kind": "repo",
                    "workspace": {"kind": "local-worktree", "options": {"repos": {"acme/x": {fk: "bad"}}}},
                    "forge": {"kind": "github", "repo": "acme/x", "default_branch": "main"},
                }
                with self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.parse_config(bad, root)


if __name__ == "__main__":
    unittest.main()
