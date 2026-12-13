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

from adapters import cli_env
from core import cli, config as cfg_mod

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
            reg_default = cli_env.build_adapters(cfg, cli_env.CliEnv(Path(tmp), Path(tmp)))
            self.assertEqual(
                reg_default.collect_reviewer_health(cfg)["auto_review"],
                {"registered": False, "enabled": False, "paused": False},
            )
            with mock.patch.dict(
                cli_env.REVIEWER_FACTORIES,
                {"auto-review": lambda _rc, _env: _FakeReviewer({"auto_review": {"registered": True, "enabled": True, "paused": False}})},
            ):
                reg_custom = cli_env.build_adapters(cfg, cli_env.CliEnv(Path(tmp), Path(tmp)))
                self.assertEqual(
                    reg_custom.collect_reviewer_health(cfg)["auto_review"],
                    {"registered": True, "enabled": True, "paused": False},
                )

    def test_cli_config_and_override_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projs = Path(tmp) / "Projects"
            root = projs / "example"
            root.mkdir(parents=True)
            env_patch = {"PR_GATE_PROJECTS_ROOT": str(projs), "PR_GATE_STATE_DIR": str(Path(tmp) / "state")}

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


if __name__ == "__main__":
    unittest.main()
