"""Tests for v3 config schema, guardrails, manifests, presets, inheritance, and weakening."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from core import config as cfg_mod

NOW = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)


def _iso(delta: timedelta) -> str:
    return (NOW + delta).isoformat().replace("+00:00", "Z")


_MANIFESTS: dict[str, dict[str, Any]] = {
    "ws-app": {"provides": ["workspace"], "singleton": True, "priority": 50},
    "forge-app": {"provides": ["forge"], "singleton": True, "priority": 60},
    "tracker-app": {"provides": ["tracker"], "priority": 80},
    "check-app": {
        "provides": ["reviewer"],
        "priority": 20,
        "option_weakening": {
            "require_ci": "false",
            "lint_check": "any_change",
        },
    },
    "budget-app": {
        "provides": ["reviewer", "hooks"],
        "priority": 10,
        "default_hooks": [
            {
                "id": "pre-pr-budget",
                "stage": "open_pr",
                "when": "before",
                "mode": "sync",
                "action": "check",
                "timeout_sec": 30,
                "enabled": True,
            }
        ],
        "option_weakening": {
            "max_prod_lines": "increase",
            "min_coverage": "decrease",
            "skip_on_rollup": "true",
            "test_globs": "subset_of_base",
            "notes": "never",
        },
    },
    "policy-app": {
        "provides": ["reviewer", "hooks"],
        "priority": 950,
        "run_last": True,
        "evaluates_on_findings": True,
        "option_weakening": {
            "merge_policy": {"mode": "rank", "order": ["auto", "staging_only", "manual"]},
            "protected_path_globs": "superset_of_base",
            "max_review_rejections": "increase",
        },
    },
    "guard-app": {"provides": ["guard"], "priority": 15},
    "harness-app": {"provides": ["harness"], "priority": 5},
}


def _manifest_loader(app_name: str) -> dict[str, Any] | None:
    return _MANIFESTS.get(app_name)


def _v3_repo_config(repo: str = "acme/example", **extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "version": 3,
        "kind": "repo",
        "repo": repo,
        "default_branch": "main",
        "pr_gate_required": True,
        "presets": [],
        "roles": {},
        "apps": {
            "forge": {"app": "forge-app"},
            "ws": {"app": "ws-app"},
            "budget": {
                "app": "budget-app",
                "max_prod_lines": 600,
                "min_coverage": 80,
                "skip_on_rollup": False,
                "test_globs": ["tests/**"],
                "notes": "initial",
            },
            "ci": {"app": "check-app", "require_ci": True, "lint_check": "lint"},
            "policy": {
                "app": "policy-app",
                "merge_policy": "staging_only",
                "protected_path_globs": [".delivery-gate/**"],
                "max_review_rejections": 3,
            },
        },
        "path_rules": [
            {
                "name": "docs-only",
                "when_all_files_match": ["docs/**", "**/*.md"],
                "apps": {"ci": {"enabled": False}},
                "roles": {"tracker": {"enabled": False}},
            }
        ],
        "overrides": [],
    }
    base.update(extra)
    return base


class ConfigV3SchemaAndManifestTests(unittest.TestCase):
    def test_write_load_find_and_gitignore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            nested = root / "src" / "pkg"
            nested.mkdir(parents=True)
            written = cfg_mod.write_config(
                root,
                _v3_repo_config(),
                now=NOW,
                app_manifest_loader=_manifest_loader,
            )
            loaded = cfg_mod.load_config(
                root,
                now=NOW,
                app_manifest_loader=_manifest_loader,
            )
            self.assertEqual(written.version, 3)
            self.assertEqual(loaded.repo, "acme/example")
            self.assertEqual((root / ".delivery-gate" / ".gitignore").read_text(encoding="utf-8"), "*\n")
            self.assertEqual(cfg_mod.find_project_root(nested), root)
            as_dict = cfg_mod.config_to_dict(loaded)
            self.assertEqual(as_dict["version"], 3)
            self.assertTrue(as_dict["pr_gate_required"])
            self.assertEqual([b.id for b in loaded.apps], ["budget", "ci", "ws", "forge", "policy"])
            self.assertEqual(loaded.apps[-1].run_last, True)
            self.assertEqual(loaded.apps[-1].evaluates_on_findings, True)
            self.assertEqual(loaded.apps[0].hooks[0].id, "pre-pr-budget")
            self.assertEqual(loaded.apps[0].hooks[0].app, "budget-app")

    def test_flat_options_and_explicit_options_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            raw = _v3_repo_config()
            raw["apps"]["budget"] = {
                "app": "budget-app",
                "max_prod_lines": 500,
                "options": {"max_prod_lines": 700, "extra": True},
                "hooks": [
                    {
                        "id": "pre-pr-budget",
                        "timeout_sec": 60,
                    }
                ],
            }
            cfg = cfg_mod.parse_config(raw, Path(td), now=NOW, app_manifest_loader=_manifest_loader)
            budget = next(b for b in cfg.apps if b.id == "budget")
            self.assertEqual(budget.options["max_prod_lines"], 700)
            self.assertTrue(budget.options["extra"])
            self.assertEqual(budget.hooks[0].timeout_sec, 60)
            self.assertEqual(budget.hooks[0].app, "budget-app")

    def test_missing_manifest_or_loader_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            raw = _v3_repo_config()
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.parse_config(raw, Path(td), now=NOW, app_manifest_loader=None)
            raw["apps"]["unknown"] = {"app": "missing-app"}
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.parse_config(raw, Path(td), now=NOW, app_manifest_loader=_manifest_loader)

    def test_role_cardinality_and_harness_forbidden(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Missing forge on repo fails
            no_forge = _v3_repo_config()
            del no_forge["apps"]["forge"]
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.parse_config(no_forge, Path(td), now=NOW, app_manifest_loader=_manifest_loader)

            # Workspace kind allows 0 forge apps
            ws_cfg = {
                "version": 3,
                "kind": "workspace",
                "apps": {"ws": {"app": "ws-app"}},
                "repos": {"services/a": {"repo": "acme/a", "apps": {"forge": {"app": "forge-app"}}}},
            }
            parsed_ws = cfg_mod.parse_config(ws_cfg, Path(td), now=NOW, app_manifest_loader=_manifest_loader)
            self.assertEqual(parsed_ws.kind, "workspace")

            # Duplicate singleton app fails when both enabled
            dup_ws = _v3_repo_config()
            dup_ws["apps"]["ws2"] = {"app": "ws-app"}
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.parse_config(dup_ws, Path(td), now=NOW, app_manifest_loader=_manifest_loader)

            # Disabled duplicate singleton app is allowed
            dup_ws["apps"]["ws2"]["enabled"] = False
            cfg_mod.parse_config(dup_ws, Path(td), now=NOW, app_manifest_loader=_manifest_loader)

            # Harness app forbidden inside project apps
            with_harness = _v3_repo_config()
            with_harness["apps"]["my-harness"] = {"app": "harness-app"}
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.parse_config(with_harness, Path(td), now=NOW, app_manifest_loader=_manifest_loader)

    def test_roles_disable_prior_layers_and_effective_roles_dict(self) -> None:
        presets = {
            ("org", "base"): {
                "version": 3,
                "apps": {
                    "forge": {"app": "forge-app"},
                    "issues": {"app": "tracker-app"},
                },
            }
        }
        with tempfile.TemporaryDirectory() as td:
            raw = {
                "version": 3,
                "kind": "repo",
                "repo": "acme/example",
                "presets": [{"app": "org", "name": "base"}],
                "roles": {"tracker": {"enabled": False}},
                "apps": {"ci": {"app": "check-app"}},
            }
            cfg = cfg_mod.parse_config(
                raw,
                Path(td),
                now=NOW,
                preset_loader=lambda app, name: presets[(app, name)],
                app_manifest_loader=_manifest_loader,
            )
            issues = next(b for b in cfg.apps if b.id == "issues")
            self.assertFalse(issues.enabled)
            eff_roles = cfg_mod.effective_roles_dict(cfg)
            self.assertFalse(eff_roles["tracker"]["enabled"])
            self.assertEqual(eff_roles["tracker"]["apps"], [])
            self.assertTrue(eff_roles["reviewer"]["enabled"])
            self.assertEqual(eff_roles["reviewer"]["apps"], ["ci"])


class UntrustedGuardrailsPresetsAndInheritTests(unittest.TestCase):
    def test_untrusted_rejects_legacy_manifest_and_dangerous_keys(self) -> None:
        bad_cases: list[dict[str, Any]] = [
            {"gates": {"pr_gate_required": True}},
            {"workspace": {"kind": "ws-app"}},
            {"forge": {"kind": "forge-app"}},
            {"trackers": []},
            {"hooks": []},
            {"apps": {"x": {"app": "check-app", "provides": ["reviewer"]}}},
            {"apps": {"x": {"app": "check-app", "options": {"option_weakening": {}}}}},
            {"apps": {"x": {"app": "check-app", "priority": 1}}},
            {"apps": {"x": {"app": "check-app", "run_last": True}}},
            {"apps": {"x": {"app": "check-app", "evaluates_on_findings": True}}},
            {"apps": {"x": {"app": "check-app", "singleton": True}}},
            {"apps": {"x": {"app": "check-app", "default_hooks": []}}},
            {"apps": {"x": {"app": "check-app", "rules_dir": ".delivery-gate/rules"}}},
            {"apps": {"x": {"app": "check-app", "url": "safe"}}},
            {"apps": {"x": {"app": "check-app", "note": "https://evil.example/x"}}},
            {"apps": {"x": {"app": "check-app", "note": "/home/user/.ssh"}}},
            {"apps": {"x": {"app": "check-app", "note": "C:\\Users\\user"}}},
            {"apps": {"x": {"app": "check-app", "test_globs": ["/abs/*.py"]}}},
            {"apps": {"../bad": {"app": "check-app"}}},
            {"path_rules": [{"name": "r", "when_all_files_match": ["../x"], "apps": {"ci": {"enabled": False}}}]},
            {"path_rules": [{"name": "r", "when_all_files_match": ["docs/**"], "gates": {}}]},
        ]
        with tempfile.TemporaryDirectory() as td:
            for extra in bad_cases:
                raw = _v3_repo_config()
                raw.update(extra)
                with self.subTest(extra=extra), self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.parse_config(raw, Path(td), now=NOW, app_manifest_loader=_manifest_loader)

    def test_presets_depth_limit_cycles_and_forbidden_keys(self) -> None:
        chain = {
            ("org", "p1"): {"version": 3, "presets": [{"app": "org", "name": "p2"}]},
            ("org", "p2"): {"version": 3, "presets": [{"app": "org", "name": "p3"}]},
            ("org", "p3"): {"version": 3, "apps": {"forge": {"app": "forge-app"}}},
            ("org", "p4"): {"version": 3, "presets": [{"app": "org", "name": "p1"}]},
            ("org", "cyc"): {"version": 3, "presets": [{"app": "org", "name": "cyc"}]},
            ("org", "bad"): {"version": 3, "overrides": []},
        }
        with tempfile.TemporaryDirectory() as td:
            ok_raw = {"version": 3, "kind": "repo", "repo": "acme/ex", "presets": [{"app": "org", "name": "p1"}]}
            cfg = cfg_mod.parse_config(
                ok_raw,
                Path(td),
                now=NOW,
                preset_loader=lambda a, n: chain[(a, n)],
                app_manifest_loader=_manifest_loader,
            )
            self.assertEqual([r.name for r in cfg.presets], ["p3", "p2", "p1"])

            for bad_name in ("p4", "cyc", "bad"):
                bad_raw = {"version": 3, "kind": "repo", "repo": "acme/ex", "presets": [{"app": "org", "name": bad_name}]}
                with self.subTest(bad_name=bad_name), self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.parse_config(
                        bad_raw,
                        Path(td),
                        now=NOW,
                        preset_loader=lambda a, n: chain[(a, n)],
                        app_manifest_loader=_manifest_loader,
                    )

    def test_workspace_inheritance_multi_level_and_symlink_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws_root = Path(td) / "ws"
            repo_root = ws_root / "services" / "api"
            repo_root.mkdir(parents=True)
            cfg_mod.write_config(
                ws_root,
                {
                    "version": 3,
                    "kind": "workspace",
                    "apps": {"ws": {"app": "ws-app"}, "budget": {"app": "budget-app", "max_prod_lines": 500}},
                    "repos": {
                        "services/api": {
                            "repo": "acme/api",
                            "apps": {"forge": {"app": "forge-app"}},
                        }
                    },
                },
                now=NOW,
                app_manifest_loader=_manifest_loader,
            )
            cfg_mod.write_config(
                repo_root,
                {
                    "version": 3,
                    "kind": "repo",
                    "inherit": "../..",
                    "apps": {"ci": {"app": "check-app"}},
                },
                now=NOW,
                app_manifest_loader=_manifest_loader,
            )
            loaded = cfg_mod.load_config(repo_root, now=NOW, app_manifest_loader=_manifest_loader)
            self.assertEqual(loaded.repo, "acme/api")
            budget = next(b for b in loaded.apps if b.id == "budget")
            self.assertEqual(budget.options["max_prod_lines"], 500)

            # Workspace cannot set inherit
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.parse_config(
                    {"version": 3, "kind": "workspace", "inherit": True, "repos": {}},
                    ws_root,
                    now=NOW,
                    app_manifest_loader=_manifest_loader,
                )

            # Symlinked .delivery-gate/config.json is rejected
            if hasattr(os, "symlink"):
                sym_repo = ws_root / "sym-repo"
                (sym_repo / ".delivery-gate").mkdir(parents=True)
                target = Path(td) / "real.json"
                target.write_text(json.dumps(_v3_repo_config()), encoding="utf-8")
                try:
                    os.symlink(target, sym_repo / ".delivery-gate" / "config.json")
                except (OSError, NotImplementedError):
                    pass
                else:
                    with self.assertRaises(cfg_mod.ConfigError):
                        cfg_mod.load_config(sym_repo, now=NOW, app_manifest_loader=_manifest_loader)


class WeakeningOverrideTests(unittest.TestCase):
    def _base_cfg(self, extra_apps: dict[str, Any] | None = None) -> cfg_mod.ProjectConfig:
        raw = _v3_repo_config()
        if extra_apps:
            raw["apps"].update(extra_apps)
        return cfg_mod.parse_config(raw, Path("."), now=NOW, app_manifest_loader=_manifest_loader)

    def test_all_option_weakening_modes_and_hooks_and_undeclared(self) -> None:
        cfg = self._base_cfg({"guard": {"app": "guard-app", "enabled": False}})
        cases: list[tuple[str, dict[str, Any], bool]] = [
            ("pr_gate_false_weakens", {"pr_gate_required": False}, True),
            ("pr_gate_true_safe", {"pr_gate_required": True}, False),
            ("disable_active_app_weakens", {"apps": {"ci": {"enabled": False}}}, True),
            ("disable_inactive_app_safe", {"apps": {"guard": {"enabled": False}}}, False),
            ("disable_absent_app_safe", {"apps": {"nonexistent": {"enabled": False}}}, False),
            ("disable_active_role_weakens", {"roles": {"reviewer": {"enabled": False}}}, True),
            ("hook_change_active_app_weakens", {"apps": {"budget": {"hooks": [{"id": "pre-pr-budget", "enabled": False}]}}}, True),
            ("undeclared_option_fails_closed", {"apps": {"ci": {"undeclared_flag": False}}}, True),
            ("increase_higher_weakens", {"apps": {"budget": {"max_prod_lines": 800}}}, True),
            ("increase_lower_safe", {"apps": {"budget": {"max_prod_lines": 400}}}, False),
            ("increase_none_weakens", {"apps": {"budget": {"max_prod_lines": None}}}, True),
            ("decrease_lower_weakens", {"apps": {"budget": {"min_coverage": 70}}}, True),
            ("decrease_higher_safe", {"apps": {"budget": {"min_coverage": 90}}}, False),
            ("true_flips_true_weakens", {"apps": {"budget": {"skip_on_rollup": True}}}, True),
            ("false_flips_false_weakens", {"apps": {"ci": {"require_ci": False}}}, True),
            ("subset_of_base_superset_weakens", {"apps": {"budget": {"test_globs": ["tests/**", "spec/**"]}}}, True),
            ("subset_of_base_subset_safe", {"apps": {"budget": {"test_globs": ["tests/**"]}}}, False),
            ("superset_of_base_subset_weakens", {"apps": {"policy": {"protected_path_globs": []}}}, True),
            ("superset_of_base_superset_safe", {"apps": {"policy": {"protected_path_globs": [".delivery-gate/**", ".github/**"]}}}, False),
            ("rank_weaker_weakens", {"apps": {"policy": {"merge_policy": "manual"}}}, True),
            ("rank_stricter_safe", {"apps": {"policy": {"merge_policy": "auto"}}}, False),
            ("any_change_weakens", {"apps": {"ci": {"lint_check": "lint-v2"}}}, True),
            ("any_change_same_safe", {"apps": {"ci": {"lint_check": "lint"}}}, False),
            ("never_safe", {"apps": {"budget": {"notes": "changed"}}}, False),
        ]
        for label, delta, expected in cases:
            with self.subTest(label=label):
                self.assertEqual(cfg_mod.is_weakening_override(delta, cfg), expected)

    def test_missing_base_option_fails_closed_for_directional_modes(self) -> None:
        raw = _v3_repo_config()
        raw["apps"]["budget"] = {"app": "budget-app"}
        cfg = cfg_mod.parse_config(raw, Path("."), now=NOW, app_manifest_loader=_manifest_loader)
        self.assertTrue(cfg_mod.is_weakening_override({"apps": {"budget": {"max_prod_lines": 999}}}, cfg))
        self.assertTrue(cfg_mod.is_weakening_override({"apps": {"budget": {"min_coverage": 10}}}, cfg))
        self.assertTrue(cfg_mod.is_weakening_override({"apps": {"budget": {"notes": "x"}}}, cfg) is False)

    def test_override_validation_in_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            raw = _v3_repo_config()
            raw["overrides"] = [
                {
                    "id": "ovr-1",
                    "scope": {"repo": "acme/example", "pr": 42, "session": "sess-1"},
                    "apps": {"budget": {"max_prod_lines": 900}},
                    "reason": "large refactor",
                    "expires_at": _iso(timedelta(hours=2)),
                }
            ]
            cfg = cfg_mod.parse_config(raw, Path(td), now=NOW, require_unexpired=True, app_manifest_loader=_manifest_loader)
            self.assertEqual(cfg.overrides[0].session_sha256, cfg_mod.hash_session_id("sess-1"))

            # Wildcard weakening is rejected
            bad = _v3_repo_config()
            bad["overrides"] = [
                {
                    "id": "ovr-wild",
                    "scope": {"repo": "*", "pr": 42},
                    "apps": {"budget": {"max_prod_lines": 900}},
                    "reason": "bad",
                    "expires_at": _iso(timedelta(hours=2)),
                }
            ]
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.parse_config(bad, Path(td), now=NOW, require_unexpired=True, app_manifest_loader=_manifest_loader)


if __name__ == "__main__":
    unittest.main()
