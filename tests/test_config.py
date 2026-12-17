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
from core.config_migrate import MigrationSpec, migrate_config_dict, migrate_preset_dict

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

    def test_roles_disable_same_layer_and_subsequent_layer_apps(self) -> None:
        presets = {
            ("org", "no-tracker"): {
                "version": 3,
                "roles": {"tracker": {"enabled": False, "options": {"team": "ENG", "strict": True}}},
            }
        }
        with tempfile.TemporaryDirectory() as td:
            same_layer_raw = {
                "version": 3,
                "kind": "repo",
                "repo": "acme/example",
                "roles": {"tracker": {"enabled": False, "options": {"team": "ENG"}}},
                "apps": {
                    "forge": {"app": "forge-app"},
                    "issues": {"app": "tracker-app"},
                },
            }
            same_cfg = cfg_mod.parse_config(
                same_layer_raw,
                Path(td),
                now=NOW,
                app_manifest_loader=_manifest_loader,
            )
            same_issues = next(b for b in same_cfg.apps if b.id == "issues")
            self.assertFalse(same_issues.enabled)
            self.assertEqual(same_issues.options, {"team": "ENG"})
            same_roles = cfg_mod.effective_roles_dict(same_cfg)
            self.assertFalse(same_roles["tracker"]["enabled"])
            self.assertEqual(same_roles["tracker"]["apps"], [])

            later_layer_raw = {
                "version": 3,
                "kind": "repo",
                "repo": "acme/example",
                "presets": [{"app": "org", "name": "no-tracker"}],
                "apps": {
                    "forge": {"app": "forge-app"},
                    "issues": {"app": "tracker-app"},
                },
            }
            later_cfg = cfg_mod.parse_config(
                later_layer_raw,
                Path(td),
                now=NOW,
                preset_loader=lambda app, name: presets[(app, name)],
                app_manifest_loader=_manifest_loader,
            )
            later_issues = next(b for b in later_cfg.apps if b.id == "issues")
            self.assertFalse(later_issues.enabled)
            self.assertEqual(later_issues.options, {"team": "ENG", "strict": True})
            later_roles = cfg_mod.effective_roles_dict(later_cfg)
            self.assertFalse(later_roles["tracker"]["enabled"])
            self.assertEqual(later_roles["tracker"]["apps"], [])

            explicit_override_raw = {
                "version": 3,
                "kind": "repo",
                "repo": "acme/example",
                "presets": [{"app": "org", "name": "no-tracker"}],
                "apps": {
                    "forge": {"app": "forge-app"},
                    "issues": {
                        "app": "tracker-app",
                        "enabled": True,
                        "options": {"strict": False, "extra": 1},
                    },
                },
            }
            override_cfg = cfg_mod.parse_config(
                explicit_override_raw,
                Path(td),
                now=NOW,
                preset_loader=lambda app, name: presets[(app, name)],
                app_manifest_loader=_manifest_loader,
            )
            override_issues = next(b for b in override_cfg.apps if b.id == "issues")
            self.assertTrue(override_issues.enabled)
            self.assertEqual(override_issues.options, {"team": "ENG", "strict": False, "extra": 1})

    def test_rejects_removed_hook_stages_and_accepts_live_stages(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for bad_stage in ("implement", "fix", "triage"):
                raw = _v3_repo_config()
                raw["apps"]["budget"]["hooks"] = [
                    {
                        "id": f"h-{bad_stage}",
                        "stage": bad_stage,
                        "when": "before",
                        "mode": "sync",
                        "action": "check",
                    }
                ]
                with self.subTest(bad_stage=bad_stage), self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.parse_config(raw, Path(td), now=NOW, app_manifest_loader=_manifest_loader)

            for good_stage in ("acquire", "open_pr", "release", "gate_evaluate", "merge"):
                raw = _v3_repo_config()
                raw["apps"]["budget"]["hooks"] = [
                    {
                        "id": f"h-{good_stage}",
                        "stage": good_stage,
                        "when": "before",
                        "mode": "sync",
                        "action": "check",
                    }
                ]
                with self.subTest(good_stage=good_stage):
                    cfg = cfg_mod.parse_config(raw, Path(td), now=NOW, app_manifest_loader=_manifest_loader)
                    budget = next(b for b in cfg.apps if b.id == "budget")
                    hook = next(h for h in budget.hooks if h.id == f"h-{good_stage}")
                    self.assertEqual(hook.stage, good_stage)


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
            {"apps": {"x": {"app": "check-app", "note": "/" + "home/example/.ssh"}}},
            {"apps": {"x": {"app": "check-app", "note": "C:" + "\\Users\\example"}}},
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


class _DummyWorkspace:
    def __init__(self, leased: bool) -> None:
        self._leased = leased

    def verify_session_lease(self, project_root: Path, head_ref: str, session_id: str) -> bool:
        return self._leased


class EffectiveResolutionAndOverrideTests(unittest.TestCase):
    def test_resolve_effective_config_path_rules_overrides_and_session_lease(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            raw = _v3_repo_config()
            raw["apps"]["issues"] = {"app": "tracker-app"}
            raw["overrides"] = [
                {
                    "id": "ovr-pr",
                    "scope": {"repo": "acme/example", "pr": 10, "session": "s-1"},
                    "apps": {"budget": {"max_prod_lines": 1200}},
                    "roles": {"tracker": {"enabled": True}},
                    "reason": "refactor",
                    "expires_at": _iso(timedelta(hours=4)),
                },
                {
                    "id": "ovr-exp",
                    "scope": {"repo": "acme/example", "pr": 10},
                    "pr_gate_required": False,
                    "reason": "expired",
                    "expires_at": _iso(timedelta(minutes=-1)),
                },
            ]
            cfg = cfg_mod.parse_config(raw, Path(td), now=NOW, require_unexpired=False, app_manifest_loader=_manifest_loader)

            # Empty changed_files must NOT match docs-only
            eff_empty, meta_empty = cfg_mod.resolve_effective_config(
                cfg, changed_files=[], pr_number=10, session_id="s-1", now=NOW
            )
            self.assertEqual(meta_empty["matched_path_rules"], [])
            self.assertEqual(meta_empty["applied_overrides"][0]["id"], "ovr-pr")
            self.assertEqual(meta_empty["skipped_overrides"][0]["reason"], "expired")
            budget = next(b for b in eff_empty.apps if b.id == "budget")
            self.assertEqual(budget.options["max_prod_lines"], 1200)

            # Matching docs-only disables ci and tracker role; ovr-pr re-enables tracker role
            eff_docs, meta_docs = cfg_mod.resolve_effective_config(
                cfg,
                changed_files=["docs/README.md"],
                pr_number=10,
                session_id="s-1",
                head_ref="feat/docs",
                workspace=_DummyWorkspace(True),  # type: ignore[arg-type]
                now=NOW,
            )
            self.assertEqual(meta_docs["matched_path_rules"], ["docs-only"])
            self.assertFalse(next(b for b in eff_docs.apps if b.id == "ci").enabled)
            self.assertTrue(next(b for b in eff_docs.apps if b.id == "issues").enabled)

            # Unleased session skips session-bound weakening override
            eff_unleased, meta_unleased = cfg_mod.resolve_effective_config(
                cfg,
                changed_files=["src/a.py"],
                pr_number=10,
                session_id="s-1",
                head_ref="feat/x",
                workspace=_DummyWorkspace(False),  # type: ignore[arg-type]
                now=NOW,
            )
            self.assertEqual(meta_unleased["applied_overrides"], [])
            self.assertEqual(meta_unleased["skipped_overrides"][0]["reason"], "session_lease_mismatch")
            self.assertEqual(next(b for b in eff_unleased.apps if b.id == "budget").options["max_prod_lines"], 600)

            eff_gates, _ = cfg_mod.resolve_effective_gates(cfg, changed_files=["src/a.py"], now=NOW)
            self.assertTrue(eff_gates.pr_gate_required)

    def test_add_and_clear_override_atomic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_mod.write_config(root, _v3_repo_config(), now=NOW, app_manifest_loader=_manifest_loader)
            ovr = cfg_mod.add_override(
                root,
                {
                    "id": "ovr-add",
                    "scope": {"repo": "acme/example"},
                    "apps": {"budget": {"max_prod_lines": 1000}},
                    "reason": "bulk",
                    "expires_at": _iso(timedelta(hours=3)),
                },
                session_id="sess-auto",
                now=NOW,
                app_manifest_loader=_manifest_loader,
            )
            self.assertEqual(ovr.session_sha256, cfg_mod.hash_session_id("sess-auto"))
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.add_override(
                    root,
                    {
                        "id": "ovr-add",
                        "scope": {"repo": "acme/example", "pr": 1},
                        "apps": {"budget": {"max_prod_lines": 1000}},
                        "reason": "dup",
                        "expires_at": _iso(timedelta(hours=3)),
                    },
                    now=NOW,
                    app_manifest_loader=_manifest_loader,
                )
            self.assertEqual(cfg_mod.clear_override(root, "ovr-add"), "ovr-add")
            with self.assertRaises(cfg_mod.ConfigError) as err_ctx:
                cfg_mod.clear_override(root, "ovr-add")
            self.assertEqual(err_ctx.exception.code, "NOT_FOUND")


class ConfigMigrationTests(unittest.TestCase):
    _SPEC = MigrationSpec(
        ci_app="check-app",
        size_app="budget-app",
        policy_app="policy-app",
        legacy_flag_disables={"docs_only": (("ci", "lint", "tw-app", "exec-app"), ("tracker",))},
        app_aliases={"old-ws": "ws-app", "old-forge": "forge-app", "old-tracker": "tracker-app"},
        gate_key_aliases={"lint_required": "linter_required"},
    )

    def test_migrate_repo_materializes_v2_defaults_and_docs_only(self) -> None:
        v2 = {
            "version": 2,
            "kind": "repo",
            "workspace": {"kind": "old-ws"},
            "forge": {"kind": "old-forge", "repo": "acme/app", "default_branch": "main", "approve_on_merge": True},
            "trackers": [{"kind": "old-tracker", "repos": ["acme/app"]}],
            "gates": {
                "pr_gate_required": True,
                "ci_required": True,
                "lint_required": True,
                "lint_check": "ruff",
                "task_required": True,
                "size": {"max_prod_lines": 700},
            },
            "hooks": [
                {
                    "id": "pre-pr-budget",
                    "stage": "open_pr",
                    "when": "before",
                    "mode": "sync",
                    "app": "budget-app",
                    "action": "check",
                }
            ],
            "path_rules": [
                {"name": "docs", "when_all_files_match": ["docs/**"], "gates": {"docs_only": True}}
            ],
            "overrides": [
                {
                    "id": "o1",
                    "scope": {"repo": "acme/app", "pr": 7},
                    "gates": {"ci_required": False},
                    "reason": "temp",
                    "expires_at": _iso(timedelta(hours=1)),
                }
            ],
        }
        v3 = migrate_config_dict(v2, spec=self._SPEC)
        self.assertEqual(v3["version"], 3)
        self.assertEqual(v3["repo"], "acme/app")
        self.assertEqual(v3["apps"]["budget-app"]["max_prod_lines"], 700)
        self.assertEqual(v3["apps"]["budget-app"]["max_prod_bytes"], 24576)
        self.assertEqual(v3["apps"]["policy-app"]["merge_policy"], "auto")
        self.assertEqual(v3["apps"]["policy-app"]["max_review_rejections"], 3)
        self.assertEqual(v3["apps"]["ci"]["require_ci"], True)
        self.assertEqual(v3["apps"]["lint"]["lint_check"], "ruff")
        self.assertEqual(v3["apps"]["budget-app"]["hooks"][0]["id"], "pre-pr-budget")
        doc_rule = v3["path_rules"][0]
        self.assertEqual(doc_rule["apps"]["ci"], {"enabled": False})
        self.assertEqual(doc_rule["apps"]["lint"], {"enabled": False})
        self.assertEqual(doc_rule["apps"]["tw-app"], {"enabled": False})
        self.assertEqual(doc_rule["apps"]["exec-app"], {"enabled": False})
        self.assertEqual(doc_rule["roles"]["tracker"], {"enabled": False})
        self.assertEqual(v3["overrides"][0]["apps"]["ci"]["require_ci"], False)

        # Migrated dict parses cleanly as v3
        with tempfile.TemporaryDirectory() as td:
            parsed = cfg_mod.parse_config(v3, Path(td), now=NOW, require_unexpired=True, app_manifest_loader=_manifest_loader)
            self.assertEqual(parsed.version, 3)

    def test_migrate_preset_is_minimal_without_implicit_defaults(self) -> None:
        v2_preset = {
            "version": 2,
            "tags": ["python"],
            "gates": {"size": {"max_prod_lines": 500}},
        }
        v3_preset = migrate_preset_dict(v2_preset, spec=self._SPEC)
        self.assertEqual(v3_preset["version"], 3)
        self.assertEqual(v3_preset["tags"], ["python"])
        self.assertNotIn("pr_gate_required", v3_preset)
        self.assertNotIn("ci", v3_preset["apps"])
        self.assertNotIn("policy-app", v3_preset["apps"])
        self.assertEqual(v3_preset["apps"]["budget-app"], {"max_prod_lines": 500})

    def test_tracker_validation_and_empty_trackers_with_task_required_false(self) -> None:
        no_task = {
            "version": 2,
            "kind": "repo",
            "forge": {"kind": "forge-app", "repo": "acme/a"},
            "trackers": [],
            "gates": {"task_required": False},
        }
        migrated = migrate_config_dict(no_task, spec=self._SPEC)
        self.assertEqual(migrated["roles"]["tracker"], {"enabled": False})

        bad_empty = {
            "version": 2,
            "kind": "repo",
            "forge": {"kind": "forge-app", "repo": "acme/a"},
            "trackers": [],
            "gates": {"task_required": True},
        }
        with self.assertRaises(cfg_mod.ConfigError):
            migrate_config_dict(bad_empty, spec=self._SPEC)

        bad_entry = {
            "version": 2,
            "kind": "repo",
            "forge": {"kind": "forge-app", "repo": "acme/a"},
            "trackers": [{"kind": ""}],
            "gates": {"task_required": True},
        }
        with self.assertRaises(cfg_mod.ConfigError):
            migrate_config_dict(bad_entry, spec=self._SPEC)

    def test_runtime_v1_v2_auto_translation_and_fail_closed(self) -> None:
        v2_presets = {
            ("org", "base"): {
                "version": 2,
                "hooks": [
                    {
                        "id": "pre-pr-budget",
                        "stage": "open_pr",
                        "when": "before",
                        "mode": "sync",
                        "app": "budget-app",
                        "action": "check",
                    }
                ],
            }
        }
        with tempfile.TemporaryDirectory() as td:
            ws_root = Path(td) / "ws"
            repo_root = ws_root / "repo-a"
            repo_root.mkdir(parents=True)
            (ws_root / ".delivery-gate").mkdir(parents=True)
            (repo_root / ".delivery-gate").mkdir(parents=True)
            (ws_root / ".delivery-gate" / "config.json").write_text(
                json.dumps(
                    {
                        "version": 2,
                        "kind": "workspace",
                        "presets": [{"app": "org", "name": "base"}],
                        "workspace": {"kind": "ws-app"},
                        "forge": {"kind": "forge-app"},
                        "trackers": [{"kind": "tracker-app"}],
                        "repos": {"repo-a": {"forge": {"repo": "acme/a"}}},
                    }
                ),
                encoding="utf-8",
            )
            (repo_root / ".delivery-gate" / "config.json").write_text(
                json.dumps(
                    {
                        "version": 2,
                        "kind": "repo",
                        "inherit": True,
                        "hooks": [{"id": "pre-pr-budget", "timeout_sec": 90}],
                    }
                ),
                encoding="utf-8",
            )
            cfg = cfg_mod.load_config(
                repo_root,
                now=NOW,
                preset_loader=lambda a, n: v2_presets[(a, n)],
                app_manifest_loader=_manifest_loader,
                migration_spec=self._SPEC,
            )
            self.assertEqual(cfg.repo, "acme/a")
            budget = next(b for b in cfg.apps if b.id == "budget-app")
            self.assertEqual(budget.hooks[0].timeout_sec, 90)

            # Fails closed when an implied app manifest is missing
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.load_config(
                    repo_root,
                    now=NOW,
                    preset_loader=lambda a, n: v2_presets[(a, n)],
                    app_manifest_loader=lambda name: None if name == "policy-app" else _manifest_loader(name),
                    migration_spec=self._SPEC,
                )

            # Fails closed when migration_spec is missing for repo v2 config
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.load_config(
                    repo_root,
                    now=NOW,
                    preset_loader=lambda a, n: v2_presets[(a, n)],
                    app_manifest_loader=_manifest_loader,
                )

    def test_gate2_preset_hooks_without_app_and_override_expiry_enforcement(self) -> None:
        manifests = {
            **_MANIFESTS,
            "test-writer": {"provides": ["reviewer", "hooks"], "priority": 30},
            "executors": {"provides": ["reviewer", "hooks"], "priority": 40},
            "self-review": {"provides": ["hooks"], "priority": 45},
            "pr-auto-assign": {"provides": ["hooks"], "priority": 46},
            "auto-review": {"provides": ["reviewer"], "priority": 55},
        }
        presets = {
            ("official", "agent-devcontainers-github"): {
                "version": 3,
                "apps": {"ws": {"app": "ws-app"}, "forge": {"app": "forge-app"}},
            },
            ("official", "strict-code-gates"): {
                "version": 3,
                "tags": ["strict", "ci", "lint", "tasks", "gates", "test-writer"],
                "apps": {
                    "ci": {"app": "check-app", "require_ci": True},
                    "lint": {"app": "check-app", "require_lint": True},
                    "diff-budget": {"app": "budget-app"},
                    "pr-policy": {"app": "policy-app", "merge_policy": "auto", "max_review_rejections": 3},
                    "test-writer": {
                        "hooks": [
                            {"id": "test-writer-run", "stage": "open_pr", "when": "before", "mode": "sync", "action": "run"},
                            {"id": "test-writer-verify", "stage": "open_pr", "when": "after", "mode": "sync", "action": "verify"},
                        ]
                    },
                },
            },
            ("personal", "owner-strict"): {
                "version": 3,
                "presets": [
                    {"app": "official", "name": "agent-devcontainers-github"},
                    {"app": "official", "name": "strict-code-gates"},
                ],
                "apps": {
                    "issues": {"app": "tracker-app"},
                    "auto-review": {},
                    "self-review": {
                        "hooks": [
                            {"id": "self-review-open-pr", "stage": "open_pr", "when": "before", "mode": "sync", "action": "run", "options": {"require_clean": True}}
                        ]
                    },
                    "pr-auto-assign": {
                        "hooks": [
                            {"id": "pr-auto-assign", "stage": "open_pr", "when": "after", "mode": "sync", "action": "assign", "options": {"assignees": ["octocat"]}}
                        ]
                    },
                },
            },
        }
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = cfg_mod.parse_config(
                {"version": 3, "kind": "repo", "repo": "acme/example", "presets": [{"app": "personal", "name": "owner-strict"}]},
                root,
                now=NOW,
                preset_loader=lambda a, n: presets[(a, n)],
                app_manifest_loader=manifests.get,
            )
            by_id = {b.id: b for b in cfg.apps}
            self.assertEqual([(h.id, h.app) for h in by_id["test-writer"].hooks], [("test-writer-run", "test-writer"), ("test-writer-verify", "test-writer")])
            self.assertEqual([(h.id, h.app) for h in by_id["self-review"].hooks], [("self-review-open-pr", "self-review")])
            self.assertEqual([(h.id, h.app) for h in by_id["pr-auto-assign"].hooks], [("pr-auto-assign", "pr-auto-assign")])

            # Weakening overrides scoped by pr or task without session_sha256 must require expires_at.
            for scope in ({"repo": "acme/example", "pr": 10}, {"repo": "acme/example", "task": "LIN-42"}):
                bad_raw = _v3_repo_config(
                    overrides=[
                        {
                            "id": "ovr-no-exp",
                            "scope": scope,
                            "apps": {"budget": {"max_prod_lines": 9999}},
                            "reason": "bypass without expiry",
                        }
                    ]
                )
                with self.subTest(scope=scope), self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.parse_config(bad_raw, root, now=NOW, require_unexpired=True, app_manifest_loader=_manifest_loader)

            # Non-weakening repo-scoped override may omit expires_at.
            ok_raw = _v3_repo_config(
                overrides=[
                    {
                        "id": "ovr-tighten",
                        "scope": {"repo": "acme/example", "pr": 10},
                        "apps": {"budget": {"max_prod_lines": 200}},
                        "reason": "tighter budget",
                    }
                ]
            )
            ok_cfg = cfg_mod.parse_config(ok_raw, root, now=NOW, require_unexpired=True, app_manifest_loader=_manifest_loader)
            self.assertIsNone(ok_cfg.overrides[0].expires_at)

    def test_gate2_migration_presets_docs_only_and_allow_commit_status(self) -> None:
        presets = {
            ("org", "with-tracker"): {
                "version": 3,
                "apps": {"ws": {"app": "ws-app"}, "forge": {"app": "forge-app"}, "issues": {"app": "tracker-app"}},
            }
        }
        # Preset-backed and inherited v2 repo configs with omitted trackers migrate without tracker error.
        for extra in ({"presets": [{"app": "org", "name": "with-tracker"}]}, {"inherit": True}):
            v2_preset_backed = {
                "version": 2,
                "kind": "repo",
                "forge": {"repo": "acme/app"},
                **extra,
            }
            v3 = migrate_config_dict(v2_preset_backed, spec=self._SPEC)
            self.assertNotIn("roles", v3)

        with tempfile.TemporaryDirectory() as td:
            v3_p = migrate_config_dict(
                {"version": 2, "kind": "repo", "presets": [{"app": "org", "name": "with-tracker"}], "forge": {"repo": "acme/app"}},
                spec=self._SPEC,
            )
            parsed = cfg_mod.parse_config(v3_p, Path(td), now=NOW, preset_loader=lambda a, n: presets[(a, n)], app_manifest_loader=_manifest_loader)
            self.assertTrue(any(b.id == "issues" and b.enabled for b in parsed.apps))

            # Top-level docs_only: true does not inject uninstalled docs_disable_apps, but disables ci/lint cleanly.
            v2_docs = {
                "version": 2,
                "kind": "repo",
                "workspace": {"kind": "old-ws"},
                "forge": {"kind": "old-forge", "repo": "acme/docs"},
                "trackers": [{"kind": "old-tracker"}],
                "gates": {"docs_only": True},
            }
            v3_docs = migrate_config_dict(v2_docs, spec=self._SPEC)
            self.assertNotIn("tw-app", v3_docs["apps"])
            self.assertNotIn("exec-app", v3_docs["apps"])
            self.assertEqual(v3_docs["apps"]["ci"], {"app": "check-app", "enabled": False})
            self.assertEqual(v3_docs["apps"]["lint"], {"app": "check-app", "enabled": False})
            parsed_docs = cfg_mod.parse_config(v3_docs, Path(td), now=NOW, app_manifest_loader=_manifest_loader)
            self.assertFalse(next(b for b in parsed_docs.apps if b.id == "ci").enabled)

            # Top-level docs_only: true disables configured apps when already present via hooks.
            v2_docs_hooks = {
                **v2_docs,
                "hooks": [{"id": "tw-run", "stage": "open_pr", "when": "before", "mode": "sync", "app": "tw-app", "action": "run"}],
            }
            v3_docs_hooks = migrate_config_dict(v2_docs_hooks, spec=self._SPEC)
            self.assertFalse(v3_docs_hooks["apps"]["tw-app"]["enabled"])
            self.assertNotIn("exec-app", v3_docs_hooks["apps"])

        # allow_commit_status in delta (path_rules / overrides) propagates to both ci and lint.
        v2_delta = {
            "version": 2,
            "kind": "repo",
            "workspace": {"kind": "old-ws"},
            "forge": {"kind": "old-forge", "repo": "acme/app"},
            "trackers": [{"kind": "old-tracker"}],
            "path_rules": [{"name": "cs-rule", "when_all_files_match": ["docs/**"], "gates": {"allow_commit_status": True}}],
            "overrides": [{"id": "cs-ovr", "scope": {"repo": "acme/app", "pr": 3}, "gates": {"allow_commit_status": True}, "reason": "cs", "expires_at": _iso(timedelta(hours=1))}],
        }
        v3_delta = migrate_config_dict(v2_delta, spec=self._SPEC)
        self.assertEqual(v3_delta["path_rules"][0]["apps"]["ci"], {"allow_commit_status": True})
        self.assertEqual(v3_delta["path_rules"][0]["apps"]["lint"], {"allow_commit_status": True})
        self.assertEqual(v3_delta["overrides"][0]["apps"]["ci"], {"allow_commit_status": True})
        self.assertEqual(v3_delta["overrides"][0]["apps"]["lint"], {"allow_commit_status": True})

    def test_migration_spec_legacy_flag_disables_generic_and_no_hardcoded_docs_only(self) -> None:
        self.assertEqual(MigrationSpec().legacy_flag_disables, {})

        base_spec = MigrationSpec(ci_app="check-app", size_app="budget-app", policy_app="policy-app")
        no_hardcode_v2 = {
            "version": 2,
            "kind": "repo",
            "workspace": {"kind": "ws-app"},
            "forge": {"kind": "forge-app", "repo": "acme/app"},
            "trackers": [{"kind": "tracker-app"}],
            "path_rules": [{"name": "docs", "when_all_files_match": ["docs/**"], "gates": {"docs_only": True}}],
        }
        no_hardcode_v3 = migrate_config_dict(no_hardcode_v2, spec=base_spec)
        self.assertNotIn("apps", no_hardcode_v3["path_rules"][0])
        self.assertNotIn("roles", no_hardcode_v3["path_rules"][0])

        gen_spec = MigrationSpec(
            ci_app="check-app",
            size_app="budget-app",
            policy_app="policy-app",
            legacy_flag_disables={"fast_track": (("ci", "sec-app"), ("tracker",))},
        )
        v2_gen = {
            "version": 2,
            "kind": "repo",
            "workspace": {"kind": "ws-app"},
            "forge": {"kind": "forge-app", "repo": "acme/app"},
            "trackers": [{"kind": "tracker-app"}],
            "gates": {"fast_track": True},
            "path_rules": [
                {"name": "fast-on", "when_all_files_match": ["docs/**"], "gates": {"fast_track": True}},
                {"name": "fast-off", "when_all_files_match": ["src/**"], "gates": {"fast_track": False}},
            ],
            "overrides": [
                {
                    "id": "o-ft",
                    "scope": {"repo": "acme/app", "pr": 5},
                    "gates": {"fast_track": True},
                    "reason": "fast",
                    "expires_at": _iso(timedelta(hours=1)),
                }
            ],
        }
        v3_gen = migrate_config_dict(v2_gen, spec=gen_spec)
        self.assertFalse(v3_gen["apps"]["ci"]["enabled"])
        self.assertNotIn("sec-app", v3_gen["apps"])
        self.assertEqual(v3_gen["roles"]["tracker"], {"enabled": False})
        self.assertEqual(v3_gen["path_rules"][0]["apps"], {"ci": {"enabled": False}, "sec-app": {"enabled": False}})
        self.assertEqual(v3_gen["path_rules"][0]["roles"], {"tracker": {"enabled": False}})
        self.assertNotIn("apps", v3_gen["path_rules"][1])
        self.assertNotIn("roles", v3_gen["path_rules"][1])
        self.assertEqual(v3_gen["overrides"][0]["apps"], {"ci": {"enabled": False}, "sec-app": {"enabled": False}})
        self.assertEqual(v3_gen["overrides"][0]["roles"], {"tracker": {"enabled": False}})

        v2_gen_hooks = {
            **v2_gen,
            "hooks": [{"id": "sec-h", "stage": "open_pr", "when": "before", "mode": "sync", "app": "sec-app", "action": "scan"}],
        }
        v3_gen_hooks = migrate_config_dict(v2_gen_hooks, spec=gen_spec)
        self.assertFalse(v3_gen_hooks["apps"]["sec-app"]["enabled"])

        bad_flag_v2 = {
            **no_hardcode_v2,
            "gates": {"fast_track": "yes"},
        }
        with self.assertRaises(cfg_mod.ConfigError):
            migrate_config_dict(bad_flag_v2, spec=gen_spec)


if __name__ == "__main__":
    unittest.main()
