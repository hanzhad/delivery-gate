"""Tests for workspace repos key validation, child entry validation, and gate_config_set output."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from core import config as cfg_mod, mcp_engine
from core.config_migrate import MigrationSpec, migrate_config_dict
from runtime import cli_env
from tests._helpers import install_fake_app

NOW = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
_MANIFESTS: dict[str, dict[str, object]] = {
    "local-worktree": {"provides": ["workspace"], "singleton": True, "priority": 50},
    "github": {"provides": ["forge"], "singleton": True, "priority": 60},
    "tracker-app": {"provides": ["tracker"], "priority": 80},
    "check-run": {
        "provides": ["reviewer"],
        "priority": 20,
        "migration": {"legacy_role": "reviewer", "gate_keys": ["ci", "lint"], "flag_disables": {"docs_only": ["ci", "lint"]}},
    },
    "diff-budget": {
        "provides": ["reviewer", "hooks"],
        "priority": 10,
        "migration": {"legacy_role": "reviewer", "gate_keys": ["size"], "flag_disables": {"docs_only": ["diff-budget"]}},
    },
    "pr-policy": {
        "provides": ["reviewer", "hooks"],
        "priority": 950,
        "run_last": True,
        "evaluates_on_findings": True,
        "migration": {
            "legacy_role": "reviewer",
            "gate_keys": ["merge_policy"],
            "gate_key_aliases": {"max_auto_review_rejections": "max_review_rejections"},
        },
    },
}
_MF_LDR = lambda name: _MANIFESTS.get(name)
_MSPEC = MigrationSpec(ci_app="check-run", size_app="diff-budget", policy_app="pr-policy")


def _valid_workspace_config(repos: dict | None = None, **extra: object) -> dict:
    base: dict = {
        "version": 3,
        "kind": "workspace",
        "apps": {
            "ws": {"app": "local-worktree"},
            "forge": {"app": "github"},
        },
        "repos": repos
        if repos is not None
        else {
            "platform/crm": {
                "repo": "acme/crm",
                "apps": {"ci": {"app": "check-run", "require_lint": False}},
            }
        },
    }
    base.update(extra)
    return base


class WorkspaceConfigValidationTests(unittest.TestCase):
    def test_rejects_malformed_repos_keys_without_writing(self) -> None:
        bad_keys = (
            '"platform/crm"',
            "'platform/crm'",
            "platform crm",
            " crm",
            "crm ",
            " ",
            "",
            "a//b",
            "/platform/crm",
            "platform/crm/",
            "/",
            ".",
            "..",
            "a/./b",
            "a/../b",
            r"platform\crm",
        )
        for bad_key in bad_keys:
            with self.subTest(bad_key=bad_key):
                with tempfile.TemporaryDirectory() as tmp:
                    ws = Path(tmp) / "ws"
                    ws.mkdir()
                    payload = _valid_workspace_config(repos={bad_key: {"repo": "acme/crm"}})
                    with self.assertRaises(cfg_mod.ConfigError) as ctx:
                        cfg_mod.parse_config(payload, ws, now=NOW, app_manifest_loader=_MF_LDR)
                    self.assertEqual(ctx.exception.code, "CONFIG_ERROR")

                    with self.assertRaises(cfg_mod.ConfigError) as ctx_w:
                        cfg_mod.write_config(ws, payload, now=NOW, app_manifest_loader=_MF_LDR)
                    self.assertEqual(ctx_w.exception.code, "CONFIG_ERROR")
                    self.assertFalse((ws / ".delivery-gate" / "config.json").exists())

                    srv = mcp_engine.McpServer(mode="rw", project_root=ws, app_manifest_loader=_MF_LDR)
                    res = srv.call_tool("gate_config_set", {"project_root": str(ws), "config": payload})
                    self.assertFalse(res["ok"])
                    self.assertEqual(res["code"], "CONFIG_ERROR")
                    self.assertFalse((ws / ".delivery-gate" / "config.json").exists())

    def test_rejects_invalid_child_entries_without_writing_to_disk(self) -> None:
        bad_entries = (
            ("non_mapping_str", "not-a-dict"),
            ("non_mapping_list", ["invalid"]),
            ("missing_repo", {"apps": {"ci": {"app": "check-run", "require_ci": False}}}),
            ("bad_repo", {"repo": "no-slash"}),
            ("unknown_app", {"repo": "acme/crm", "apps": {"unknown_app": {}}}),
            ("bad_enabled_type", {"repo": "acme/crm", "apps": {"ci": {"app": "check-run", "enabled": "yes"}}}),
            ("nested_kind", {"kind": "workspace", "repo": "acme/crm"}),
            ("nested_repos", {"repos": {}, "repo": "acme/crm"}),
            ("nested_inherit", {"inherit": True, "repo": "acme/crm"}),
            ("legacy_gates", {"repo": "acme/crm", "gates": {}}),
            ("bad_presets", {"repo": "acme/crm", "presets": {}}),
        )
        for label, entry in bad_entries:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    ws = Path(tmp) / "ws"
                    ws.mkdir()
                    payload = _valid_workspace_config(repos={"platform/crm": entry})
                    with self.assertRaises(cfg_mod.ConfigError) as ctx:
                        cfg_mod.parse_config(payload, ws, now=NOW, app_manifest_loader=_MF_LDR)
                    self.assertEqual(ctx.exception.code, "CONFIG_ERROR")

                    with self.assertRaises(cfg_mod.ConfigError):
                        cfg_mod.write_config(ws, payload, now=NOW, app_manifest_loader=_MF_LDR)
                    self.assertFalse((ws / ".delivery-gate" / "config.json").exists())

    def test_accepts_valid_nested_repos_key_and_v3_presets(self) -> None:
        presets = {
            ("team", "base"): {
                "version": 3,
                "apps": {
                    "ws": {"app": "local-worktree"},
                    "forge": {"app": "github"},
                    "issues": {"app": "tracker-app"},
                    "ci": {"app": "check-run", "require_ci": True},
                },
            },
            ("team", "crm"): {
                "version": 3,
                "apps": {"policy": {"app": "pr-policy", "merge_policy": "auto"}},
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            payload = {
                "version": 3,
                "kind": "workspace",
                "presets": [{"app": "team", "name": "base"}],
                "repos": {
                    "platform/crm": {
                        "presets": [{"app": "team", "name": "crm"}],
                        "repo": "acme/crm",
                    },
                    "org_1/sub-svc.v2": {
                        "repo": "acme/sub-svc",
                    },
                },
            }
            cfg = cfg_mod.write_config(
                ws,
                payload,
                now=NOW,
                preset_loader=lambda a, n: presets[(a, n)],
                app_manifest_loader=_MF_LDR,
            )
            self.assertEqual(cfg.kind, "workspace")
            self.assertEqual(next(b for b in cfg.apps if "workspace" in b.provides).app, "local-worktree")
            self.assertTrue((ws / ".delivery-gate" / "config.json").is_file())

            # Child preset referencing an unknown app fails before write
            bad_presets = {**presets, ("team", "bad"): {"version": 3, "apps": {"unknown": {}}}}
            ws_bad = Path(tmp) / "ws-bad"
            ws_bad.mkdir()
            bad_payload = {
                **payload,
                "repos": {
                    "platform/crm": {
                        "presets": [{"app": "team", "name": "bad"}],
                        "repo": "acme/crm",
                    }
                },
            }
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.write_config(
                    ws_bad,
                    bad_payload,
                    now=NOW,
                    preset_loader=lambda a, n: bad_presets[(a, n)],
                    app_manifest_loader=_MF_LDR,
                )
            self.assertFalse((ws_bad / ".delivery-gate" / "config.json").exists())

    def test_gate_config_set_returns_written_repos_for_workspace_and_preserves_repo_response(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            ws_payload = _valid_workspace_config(
                repos={
                    "platform/crm": {
                        "repo": "acme/crm",
                        "apps": {"ci": {"app": "check-run", "require_lint": False}},
                    },
                    "api": {
                        "repo": "acme/api",
                    },
                }
            )
            srv = mcp_engine.McpServer(mode="rw", project_root=ws, app_manifest_loader=_MF_LDR)
            res = srv.call_tool("gate_config_set", {"project_root": str(ws), "config": ws_payload})
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["project_root"], str(ws))
            self.assertEqual(res["config"]["kind"], "workspace")
            self.assertEqual(res["config"]["apps"]["ws"]["app"], "local-worktree")
            self.assertEqual(res["config"]["repos"], ws_payload["repos"])
            stored = json.loads((ws / ".delivery-gate" / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(stored["repos"], ws_payload["repos"])

            # Existing repo config response remains unchanged and omits repos
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            repo_payload = {
                "version": 3,
                "kind": "repo",
                "repo": "acme/example",
                "default_branch": "main",
                "apps": {"ws": {"app": "local-worktree"}, "forge": {"app": "github"}},
            }
            repo_srv = mcp_engine.McpServer(mode="rw", project_root=repo_dir, app_manifest_loader=_MF_LDR)
            repo_res = repo_srv.call_tool("gate_config_set", {"project_root": str(repo_dir), "config": repo_payload})
            self.assertTrue(repo_res["ok"], repo_res)
            self.assertEqual(repo_res["config"]["kind"], "repo")
            self.assertEqual(repo_res["config"]["repo"], "acme/example")
            self.assertNotIn("repos", repo_res["config"])

    def test_v2_workspace_migration_uses_manifest_metadata(self) -> None:
        from runtime import trust
        import hashlib

        def _install_with_migration(home: Path, name: str, provides: list[str], migration: dict[str, object]) -> None:
            install_fake_app(home, name, provides)
            ap = home / "apps" / name / "app.json"
            trust.clear_readonly(ap)
            mf = json.loads(ap.read_text(encoding="utf-8"))
            mf["migration"] = migration
            raw = json.dumps(mf, sort_keys=True).encode("utf-8")
            ap.write_bytes(raw)
            trust.set_readonly(ap)
            sh = hashlib.sha256(raw).hexdigest()
            trust.update_apps_lock(home, lambda d: d["apps"][name]["files"].__setitem__("app.json", sh))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, ws = root / "home", root / "ws"
            ws.mkdir()
            _install_with_migration(home, "custom-ws", ["workspace"], {})
            _install_with_migration(home, "custom-forge", ["forge"], {})
            _install_with_migration(
                home,
                "custom-ci",
                ["reviewer"],
                {"legacy_role": "reviewer", "gate_keys": ["ci", "lint"], "flag_disables": {"fast_docs": ["ci", "lint"]}},
            )
            _install_with_migration(
                home,
                "custom-size",
                ["reviewer"],
                {"legacy_role": "reviewer", "gate_keys": ["size"], "flag_disables": {"fast_docs": ["custom-size"]}},
            )
            _install_with_migration(
                home,
                "custom-policy",
                ["reviewer"],
                {
                    "legacy_role": "reviewer",
                    "gate_keys": ["merge_policy"],
                    "gate_key_aliases": {"max_custom_rejections": "max_review_rejections"},
                },
            )
            ms = cli_env.build_migration_spec(home)
            self.assertEqual(ms.ci_app, "custom-ci")
            self.assertEqual(ms.size_app, "custom-size")
            self.assertEqual(ms.policy_app, "custom-policy")
            self.assertEqual(ms.gate_key_aliases.get("max_custom_rejections"), "max_review_rejections")

            v2_ws = {
                "version": 2,
                "kind": "workspace",
                "workspace": {"kind": "custom-ws"},
                "forge": {"kind": "custom-forge"},
                "repos": {
                    "platform/crm": {
                        "forge": {"repo": "acme/crm"},
                        "gates": {"ci_required": True, "size": {"max_prod_lines": 400}, "max_custom_rejections": 2},
                        "path_rules": [{"name": "docs", "when_all_files_match": ["docs/**"], "gates": {"fast_docs": True}}],
                    }
                },
            }
            v3_ws = migrate_config_dict(v2_ws, spec=ms, is_preset=False)
            crm = v3_ws["repos"]["platform/crm"]
            self.assertEqual(crm["repo"], "acme/crm")
            self.assertEqual(crm["apps"]["ci"], {"app": "custom-ci", "require_ci": True})
            self.assertEqual(crm["apps"]["custom-size"], {"max_prod_lines": 400})
            self.assertEqual(crm["apps"]["custom-policy"], {"max_review_rejections": 2})
            self.assertEqual(crm["path_rules"][0]["apps"]["ci"], {"enabled": False})
            self.assertEqual(crm["path_rules"][0]["apps"]["custom-size"], {"enabled": False})


if __name__ == "__main__":
    unittest.main()
