"""Tests for workspace repos key validation, child entry validation, and gate_config_set output."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from core import config as cfg_mod, mcp_engine

NOW = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)


def _valid_workspace_config(repos: dict | None = None, **extra: object) -> dict:
    base: dict = {
        "version": 1,
        "kind": "workspace",
        "workspace": {"kind": "local-worktree"},
        "forge": {"kind": "github", "default_branch": "main"},
        "gates": {"ci_required": True, "linter_required": True},
        "repos": repos
        if repos is not None
        else {
            "platform/crm": {
                "forge": {"repo": "acme/crm"},
                "gates": {"linter_required": False},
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
                    payload = _valid_workspace_config(repos={bad_key: {"forge": {"repo": "acme/crm"}}})
                    with self.assertRaises(cfg_mod.ConfigError) as ctx:
                        cfg_mod.parse_config(payload, ws, now=NOW)
                    self.assertEqual(ctx.exception.code, "CONFIG_ERROR")

                    with self.assertRaises(cfg_mod.ConfigError) as ctx_w:
                        cfg_mod.write_config(ws, payload, now=NOW)
                    self.assertEqual(ctx_w.exception.code, "CONFIG_ERROR")
                    self.assertFalse((ws / ".delivery-gate" / "config.json").exists())

                    srv = mcp_engine.McpServer(mode="rw", project_root=ws)
                    res = srv.call_tool("gate_config_set", {"project_root": str(ws), "config": payload})
                    self.assertFalse(res["ok"])
                    self.assertEqual(res["code"], "CONFIG_ERROR")
                    self.assertFalse((ws / ".delivery-gate" / "config.json").exists())

    def test_rejects_invalid_child_entries_without_writing_to_disk(self) -> None:
        bad_entries = (
            ("non_mapping_str", "not-a-dict"),
            ("non_mapping_list", ["invalid"]),
            ("missing_forge_repo", {"gates": {"ci_required": False}}),
            ("bad_forge_repo", {"forge": {"repo": "no-slash"}}),
            ("unknown_gate_key", {"forge": {"repo": "acme/crm"}, "gates": {"unknown_gate": True}}),
            ("bad_gate_type", {"forge": {"repo": "acme/crm"}, "gates": {"ci_required": "yes"}}),
            ("nested_kind", {"kind": "workspace", "forge": {"repo": "acme/crm"}}),
            ("nested_repos", {"repos": {}, "forge": {"repo": "acme/crm"}}),
            ("nested_inherit", {"inherit": True, "forge": {"repo": "acme/crm"}}),
            ("v1_child_hooks", {"forge": {"repo": "acme/crm"}, "hooks": []}),
            ("v1_child_presets", {"forge": {"repo": "acme/crm"}, "presets": []}),
        )
        for label, entry in bad_entries:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    ws = Path(tmp) / "ws"
                    ws.mkdir()
                    payload = _valid_workspace_config(repos={"platform/crm": entry})
                    with self.assertRaises(cfg_mod.ConfigError) as ctx:
                        cfg_mod.parse_config(payload, ws, now=NOW)
                    self.assertEqual(ctx.exception.code, "CONFIG_ERROR")

                    with self.assertRaises(cfg_mod.ConfigError):
                        cfg_mod.write_config(ws, payload, now=NOW)
                    self.assertFalse((ws / ".delivery-gate" / "config.json").exists())

    def test_accepts_valid_nested_repos_key_and_v2_presets(self) -> None:
        presets = {
            ("team", "base"): {
                "workspace": {"kind": "local-worktree"},
                "forge": {"kind": "github", "default_branch": "main"},
                "gates": {"ci_required": True},
            },
            ("team", "crm"): {
                "gates": {"task_required": True},
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            payload = {
                "version": 2,
                "kind": "workspace",
                "presets": [{"app": "team", "name": "base"}],
                "repos": {
                    "platform/crm": {
                        "presets": [{"app": "team", "name": "crm"}],
                        "forge": {"repo": "acme/crm"},
                    },
                    "org_1/sub-svc.v2": {
                        "forge": {"repo": "acme/sub-svc"},
                    },
                },
            }
            cfg = cfg_mod.write_config(ws, payload, now=NOW, preset_loader=lambda a, n: presets[(a, n)])
            self.assertEqual(cfg.kind, "workspace")
            self.assertEqual(cfg.workspace.kind, "local-worktree")
            self.assertTrue((ws / ".delivery-gate" / "config.json").is_file())

            # Child preset referencing an invalid gate fails before write
            bad_presets = {**presets, ("team", "bad"): {"gates": {"merge_policy": "invalid"}}}
            ws_bad = Path(tmp) / "ws-bad"
            ws_bad.mkdir()
            bad_payload = {
                **payload,
                "repos": {
                    "platform/crm": {
                        "presets": [{"app": "team", "name": "bad"}],
                        "forge": {"repo": "acme/crm"},
                    }
                },
            }
            with self.assertRaises(cfg_mod.ConfigError):
                cfg_mod.write_config(ws_bad, bad_payload, now=NOW, preset_loader=lambda a, n: bad_presets[(a, n)])
            self.assertFalse((ws_bad / ".delivery-gate" / "config.json").exists())

    def test_gate_config_set_returns_written_repos_for_workspace_and_preserves_repo_response(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            ws.mkdir()
            ws_payload = _valid_workspace_config(
                repos={
                    "platform/crm": {
                        "forge": {"repo": "acme/crm"},
                        "gates": {"linter_required": False},
                    },
                    "api": {
                        "forge": {"repo": "acme/api"},
                    },
                }
            )
            srv = mcp_engine.McpServer(mode="rw", project_root=ws)
            res = srv.call_tool("gate_config_set", {"project_root": str(ws), "config": ws_payload})
            self.assertTrue(res["ok"])
            self.assertEqual(res["project_root"], str(ws))
            self.assertEqual(res["config"]["kind"], "workspace")
            self.assertEqual(res["config"]["workspace"]["kind"], "local-worktree")
            self.assertEqual(res["config"]["repos"], ws_payload["repos"])
            stored = json.loads((ws / ".delivery-gate" / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(stored["repos"], ws_payload["repos"])

            # Existing repo config response remains unchanged and omits repos
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            repo_payload = {
                "version": 1,
                "kind": "repo",
                "workspace": {"kind": "local-worktree"},
                "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
            }
            repo_srv = mcp_engine.McpServer(mode="rw", project_root=repo_dir)
            repo_res = repo_srv.call_tool("gate_config_set", {"project_root": str(repo_dir), "config": repo_payload})
            self.assertTrue(repo_res["ok"])
            self.assertEqual(repo_res["config"]["kind"], "repo")
            self.assertEqual(repo_res["config"]["forge"]["repo"], "acme/example")
            self.assertNotIn("repos", repo_res["config"])


if __name__ == "__main__":
    unittest.main()
