"""Tests verifying v3-only config/preset enforcement and config migrate removal."""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import config as cfg_mod, mcp_engine as mcp
from runtime import cli, cli_env, marketplace as mkt

_MANIFESTS: dict[str, dict[str, object]] = {
    "ws-app": {"provides": ["workspace"], "singleton": True, "priority": 50},
    "forge-app": {"provides": ["forge"], "singleton": True, "priority": 60},
}


class V3OnlyConfigTests(unittest.TestCase):
    def test_v1_and_v2_configs_and_presets_rejected_with_config_error(self) -> None:
        self.assertEqual(cfg_mod.SUPPORTED_VERSIONS, (3,))
        for ver in (1, 2):
            with self.assertRaises(cfg_mod.ConfigError) as cfg_err:
                cfg_mod.parse_config(
                    {
                        "version": ver,
                        "kind": "repo",
                        "workspace": {"kind": "ws-app"},
                        "forge": {"kind": "forge-app", "repo": "acme/demo"},
                    },
                    Path("/tmp/demo"),
                    app_manifest_loader=_MANIFESTS.get,
                )
            self.assertEqual(cfg_err.exception.code, "CONFIG_ERROR")

            with self.assertRaises(cfg_mod.ConfigError) as preset_err:
                cfg_mod.parse_config(
                    {
                        "version": 3,
                        "kind": "repo",
                        "repo": "acme/demo",
                        "presets": [{"app": "official", "name": "legacy"}],
                        "apps": {"ws": {"app": "ws-app"}, "forge": {"app": "forge-app"}},
                    },
                    Path("/tmp/demo"),
                    preset_loader=lambda _a, _n, _v=ver: {"version": _v, "gates": {"ci_required": False}},
                    app_manifest_loader=_MANIFESTS.get,
                )
            self.assertEqual(preset_err.exception.code, "CONFIG_ERROR")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            for ver in (1, 2):
                pfile = root / f"preset_v{ver}.json"
                pfile.write_text(json.dumps({"version": ver, "presets": []}), encoding="utf-8")
                with self.assertRaises(mkt.MarketplaceError) as imp_err:
                    mkt.preset_import(home, pfile, name=f"legacy-v{ver}")
                self.assertEqual(imp_err.exception.code, "CONFIG_ERROR")

    def test_config_migrate_subcommand_rejected_and_v3_mcp_works_without_migration_spec(self) -> None:
        self.assertFalse(hasattr(cli_env, "build_migration_spec"))
        self.assertFalse(hasattr(mkt, "migration_spec_from_entries"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, repo = root / "home", root / "repo"
            repo.mkdir()
            env = {
                **os.environ,
                "DELIVERY_GATE_HOME": str(home),
                "PR_GATE_STATE_DIR": str(root / "state"),
            }
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, env, clear=True):
                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                    rc = cli.main(["config", "migrate", "--project-root", str(repo), "--json"])
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(out_buf.getvalue())["code"], "INVALID_ARGS")

            rw = mcp.McpServer(mode="rw", project_root=repo, app_manifest_loader=_MANIFESTS.get)
            ro = mcp.McpServer(mode="ro", project_root=repo, app_manifest_loader=_MANIFESTS.get)
            bad = rw.call_tool(
                "gate_config_set",
                {"config": {"version": 2, "kind": "repo", "forge": {"kind": "forge-app", "repo": "acme/demo"}}},
            )
            self.assertFalse(bad["ok"])
            self.assertEqual(bad["code"], "CONFIG_ERROR")

            ok_set = rw.call_tool(
                "gate_config_set",
                {
                    "config": {
                        "version": 3,
                        "kind": "repo",
                        "repo": "acme/demo",
                        "apps": {"ws": {"app": "ws-app"}, "forge": {"app": "forge-app"}},
                    }
                },
            )
            self.assertTrue(ok_set["ok"])
            ok_get = ro.call_tool("gate_config_get", {})
            self.assertTrue(ok_get["ok"])
            self.assertEqual(ok_get["config"]["version"], 3)

    def test_config_migrate_module_deleted(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        self.assertFalse((repo_root / "core" / "config_migrate.py").exists())
        with self.assertRaises(ModuleNotFoundError):
            importlib.import_module("core.config_migrate")


if __name__ == "__main__":
    unittest.main()
