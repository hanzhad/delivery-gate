"""Tests for preset tags validation and catalog search/show CLI."""
from __future__ import annotations

import contextlib
import io
import io
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import config as cfg_mod
from runtime import catalog, cli, marketplace as mkt


def _jb(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")


class _FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *_args: object) -> None:
        return None


def _build_official_catalog() -> tuple[dict[str, bytes], list[str], str]:
    base = "https://example.test/official/"
    idx_url = base + "index.json"
    requested: list[str] = []
    index_bytes = _jb({
        "schema": 1,
        "apps": {
            "agent-devcontainers-orchestrator": {
                "version": "1.2.0",
                "aliases": ["agent-devcontainers"],
                "provides": ["workspace", "guard"],
                "summary": "Isolated devcontainer slot workspace",
                "tags": ["docker", "workspace", "isolation"],
                "prerequisites": ["docker"],
                "readme": "apps/agent-devcontainers-orchestrator/docs/GUIDE.md",
            },
            "github": {
                "version": "1.1.0",
                "provides": ["forge", "guard"],
                "summary": "GitHub forge and guard",
                "tags": ["git", "forge"],
                "prerequisites": ["gh"],
            },
            "github-issues": {
                "version": "1.0.0",
                "provides": ["tracker"],
                "summary": "GitHub Issues task tracker",
                "tags": ["git", "tracker"],
                "prerequisites": ["gh"],
            },
            "claude-code": {
                "version": "1.0.0",
                "provides": ["harness"],
                "summary": "Claude Code harness",
                "tags": ["ide", "harness"],
            },
            "cursor": {
                "version": "1.0.0",
                "provides": ["harness"],
                "summary": "Cursor harness",
                "tags": ["ide", "harness"],
            },
            "check-run": {
                "version": "1.0.0",
                "provides": ["reviewer"],
                "summary": "Check-run CI/lint reviewer",
                "tags": ["ci", "reviewer"],
            },
            "diff-budget": {
                "version": "1.0.0",
                "provides": ["reviewer", "hooks"],
                "summary": "Diff size budget policy",
                "tags": ["size", "policy"],
            },
            "pr-policy": {
                "version": "1.0.0",
                "provides": ["reviewer", "hooks"],
                "summary": "PR merge policy and circuit breaker",
                "tags": ["policy", "merge"],
            },
            "shared-name": {
                "version": "0.1.0",
                "provides": ["hooks"],
                "summary": "App sharing name with preset",
                "tags": ["shared"],
            },
        },
        "presets": {
            "python-std": {
                "version": "2.0.0",
                "summary": "Standard Python delivery gates",
                "tags": ["python", "ci"],
                "requires_apps": ["agent-devcontainers-orchestrator", "github", "github-issues", "check-run", "diff-budget", "pr-policy"],
                "prerequisites": ["python3"],
            },
            "shared-name": {
                "version": "0.2.0",
                "summary": "Preset sharing name with app",
                "tags": ["shared", "preset-only"],
                "requires_apps": ["github"],
                "readme": "presets/custom-shared.md",
            },
        },
    })
    routes = {
        idx_url: index_bytes,
        base + "apps/agent-devcontainers-orchestrator/docs/GUIDE.md": b"# Agent Devcontainers Orchestrator\n\nCustom README.\n",
        base + "apps/github/README.md": b"# GitHub App\n\nDefault app README.\n",
        base + "apps/github-issues/README.md": b"# GitHub Issues App\n\nTracker README.\n",
        base + "apps/claude-code/README.md": b"# Claude Code\n",
        base + "apps/cursor/README.md": b"# Cursor\n",
        base + "apps/check-run/README.md": b"# Check Run\n",
        base + "apps/diff-budget/README.md": b"# Diff Budget\n",
        base + "apps/pr-policy/README.md": b"# PR Policy\n",
        base + "apps/shared-name/README.md": b"# Shared App\n",
        base + "presets/python-std/README.md": b"# Python Standard\n\nDefault preset README.\n",
        base + "presets/custom-shared.md": b"# Shared Preset\n",
    }
    return routes, requested, idx_url


def _http_for(routes: dict[str, bytes], requested: list[str]):
    def _get(req, timeout: float = 30.0):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        requested.append(url)
        if url not in routes:
            raise RuntimeError(f"404 {url}")
        return _FakeResponse(routes[url])
    return _get


def _tar_bytes(rel: str, content: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo(rel)
        ti.size = len(content)
        tf.addfile(ti, io.BytesIO(content))
    return buf.getvalue()


def _build_private_runner() -> tuple[object, list[str]]:
    fetched: list[str] = []
    priv_index = _jb({
        "schema": 1,
        "apps": {
            "corp-guard": {
                "version": "0.5.0",
                "provides": ["action"],
                "summary": "Corporate policy guard",
                "tags": ["security", "corp"],
                "prerequisites": ["vpn"],
            },
        },
        "presets": {
            "corp-python": {
                "version": "2.0.0",
                "summary": "Corporate Python preset",
                "tags": ["python", "corp"],
                "requires_apps": ["corp-guard"],
            },
        },
    })
    files = {
        "index.json": priv_index,
        "apps/corp-guard/README.md": b"# Corp Guard\n\nPrivate app docs.\n",
        "presets/corp-python/README.md": b"# Corp Python\n\nPrivate preset docs.\n",
    }

    def _runner(cmd, **_kwargs):
        if cmd[:2] == ["git", "archive"]:
            rel = cmd[-1]
            fetched.append(rel)
            if rel in files:
                return subprocess.CompletedProcess(cmd, 0, _tar_bytes(rel, files[rel]).decode("latin-1"), "")
        return subprocess.CompletedProcess(cmd, 1, "", "not found")

    return _runner, fetched


class PresetTagsConfigTests(unittest.TestCase):
    def test_preset_tags_valid_stripped_and_backward_compatible(self) -> None:
        manifests = {
            "local-worktree": {"provides": ["workspace"]},
            "github": {"provides": ["forge"]},
            "github-issues": {"provides": ["tracker"]},
            "check-run": {"provides": ["reviewer"]},
            "diff-budget": {"provides": ["reviewer"]},
            "pr-policy": {"provides": ["reviewer"]},
        }
        presets = {
            ("official", "tagged"): {
                "version": 3,
                "tags": ["python", "ci"],
                "pr_gate_required": True,
                "apps": {"ci": {"app": "check-run", "require_ci": True}},
            },
            ("official", "empty-tags"): {
                "version": 3,
                "tags": [],
                "apps": {"lint": {"app": "check-run", "require_lint": True}},
            },
        }
        raw = {
            "version": 3,
            "kind": "repo",
            "repo": "acme/demo",
            "presets": [
                {"app": "official", "name": "tagged"},
                {"app": "official", "name": "empty-tags"},
            ],
            "apps": {
                "ws": {"app": "local-worktree"},
                "forge": {"app": "github"},
                "issues": {"app": "github-issues"},
            },
        }
        cfg = cfg_mod.parse_config(
            raw, Path("/tmp/demo"), preset_loader=lambda a, n: presets[(a, n)], app_manifest_loader=manifests.get
        )
        self.assertTrue(cfg.gates.pr_gate_required)
        self.assertTrue(any(b.id == "ci" and b.options.get("require_ci") for b in cfg.apps))
        self.assertTrue(any(b.id == "lint" and b.options.get("require_lint") for b in cfg.apps))
        self.assertNotIn("tags", cfg_mod.config_to_dict(cfg))

        # Legacy v1/v2 configs and presets are rejected with CONFIG_ERROR.
        legacy_presets = {("official", "legacy"): {"version": 1, "tags": ["legacy"], "gates": {"task_required": True}}}
        legacy_raw = {
            "version": 2,
            "kind": "repo",
            "presets": [{"app": "official", "name": "legacy"}],
            "workspace": {"kind": "local-worktree"},
            "forge": {"kind": "github", "repo": "acme/demo"},
            "trackers": [{"kind": "github-issues"}],
        }
        with self.assertRaises(cfg_mod.ConfigError) as leg_err:
            cfg_mod.parse_config(
                legacy_raw,
                Path("/tmp/demo"),
                preset_loader=lambda a, n: legacy_presets[(a, n)],
                app_manifest_loader=manifests.get,
            )
        self.assertEqual(leg_err.exception.code, "CONFIG_ERROR")
        v3_with_v1_preset = {
            "version": 3,
            "kind": "repo",
            "repo": "acme/demo",
            "presets": [{"app": "official", "name": "legacy"}],
            "apps": {"ws": {"app": "local-worktree"}, "forge": {"app": "github"}},
        }
        with self.assertRaises(cfg_mod.ConfigError) as lp_err:
            cfg_mod.parse_config(
                v3_with_v1_preset,
                Path("/tmp/demo"),
                preset_loader=lambda a, n: legacy_presets[(a, n)],
                app_manifest_loader=manifests.get,
            )
        self.assertEqual(lp_err.exception.code, "CONFIG_ERROR")

    def test_preset_tags_invalid_values_raise_config_error(self) -> None:
        bad_values = ("python", 123, {"a": "b"}, [""], ["   "], ["ok", 42], [None])
        manifests = {"local-worktree": {"provides": ["workspace"]}, "github": {"provides": ["forge"]}, "check-run": {"provides": ["reviewer"]}}
        raw = {
            "version": 3,
            "kind": "repo",
            "repo": "acme/demo",
            "presets": [{"app": "official", "name": "bad"}],
            "apps": {"ws": {"app": "local-worktree"}, "forge": {"app": "github"}},
        }
        for bad in bad_values:
            with self.subTest(tags=bad):
                with self.assertRaises(cfg_mod.ConfigError):
                    cfg_mod.parse_config(
                        raw,
                        Path("/tmp/demo"),
                        preset_loader=lambda _a, _n, v=bad: {"version": 3, "tags": v, "apps": {"ci": {"app": "check-run"}}},
                        app_manifest_loader=manifests.get,
                    )

    def test_preset_import_accepts_valid_tags_and_rejects_invalid_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            good = root / "good.json"
            good.write_text(json.dumps({"version": 3, "tags": ["python", "strict"], "pr_gate_required": True}), encoding="utf-8")
            ent = mkt.preset_import(home, good, name="good-tagged")
            self.assertEqual(ent["ref"], "local/good-tagged")

            bad = root / "bad.json"
            bad.write_text(json.dumps({"version": 3, "tags": ["ok", ""], "pr_gate_required": True}), encoding="utf-8")
            with self.assertRaises(mkt.MarketplaceError) as ctx:
                mkt.preset_import(home, bad, name="bad-tagged")
            self.assertEqual(ctx.exception.code, "CONFIG_ERROR")


class CatalogSearchAndShowTests(unittest.TestCase):
    def test_search_across_official_and_private_sources_uses_thin_index_only(self) -> None:
        routes, requested, idx_url = _build_official_catalog()
        runner, git_fetched = _build_private_runner()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            mkt.source_add(home, "https://git.example.com/acme/corp-apps", name="corp-src")

            items = catalog.search_catalog(
                home,
                official_index_url=idx_url,
                http_get=_http_for(routes, requested),
                runner=runner,
            )
            self.assertEqual(len(items), 13)
            self.assertEqual(requested, [idx_url])
            self.assertEqual(git_fetched, ["index.json"])

            ado = next(it for it in items if it["name"] == "agent-devcontainers-orchestrator")
            self.assertEqual(ado["item_type"], "app")
            self.assertEqual(ado["kind"], "workspace")
            self.assertEqual(ado["source"], "official")
            self.assertEqual(ado["version"], "1.2.0")
            self.assertEqual(ado["tags"], ["docker", "workspace", "isolation"])
            self.assertEqual(ado["provides"], ["workspace", "guard"])
            self.assertFalse(ado["is_harness"])
            self.assertEqual(ado["config_snippet"], {"apps": {"agent-devcontainers-orchestrator": {"app": "agent-devcontainers-orchestrator"}}})
            self.assertEqual(ado["prerequisites"], ["docker"])
            self.assertEqual(ado["readme"], "apps/agent-devcontainers-orchestrator/docs/GUIDE.md")
            self.assertEqual(ado["install_command"], "delivery-gate app install agent-devcontainers-orchestrator")

            cc = next(it for it in items if it["name"] == "claude-code")
            self.assertTrue(cc["is_harness"])
            self.assertIsNone(cc["config_snippet"])

            py_preset = next(it for it in items if it["name"] == "python-std")
            self.assertEqual(py_preset["item_type"], "preset")
            self.assertEqual(py_preset["kind"], "preset")
            self.assertEqual(py_preset["source"], "official")
            self.assertEqual(py_preset["requires_apps"], ["agent-devcontainers-orchestrator", "github", "github-issues", "check-run", "diff-budget", "pr-policy"])
            self.assertEqual(py_preset["prerequisites"], ["python3"])
            self.assertEqual(py_preset["readme"], "presets/python-std/README.md")
            self.assertEqual(py_preset["install_command"], "delivery-gate init --preset official/python-std")
            self.assertEqual(py_preset["config_snippet"], {"version": 3, "presets": [{"app": "official", "name": "python-std"}]})

            corp_app = next(it for it in items if it["name"] == "corp-guard")
            self.assertEqual(corp_app["install_command"], "delivery-gate app install corp-guard --source corp-src")
            corp_preset = next(it for it in items if it["name"] == "corp-python")
            self.assertEqual(corp_preset["install_command"], "delivery-gate init --preset corp-src/corp-python")

    def test_search_filters_by_query_kind_tag_and_source(self) -> None:
        routes, requested, idx_url = _build_official_catalog()
        runner, _ = _build_private_runner()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            mkt.source_add(home, "https://git.example.com/acme/corp-apps", name="corp-src")
            http_get = _http_for(routes, requested)

            by_tag = catalog.search_catalog(home, tag="python", official_index_url=idx_url, http_get=http_get, runner=runner)
            self.assertEqual([(i["source"], i["name"]) for i in by_tag], [("official", "python-std"), ("corp-src", "corp-python")])

            by_kind_preset = catalog.search_catalog(home, kind="preset", source_name="official", official_index_url=idx_url, http_get=http_get, runner=runner)
            self.assertEqual([i["name"] for i in by_kind_preset], ["python-std", "shared-name"])

            by_role = catalog.search_catalog(home, kind="tracker", source_name="official", official_index_url=idx_url, http_get=http_get, runner=runner)
            self.assertEqual([i["name"] for i in by_role], ["github-issues"])

            by_harness = catalog.search_catalog(home, kind="harness", source_name="official", official_index_url=idx_url, http_get=http_get, runner=runner)
            self.assertEqual([i["name"] for i in by_harness], ["claude-code", "cursor"])

            by_reviewer = catalog.search_catalog(home, kind="reviewer", source_name="official", official_index_url=idx_url, http_get=http_get, runner=runner)
            self.assertEqual([i["name"] for i in by_reviewer], ["check-run", "diff-budget", "pr-policy"])

            by_query_alias = catalog.search_catalog(home, "agent-devcontainers", official_index_url=idx_url, http_get=http_get, runner=runner)
            self.assertEqual([i["name"] for i in by_query_alias], ["agent-devcontainers-orchestrator", "python-std"])

            by_priv_source = catalog.search_catalog(home, source_name="corp-src", tag=["corp", "security"], official_index_url=idx_url, http_get=http_get, runner=runner)
            self.assertEqual([i["name"] for i in by_priv_source], ["corp-guard"])

    def test_show_resolves_alias_default_readme_kind_disambiguation_and_private_source(self) -> None:
        routes, requested, idx_url = _build_official_catalog()
        runner, _ = _build_private_runner()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            mkt.source_add(home, "https://git.example.com/acme/corp-apps", name="corp-src")
            http_get = _http_for(routes, requested)

            # Alias resolution with custom readme path
            ds = catalog.show_catalog_item(home, "agent-devcontainers", official_index_url=idx_url, http_get=http_get, runner=runner)
            self.assertEqual(ds["name"], "agent-devcontainers-orchestrator")
            self.assertIn("Custom README.", ds["readme_markdown"])
            self.assertEqual(ds["install_command"], "delivery-gate app install agent-devcontainers-orchestrator")

            # Split github (forge/guard) vs github-issues (tracker)
            gh = catalog.show_catalog_item(home, "github", official_index_url=idx_url, http_get=http_get, runner=runner)
            self.assertEqual(gh["name"], "github")
            self.assertEqual(gh["provides"], ["forge", "guard"])
            self.assertIn("Default app README.", gh["readme_markdown"])

            ghi = catalog.show_catalog_item(home, "github-issues", official_index_url=idx_url, http_get=http_get, runner=runner)
            self.assertEqual(ghi["name"], "github-issues")
            self.assertEqual(ghi["provides"], ["tracker"])
            self.assertIn("Tracker README.", ghi["readme_markdown"])

            # Default preset README path when readme is absent
            py = catalog.show_catalog_item(home, "python-std", official_index_url=idx_url, http_get=http_get, runner=runner)
            self.assertEqual(py["item_type"], "preset")
            self.assertIn("Default preset README.", py["readme_markdown"])

            # Kind disambiguation when app and preset share a name
            sh_app = catalog.show_catalog_item(home, "shared-name", kind="app", official_index_url=idx_url, http_get=http_get, runner=runner)
            sh_pre = catalog.show_catalog_item(home, "shared-name", kind="preset", official_index_url=idx_url, http_get=http_get, runner=runner)
            self.assertEqual(sh_app["item_type"], "app")
            self.assertIn("Shared App", sh_app["readme_markdown"])
            self.assertEqual(sh_pre["item_type"], "preset")
            self.assertIn("Shared Preset", sh_pre["readme_markdown"])

            # Private source preset via source/name
            cp = catalog.show_catalog_item(home, "corp-src/corp-python", official_index_url=idx_url, http_get=http_get, runner=runner)
            self.assertEqual(cp["source"], "corp-src")
            self.assertIn("Private preset docs.", cp["readme_markdown"])

    def test_not_found_and_blocked_infra_errors(self) -> None:
        routes, requested, idx_url = _build_official_catalog()
        http_get = _http_for(routes, requested)
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            with self.assertRaises(mkt.MarketplaceError) as nf:
                catalog.show_catalog_item(home, "missing-item", official_index_url=idx_url, http_get=http_get)
            self.assertEqual(nf.exception.code, "NOT_FOUND")

            with self.assertRaises(mkt.MarketplaceError) as nf_src:
                catalog.search_catalog(home, source_name="no-such-source", official_index_url=idx_url, http_get=http_get)
            self.assertEqual(nf_src.exception.code, "NOT_FOUND")

            with self.assertRaises(mkt.MarketplaceError) as off_s:
                catalog.search_catalog(home, offline=True, official_index_url=idx_url, http_get=http_get)
            self.assertEqual(off_s.exception.code, "BLOCKED_INFRA")

            with self.assertRaises(mkt.MarketplaceError) as off_w:
                catalog.show_catalog_item(home, "agent-devcontainers-orchestrator", offline=True, official_index_url=idx_url, http_get=http_get)
            self.assertEqual(off_w.exception.code, "BLOCKED_INFRA")

            # Unreachable README raises BLOCKED_INFRA
            routes.pop("https://example.test/official/apps/github/README.md")
            with self.assertRaises(mkt.MarketplaceError) as unreach:
                catalog.show_catalog_item(home, "github", official_index_url=idx_url, http_get=http_get)
            self.assertEqual(unreach.exception.code, "BLOCKED_INFRA")


class CatalogCliTests(unittest.TestCase):
    def _run_cli(self, argv: list[str], env_patch: dict[str, str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env_patch, clear=False):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_cli_catalog_search_show_and_error_codes(self) -> None:
        routes, requested, idx_url = _build_official_catalog()
        http_get = _http_for(routes, requested)
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            env_patch = {"DELIVERY_GATE_HOME": str(home)}
            with mock.patch("runtime.trust.OFFICIAL_INDEX_URL", idx_url), mock.patch(
                "runtime.marketplace.ur.urlopen", side_effect=http_get
            ):
                rc, out, err = self._run_cli(
                    ["catalog", "search", "python", "--kind", "preset", "--tag", "python", "--json"],
                    env_patch,
                )
                self.assertEqual(rc, 0, err)
                data = json.loads(out)
                self.assertTrue(data["ok"])
                self.assertEqual(data["count"], 1)
                self.assertEqual(data["items"][0]["name"], "python-std")

                rc_txt, out_txt, err_txt = self._run_cli(["catalog", "search", "agent-devcontainers-orchestrator"], env_patch)
                self.assertEqual(rc_txt, 0, err_txt)
                self.assertIn("official/agent-devcontainers-orchestrator", out_txt)

                rc_show, out_show, err_show = self._run_cli(
                    ["catalog", "show", "agent-devcontainers", "--kind", "app", "--json"],
                    env_patch,
                )
                self.assertEqual(rc_show, 0, err_show)
                show_data = json.loads(out_show)
                self.assertTrue(show_data["ok"])
                self.assertEqual(show_data["item"]["name"], "agent-devcontainers-orchestrator")
                self.assertEqual(show_data["install_command"], "delivery-gate app install agent-devcontainers-orchestrator")
                self.assertIn("Custom README.", show_data["readme_markdown"])

                rc_nf, out_nf, _ = self._run_cli(["catalog", "show", "nonexistent", "--json"], env_patch)
                self.assertEqual(rc_nf, 1)
                nf_data = json.loads(out_nf)
                self.assertFalse(nf_data["ok"])
                self.assertEqual(nf_data["code"], "NOT_FOUND")

                rc_off, out_off, _ = self._run_cli(["catalog", "search", "--offline", "--json"], env_patch)
                self.assertEqual(rc_off, 7)
                off_data = json.loads(out_off)
                self.assertFalse(off_data["ok"])
                self.assertEqual(off_data["code"], "BLOCKED_INFRA")


if __name__ == "__main__":
    unittest.main()
