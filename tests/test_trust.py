"""Unit tests for runtime.trust, runtime.local_sync, and scripts/scan.py --own-repo."""
from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from runtime import local_sync, trust

REPO_ROOT = Path(__file__).resolve().parents[1]
SCAN_PY = REPO_ROOT / "scripts" / "scan.py"


class TrustAnchorAndSourcesTests(unittest.TestCase):
    def test_official_index_url_and_test_override(self) -> None:
        self.assertEqual(
            trust.resolve_official_index_url(),
            "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/index.json",
        )
        self.assertEqual(
            trust.resolve_official_index_url("https://example.com/custom/index.json"),
            "https://example.com/custom/index.json",
        )
        with self.assertRaises(trust.TrustError):
            trust.resolve_official_index_url("file:///tmp/index.json")

    def test_normalize_source_url_all_forms_and_rejections(self) -> None:
        cases = (
            ("https://gitlab.example.com/acme/my-apps", "my-apps", "https://gitlab.example.com/acme/my-apps", "acme/my-apps"),
            ("https://gitlab.example.com/acme/my-apps.git", "my-apps", "https://gitlab.example.com/acme/my-apps", "acme/my-apps"),
            ("git@example.org:acme/my-apps.git", "my-apps", "git@example.org:acme/my-apps.git", "acme/my-apps"),
            ("ssh://git@example.com/acme/my-apps.git", "my-apps", "ssh://git@example.com/acme/my-apps.git", "acme/my-apps"),
            (
                "https://cdn.example.com/acme/my-apps/main/index.json",
                "main",
                "https://cdn.example.com/acme/my-apps/main/index.json",
                None,
            ),
            (
                "https://artifacts.example.com/team/index.json",
                "team",
                "https://artifacts.example.com/team/index.json",
                None,
            ),
        )
        for raw, exp_name, exp_url, exp_repo in cases:
            with self.subTest(raw=raw):
                spec = trust.normalize_source_url(raw, added_at="2026-12-15T00:00:00Z")
                self.assertEqual((spec.name, spec.url, spec.repo, spec.auth), (exp_name, exp_url, exp_repo, "auto"))

        spec_dh = trust.normalize_source_url("acme/my-apps", default_host="git.example.com", added_at="2026-12-15T00:00:00Z")
        self.assertEqual((spec_dh.name, spec_dh.url, spec_dh.repo), ("my-apps", "https://git.example.com/acme/my-apps", "acme/my-apps"))

        bad_tok = "ghp_" + "a" * 36
        for bad in (
            "",
            "acme/my-apps",
            "http://git.example.com/acme/my-apps",
            "file:///tmp/index.json",
            "https://user:secret@example.com/team/index.json",
            "https://--upload-pack=evil/o/r",
            "ssh://-oProxyCommand=evil@example.com/o/r",
            "ssh://git@-evil-host/o/r",
            "-oX@example.com:o/r",
            "git@-evil-host:o/r",
            f"https://git.example.com/acme/{bad_tok}",
            "/home/user/my-apps",
            r"C:\Users\user\my-apps",
            "https://example.com/../index.json",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(trust.TrustError):
                    trust.normalize_source_url(bad)

        for bad_kw in (
            {"ref": "--upload-pack=evil"},
            {"raw_url": "acme/my-apps", "default_host": "-evil.example.com"},
        ):
            with self.subTest(bad_kw=bad_kw):
                with self.assertRaises(trust.TrustError):
                    trust.normalize_source_url(bad_kw.get("raw_url", "https://git.example.com/acme/my-apps"), **{k: v for k, v in bad_kw.items() if k != "raw_url"})

    def test_sources_json_roundtrip_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            for bad_ent in (
                {"name": "bad", "url": "-oX@example.com:o/r", "repo": None, "ref": "main", "auth": "auto"},
                {"name": "bad", "url": "https://git.example.com/o/r", "repo": "o/r", "ref": "--upload-pack=evil", "auth": "auto"},
            ):
                with self.assertRaises(trust.TrustError):
                    trust.save_sources(home, [bad_ent])
            spec = trust.normalize_source_url("https://git.example.com/acme/team-apps", name="team-apps", added_at="2026-12-15T00:00:00Z")
            sp = trust.save_sources(home, [spec.to_dict()])
            self.assertEqual(trust.load_sources(home), [spec.to_dict()])
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(sp.stat().st_mode), 0o600)
                os.chmod(sp, 0o664)
                with self.assertRaises(trust.TrustError):
                    trust.load_sources(home)

    def test_custom_home_under_parent_with_non_project_delivery_gate_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "user-home"
            default_dg = fake_home / ".delivery-gate"
            (default_dg / "presets").mkdir(parents=True)
            (default_dg / "state").mkdir(parents=True)

            custom_home = fake_home / "AppData" / "Local" / "Temp" / "custom-dg-home"
            spec = trust.normalize_source_url("https://git.example.com/acme/team-apps", name="team-apps", added_at="2026-12-15T00:00:00Z")
            trust.save_sources(custom_home, [spec.to_dict()])
            trust.write_apps_lock(custom_home, {"schema": 1, "apps": {}, "presets": {}})

            trust.assert_trusted_path(custom_home, home_dir=custom_home)
            self.assertEqual(trust.load_sources(custom_home), [spec.to_dict()])
            self.assertEqual(trust.read_apps_lock(custom_home)["schema"], 1)

            # A parent containing .delivery-gate/config.json is still rejected.
            proj_root = Path(tmp) / "project"
            proj_dg = proj_root / ".delivery-gate"
            proj_dg.mkdir(parents=True)
            (proj_dg / "config.json").write_text('{"version": 2}\n', encoding="utf-8")
            nested_home = proj_root / "nested-dg-home"
            nested_home.mkdir()
            with self.assertRaises(trust.TrustError) as ctx_proj:
                trust.assert_trusted_path(nested_home, home_dir=nested_home)
            self.assertEqual(ctx_proj.exception.code, "TAMPER_DETECTED")

            # A parent containing .git is still rejected.
            repo_root = Path(tmp) / "checkout"
            (repo_root / ".git").mkdir(parents=True)
            repo_nested = repo_root / "nested-dg-home"
            repo_nested.mkdir()
            with self.assertRaises(trust.TrustError) as ctx_git:
                trust.assert_trusted_path(repo_nested, home_dir=repo_nested)
            self.assertEqual(ctx_git.exception.code, "TAMPER_DETECTED")

            # A symlink ancestor .delivery-gate is still rejected.
            if os.name != "nt":
                sym_parent = Path(tmp) / "sym-parent"
                sym_parent.mkdir()
                (sym_parent / ".delivery-gate").symlink_to(default_dg)
                sym_nested = sym_parent / "nested-dg-home"
                sym_nested.mkdir()
                with self.assertRaises(trust.TrustError) as ctx_sym:
                    trust.assert_trusted_path(sym_nested, home_dir=sym_nested)
                self.assertEqual(ctx_sym.exception.code, "TAMPER_DETECTED")


class LockfileAndIntegrityTests(unittest.TestCase):
    def _write_locked_app(self, home: Path, app_name: str, files: dict[str, bytes]) -> dict[str, str]:
        app_dir = home / "apps" / app_name
        app_dir.mkdir(parents=True, exist_ok=True)
        hashes: dict[str, str] = {}
        for rel, content in files.items():
            fp = app_dir / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(content)
            trust.set_readonly(fp, executable=rel.endswith(".sh"))
            hashes[rel] = trust.sha256_file(fp)
        trust.update_apps_lock(
            home,
            lambda d: d["apps"].__setitem__(
                app_name,
                {
                    "version": "1.0.0",
                    "api_version": 1,
                    "source": "official",
                    "source_url": trust.OFFICIAL_INDEX_URL,
                    "kind": "script",
                    "platform": "linux-amd64",
                    "entrypoint": next(iter(files)),
                    "files": hashes,
                    "installed_at": "2026-12-15T00:00:00Z",
                },
            ),
        )
        return hashes

    def test_lockfile_readonly_mutex_and_app_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            self._write_locked_app(home, "sample-app", {"app.json": b'{"name":"sample-app"}\n', "bin/run.sh": b"#!/bin/sh\necho ok\n"})
            lock_path = trust.apps_lock_path(home)
            self.assertTrue(lock_path.is_file())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o444)

            # Re-entrant mutex acquisition succeeds without deadlocking.
            with trust.lockfile_mutex(home):
                with trust.lockfile_mutex(home):
                    verified = trust.verify_installed_app(home, "sample-app")
            self.assertEqual(verified["version"], "1.0.0")

            # Unlocked app fails closed.
            with self.assertRaises(trust.TrustError) as ctx_un:
                trust.verify_installed_app(home, "missing-app")
            self.assertEqual(ctx_un.exception.code, "BLOCKED_INFRA")

            # Unexpected extra file inside apps/<name>/ fails verification.
            extra = home / "apps" / "sample-app" / "extra.py"
            extra.write_text("print('evil')\n", encoding="utf-8")
            with self.assertRaises(trust.TrustError) as ctx_extra:
                trust.verify_installed_app(home, "sample-app")
            self.assertEqual(ctx_extra.exception.code, "TAMPER_DETECTED")
            extra.unlink()

            # Tampering an existing file fails sha256 verification.
            target = home / "apps" / "sample-app" / "bin" / "run.sh"
            trust.clear_readonly(target)
            target.write_text("#!/bin/sh\necho tampered\n", encoding="utf-8")
            trust.set_readonly(target, executable=True)
            with self.assertRaises(trust.TrustError) as ctx_mod:
                trust.verify_installed_app(home, "sample-app")
            self.assertEqual(ctx_mod.exception.code, "TAMPER_DETECTED")

            # Insecure 0o666 permissions fail on POSIX.
            if os.name != "nt":
                trust.clear_readonly(target)
                target.write_bytes(b"#!/bin/sh\necho ok\n")
                os.chmod(target, 0o666)
                with self.assertRaises(trust.TrustError):
                    trust.verify_installed_app(home, "sample-app")

    def test_preset_provider_resolution_and_sha256_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            trust.save_sources(home, [trust.normalize_source_url("https://git.example.com/acme/team-src").to_dict()])

            # Official, local, source, and bundled app presets (no core-presets compatibility alias).
            (home / "presets" / "official").mkdir(parents=True)
            (home / "presets" / "local").mkdir(parents=True)
            (home / "presets" / "team-src").mkdir(parents=True)
            (home / "apps" / "my-app" / "presets").mkdir(parents=True)

            files = {
                "official/std": (home / "presets" / "official" / "std.json", "presets/official/std.json"),
                "local/custom": (home / "presets" / "local" / "custom.json", "presets/local/custom.json"),
                "team-src/team": (home / "presets" / "team-src" / "team.json", "presets/team-src/team.json"),
                "my-app/bundled": (home / "apps" / "my-app" / "presets" / "bundled.json", "apps/my-app/presets/bundled.json"),
            }
            lock = {"schema": 1, "apps": {}, "presets": {}}
            for key, (fpath, rel) in files.items():
                fpath.write_text(json.dumps({"gates": {"ci_required": True}}) + "\n", encoding="utf-8")
                trust.set_readonly(fpath)
                lock["presets"][key] = {  # type: ignore[index]
                    "version": "1.0.0",
                    "source": key.split("/")[0],
                    "path": rel,
                    "sha256": trust.sha256_file(fpath),
                    "installed_at": "2026-12-15T00:00:00Z",
                }
            trust.write_apps_lock(home, lock)

            self.assertNotEqual(trust.resolve_preset_path(home, "core-presets", "std")[0], "official/std")
            with self.assertRaises(trust.TrustError) as ctx_cp:
                trust.verify_installed_preset(home, "core-presets", "std")
            self.assertEqual(ctx_cp.exception.code, "BLOCKED_INFRA")
            for prov, pname, expected in (
                ("official", "std", files["official/std"][0]),
                ("local", "custom", files["local/custom"][0]),
                ("team-src", "team", files["team-src/team"][0]),
                ("my-app", "bundled", files["my-app/bundled"][0]),
            ):
                self.assertEqual(trust.verify_installed_preset(home, prov, pname), expected)

            # Tampering preset content fails sha256 verification.
            p_local = files["local/custom"][0]
            trust.clear_readonly(p_local)
            p_local.write_text('{"gates": {"ci_required": false}}\n', encoding="utf-8")
            trust.set_readonly(p_local)
            with self.assertRaises(trust.TrustError) as ctx_p:
                trust.verify_installed_preset(home, "local", "custom")
            self.assertEqual(ctx_p.exception.code, "TAMPER_DETECTED")

    def test_validate_app_manifest_rejects_app_inheritance(self) -> None:
        for key, val in (("extends", "base-app"), ("dependencies", ["base-app"]), ("requires_apps", ["base-app"])):
            with self.subTest(key=key):
                mf = {"schema": 1, "api_version": 1, "name": "child", "provides": ["action"], key: val}
                with self.assertRaises(trust.TrustError) as ctx:
                    trust.validate_app_manifest(mf, app_name="child")
                self.assertEqual(ctx.exception.code, "CONFIG_ERROR")

    def test_validate_app_manifest_v3_metadata_and_option_weakening(self) -> None:
        valid_mf = {
            "schema": 1,
            "api_version": 1,
            "name": "policy-app",
            "provides": ["reviewer", "hooks", "guard"],
            "priority": 950,
            "run_last": True,
            "evaluates_on_findings": True,
            "counts_toward_breaker": False,
            "singleton": True,
            "guard": {"protected_paths": [".agents/rules/**"]},
            "default_hooks": [
                {
                    "id": "pre-pr",
                    "stage": "open_pr",
                    "when": "before",
                    "mode": "sync",
                    "action": "check",
                    "timeout_sec": 30,
                    "enabled": True,
                    "options": {"strict": True},
                }
            ],
            "option_weakening": {
                "max_prod_lines": "increase",
                "min_score": "decrease",
                "skip_on_rollup": "true",
                "require_ci": "false",
                "ignored_globs": "subset_of_base",
                "protected_globs": "superset_of_base",
                "lint_check": "any_change",
                "notes": "never",
                "merge_policy": {"mode": "rank", "order": ["auto", "staging_only", "manual"]},
            },
            "files": {
                "AGENTS.md": hashlib.sha256(b"# Rules\n").hexdigest(),
                "SKILL.md": hashlib.sha256(b"# Skill\n").hexdigest(),
            },
        }
        validated = trust.validate_app_manifest(valid_mf, app_name="policy-app")
        self.assertEqual(validated["priority"], 950)
        self.assertEqual(validated["option_weakening"]["merge_policy"]["mode"], "rank")

        invalid_cases = [
            {"priority": "950"},
            {"priority": True},
            {"run_last": "yes"},
            {"evaluates_on_findings": 1},
            {"counts_toward_breaker": 0},
            {"singleton": "true"},
            {"guard": {"protected_paths": "not-a-list"}},
            {"guard": {"protected_paths": [""]}},
            {"default_hooks": "bad"},
            {"default_hooks": [{"stage": "unknown", "when": "before", "mode": "sync", "action": "check"}]},
            {"default_hooks": [{"stage": "open_pr", "when": "before", "mode": "sync"}]},
            {"default_hooks": [{"stage": "open_pr", "when": "before", "mode": "sync", "action": "check", "timeout_sec": 0}]},
            {"option_weakening": ["increase"]},
            {"option_weakening": {"x": "unknown_mode"}},
            {"option_weakening": {"x": {"mode": "rank", "order": []}}},
            {"option_weakening": {"x": {"mode": "other", "order": ["a"]}}},
            {"option_weakening": {"x": {"mode": "rank", "order": ["a"], "extra": 1}}},
            {"option_weakening": {"x": 42}},
        ]
        for bad in invalid_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(trust.TrustError):
                    trust.validate_app_manifest(bad, app_name="bad-app")

    def test_agents_skill_hash_verification_and_actionable_recovery_hints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            agents_b = b"# App rules\n"
            skill_b = b"# App skill\n"
            app_mf = json.dumps({
                "schema": 1,
                "api_version": 1,
                "name": "doc-app",
                "provides": ["hooks"],
                "files": {
                    "AGENTS.md": hashlib.sha256(agents_b).hexdigest(),
                    "SKILL.md": hashlib.sha256(skill_b).hexdigest(),
                },
            }).encode("utf-8")
            self._write_locked_app(
                home,
                "doc-app",
                {"app.json": app_mf, "AGENTS.md": agents_b, "SKILL.md": skill_b},
            )
            verified = trust.verify_installed_app(home, "doc-app")
            self.assertIn("AGENTS.md", verified["files"])
            self.assertIn("SKILL.md", verified["files"])

            # Mismatched AGENTS.md sha256 inside app.json vs lockfile triggers TAMPER_DETECTED with recovery hint.
            bad_mf = json.dumps({
                "schema": 1,
                "api_version": 1,
                "name": "doc-app",
                "provides": ["hooks"],
                "files": {"AGENTS.md": "0" * 64},
            }).encode("utf-8")
            ap = home / "apps" / "doc-app" / "app.json"
            trust.clear_readonly(ap)
            ap.write_bytes(bad_mf)
            trust.set_readonly(ap)
            trust.update_apps_lock(
                home,
                lambda d: d["apps"]["doc-app"]["files"].__setitem__("app.json", hashlib.sha256(bad_mf).hexdigest()),
            )
            with self.assertRaises(trust.TrustError) as ctx_doc:
                trust.verify_installed_app(home, "doc-app")
            self.assertEqual(ctx_doc.exception.code, "TAMPER_DETECTED")
            self.assertIn("delivery-gate app update doc-app", str(ctx_doc.exception))

            # Local source tamper advises app register --confirm-owner.
            trust.update_apps_lock(home, lambda d: d["apps"]["doc-app"].__setitem__("source", "local"))
            with self.assertRaises(trust.TrustError) as ctx_loc:
                trust.verify_installed_app(home, "doc-app")
            self.assertEqual(ctx_loc.exception.code, "TAMPER_DETECTED")
            self.assertIn("delivery-gate app register", str(ctx_loc.exception))
            self.assertIn("--confirm-owner", str(ctx_loc.exception))

            # Unlocked app advises delivery-gate setup.
            with self.assertRaises(trust.TrustError) as ctx_un:
                trust.verify_installed_app(home, "missing-app")
            self.assertEqual(ctx_un.exception.code, "BLOCKED_INFRA")
            self.assertIn("delivery-gate setup", str(ctx_un.exception))

            # Preset failure advises preset update / preset import.
            with self.assertRaises(trust.TrustError) as ctx_pr:
                trust.verify_installed_preset(home, "official", "std")
            self.assertEqual(ctx_pr.exception.code, "BLOCKED_INFRA")
            self.assertIn("delivery-gate preset update official/std", str(ctx_pr.exception))

            with self.assertRaises(trust.TrustError) as ctx_pl:
                trust.verify_installed_preset(home, "local", "custom")
            self.assertEqual(ctx_pl.exception.code, "BLOCKED_INFRA")
            self.assertIn("delivery-gate preset import", str(ctx_pl.exception))

    def test_hook_stages_narrowed_and_legacy_stages_rejected(self) -> None:
        expected = frozenset({"acquire", "open_pr", "release", "gate_evaluate", "merge"})
        self.assertEqual(trust._HOOK_STAGES, expected)

        for stage in sorted(expected):
            with self.subTest(valid_stage=stage):
                mf = {
                    "schema": 1,
                    "api_version": 1,
                    "name": "hook-app",
                    "provides": ["hooks"],
                    "default_hooks": [
                        {"stage": stage, "when": "before", "mode": "sync", "action": "check"},
                    ],
                }
                validated = trust.validate_app_manifest(mf, app_name="hook-app")
                self.assertEqual(validated["default_hooks"][0]["stage"], stage)

        for bad_stage in ("implement", "fix", "triage"):
            with self.subTest(rejected_stage=bad_stage):
                mf = {
                    "schema": 1,
                    "api_version": 1,
                    "name": "hook-app",
                    "provides": ["hooks"],
                    "default_hooks": [
                        {"stage": bad_stage, "when": "before", "mode": "sync", "action": "check"},
                    ],
                }
                with self.assertRaises(trust.TrustError):
                    trust.validate_app_manifest(mf, app_name="hook-app")

    def test_verify_home_env_clean_rejects_file_dir_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing_home = Path(tmp) / "missing-home"
            trust.verify_home_env_clean(missing_home)

            home = Path(tmp) / "dg-home"
            home.mkdir()
            trust.verify_home_env_clean(home)

            env_path = home / ".env"
            env_path.write_text("GH_TOKEN=secret\n", encoding="utf-8")
            with self.assertRaises(trust.TrustError) as ctx_file:
                trust.verify_home_env_clean(home)
            self.assertEqual(ctx_file.exception.code, "CONFIG_ERROR")
            env_path.unlink()

            env_path.mkdir()
            with self.assertRaises(trust.TrustError) as ctx_dir:
                trust.verify_home_env_clean(home)
            self.assertEqual(ctx_dir.exception.code, "CONFIG_ERROR")
            env_path.rmdir()

            if os.name != "nt":
                env_path.symlink_to(Path(tmp) / "nonexistent.env")
                with self.assertRaises(trust.TrustError) as ctx_sym:
                    trust.verify_home_env_clean(home)
                self.assertEqual(ctx_sym.exception.code, "CONFIG_ERROR")

    def test_validate_app_manifest_migration_and_capabilities(self) -> None:
        valid_cases = (
            {
                "schema": 1,
                "api_version": 1,
                "name": "policy-app",
                "provides": ["reviewer"],
                "capabilities": ["diff_check", "plan_sync"],
                "migration": {
                    "legacy_role": "reviewer",
                    "gate_keys": ["merge_policy"],
                    "gate_key_aliases": {"max_auto_review_rejections": "max_review_rejections"},
                    "flag_disables": {"docs_only": ["ci", "lint"]},
                },
            },
            {
                "schema": 1,
                "api_version": 1,
                "name": "exec-app",
                "provides": ["hooks"],
                "capabilities": [],
                "migration": {"gate_keys": ["executors"]},
            },
        )
        for mf in valid_cases:
            with self.subTest(name=mf["name"]):
                validated = trust.validate_app_manifest(mf, app_name=str(mf["name"]))
                self.assertEqual(validated["capabilities"], mf["capabilities"])
                self.assertEqual(validated["migration"], mf["migration"])

        invalid_cases = (
            {"capabilities": "diff_check"},
            {"capabilities": [123]},
            {"capabilities": [""]},
            {"capabilities": ["   "]},
            {"capabilities": {"diff_check": True}},
            {"migration": "bad"},
            {"migration": {"legacy_role": 123}},
            {"migration": {"legacy_role": ""}},
            {"migration": {"gate_keys": "ci"}},
            {"migration": {"gate_keys": [123]}},
            {"migration": {"gate_keys": [""]}},
            {"migration": {"gate_key_aliases": ["a"]}},
            {"migration": {"gate_key_aliases": {"": "b"}}},
            {"migration": {"gate_key_aliases": {"a": 123}}},
            {"migration": {"flag_disables": ["docs_only"]}},
            {"migration": {"flag_disables": {"docs_only": "ci"}}},
            {"migration": {"flag_disables": {"docs_only": [123]}}},
            {"migration": {"flag_disables": {"": ["ci"]}}},
        )
        for bad in invalid_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(trust.TrustError):
                    trust.validate_app_manifest(
                        {"schema": 1, "api_version": 1, "name": "bad-app", **bad},
                        app_name="bad-app",
                    )

    def test_verify_installed_app_validates_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            for idx, (key, val) in enumerate((
                ("extends", "base-app"),
                ("dependencies", ["base-app"]),
                ("requires_apps", ["base-app"]),
            )):
                with self.subTest(forbidden=key):
                    app_name = f"bad-inh-{idx}"
                    mf = json.dumps({
                        "schema": 1,
                        "api_version": 1,
                        "name": app_name,
                        "provides": ["hooks"],
                        key: val,
                    }).encode("utf-8")
                    self._write_locked_app(home, app_name, {"app.json": mf})
                    with self.assertRaises(trust.TrustError) as ctx:
                        trust.verify_installed_app(home, app_name)
                    self.assertEqual(ctx.exception.code, "CONFIG_ERROR")

            for app_name, bad_field in (
                ("bad-caps", {"capabilities": [123]}),
                ("bad-mig", {"migration": "invalid"}),
            ):
                with self.subTest(bad_field=bad_field):
                    mf = json.dumps({
                        "schema": 1,
                        "api_version": 1,
                        "name": app_name,
                        "provides": ["reviewer"],
                        **bad_field,
                    }).encode("utf-8")
                    self._write_locked_app(home, app_name, {"app.json": mf})
                    with self.assertRaises(trust.TrustError):
                        trust.verify_installed_app(home, app_name)

            good_mf = json.dumps({
                "schema": 1,
                "api_version": 1,
                "name": "good-app",
                "provides": ["reviewer"],
                "capabilities": ["diff_check"],
                "migration": {"legacy_role": "reviewer", "gate_keys": ["size"]},
            }).encode("utf-8")
            self._write_locked_app(home, "good-app", {"app.json": good_mf})
            verified = trust.verify_installed_app(home, "good-app")
            self.assertEqual(verified["version"], "1.0.0")


class SafeArchiveExtractionTests(unittest.TestCase):
    def test_zip_extraction_and_malicious_member_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            good_zip = base / "good.zip"
            with zipfile.ZipFile(good_zip, "w") as zf:
                zi = zipfile.ZipInfo("bin/tool")
                zi.external_attr = (stat.S_IFREG | 0o755) << 16
                zf.writestr(zi, b"#!/bin/sh\necho hi\n")
                zf.writestr("app.json", b'{"name":"tool"}\n')
            out_dir = base / "out-good"
            extracted = trust.safe_extract_archive(good_zip, out_dir)
            self.assertEqual(set(extracted), {"bin/tool", "app.json"})
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE((out_dir / "bin" / "tool").stat().st_mode), 0o555)
                self.assertEqual(stat.S_IMODE((out_dir / "app.json").stat().st_mode), 0o444)

            for idx, bad_name in enumerate(("../evil.txt", "/etc/passwd", "C:evil.txt", r"sub\evil.txt")):
                bad_zip = base / f"bad-{idx}.zip"
                with zipfile.ZipFile(bad_zip, "w") as zf:
                    zf.writestr("ok.txt", b"ok")
                    zi = zipfile.ZipInfo("placeholder")
                    zi.filename = bad_name
                    zf.writestr(zi, b"evil")
                dest = base / f"dest-bad-{idx}"
                with self.assertRaises(trust.TrustError):
                    trust.safe_extract_archive(bad_zip, dest)
                self.assertEqual(list(dest.rglob("*")), [])

            sym_zip = base / "sym.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                zf.writestr("ok.txt", b"ok")
                zi = zipfile.ZipInfo("link")
                zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(zi, b"/etc/passwd")
            dest_sym = base / "dest-sym"
            with self.assertRaises(trust.TrustError):
                trust.safe_extract_archive(sym_zip, dest_sym)
            self.assertEqual(list(dest_sym.rglob("*")), [])

    def test_tar_gz_extraction_and_malicious_member_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            good_tar = base / "good.tar.gz"
            with tarfile.open(good_tar, "w:gz") as tf:
                ti = tarfile.TarInfo("./app.json")
                data = b'{"name":"tool"}\n'
                ti.size = len(data)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(data))
            out_dir = base / "out-tar"
            self.assertEqual(trust.safe_extract_archive(good_tar, out_dir), ["app.json"])

            for idx, (mtype, name, link) in enumerate((
                (tarfile.REGTYPE, "../escape", ""),
                (tarfile.REGTYPE, "/abs/path", ""),
                (tarfile.SYMTYPE, "sym", "/etc/passwd"),
                (tarfile.LNKTYPE, "hard", "app.json"),
                (tarfile.FIFOTYPE, "pipe", ""),
            )):
                bad_tar = base / f"bad-{idx}.tar.gz"
                with tarfile.open(bad_tar, "w:gz") as tf:
                    ok = tarfile.TarInfo("ok.txt")
                    ok.size = 2
                    tf.addfile(ok, io.BytesIO(b"ok"))
                    bad = tarfile.TarInfo(name)
                    bad.type = mtype
                    bad.linkname = link
                    if mtype == tarfile.REGTYPE:
                        bad.size = 4
                        tf.addfile(bad, io.BytesIO(b"evil"))
                    else:
                        tf.addfile(bad)
                dest = base / f"dest-tar-bad-{idx}"
                with self.assertRaises(trust.TrustError):
                    trust.safe_extract_archive(bad_tar, dest)
                self.assertEqual(list(dest.rglob("*")), [])


class LocalSyncAndScanTests(unittest.TestCase):
    def test_runtime_local_sync_ff_only_and_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / ".git").mkdir()

            def runner_ok(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                if "symbolic-ref" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "main\n", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            self.assertIsNone(local_sync.sync_local_checkout(root, "main", runner=runner_ok))

            def runner_dirty(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                if "symbolic-ref" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "main\n", "")
                return subprocess.CompletedProcess(cmd, 0, " M core/x.py\n", "")

            self.assertIn("dirty", local_sync.sync_local_checkout(root, "main", runner=runner_dirty) or "")

    def test_scan_own_repo_flag_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.md"
            ref_custom = "myorg" + "/" + "myapps#42"
            ref_core = "hanzhad" + "/" + "delivery-gate#42"
            sample.write_text(f"See {ref_custom}\n", encoding="utf-8")

            proc_default = subprocess.run(
                [sys.executable, str(SCAN_PY), "--tree", str(sample)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_default.returncode, 1)

            proc_flag = subprocess.run(
                [sys.executable, str(SCAN_PY), "--tree", str(sample), "--own-repo", "myorg/myapps"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_flag.returncode, 0, proc_flag.stdout)

            env = {**os.environ, "SCAN_OWN_REPO": "myorg/myapps"}
            proc_env = subprocess.run(
                [sys.executable, str(SCAN_PY), "--tree", str(sample)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc_env.returncode, 0, proc_env.stdout)

            sample.write_text(f"See {ref_core}\n", encoding="utf-8")
            proc_foreign = subprocess.run(
                [sys.executable, str(SCAN_PY), "--tree", str(sample), "--own-repo", "myorg/myapps"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_foreign.returncode, 1)

    def test_scan_bare_issue_reference_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.md"
            for issue_num in (102, 103, 9999):
                with self.subTest(issue_num=issue_num):
                    sample.write_text(f"See #{issue_num}\n", encoding="utf-8")
                    proc = subprocess.run(
                        [sys.executable, str(SCAN_PY), "--tree", str(sample)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout)

            sample.write_text(f"See #{10000}\n", encoding="utf-8")
            proc_over = subprocess.run(
                [sys.executable, str(SCAN_PY), "--tree", str(sample)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_over.returncode, 1, proc_over.stdout)
            self.assertIn("issue reference", proc_over.stdout)


if __name__ == "__main__":
    unittest.main()
