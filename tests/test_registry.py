"""Tests for ExtensionRegistry trust boundaries, entry_points, local extensions, and CLI app list."""
from __future__ import annotations
import contextlib, io, json, os, stat, tempfile, types, unittest
from pathlib import Path
from unittest import mock
from adapters import cli_env
from adapters import registry
from adapters.registry import AppPlugin, ExtensionRegistry, RegistryError
from runtime import cli

class _EP:
    def __init__(self, name: str, obj: object) -> None:
        self.name, self._obj = name, obj
    def load(self) -> object:
        return self._obj

class ExtensionRegistryTests(unittest.TestCase):
    def test_registry_rejects_repo_code_symlinks_bad_perms_and_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            (repo / ".git").mkdir(parents=True)

            evil_env = cli_env.CliEnv(base / "st", base, repo / "dg", repo / "dg" / "apps", repo / "dg" / "presets")
            evil_env.apps_dir.mkdir(parents=True)
            (evil_env.apps_dir / "pwn.py").write_text("APP = {}" + chr(10), encoding="utf-8")
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(evil_env, project_root=repo, entry_points_fn=lambda *, group: ())

            ep_in_repo = lambda *, group: [_EP("rep", lambda: repo / "presets")] if group == "delivery_gate.presets" else []
            (repo / "presets").mkdir()
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(cli_env.CliEnv(base / "st", base, base / "h0", base / "h0" / "apps", base / "h0" / "presets"), project_root=repo, entry_points_fn=ep_in_repo)

            home_real = base / "home_real"
            (home_real / "apps").mkdir(parents=True)
            (home_real / "presets").mkdir(parents=True)
            sym_home = base / "home_sym"
            sym_home.symlink_to(home_real)
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(cli_env.CliEnv(base / "st", base, sym_home, sym_home / "apps", sym_home / "presets"), entry_points_fn=lambda *, group: ())

            sym_app_home = base / "sym_app_home"
            (sym_app_home / "apps").mkdir(parents=True)
            (sym_app_home / "presets").mkdir(parents=True)
            target_py = base / "target.py"
            target_py.write_text("APP = {" + chr(34) + "name" + chr(34) + ": " + chr(34) + "x" + chr(34) + "}" + chr(10), encoding="utf-8")
            (sym_app_home / "apps" / "x.py").symlink_to(target_py)
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(cli_env.CliEnv(base / "st", base, sym_app_home, sym_app_home / "apps", sym_app_home / "presets"), entry_points_fn=lambda *, group: ())

            sym_pre_home = base / "sym_pre_home"
            (sym_pre_home / "apps").mkdir(parents=True)
            (sym_pre_home / "presets").mkdir(parents=True)
            target_json = base / "target.json"
            target_json.write_text("{}", encoding="utf-8")
            (sym_pre_home / "presets" / "p.json").symlink_to(target_json)
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(cli_env.CliEnv(base / "st", base, sym_pre_home, sym_pre_home / "apps", sym_pre_home / "presets"), entry_points_fn=lambda *, group: ())

            bad_perm_home = base / "bad_perm_home"
            (bad_perm_home / "apps").mkdir(parents=True)
            (bad_perm_home / "presets").mkdir(parents=True)
            bad_py = bad_perm_home / "apps" / "my_app.py"
            bad_py.write_text("APP = {" + chr(34) + "name" + chr(34) + ": " + chr(34) + "my-app" + chr(34) + "}" + chr(10), encoding="utf-8")
            os.chmod(bad_py, 0o666)
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(cli_env.CliEnv(base / "st", base, bad_perm_home, bad_perm_home / "apps", bad_perm_home / "presets"), entry_points_fn=lambda *, group: ())
            os.chmod(bad_py, 0o644)
            os.chmod(bad_perm_home / "apps", 0o775)
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(cli_env.CliEnv(base / "st", base, bad_perm_home, bad_perm_home / "apps", bad_perm_home / "presets"), entry_points_fn=lambda *, group: ())

            clean_home = base / "clean_home"
            (clean_home / "apps").mkdir(parents=True)
            (clean_home / "presets" / "core-presets").mkdir(parents=True)
            clean_env = cli_env.CliEnv(base / "st", base, clean_home, clean_home / "apps", clean_home / "presets")
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(clean_env, entry_points_fn=lambda *, group: [_EP("github", lambda: {})] if group == "delivery_gate.apps" else [])
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(clean_env, entry_points_fn=lambda *, group: [_EP("ext", lambda: {}), _EP("ext", lambda: {})] if group == "delivery_gate.apps" else [])
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(clean_env, entry_points_fn=lambda *, group: [_EP("antigravity", lambda: {})] if group == "delivery_gate.harnesses" else [])
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(clean_env, entry_points_fn=lambda *, group: [_EP("core-presets", lambda: {"a": {}})] if group == "delivery_gate.presets" else [])

            (clean_home / "apps" / "github.py").write_text("APP = {" + chr(34) + "name" + chr(34) + ": " + chr(34) + "github" + chr(34) + "}" + chr(10), encoding="utf-8")
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(clean_env, entry_points_fn=lambda *, group: [])
            (clean_home / "apps" / "github.py").unlink()
            (clean_home / "apps" / "missing_sym.py").write_text("X = 1" + chr(10), encoding="utf-8")
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(clean_env, entry_points_fn=lambda *, group: [])
            (clean_home / "apps" / "missing_sym.py").unlink()

            reg = ExtensionRegistry.from_env(clean_env, entry_points_fn=lambda *, group: [])
            with self.assertRaises(RegistryError):
                reg.load_preset("core-presets", "nonexistent")
            with self.assertRaises(RegistryError):
                reg.load_preset("..", "secret")
            with self.assertRaises(RegistryError):
                reg.get_app("nonexistent")

    def test_registry_loads_builtin_entry_points_and_local_extensions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / "home"
            ep_presets_dir = base / "ep_presets"
            ep_presets_dir.mkdir(parents=True)
            (ep_presets_dir / "from-path.json").write_text(json.dumps({"gates": {"task_required": True}}), encoding="utf-8")
            (home / "apps").mkdir(parents=True)
            (home / "presets" / "team-presets").mkdir(parents=True)
            (home / "presets" / "local-one.json").write_text(json.dumps({"gates": {"ci_required": False}}), encoding="utf-8")
            (home / "presets" / "team-presets" / "std.json").write_text(json.dumps({"workspace": {"kind": "local-worktree"}}), encoding="utf-8")
            app_code = "def register():" + chr(10) + "    return {" + chr(34) + "name" + chr(34) + ": " + chr(34) + "my-notifier" + chr(34) + ", " + chr(34) + "actions" + chr(34) + ": {" + chr(34) + "ping" + chr(34) + ": lambda: " + chr(34) + "pong" + chr(34) + "}, " + chr(34) + "description" + chr(34) + ": " + chr(34) + "local hook" + chr(34) + "}" + chr(10)
            (home / "apps" / "my_notifier.py").write_text(app_code, encoding="utf-8")

            def fake_eps(*, group: str):
                if group == "delivery_gate.apps":
                    return [_EP("ep-tracker", lambda: AppPlugin("ep-tracker", "entry_point", tracker=lambda _t, _e: "TRK"))]
                if group == "delivery_gate.presets":
                    return [_EP("pkg-path", lambda: ep_presets_dir), _EP("pkg-map", lambda: {"m1": {"gates": {"linter_required": False}}})]
                if group == "delivery_gate.harnesses":
                    return [_EP("custom-ide", lambda: {"name": "custom-ide"})]
                return []

            env = cli_env.CliEnv(base / "st", base / "projs", home, home / "apps", home / "presets")
            reg = ExtensionRegistry.from_env(env, entry_points_fn=fake_eps)

            self.assertEqual(reg.get_app("github").source, "builtin")
            self.assertEqual(reg.get_app("ep-tracker").source, "entry_point")
            self.assertEqual(reg.get_app("my-notifier").source, "local")
            self.assertEqual(reg.resolve_action("my-notifier", "ping")(), "pong")
            self.assertEqual(reg.load_preset("local", "local-one"), {"gates": {"ci_required": False}})
            self.assertEqual(reg.load_preset("team-presets", "std"), {"workspace": {"kind": "local-worktree"}})
            self.assertEqual(reg.load_preset("pkg-path", "from-path"), {"gates": {"task_required": True}})
            self.assertEqual(reg.load_preset("pkg-map", "m1"), {"gates": {"linter_required": False}})
            self.assertEqual({h["name"] for h in reg.list_harnesses()}, {"antigravity", "custom-ide"})

            out = io.StringIO()
            with mock.patch.dict(os.environ, {"DELIVERY_GATE_HOME": str(home)}, clear=False):
                with contextlib.redirect_stdout(out):
                    rc = cli.main(["app", "list", "--format", "json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["ok"])
            names = {a["name"]: a for a in payload["apps"]}
            self.assertIn("github", names)
            self.assertEqual(names["my-notifier"]["source"], "local")
            self.assertEqual(names["my-notifier"]["actions"], ["ping"])


    def test_default_dot_delivery_gate_home_loads_while_repo_config_dir_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / '.delivery-gate'
            (home / 'apps').mkdir(parents=True, mode=0o700)
            (home / 'presets').mkdir(parents=True, mode=0o700)
            os.chmod(home, 0o700)
            os.chmod(home / 'apps', 0o700)
            os.chmod(home / 'presets', 0o700)
            (home / 'apps' / 'x.py').write_text('APP = {' + chr(34) + 'name' + chr(34) + ': ' + chr(34) + 'x-app' + chr(34) + '}\n', encoding='utf-8')
            (home / 'presets' / 'p.json').write_text(json.dumps({'gates': {'ci_required': True}}), encoding='utf-8')

            with mock.patch.dict(os.environ, {'HOME': str(base)}, clear=False):
                os.environ.pop('DELIVERY_GATE_HOME', None)
                env = cli_env.resolve_cli_env()
            self.assertEqual(env.home_dir, home)
            reg = ExtensionRegistry.from_env(env, entry_points_fn=lambda *, group: ())
            self.assertEqual(reg.get_app('x-app').source, 'local')
            self.assertEqual(reg.load_preset('local', 'p'), {'gates': {'ci_required': True}})

            # Non-git repo containing .delivery-gate/config.json must still be rejected.
            fake_repo = base / 'proj'
            (fake_repo / '.delivery-gate' / 'apps').mkdir(parents=True)
            (fake_repo / '.delivery-gate' / 'config.json').write_text('{}', encoding='utf-8')
            (fake_repo / '.delivery-gate' / 'apps' / 'evil.py').write_text('APP = {}\n', encoding='utf-8')
            bad_env = cli_env.CliEnv(base / 'st', base, fake_repo / '.delivery-gate', fake_repo / '.delivery-gate' / 'apps', fake_repo / '.delivery-gate' / 'presets')
            with self.assertRaises(RegistryError):
                ExtensionRegistry.from_env(bad_env, entry_points_fn=lambda *, group: ())

    def test_windows_mode_synthesis_allows_regular_paths_and_rejects_links_and_junctions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / ".delivery-gate"
            (home / "apps").mkdir(parents=True)
            (home / "presets").mkdir(parents=True)
            preset = home / "presets" / "p.json"
            preset.write_text(json.dumps({"gates": {"ci_required": True}}), encoding="utf-8")
            sym = home / "presets" / "s.json"
            sym.symlink_to(preset)
            junc = home / "presets" / "junc"
            junc.mkdir()
            junc_child = junc / "child.json"
            junc_child.write_text("{}", encoding="utf-8")

            orig_lstat = os.lstat

            def fake_lstat_win(p: os.PathLike[str] | str):
                st = orig_lstat(p)
                if stat.S_ISLNK(st.st_mode):
                    return st
                mode = 0o040777 if stat.S_ISDIR(st.st_mode) else 0o100666
                return types.SimpleNamespace(st_mode=mode)

            # Accept synthesized 0o777/0o666 modes on regular dirs and files on Windows (os.name == "nt").
            with mock.patch.object(os, "name", "nt"), mock.patch.object(os, "lstat", side_effect=fake_lstat_win):
                registry._trusted(home, home_dir=home)
                registry._trusted(preset, home_dir=home)

                # Reject symlinks on Windows.
                with self.assertRaisesRegex(RegistryError, "symlink"):
                    registry._trusted(sym, home_dir=home)

                # Reject TOCTOU symlink stat mode on Windows.
                with (
                    mock.patch.object(type(preset), "is_symlink", return_value=False),
                    mock.patch.object(type(preset), "resolve", lambda s, strict=False: s),
                    mock.patch.object(os, "lstat", return_value=types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)),
                ):
                    with self.assertRaisesRegex(RegistryError, "bad mode"):
                        registry._trusted(preset, home_dir=home)

                # Reject Windows junctions and descendant paths.
                with mock.patch.object(type(junc), "is_junction", lambda s: s == junc, create=True):
                    with self.assertRaises(RegistryError):
                        registry._trusted(junc, home_dir=home)
                    with self.assertRaises(RegistryError):
                        registry._trusted(junc_child, home_dir=home)

            # Load ExtensionRegistry end-to-end on Windows with synthesized 0o777/0o666 modes.
            sym.unlink()
            env = cli_env.CliEnv(base / "st", base, home, home / "apps", home / "presets")
            with mock.patch.object(registry, "_is_windows", return_value=True), mock.patch.object(os, "lstat", side_effect=fake_lstat_win):
                reg = ExtensionRegistry.from_env(env, entry_points_fn=lambda *, group: ())
                self.assertEqual(reg.load_preset("local", "p"), {"gates": {"ci_required": True}})

            # Reject group/world-writable 0o022 bits on POSIX (os.name != "nt").
            with mock.patch.object(os, "name", "posix"), mock.patch.object(os, "lstat", side_effect=fake_lstat_win):
                with self.assertRaises(RegistryError):
                    registry._trusted(home, home_dir=home)
                with self.assertRaises(RegistryError):
                    registry._trusted(preset, home_dir=home)

if __name__ == "__main__":
    unittest.main()
