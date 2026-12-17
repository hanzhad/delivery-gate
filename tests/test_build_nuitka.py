"""Tests for scripts/build_nuitka.py and CI/Release workflows."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import build_nuitka as bn  # noqa: E402
from core import __version__  # noqa: E402
from runtime import catalog, cli, marketplace, rules_sync, trust  # noqa: E402


class BuildNuitkaTests(unittest.TestCase):
    def test_detect_platform_and_archive_filenames(self) -> None:
        with mock.patch("platform.system", return_value="Windows"), mock.patch("platform.machine", return_value="AMD64"):
            self.assertEqual(bn.detect_platform(), "windows-amd64")
        with mock.patch("platform.system", return_value="Linux"), mock.patch("platform.machine", return_value="x86_64"):
            self.assertEqual(bn.detect_platform(), "linux-amd64")
        with mock.patch("platform.system", return_value="Darwin"), mock.patch("platform.machine", return_value="arm64"):
            self.assertEqual(bn.detect_platform(), "darwin-arm64")
        with mock.patch("platform.system", return_value="Darwin"), mock.patch("platform.machine", return_value="x86_64"):
            with self.assertRaises(RuntimeError):
                bn.detect_platform()

        self.assertEqual(bn.archive_filename("windows-amd64"), "delivery-gate-windows-amd64.zip")
        self.assertEqual(bn.archive_filename("linux-amd64"), "delivery-gate-linux-amd64.tar.gz")
        self.assertEqual(bn.archive_filename("darwin-arm64"), "delivery-gate-darwin-arm64.tar.gz")

        ps1 = (REPO_ROOT / "install.ps1").read_text(encoding="utf-8")
        sh = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("delivery-gate-windows-amd64.zip", ps1)
        self.assertIn("delivery-gate-${OS_TAG}-${ARCH_TAG}.tar.gz", sh)

    def test_package_archive_rejects_symlinks_and_builds_safe_archives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp) / "stage"
            stage.mkdir()
            (stage / "delivery-gate").write_bytes(b"bin-data")
            (stage / "lib").mkdir()
            (stage / "lib" / "mod.so").write_bytes(b"so-data")

            zip_out = Path(tmp) / "out" / bn.archive_filename("windows-amd64")
            z_sha = bn.package_archive(stage, zip_out, "windows-amd64")
            self.assertEqual(z_sha, hashlib.sha256(zip_out.read_bytes()).hexdigest())
            with zipfile.ZipFile(zip_out) as zf:
                names = set(zf.namelist())
            self.assertEqual(names, {"delivery-gate", "lib/mod.so"})
            trust.safe_extract_archive(zip_out, Path(tmp) / "ext_win")
            self.assertEqual((Path(tmp) / "ext_win" / "lib" / "mod.so").read_bytes(), b"so-data")

            tar_out = Path(tmp) / "out" / bn.archive_filename("linux-amd64")
            t_sha = bn.package_archive(stage, tar_out, "linux-amd64")
            self.assertEqual(t_sha, hashlib.sha256(tar_out.read_bytes()).hexdigest())
            with tarfile.open(tar_out, "r:gz") as tf:
                self.assertTrue(all(not m.islnk() and not m.issym() for m in tf.getmembers()))
            trust.safe_extract_archive(tar_out, Path(tmp) / "ext_lin")
            self.assertEqual((Path(tmp) / "ext_lin" / "delivery-gate").read_bytes(), b"bin-data")

            if os.name != "nt":
                (stage / "bad-link").symlink_to(stage / "delivery-gate")
                with self.assertRaises(RuntimeError):
                    bn.package_archive(stage, Path(tmp) / "out" / "bad.tar.gz", "linux-amd64")

    def test_smoke_test_binary_checks_cli_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "cli.dist"
            dist.mkdir()
            (dist / "delivery-gate").write_bytes(b"bin")
            seen: list[list[str]] = []

            def _fake_run(cmd: list[str], **_kw: object) -> mock.MagicMock:
                seen.append(cmd)
                out = '{"ok": true}' if "--json" in cmd else "ok"
                return mock.MagicMock(returncode=0, stdout=out, stderr="")

            with mock.patch("subprocess.run", side_effect=_fake_run):
                bn.smoke_test_binary(dist, "linux-amd64")
            self.assertEqual([c[1:] for c in seen], [["--version"], ["--help"], ["doctor", "--help"], ["--json", "--version"]])

            for argv in (["--json", "--version"], ["--format", "json", "--version"], ["--version", "--format", "json"]):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = cli.main(argv)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out.getvalue()), {"ok": True, "version": __version__})
            out_txt = io.StringIO()
            with contextlib.redirect_stdout(out_txt):
                rc_txt = cli.main(["--version"])
            self.assertEqual(rc_txt, 0)
            self.assertEqual(out_txt.getvalue().strip(), f"pr-gate {__version__}")

    def test_build_standalone_smoke_and_checksum_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            fake_dist = tmp_p / "cli.dist"
            fake_dist.mkdir()
            plat = bn.detect_platform()
            exe = fake_dist / bn.exe_name(plat)
            exe.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "if '--json' in sys.argv:\n"
                "    print(json.dumps({'ok': True, 'version': '2.0.0'}))\n"
                "else:\n"
                "    print('ok')\n",
                encoding="utf-8",
            )
            if os.name != "nt":
                exe.chmod(0o755)
            out_dir = tmp_p / "dist"
            with mock.patch.object(bn, "_run_nuitka", return_value=fake_dist):
                arc, digest = bn.build_standalone("v2.0.0", plat, out_dir, skip_smoke=(os.name == "nt"))
            self.assertEqual(arc, out_dir / bn.archive_filename(plat))
            self.assertTrue(arc.is_file())
            sums = (out_dir / f"SHA256SUMS-{plat}.txt").read_text(encoding="utf-8")
            self.assertEqual(sums, f"{digest}  {arc.name}\n")

    def test_ci_and_release_workflow_contracts(self) -> None:
        ci_txt = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for token in (
            "ubuntu-latest",
            "windows-latest",
            "scripts/scan.py --tree .",
            "scripts/scan.py --history",
            "compileall -q core runtime scripts tests",
            "shellcheck bin/pr-gate bin/delivery-gate install.sh",
            "tests/test_core_purity.py",
        ):
            self.assertIn(token, ci_txt)

        rel_txt = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        for token in (
            "workflow_dispatch:",
            "windows-amd64",
            "linux-amd64",
            "darwin-arm64",
            'uname -m',
            "patchelf ccache",
            "scripts/build_nuitka.py",
            "SHA256SUMS.txt",
            "install.ps1",
            "install.sh",
            "softprops/action-gh-release@v2",
        ):
            self.assertIn(token, rel_txt)

        bn_txt = (REPO_ROOT / "scripts" / "build_nuitka.py").read_text(encoding="utf-8")
        self.assertIn("--include-package=core", bn_txt)
        self.assertIn("--include-package=runtime", bn_txt)
        self.assertTrue(callable(rules_sync.sync_project_rules))
        self.assertTrue(callable(rules_sync.sync_known_projects))
        self.assertTrue(callable(catalog.search_catalog))
        self.assertTrue(callable(marketplace.init_project_config))

    def test_core_version_is_v3_release(self) -> None:
        self.assertEqual(__version__, "3.0.0")
        self.assertNotEqual(__version__, "2.2.0")

    def test_build_standalone_injects_version_and_restores_on_success_and_failure(self) -> None:
        init_path = REPO_ROOT / "core" / "__init__.py"
        original_bytes = init_path.read_bytes()
        plat = bn.detect_platform()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            fake_dist = tmp_p / "cli.dist"
            fake_dist.mkdir()
            exe = fake_dist / bn.exe_name(plat)
            exe.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "if '--json' in sys.argv:\n"
                "    print(json.dumps({'ok': True, 'version': '3.4.5'}))\n"
                "else:\n"
                "    print('pr-gate 3.4.5')\n",
                encoding="utf-8",
            )
            if os.name != "nt":
                exe.chmod(0o755)

            seen_during_build: list[str] = []

            def _capture_build(_entry: Path, _out: Path, _plat: str) -> Path:
                seen_during_build.append(init_path.read_text(encoding="utf-8"))
                return fake_dist

            out_dir = tmp_p / "dist"
            with mock.patch.object(bn, "_run_nuitka", side_effect=_capture_build):
                bn.build_standalone("v3.4.5", plat, out_dir, skip_smoke=(os.name == "nt"))

            self.assertEqual(len(seen_during_build), 1)
            self.assertIn('__version__ = "3.4.5"', seen_during_build[0])
            self.assertEqual(init_path.read_bytes(), original_bytes)

            def _failing_build(_entry: Path, _out: Path, _plat: str) -> Path:
                seen_during_build.append(init_path.read_text(encoding="utf-8"))
                raise RuntimeError("simulated nuitka failure")

            with mock.patch.object(bn, "_run_nuitka", side_effect=_failing_build):
                with self.assertRaisesRegex(RuntimeError, "simulated nuitka failure"):
                    bn.build_standalone("3.9.9", plat, out_dir, skip_smoke=True)

            self.assertEqual(len(seen_during_build), 2)
            self.assertIn('__version__ = "3.9.9"', seen_during_build[1])
            self.assertEqual(init_path.read_bytes(), original_bytes)

    def test_smoke_test_binary_rejects_version_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "cli.dist"
            dist.mkdir()
            (dist / "delivery-gate").write_bytes(b"bin")

            def _stale_run(cmd: list[str], **_kw: object) -> mock.MagicMock:
                out = '{"ok": true, "version": "2.2.0"}' if "--json" in cmd else "pr-gate 2.2.0"
                return mock.MagicMock(returncode=0, stdout=out, stderr="")

            with mock.patch("subprocess.run", side_effect=_stale_run):
                with self.assertRaises(RuntimeError):
                    bn.smoke_test_binary(dist, "linux-amd64", expected_version="3.0.0")


if __name__ == "__main__":
    unittest.main()
