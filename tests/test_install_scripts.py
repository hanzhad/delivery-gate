"""Tests for install.sh and install.ps1 auto-setup behavior and opt-out flags."""

from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL_SH = REPO_ROOT / "install.sh"
INSTALL_PS1 = REPO_ROOT / "install.ps1"


def _detect_asset_name() -> str:
    system = platform.system().lower()
    if system == "linux":
        os_tag = "linux"
    elif system == "darwin":
        os_tag = "darwin"
    else:
        raise unittest.SkipTest(f"Unsupported OS for install.sh execution: {system}")

    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        arch_tag = "amd64"
    elif machine in ("arm64", "aarch64"):
        arch_tag = "arm64"
    else:
        raise unittest.SkipTest(f"Unsupported arch for install.sh execution: {machine}")

    return f"delivery-gate-{os_tag}-{arch_tag}.tar.gz"


def _build_stub_release(fixture_dir: Path, log_path: Path) -> tuple[str, Path, Path]:
    asset = _detect_asset_name()
    archive_path = fixture_dir / asset
    sums_path = fixture_dir / "SHA256SUMS.txt"

    fake_bin = f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log_path}'\nexit 0\n".encode("utf-8")
    with tarfile.open(archive_path, "w:gz") as tf:
        info = tarfile.TarInfo(name="delivery-gate")
        info.size = len(fake_bin)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(fake_bin))

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    sums_path.write_text(f"{digest}  {asset}\n", encoding="utf-8")
    return asset, archive_path, sums_path


def _write_stub_curl(bin_dir: Path, asset: str, archive_path: Path, sums_path: Path) -> None:
    curl_path = bin_dir / "curl"
    curl_script = f"""#!/bin/sh
url=""
out=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o)
      out="$2"
      shift 2
      ;;
    http://*|https://*)
      url="$1"
      shift
      ;;
    *)
      shift
      ;;
  esac
done
case "$url" in
  *"/{asset}")
    cp '{archive_path}' "$out"
    ;;
  *"/SHA256SUMS.txt")
    cp '{sums_path}' "$out"
    ;;
  *)
    printf 'unexpected url: %s\\n' "$url" >&2
    exit 1
    ;;
esac
"""
    curl_path.write_text(curl_script, encoding="utf-8")
    curl_path.chmod(0o755)


class InstallShTests(unittest.TestCase):
    def _run_install_sh(
        self,
        args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fixture_dir = tmp_path / "fixture"
            stub_bin = tmp_path / "stub-bin"
            home_dir = tmp_path / "home"
            dg_home = tmp_path / "dg-home"
            log_path = tmp_path / "calls.log"
            fixture_dir.mkdir()
            stub_bin.mkdir()
            home_dir.mkdir()
            dg_home.mkdir()

            asset, archive_path, sums_path = _build_stub_release(fixture_dir, log_path)
            _write_stub_curl(stub_bin, asset, archive_path, sums_path)

            env = os.environ.copy()
            env["HOME"] = str(home_dir)
            env["DELIVERY_GATE_HOME"] = str(dg_home)
            env["PATH"] = f"{stub_bin}:{dg_home / 'bin'}:{env.get('PATH', '')}"
            env.pop("DELIVERY_GATE_NO_SETUP", None)
            if extra_env:
                env.update(extra_env)

            cmd = ["sh", str(INSTALL_SH)] + (args or [])
            result = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            calls = (
                [line for line in log_path.read_text(encoding="utf-8").splitlines() if line]
                if log_path.exists()
                else []
            )
            return result, calls

    def test_install_sh_syntax_valid(self) -> None:
        result = subprocess.run(
            ["sh", "-n", str(INSTALL_SH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)

    def test_install_sh_runs_setup_by_default(self) -> None:
        sh_text = INSTALL_SH.read_text(encoding="utf-8")
        self.assertRegex(sh_text, r'"\$\{BIN_DIR\}/delivery-gate"\s+setup\b')

        result, calls = self._run_install_sh()
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("setup", calls, f"expected delivery-gate setup invocation, got {calls!r}")

    def test_install_sh_no_setup_flag_skips_setup(self) -> None:
        sh_text = INSTALL_SH.read_text(encoding="utf-8")
        self.assertIn("--no-setup", sh_text)

        result, calls = self._run_install_sh(args=["--no-setup"])
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertNotIn("setup", calls, f"expected --no-setup to skip setup, got {calls!r}")

    def test_install_sh_no_setup_env_skips_setup(self) -> None:
        sh_text = INSTALL_SH.read_text(encoding="utf-8")
        self.assertIn("DELIVERY_GATE_NO_SETUP", sh_text)

        result, calls = self._run_install_sh(extra_env={"DELIVERY_GATE_NO_SETUP": "1"})
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertNotIn(
            "setup",
            calls,
            f"expected DELIVERY_GATE_NO_SETUP=1 to skip setup, got {calls!r}",
        )


class InstallPs1Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.ps1_text = INSTALL_PS1.read_text(encoding="utf-8")

    def test_install_ps1_supports_no_setup_switch(self) -> None:
        self.assertRegex(self.ps1_text, r"\[switch\]\$NoSetup\b")

    def test_install_ps1_supports_no_setup_env(self) -> None:
        self.assertIn("DELIVERY_GATE_NO_SETUP", self.ps1_text)

    def test_install_ps1_invokes_setup_and_checks_exit_code(self) -> None:
        self.assertIn("delivery-gate.exe", self.ps1_text)
        self.assertRegex(self.ps1_text, r"&\s+[^\n]*\bsetup\b")
        self.assertIn("$LASTEXITCODE", self.ps1_text)


if __name__ == "__main__":
    unittest.main()
