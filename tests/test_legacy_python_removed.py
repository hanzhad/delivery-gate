"""Verify legacy Python core, runtime, and Nuitka build artifacts are removed."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class LegacyPythonRemovalTests(unittest.TestCase):
    """Enforce post-cutover Go-only runtime boundaries."""

    def test_legacy_python_trees_and_scripts_are_absent(self) -> None:
        for rel_path in ("core", "runtime", "scripts/build_nuitka.py", "pyproject.toml"):
            with self.subTest(path=rel_path):
                self.assertFalse(
                    (REPO_ROOT / rel_path).exists(),
                    f"Legacy Python path {rel_path!r} must be removed",
                )

    def test_bin_wrappers_do_not_invoke_python_runtime(self) -> None:
        self.assertFalse((REPO_ROOT / "bin/pr-gate").exists(), "Legacy bin/pr-gate must be removed")
        for wrapper in ("bin/delivery-gate",):
            with self.subTest(wrapper=wrapper):
                content = (REPO_ROOT / wrapper).read_text(encoding="utf-8")
                self.assertNotIn("runtime.cli", content)
                self.assertNotIn("python3", content)
                self.assertIn("go build", content)

    def test_security_scan_script_remains_functional(self) -> None:
        scan_script = REPO_ROOT / "scripts" / "scan.py"
        self.assertTrue(scan_script.is_file(), "scripts/scan.py must remain present")
        proc = subprocess.run(
            [sys.executable, str(scan_script), "--tree", "."],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
