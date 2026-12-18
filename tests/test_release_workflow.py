"""Tests for the single-runner Go cross-compilation release workflow."""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"
INSTALL_SH = REPO_ROOT / "install.sh"
INSTALL_PS1 = REPO_ROOT / "install.ps1"
CLI_ADMIN_GO = REPO_ROOT / "internal" / "runtime" / "cli_admin.go"


class ReleaseWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow_text = RELEASE_WORKFLOW.read_text(encoding="utf-8")

    def test_single_runner_ubuntu_without_nuitka(self) -> None:
        lower = self.workflow_text.lower()
        for forbidden in ("nuitka", "build_nuitka", "patchelf", "macos-latest", "windows-latest"):
            self.assertNotIn(forbidden, lower, f"release.yml must not reference {forbidden!r}")
        runners = re.findall(r"runs-on:\s*(\S+)", self.workflow_text)
        self.assertGreaterEqual(len(runners), 2, "release.yml must define verify and build/publish runners")
        for runner in runners:
            self.assertEqual(runner, "ubuntu-latest")

    def test_go_cross_compilation_flags_and_targets(self) -> None:
        self.assertIn("actions/setup-go@v5", self.workflow_text)
        self.assertIn("CGO_ENABLED=0", self.workflow_text)
        self.assertIn("-trimpath", self.workflow_text)
        self.assertIn(
            "-X github.com/hanzhad/delivery-gate/internal/runtime.Version=",
            self.workflow_text,
        )
        self.assertIn("./cmd/delivery-gate", self.workflow_text)
        self.assertIn("go vet ./...", self.workflow_text)
        self.assertIn("go test -race ./...", self.workflow_text)
        for target in ("linux-amd64", "windows-amd64", "darwin-arm64"):
            self.assertIn(target, self.workflow_text, f"missing release target {target}")
        self.assertIn("delivery-gate-linux-amd64.tar.gz", self.workflow_text)
        self.assertIn("delivery-gate-darwin-arm64.tar.gz", self.workflow_text)
        self.assertIn("delivery-gate-windows-amd64.zip", self.workflow_text)

    def test_checksums_and_release_assets_contract(self) -> None:
        self.assertIn("SHA256SUMS.txt", self.workflow_text)
        self.assertIn("softprops/action-gh-release@v2", self.workflow_text)
        self.assertIn("install.sh", self.workflow_text)
        self.assertIn("install.ps1", self.workflow_text)

        sh_text = INSTALL_SH.read_text(encoding="utf-8")
        self.assertIn('ASSET="delivery-gate-${OS_TAG}-${ARCH_TAG}.tar.gz"', sh_text)
        self.assertIn("SHA256SUMS.txt", sh_text)

        ps1_text = INSTALL_PS1.read_text(encoding="utf-8")
        self.assertIn('$Asset = "delivery-gate-windows-amd64.zip"', ps1_text)
        self.assertIn("SHA256SUMS.txt", ps1_text)

    def test_go_version_symbol_is_linkable_var(self) -> None:
        cli_admin = CLI_ADMIN_GO.read_text(encoding="utf-8")
        self.assertRegex(
            cli_admin,
            r"(?m)^var\s+Version\s*=",
            "internal/runtime.Version must be a var so -ldflags -X can inject release versions",
        )


if __name__ == "__main__":
    unittest.main()
