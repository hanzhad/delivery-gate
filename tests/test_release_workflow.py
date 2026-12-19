"""Tests for the Go cross-compilation release workflow and pre-publish smoke gate."""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"
INSTALL_SH = REPO_ROOT / "install.sh"
INSTALL_PS1 = REPO_ROOT / "install.ps1"
CLI_ADMIN_GO = REPO_ROOT / "internal" / "runtime" / "cli_admin.go"


def _parse_job_blocks(workflow_text: str) -> dict[str, str]:
    """Return top-level job blocks under `jobs:` keyed by job name."""
    match = re.search(r"(?m)^jobs:\s*$", workflow_text)
    if not match:
        return {}
    body = workflow_text[match.end() :]
    headers = list(re.finditer(r"(?m)^  ([a-z0-9-]+):\s*$", body))
    blocks: dict[str, str] = {}
    for index, header in enumerate(headers):
        start = header.start()
        end = headers[index + 1].start() if index + 1 < len(headers) else len(body)
        blocks[header.group(1)] = body[start:end]
    return blocks


def _extract_needs(job_block: str) -> list[str]:
    """Extract job names listed in a job's `needs:` directive."""
    inline_list = re.search(r"(?m)^    needs:\s*\[([^\]]+)\]\s*$", job_block)
    if inline_list:
        return [item.strip() for item in inline_list.group(1).split(",") if item.strip()]
    single = re.search(r"(?m)^    needs:\s*([a-z0-9-]+)\s*$", job_block)
    if single:
        return [single.group(1)]
    block_list = re.search(r"(?ms)^    needs:\s*\n((?:      -\s*[a-z0-9-]+\s*\n?)+)", job_block)
    if block_list:
        return re.findall(r"(?m)^      -\s*([a-z0-9-]+)\s*$", block_list.group(1))
    return []


def _extract_runner(job_block: str) -> str:
    """Extract the `runs-on:` value from a job block."""
    match = re.search(r"(?m)^    runs-on:\s*(\S+)\s*$", job_block)
    return match.group(1) if match else ""


class ReleaseWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow_text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.jobs = _parse_job_blocks(self.workflow_text)

    def test_verify_job_omits_legacy_python_targets(self) -> None:
        verify_job = self.jobs["verify"]
        self.assertIn("python -m compileall -q scripts tests", verify_job)
        self.assertNotIn("core runtime", verify_job)
        self.assertNotIn("tests/test_core_purity.py", verify_job)

    def test_no_legacy_nuitka_or_macos_runners(self) -> None:
        lower = self.workflow_text.lower()
        for forbidden in ("nuitka", "build_nuitka", "patchelf", "macos-latest"):
            self.assertNotIn(forbidden, lower, f"release.yml must not reference {forbidden!r}")

    def test_pre_publish_smoke_gate_dag_and_runners(self) -> None:
        expected_jobs = ("verify", "build", "smoke-linux", "smoke-windows", "publish")
        self.assertEqual(tuple(self.jobs.keys()), expected_jobs)
        self.assertNotIn("release", self.jobs)

        self.assertEqual(_extract_runner(self.jobs["verify"]), "ubuntu-latest")
        self.assertEqual(_extract_runner(self.jobs["build"]), "ubuntu-latest")
        self.assertEqual(_extract_runner(self.jobs["smoke-linux"]), "ubuntu-latest")
        self.assertEqual(_extract_runner(self.jobs["smoke-windows"]), "windows-latest")
        self.assertEqual(_extract_runner(self.jobs["publish"]), "ubuntu-latest")

        self.assertEqual(_extract_needs(self.jobs["build"]), ["verify"])
        self.assertEqual(_extract_needs(self.jobs["smoke-linux"]), ["build"])
        self.assertEqual(_extract_needs(self.jobs["smoke-windows"]), ["build"])
        self.assertEqual(
            _extract_needs(self.jobs["publish"]),
            ["build", "smoke-linux", "smoke-windows"],
        )

    def test_artifact_handoff_and_publish_gate_order(self) -> None:
        self.assertIn("actions/upload-artifact@v4", self.jobs["build"])
        for job_name in ("smoke-linux", "smoke-windows", "publish"):
            self.assertIn(
                "actions/download-artifact@v4",
                self.jobs[job_name],
                f"{job_name} must download built release artifacts",
            )

        for job_name in ("verify", "build", "smoke-linux", "smoke-windows"):
            self.assertNotIn(
                "softprops/action-gh-release@v2",
                self.jobs[job_name],
                f"{job_name} must not publish before smoke gates pass",
            )
        self.assertIn("softprops/action-gh-release@v2", self.jobs["publish"])

    def test_smoke_linux_verifies_checksums_and_cli_commands(self) -> None:
        smoke_linux = self.jobs["smoke-linux"]
        self.assertIn("sha256sum -c", smoke_linux)
        self.assertIn("SHA256SUMS.txt", smoke_linux)
        self.assertIn("delivery-gate-linux-amd64.tar.gz", smoke_linux)
        self.assertIn("./delivery-gate --version --json", smoke_linux)
        self.assertIn("./delivery-gate doctor --json", smoke_linux)
        self.assertIn("./delivery-gate guard check --stdin-json", smoke_linux)

    def test_smoke_windows_verifies_checksums_cli_and_utf8_bom(self) -> None:
        smoke_windows = self.jobs["smoke-windows"]
        self.assertIn("SHA256SUMS.txt", smoke_windows)
        self.assertIn("delivery-gate-windows-amd64.zip", smoke_windows)
        self.assertIn("Get-FileHash", smoke_windows)
        self.assertIn("Expand-Archive", smoke_windows)
        self.assertIn("delivery-gate.exe", smoke_windows)
        self.assertIn("--version --json", smoke_windows)
        self.assertIn("doctor --json", smoke_windows)
        self.assertIn("guard check --stdin-json", smoke_windows)
        self.assertIn("0xEF, 0xBB, 0xBF", smoke_windows)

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
