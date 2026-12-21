"""Verify GitHub Actions CI workflow enforces Linux-first checks and slim Windows smoke."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"


def _extract_job_block(workflow: str, job_name: str) -> str:
    """Return the indented YAML block for a top-level job."""
    pattern = rf"(?m)^  {re.escape(job_name)}:\n((?:    .*\n|\n)*)"
    match = re.search(pattern, workflow)
    if match is None:
        raise AssertionError(f"Missing job '{job_name}' in {CI_WORKFLOW.name}")
    return match.group(1)


class TestCiWorkflow(unittest.TestCase):
    """Validate .github/workflows/ci.yml topology for Linux and Windows."""

    def setUp(self) -> None:
        self.workflow = CI_WORKFLOW.read_text(encoding="utf-8")
        self.linux_job = _extract_job_block(self.workflow, "verify-linux")
        self.windows_job = _extract_job_block(self.workflow, "verify-windows")

    def test_go_toolchain_cache_enabled(self) -> None:
        self.assertNotIn("cache: false", self.workflow)
        setup_go_re = (
            r'uses:\s*actions/setup-go@v5\s*\n'
            r'\s*with:\s*\n'
            r'\s*go-version:\s*"1\.24"\s*\n'
            r'\s*cache:\s*true'
        )
        self.assertRegex(self.linux_job, setup_go_re)
        self.assertRegex(self.windows_job, setup_go_re)

    def test_linux_job_runs_full_checks_without_duplicates(self) -> None:
        expected_snippets = (
            "runs-on: ubuntu-latest",
            "uses: actions/checkout@v4",
            "fetch-depth: 0",
            "uses: actions/setup-python@v5",
            'python-version: "3.12"',
            "python scripts/scan.py --tree .",
            "python scripts/scan.py --history",
            "python -m compileall -q scripts tests",
            "shellcheck bin/delivery-gate install.sh",
            "python -m unittest discover -s tests -v",
            "go vet ./...",
            "go test -race ./...",
            "CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./cmd/delivery-gate",
        )
        for snippet in expected_snippets:
            with self.subTest(snippet=snippet):
                self.assertIn(snippet, self.linux_job)
        self.assertNotIn("bin/pr-gate", self.workflow)
        self.assertNotIn("tests/test_core_purity.py", self.linux_job)
        self.assertNotIn("core runtime", self.linux_job)
        self.assertNotRegex(self.linux_job, r"(?m)^\s*go test \./\.\.\.\s*$")

    def test_windows_job_runs_slim_go_smoke(self) -> None:
        expected_snippets = (
            "runs-on: windows-latest",
            "uses: actions/checkout@v4",
            "fetch-depth: 1",
            "go vet ./...",
            "go test ./internal/runtime -run 'TestRunGuard|TestCompiledBinary|TestAppsLock|TestAppProcess|TestResolveRuntimeEnv'",
        )
        for snippet in expected_snippets:
            with self.subTest(snippet=snippet):
                self.assertIn(snippet, self.windows_job)
        self.assertNotIn("actions/setup-python@v5", self.windows_job)
        self.assertNotIn("scan.py --history", self.windows_job)
        self.assertNotIn("unittest", self.windows_job)


class TestReleaseWorkflow(unittest.TestCase):
    """Validate .github/workflows/release.yml verification shellcheck targets."""

    def setUp(self) -> None:
        self.workflow = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.verify_job = _extract_job_block(self.workflow, "verify")

    def test_release_verify_job_shellchecks_active_scripts_without_pr_gate(self) -> None:
        self.assertIn("shellcheck bin/delivery-gate install.sh", self.verify_job)
        self.assertNotIn("bin/pr-gate", self.workflow)


if __name__ == "__main__":
    unittest.main()
