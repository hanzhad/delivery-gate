"""Verify GitHub Actions CI workflow covers Python and conditional Go checks."""

from __future__ import annotations

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"


class TestCiWorkflow(unittest.TestCase):
    """Validate .github/workflows/ci.yml steps for Python and Go."""

    def setUp(self) -> None:
        self.workflow = CI_WORKFLOW.read_text(encoding="utf-8")

    def test_go_toolchain_setup_configured(self) -> None:
        self.assertIn("uses: actions/setup-go@v5", self.workflow)
        self.assertRegex(
            self.workflow,
            r'uses:\s*actions/setup-go@v5\s*\n\s*with:\s*\n\s*go-version:\s*"1\.24"\s*\n\s*cache:\s*false',
        )

    def test_conditional_go_vet_and_test_steps(self) -> None:
        self.assertIn("if: hashFiles('go.mod') != ''", self.workflow)
        self.assertIn("go vet ./...", self.workflow)
        self.assertIn("go test ./...", self.workflow)
        self.assertIn(
            "if: hashFiles('go.mod') != '' && matrix.os == 'ubuntu-latest'",
            self.workflow,
        )
        self.assertIn("go test -race ./...", self.workflow)

    def test_existing_python_and_security_checks_retained(self) -> None:
        expected_snippets = (
            "os: [ubuntu-latest, windows-latest]",
            "uses: actions/checkout@v4",
            "uses: actions/setup-python@v5",
            'python-version: "3.12"',
            "python scripts/scan.py --tree .",
            "python scripts/scan.py --history",
            "python -m compileall -q core runtime scripts tests",
            "shellcheck bin/pr-gate bin/delivery-gate install.sh",
            "python -m unittest discover -s tests -v",
            "python -m unittest tests/test_core_purity.py -v",
        )
        for snippet in expected_snippets:
            with self.subTest(snippet=snippet):
                self.assertIn(snippet, self.workflow)


if __name__ == "__main__":
    unittest.main()
