"""Verify scripts/scan.py --history defaults to HEAD while supporting --range."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCAN_SCRIPT = REPO_ROOT / "scripts" / "scan.py"
CLEAN_EMAIL = "clean-author@example.com"
PERSONAL_EMAIL = "personal-author" + "@" + "private-mail.invalid"


def _git(repo: Path, *args: str, email: str = CLEAN_EMAIL) -> None:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": email,
            "GIT_COMMITTER_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": email,
        }
    )
    subprocess.run(
        ["git", "-c", "commit.gpgsign=false", *args],
        cwd=repo,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )


class TestScanHistoryDefault(unittest.TestCase):
    """Validate --history scans only HEAD by default and honors --range."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self._tmp.name)
        _git(self.repo, "init", "-b", "main")
        (self.repo / "clean.txt").write_text("clean content\n", encoding="utf-8")
        _git(self.repo, "add", "clean.txt")
        _git(self.repo, "commit", "-m", "chore: initial clean commit")

        _git(self.repo, "checkout", "-b", "unmerged-personal")
        (self.repo / "branch.txt").write_text("branch content\n", encoding="utf-8")
        _git(self.repo, "add", "branch.txt")
        _git(
            self.repo,
            "commit",
            "-m",
            "chore: commit with personal email",
            email=PERSONAL_EMAIL,
        )

        _git(self.repo, "checkout", "main")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_scan(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCAN_SCRIPT), *args],
            cwd=self.repo,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_history_without_range_scans_only_head(self) -> None:
        proc = self._run_scan("--history")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("findings: 0", proc.stdout)

    def test_history_with_range_all_catches_unmerged_branch(self) -> None:
        proc = self._run_scan("--history", "--range=--all")
        self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
        self.assertIn("email", proc.stdout)

    def test_history_with_explicit_branch_range_catches_unmerged_branch(self) -> None:
        proc = self._run_scan("--history", "--range", "unmerged-personal")
        self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
        self.assertIn("email", proc.stdout)

    def test_history_allows_dependabot_signed_off_by_email(self) -> None:
        (self.repo / "dependabot.txt").write_text("bump dependency\n", encoding="utf-8")
        _git(self.repo, "add", "dependabot.txt")
        _git(
            self.repo,
            "commit",
            "-m",
            "chore(deps): bump action\n\nSigned-off-by: dependabot[bot] <support@github.com>",
        )
        proc = self._run_scan("--history")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("findings: 0", proc.stdout)


if __name__ == "__main__":
    unittest.main()