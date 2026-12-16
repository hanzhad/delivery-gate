"""Unit tests for core/diff_policy.py (unified diff parser and glob matcher)."""

from __future__ import annotations

import unittest

from core.diff_policy import match_glob, parse_unified_diff


class DiffPolicyTests(unittest.TestCase):
    def test_match_glob_handles_wildcards_basenames_and_dot_dirs(self) -> None:
        self.assertTrue(match_glob("docs/guide/intro.md", "docs/**"))
        self.assertTrue(match_glob("./docs/guide/intro.md", "docs/**"))
        self.assertTrue(match_glob("docs\\guide\\intro.md", "docs/**"))
        self.assertTrue(match_glob("nested/page.mdx", "**/*.mdx"))
        self.assertTrue(match_glob("README.md", "*.md"))
        self.assertTrue(match_glob("a/b/file_test.py", "*_test.*"))
        self.assertTrue(match_glob("src/a.py", "src/?.py"))
        self.assertFalse(match_glob(".docs/run.py", "docs/**"))
        self.assertFalse(match_glob("../docs/a.md", "docs/**"))
        self.assertFalse(match_glob(".github/workflows/ci.yml", "github/**"))
        self.assertFalse(match_glob("src/ab.py", "src/?.py"))

    def test_unified_diff_parser_handles_renames_copies_utf8_and_hunk_headers(self) -> None:
        diff = "\n".join(
            [
                "diff --git a/tests/old_test.py b/tests/new_test.py",
                "similarity index 100%",
                "rename from tests/old_test.py",
                "rename to tests/new_test.py",
                "diff --git a/core/a.py b/core/b.py",
                "similarity index 80%",
                "rename from core/a.py",
                "rename to core/b.py",
                "--- a/core/a.py",
                "+++ b/core/b.py",
                "@@ -1,2 +1,3 @@",
                " keep",
                "---old",
                "+++new",
                "+Привет",
                "diff --git a/core/gone.py b/core/gone.py",
                "deleted file mode 100644",
                "--- a/core/gone.py",
                "+++ /dev/null",
                "@@ -1,2 +0,0 @@",
                "-line1",
                "-line2",
                'diff --git "a/docs/my file.md" "b/docs/my file.md"',
                "new file mode 100644",
                "--- /dev/null",
                '+++ "b/docs/my file.md"',
                "@@ -0,0 +1 @@",
                "+hello",
                "diff --git a/src/orig.py b/src/copy.py",
                "similarity index 100%",
                "copy from src/orig.py",
                "copy to src/copy.py",
            ]
        )
        parsed = parse_unified_diff(diff)
        self.assertEqual(len(parsed), 5)
        self.assertEqual(
            (parsed[0].path, parsed[0].previous_path, parsed[0].status, parsed[0].additions),
            ("tests/new_test.py", "tests/old_test.py", "renamed", 0),
        )
        self.assertEqual((parsed[1].path, parsed[1].previous_path, parsed[1].status), ("core/b.py", "core/a.py", "renamed"))
        self.assertEqual((parsed[1].additions, parsed[1].deletions), (2, 1))
        self.assertEqual(parsed[1].added_bytes, len("++new".encode("utf-8")) + len("Привет".encode("utf-8")))
        self.assertEqual((parsed[2].path, parsed[2].status, parsed[2].additions, parsed[2].deletions), ("core/gone.py", "removed", 0, 2))
        self.assertEqual((parsed[3].path, parsed[3].status, parsed[3].added_bytes), ("docs/my file.md", "added", 5))
        self.assertEqual((parsed[4].path, parsed[4].previous_path, parsed[4].status), ("src/copy.py", "src/orig.py", "copied"))

    def test_parser_splits_only_on_lf_and_handles_empty_input(self) -> None:
        self.assertEqual(parse_unified_diff(""), ())
        for label, sep in (("form_feed", "\x0c"), ("line_sep", "\u2028"), ("lone_cr", "\r")):
            with self.subTest(sep=label):
                line1 = f"a{sep}b"
                diff = "\n".join(
                    [
                        "diff --git a/core/m.py b/core/m.py",
                        "new file mode 100644",
                        "--- /dev/null",
                        "+++ b/core/m.py",
                        "@@ -0,0 +1,3 @@",
                        f"+{line1}",
                        "+c",
                        "+d",
                    ]
                )
                parsed = parse_unified_diff(diff)
                self.assertEqual(len(parsed), 1)
                self.assertEqual(parsed[0].additions, 3)
                expected_bytes = sum(len(s.encode("utf-8")) for s in (line1, "c", "d"))
                self.assertEqual(parsed[0].added_bytes, expected_bytes)

        crlf_diff = "\n".join(
            [
                "diff --git a/core/crlf.py b/core/crlf.py",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/core/crlf.py",
                "@@ -0,0 +1,2 @@",
                "+a\r",
                "+b\r",
            ]
        )
        crlf_parsed = parse_unified_diff(crlf_diff)
        self.assertEqual((len(crlf_parsed), crlf_parsed[0].additions, crlf_parsed[0].added_bytes), (1, 2, 4))


if __name__ == "__main__":
    unittest.main()
