"""Unit and CLI tests for core/diff_policy.py and `pr-gate diff-check`."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from runtime import cli
from core.diff_policy import (
    classify_path,
    evaluate_diff_budget,
    parse_unified_diff,
)
from core.models import ChangedFile, SizePolicy


def _patch(path: str, added: list[str] | None = None, removed: list[str] | None = None, ctx: list[str] | None = None, *, status: str = "modified", prev: str | None = None) -> ChangedFile:
    add_lines = added or []
    rem_lines = removed or []
    ctx_lines = ctx or []
    old_cnt = len(rem_lines) + len(ctx_lines)
    new_cnt = len(add_lines) + len(ctx_lines)
    body = [f"@@ -1,{old_cnt} +1,{new_cnt} @@"]
    body.extend(f" {l}" for l in ctx_lines)
    body.extend(f"-{l}" for l in rem_lines)
    body.extend(f"+{l}" for l in add_lines)
    added_bytes = sum(len(l.encode("utf-8")) for l in add_lines)
    return ChangedFile(
        path=path,
        additions=len(add_lines),
        deletions=len(rem_lines),
        added_bytes=added_bytes,
        status=status,
        previous_path=prev,
        patch="\n".join(body),
    )


class DiffBudgetTests(unittest.TestCase):
    def test_three_bucket_classification_and_precedence(self) -> None:
        policy = SizePolicy(
            test_globs=("qa/**", "*.integration.py"),
            generated_globs=("src/gen/**", "*.pb.go"),
            fixture_globs=("samples/**",),
        )
        zero_paths = (
            "docs/guide.txt",
            "README.md",
            "nested/page.mdx",
            "LICENSE",
            "LICENSE.txt",
            "CHANGELOG.md",
            "package-lock.json",
            "nested/Cargo.lock",
            "poetry.lock",
            "go.sum",
            "uv.lock",
            "fixtures/data.json",
            "tests/fixtures/sample.py",
            "pkg/testdata/case.go",
            "src/__fixtures__/a.ts",
            "src/__snapshots__/ui.snap",
            "tests/out.golden",
            "tests/README.md",
            "docs/test_example.py",
            "src/gen/client.py",
            "api/v1/service.pb.go",
            "samples/input.txt",
        )
        for path in zero_paths:
            with self.subTest(bucket="zero", path=path):
                self.assertEqual(classify_path(path, policy), "zero")

        test_paths = (
            "test/unit.py",
            "tests/test_core.py",
            "pkg/tests/helper.py",
            "src/__tests__/app.tsx",
            "src/__mocks__/db.ts",
            "spec/api_spec.rb",
            "specs/flow.ts",
            "e2e/login.ts",
            "src/test_utils.py",
            "scripts/test-cli.sh",
            "pkg/engine_test.go",
            "src/app.test.ts",
            "src/app.spec.js",
            "lib/parser_spec.rb",
            "qa/smoke.py",
            "src/db.integration.py",
        )
        for path in test_paths:
            with self.subTest(bucket="test", path=path):
                self.assertEqual(classify_path(path, policy), "test")

        prod_paths = (
            "core/diff_policy.py",
            "src/app.ts",
            "cmd/server/main.go",
            "bin/pr-gate",
            "scripts/scan.py",
        )
        for path in prod_paths:
            with self.subTest(bucket="prod", path=path):
                self.assertEqual(classify_path(path, policy), "prod")

        overlap = SizePolicy(generated_globs=("tests/generated/**",), test_globs=("tests/**",))
        self.assertEqual(classify_path("tests/generated/code.py", overlap), "zero")

    def test_line_and_byte_ceilings_and_deletions_count_zero(self) -> None:
        policy = SizePolicy(
            max_prod_lines=5,
            max_prod_bytes=20,
            max_test_lines=10,
            max_test_bytes=40,
            max_zero_bucket_bytes=50,
        )
        exact = evaluate_diff_budget(
            (
                ChangedFile("core/a.py", additions=5, deletions=999, added_bytes=20),
                ChangedFile("tests/test_a.py", additions=10, deletions=500, added_bytes=40),
                ChangedFile("docs/big.md", additions=500, deletions=200, added_bytes=50),
                ChangedFile("core/deleted.py", additions=0, deletions=2000, added_bytes=0, status="removed"),
            ),
            policy,
        )
        self.assertIsNone(exact.exceeded_bucket)
        self.assertEqual((exact.prod_lines, exact.prod_bytes), (5, 20))
        self.assertEqual((exact.test_lines, exact.test_bytes), (10, 40))
        self.assertEqual((exact.zero_lines, exact.zero_bytes), (500, 50))
        self.assertNotIn("core/deleted.py", [f["path"] for f in exact.top_files])

        prod_lines = evaluate_diff_budget((ChangedFile("core/a.py", 6, 0, 12),), policy)
        self.assertEqual(prod_lines.exceeded_bucket, "prod")

        utf8_line = "Привет мир!"  # 11 chars, 20 UTF-8 bytes
        prod_bytes = evaluate_diff_budget(
            (_patch("core/a.py", added=[utf8_line + "x"]),),
            policy,
        )
        self.assertEqual(prod_bytes.prod_bytes, 21)
        self.assertEqual(prod_bytes.exceeded_bucket, "prod")

        test_lines = evaluate_diff_budget((ChangedFile("tests/test_a.py", 11, 0, 11),), policy)
        self.assertEqual(test_lines.exceeded_bucket, "test")

        test_bytes = evaluate_diff_budget((ChangedFile("tests/test_a.py", 1, 0, 41),), policy)
        self.assertEqual(test_bytes.exceeded_bucket, "test")

        zero_bytes = evaluate_diff_budget((ChangedFile("docs/dump.md", 1, 0, 51),), policy)
        self.assertEqual(zero_bytes.exceeded_bucket, "zero")
        self.assertEqual(zero_bytes.top_files[0]["path"], "docs/dump.md")

        fallback = evaluate_diff_budget(
            (ChangedFile("core/a.py", additions=2, deletions=0, added_bytes=0, patch="@@ -0,0 +1,2 @@\n+abc\n+€"),),
            policy,
        )
        self.assertEqual(fallback.prod_bytes, 6)

    def test_unified_diff_parser_handles_renames_utf8_and_plus_headers_in_hunks(self) -> None:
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
            ]
        )
        parsed = parse_unified_diff(diff)
        self.assertEqual(len(parsed), 4)
        self.assertEqual((parsed[0].path, parsed[0].previous_path, parsed[0].status, parsed[0].additions), ("tests/new_test.py", "tests/old_test.py", "renamed", 0))
        self.assertEqual((parsed[1].path, parsed[1].previous_path, parsed[1].status), ("core/b.py", "core/a.py", "renamed"))
        self.assertEqual((parsed[1].additions, parsed[1].deletions), (2, 1))
        self.assertEqual(parsed[1].added_bytes, len("++new".encode("utf-8")) + len("Привет".encode("utf-8")))
        self.assertEqual((parsed[2].path, parsed[2].status, parsed[2].additions, parsed[2].deletions), ("core/gone.py", "removed", 0, 2))
        self.assertEqual((parsed[3].path, parsed[3].status, parsed[3].added_bytes), ("docs/my file.md", "added", 5))

    def test_parser_and_test_writer_split_only_on_lf(self) -> None:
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
        crlf_summary = evaluate_diff_budget(
            (ChangedFile("core/crlf.py", 2, 0, 0, "added", None, "@@ -0,0 +1,2 @@\n+a\r\n+b\r\n"),)
        )
        self.assertEqual(crlf_summary.prod_bytes, 4)


class DiffCheckCliTests(unittest.TestCase):
    def _run_cli(self, argv: list[str], stdin_text: str = "") -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        orig_stdin = cli.sys.stdin
        cli.sys.stdin = io.StringIO(stdin_text)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(argv)
        finally:
            cli.sys.stdin = orig_stdin
        return rc, out.getvalue(), err.getvalue()

    def test_stdin_formats_and_config_overrides(self) -> None:
        diff = "\n".join(
            [
                "diff --git a/core/x.py b/core/x.py",
                "new file mode 100644",
                "--- /dev/null",
                "+++ b/core/x.py",
                "@@ -0,0 +1,3 @@",
                "+a = 1",
                "+b = 2",
                "+c = 3",
            ]
        )
        rc, out, err = self._run_cli(["diff-check", "--format", "json"], diff)
        self.assertEqual((rc, err), (0, ""))
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertEqual(data["buckets"]["prod"]["lines"], 3)

        rc_text, out_text, _ = self._run_cli(["diff-check", "--max-prod-lines", "2"], diff)
        self.assertEqual(rc_text, 5)
        self.assertTrue(out_text.startswith("5|PR_TOO_LARGE|0|"))

        rc_nd, out_nd, _ = self._run_cli(["--format", "ndjson", "diff-check", "--max-prod-lines", "2"], diff)
        self.assertEqual(rc_nd, 5)
        self.assertEqual(json.loads(out_nd)["exceeded_bucket"], "prod")

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.json"
            cfg.write_text(json.dumps({"gates": {"size": {"max_prod_lines": 2, "generated_globs": ["core/x.py"]}}}), encoding="utf-8")
            rc_cfg, out_cfg, _ = self._run_cli(["diff-check", "--format", "json", "--config", str(cfg)], diff)
            self.assertEqual(rc_cfg, 0)
            self.assertEqual(json.loads(out_cfg)["buckets"]["zero"]["lines"], 3)

        rc_bad, _, _ = self._run_cli(["diff-check", "--max-prod-lines", "-1"], diff)
        self.assertEqual(rc_bad, 1)

    def test_git_range_diff_check_and_removed_test_writer_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            def git(*args: str) -> None:
                subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)

            git("init", "-b", "main")
            git("config", "user.name", "Test User")
            git("config", "user.email", "user@example.com")
            (repo / "README.md").write_text("init\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "chore: init")

            git("checkout", "-b", "feat/demo")
            (repo / "tests").mkdir()
            (repo / "tests" / "test_demo.py").write_text("def test_v():\n    assert 1 == 1\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "test: add spec")

            (repo / "core").mkdir()
            (repo / "core" / "demo.py").write_text("VALUE = 1\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "feat: implement demo")

            rc, out, err = self._run_cli(["diff-check", "--cwd", str(repo), "--range", "main...HEAD", "--format", "json"])
            self.assertEqual((rc, err), (0, ""))
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertNotIn("test_writer", payload)
            self.assertEqual(payload["buckets"]["prod"]["lines"], 1)

            rc_bad, out_bad, _ = self._run_cli(["diff-check", "--cwd", str(repo), "--range", "main...HEAD", "--check-test-writer", "--format", "json"])
            self.assertEqual(rc_bad, 2)
            self.assertEqual(json.loads(out_bad)["code"], "INVALID_ARGS")


if __name__ == "__main__":
    unittest.main()
