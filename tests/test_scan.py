from __future__ import annotations

import contextlib
import importlib.util
import io
import unittest
from pathlib import Path
from unittest import mock

SCAN_PY = Path(__file__).resolve().parents[1] / "scripts" / "scan.py"


def _load_scan_module():
    spec = importlib.util.spec_from_file_location("delivery_gate_scan", SCAN_PY)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ScanHistoryArgsTests(unittest.TestCase):
    def test_history_defaults_to_head_and_supports_all_and_range(self) -> None:
        scan = _load_scan_module()
        calls: list[list[str]] = []

        def fake_scan_history(rev_args: list[str], deny: list[tuple[int, str]], *, own_repo: str = scan.OWN_REPO) -> list[str]:
            calls.append(list(rev_args))
            return []

        with mock.patch.object(scan, "scan_history", side_effect=fake_scan_history):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(scan.main(["--history"]), 0)
                self.assertEqual(scan.main(["--history", "--all"]), 0)
                self.assertEqual(scan.main(["--history", "--range", "HEAD~1..HEAD"]), 0)

        self.assertEqual(calls, [["HEAD"], ["--all"], ["HEAD~1..HEAD"]])

    def test_all_flag_rejects_invalid_combinations(self) -> None:
        scan = _load_scan_module()
        for argv in (
            ["--all"],
            ["--tree", ".", "--all"],
            ["--history", "--all", "--range", "HEAD~1..HEAD"],
        ):
            with self.subTest(argv=argv):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as ctx:
                        scan.main(argv)
                self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
