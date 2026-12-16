"""Canary tests enforcing core purity, stdlib-only imports, and CLI wiring."""

from __future__ import annotations

import ast
import contextlib
import dataclasses
import io
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

from core import __version__, models, ports
from runtime import cli

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_DIR = REPO_ROOT / "core"
RUNTIME_DIR = REPO_ROOT / "runtime"

FORBIDDEN_SUBSTRINGS = (
    "dev-container",
    "dev_slots",
    "dev-slots",
    "github",
    "auto-review",
    "auto_review",
    "linear",
    "antigravity",
    "transcript.jsonl",
    "transcript_full.jsonl",
    "transcriptpath",
    "swarm",
    "run_workflow",
    "claude",
    "cursor",
    "codex",
)
FORBIDDEN_WORD_PATTERNS = (
    ("gh", re.compile(r"\bgh\b", re.IGNORECASE)),
)


class CorePurityTests(unittest.TestCase):
    def test_core_has_zero_vendor_or_harness_tokens(self) -> None:
        py_files = sorted(CORE_DIR.rglob("*.py"))
        self.assertGreater(len(py_files), 0)
        violations: list[str] = []
        for path in py_files:
            rel = path.relative_to(REPO_ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            lowered = text.lower()
            for token in FORBIDDEN_SUBSTRINGS:
                if token in lowered:
                    violations.append(f"{rel}: forbidden substring '{token}'")
            for label, pattern in FORBIDDEN_WORD_PATTERNS:
                if pattern.search(text):
                    violations.append(f"{rel}: forbidden token '{label}'")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_core_uses_only_stdlib_and_never_imports_tests(self) -> None:
        allowed_roots = set(sys.stdlib_module_names) | {"core"}
        violations: list[str] = []
        for path in sorted(CORE_DIR.rglob("*.py")):
            rel = path.relative_to(REPO_ROOT).as_posix()
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        if top == "tests" or top not in allowed_roots:
                            violations.append(f"{rel}: disallowed import '{alias.name}'")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".", 1)[0]
                    if top == "tests" or top not in allowed_roots:
                        violations.append(f"{rel}: disallowed from-import '{node.module}'")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_domain_models_are_frozen_dataclasses(self) -> None:
        expected = (
            "PresetRef",
            "HookSpec",
            "ProjectConfig",
            "PRSnapshot",
            "ChangedFile",
            "CheckResult",
            "GateVerdict",
            "GateReceipt",
            "OwnerOverrideRecord",
            "StagingRecord",
            "CircuitBreakerRecord",
            "WorkspaceLease",
            "GuardDecision",
            "TaskNode",
        )
        for name in expected:
            cls = getattr(models, name)
            self.assertTrue(dataclasses.is_dataclass(cls), f"{name} must be a dataclass")
            self.assertTrue(cls.__dataclass_params__.frozen, f"{name} must be frozen")

    def test_port_protocols_are_runtime_checkable(self) -> None:
        expected = (
            "WorkspacePort",
            "ForgePort",
            "TrackerPort",
            "ReviewerPort",
            "SubagentRunner",
        )
        for name in expected:
            proto = getattr(ports, name)
            self.assertTrue(getattr(proto, "_is_protocol", False), f"{name} must be a Protocol")
            self.assertTrue(
                getattr(proto, "_is_runtime_protocol", False),
                f"{name} must be @runtime_checkable",
            )


class CliSmokeTests(unittest.TestCase):
    @staticmethod
    def _cli_cmd(exe: str) -> list[str]:
        if os.name == "nt":
            return [sys.executable, "-m", "runtime.cli"]
        return [str(REPO_ROOT / "bin" / exe)]

    def test_bin_pr_gate_reports_version(self) -> None:
        for exe in ("pr-gate", "delivery-gate"):
            proc = subprocess.run([*self._cli_cmd(exe), "--version"], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), f"pr-gate {__version__}")

    def test_bin_pr_gate_help_lists_subcommands(self) -> None:
        for exe in ("pr-gate", "delivery-gate"):
            proc = subprocess.run([*self._cli_cmd(exe), "--help"], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            for sub in ("config", "diff-check", "override", "breaker", "staging", "receipt", "workspace"):
                self.assertIn(sub, proc.stdout)

    def test_adapters_removed_and_runtime_decoupled(self) -> None:
        self.assertFalse((REPO_ROOT / "adapters").exists())
        for py_path in sorted(RUNTIME_DIR.rglob("*.py")):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(alias.name.split(".")[0], "adapters", f"{py_path} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotEqual(node.module.split(".")[0], "adapters", f"{py_path} imports {node.module}")

    def test_installer_and_docs_v2_contract(self) -> None:
        ps1_cmd = "irm https://github.com/hanzhad/delivery-gate/releases/latest/download/install.ps1 | iex"
        sh_cmd = "curl -fsSL https://github.com/hanzhad/delivery-gate/releases/latest/download/install.sh | sh"
        for doc_name in ("README.md", "llms.txt"):
            top15 = "\n".join((REPO_ROOT / doc_name).read_text(encoding="utf-8").splitlines()[:15])
            self.assertIn(ps1_cmd, top15, doc_name)
            self.assertIn(sh_cmd, top15, doc_name)
            self.assertIn("delivery-gate doctor --json", top15, doc_name)
        ps1 = (REPO_ROOT / "install.ps1").read_text(encoding="utf-8")
        sh = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
        for token in ("DELIVERY_GATE_HOME", "SHA256SUMS.txt", ".old", "doctor --json"):
            self.assertIn(token, ps1)
        self.assertTrue(sh.startswith("#!/bin/sh\n"))
        for token in ("DELIVERY_GATE_HOME", "SHA256SUMS.txt", "doctor --json"):
            self.assertIn(token, sh)

    def test_format_flag_works_before_and_after_subcommand(self) -> None:
        import os, tempfile
        from unittest import mock
        from tests.test_cli_v2 import _install_fake_app

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            home = Path(tmp) / "dg_home"
            _install_fake_app(home, "local-worktree", ["workspace"])
            _install_fake_app(home, "github", ["forge"])
            (root / ".delivery-gate").mkdir(parents=True)
            (root / ".delivery-gate" / "config.json").write_text(json.dumps({
                "version": 1, "kind": "repo",
                "workspace": {"kind": "local-worktree"},
                "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
            }), encoding="utf-8")
            cases = (
                ["--format", "json", "workspace", "status", "--project-root", str(root)],
                ["workspace", "--format", "json", "status", "--project-root", str(root)],
                ["workspace", "status", "--format", "json", "--project-root", str(root)],
                ["workspace", "status", "--project-root", str(root), "--format=json"],
            )
            env_patch = {"PR_GATE_STATE_DIR": str(Path(tmp) / "state"), "DELIVERY_GATE_HOME": str(home)}
            with mock.patch.dict(os.environ, env_patch, clear=False):
                for argv in cases:
                    with self.subTest(argv=argv):
                        out, err = io.StringIO(), io.StringIO()
                        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                            rc = cli.main(argv)
                        self.assertEqual(rc, 0, err.getvalue())
                        self.assertEqual(err.getvalue(), "")
                        payload = json.loads(out.getvalue())
                        self.assertTrue(payload["ok"])
                        self.assertEqual(len(payload["workspaces"]), 1)

    def test_invalid_format_flag_is_rejected_after_subcommand(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["config", "--format", "yaml"])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
