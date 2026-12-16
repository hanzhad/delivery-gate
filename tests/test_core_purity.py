"""Canary tests enforcing core purity and stdlib-only imports."""

from __future__ import annotations

import ast
import dataclasses
import re
import sys
import unittest
from pathlib import Path

from core import models, ports

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_DIR = REPO_ROOT / "core"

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


if __name__ == "__main__":
    unittest.main()
