"""Canary tests enforcing core purity and stdlib-only imports."""

from __future__ import annotations

import ast
import dataclasses
import re
import sys
import unittest
from pathlib import Path

from core import config, models, ports

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_DIR = REPO_ROOT / "core"

BANNED_STDLIB = frozenset(
    {
        "subprocess",
        "shutil",
        "urllib",
        "socket",
        "http",
        "ftplib",
        "smtplib",
        "ctypes",
        "importlib",
    }
)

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
    "needs_meta",
    "gemini",
    ".handbook",
    "handbook",
    "agent-mcp",
    "agent_mcp",
    "agent-devcontainers",
    "agent_devcontainers",
    "devcontainer",
    "local-worktree",
    "local_worktree",
    "self-review",
    "slot_",
    "[test-writer]",
    "test-writer",
    "test_writer",
    "executors:start",
    "executors:end",
    "executors",
    "check-run",
    "check_run",
    "human-approval",
    "human_approval",
    "pr-assignee",
    "pr-auto-assign",
    "diff-budget",
    "pr-policy",
    "pr_policy",
    "github-issues",
    "github_issues",
    "claude-code",
    "claude_code",
)
FORBIDDEN_WORD_PATTERNS = (
    ("gh", re.compile(r"\bgh\b", re.IGNORECASE)),
    ("ssh", re.compile(r"\bssh\b(?!://|(?:\|[A-Za-z0-9_?]+)*\)://)", re.IGNORECASE)),
)


def _scan_token_violations(rel: str, text: str) -> list[str]:
    violations: list[str] = []
    lowered = text.lower()
    for token in FORBIDDEN_SUBSTRINGS:
        if token in lowered:
            violations.append(f"{rel}: forbidden substring '{token}'")
    for label, pattern in FORBIDDEN_WORD_PATTERNS:
        if pattern.search(text):
            violations.append(f"{rel}: forbidden token '{label}'")
    return violations


def _scan_import_violations(rel: str, text: str) -> list[str]:
    allowed_roots = (set(sys.stdlib_module_names) - BANNED_STDLIB) | {"core"}
    violations: list[str] = []
    tree = ast.parse(text, filename=rel)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top == "tests" or top not in allowed_roots:
                    violations.append(f"{rel}: disallowed import '{alias.name}'")
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                violations.append(f"{rel}: disallowed relative import (level={node.level})")
            elif node.module:
                top = node.module.split(".", 1)[0]
                if top == "tests" or top not in allowed_roots:
                    violations.append(f"{rel}: disallowed from-import '{node.module}'")
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id == "__import__":
                violations.append(f"{rel}: disallowed dynamic call '__import__'")
            elif isinstance(fn, ast.Attribute) and fn.attr in ("__import__", "import_module"):
                violations.append(f"{rel}: disallowed dynamic import call '{fn.attr}'")
            elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "importlib":
                violations.append(f"{rel}: disallowed importlib call '{fn.attr}'")
            elif (
                isinstance(fn, ast.Name)
                and fn.id == "getattr"
                and len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value in ("__import__", "import_module")
            ):
                violations.append(f"{rel}: disallowed getattr import '{node.args[1].value}'")
    return violations


class CorePurityTests(unittest.TestCase):
    def test_core_has_zero_vendor_or_harness_tokens(self) -> None:
        py_files = sorted(CORE_DIR.rglob("*.py"))
        self.assertGreater(len(py_files), 0)
        violations: list[str] = []
        for path in py_files:
            rel = path.relative_to(REPO_ROOT).as_posix()
            violations.extend(_scan_token_violations(rel, path.read_text(encoding="utf-8")))
        self.assertEqual(violations, [], "\n".join(violations))

    def test_core_uses_only_stdlib_and_never_imports_tests(self) -> None:
        violations: list[str] = []
        for path in sorted(CORE_DIR.rglob("*.py")):
            rel = path.relative_to(REPO_ROOT).as_posix()
            violations.extend(_scan_import_violations(rel, path.read_text(encoding="utf-8")))
        self.assertEqual(violations, [], "\n".join(violations))

    def test_purity_canary_rejects_banned_imports_and_tokens(self) -> None:
        bad_imports = (
            ("import subprocess\n", "disallowed import 'subprocess'"),
            ("from urllib import request\n", "disallowed from-import 'urllib'"),
            ("import importlib\n", "disallowed import 'importlib'"),
            ("from . import models\n", "disallowed relative import"),
            ("from ..runtime import cli\n", "disallowed relative import"),
            ("x = __import__('os')\n", "disallowed dynamic call '__import__'"),
            ("x = getattr(__builtins__, '__import__')('os')\n", "disallowed getattr import '__import__'"),
            ("x = importlib.import_module('shutil')\n", "disallowed dynamic import call 'import_module'"),
        )
        for src, expected_msg in bad_imports:
            with self.subTest(src=src):
                found = _scan_import_violations("core/fake.py", src)
                self.assertTrue(any(expected_msg in v for v in found), found)
        self.assertEqual(_scan_import_violations("core/fake.py", "import json\nfrom core import models\n"), [])

        for bad_tok in ("status = 'NEEDS_META'", "tool = 'slot_exec'", "p = '~/.ssh/id_rsa'", "cmd = 'ssh host'"):
            with self.subTest(bad_tok=bad_tok):
                self.assertTrue(_scan_token_violations("core/fake.py", bad_tok))
        self.assertEqual(_scan_token_violations("core/fake.py", "url_re = r'(?:https?|ssh|git|file)://'"), [])

    def test_domain_models_are_frozen_dataclasses(self) -> None:
        expected = (
            "GatePolicy",
            "PresetRef",
            "HookSpec",
            "AppBinding",
            "RoleOverride",
            "PathRule",
            "GateOverride",
            "ProjectConfig",
            "ChangedFile",
            "CommitInfo",
            "CheckResult",
            "ReviewRecord",
            "CommentRecord",
            "PRSnapshot",
            "TaskRef",
            "TrackerValidation",
            "ReviewEvalContext",
            "ReviewerVerdict",
            "MergeOutcome",
            "GateVerdict",
            "GateReceipt",
            "GateEvalRecord",
            "OwnerOverrideRecord",
            "StagingRecord",
            "CircuitBreakerRecord",
            "WorkspaceLease",
            "ExecResult",
            "GuardDecision",
            "CommandGuardRule",
            "AdapterMcpTool",
        )
        models_tree = ast.parse((CORE_DIR / "models.py").read_text(encoding="utf-8"), filename="core/models.py")
        defined_classes = {node.name for node in models_tree.body if isinstance(node, ast.ClassDef)}
        self.assertEqual(defined_classes, set(expected))
        for name in expected:
            cls = getattr(models, name)
            self.assertTrue(dataclasses.is_dataclass(cls), f"{name} must be a dataclass")
            self.assertTrue(cls.__dataclass_params__.frozen, f"{name} must be frozen")
        self.assertEqual([f.name for f in dataclasses.fields(models.GatePolicy)], ["pr_gate_required"])

    def test_port_protocols_are_runtime_checkable(self) -> None:
        expected = (
            "WorkspacePort",
            "ForgePort",
            "TrackerPort",
            "ReviewerPort",
        )
        for name in expected:
            proto = getattr(ports, name)
            self.assertTrue(getattr(proto, "_is_protocol", False), f"{name} must be a Protocol")
            self.assertTrue(
                getattr(proto, "_is_runtime_protocol", False),
                f"{name} must be @runtime_checkable",
            )

    def test_dg2_pruned_symbols_and_updated_contracts(self) -> None:
        self.assertFalse(hasattr(models, "PlanTicketMapping"))
        self.assertFalse(hasattr(models, "TaskNode"))
        self.assertFalse(hasattr(ports, "SubagentRunner"))
        self.assertNotIn("docs_only", {f.name for f in dataclasses.fields(models.ReviewEvalContext)})
        self.assertIn("status", {f.name for f in dataclasses.fields(models.TrackerValidation)})
        self.assertTrue(dataclasses.is_dataclass(models.GateEvalRecord))
        self.assertTrue(models.GateEvalRecord.__dataclass_params__.frozen)
        self.assertEqual(
            {f.name for f in dataclasses.fields(models.GateEvalRecord)},
            {"schema", "repo", "pr", "head_sha", "status", "recorded_at"},
        )
        self.assertEqual(config.HOOK_STAGES, ("acquire", "open_pr", "release", "gate_evaluate", "merge"))

    def test_agents_md_documents_four_architectural_principles(self) -> None:
        agents_text = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for marker in (
            "## Architectural Principles",
            "Pure Core",
            "Pure Adapters",
            "Segregated Apps",
            "Composition Only via Presets & Config",
        ):
            self.assertIn(marker, agents_text)


if __name__ == "__main__":
    unittest.main()
