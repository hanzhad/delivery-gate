"""Canary tests enforcing core purity and stdlib-only imports."""

from __future__ import annotations

import ast
import dataclasses
import io
import re
import sys
import tokenize
import unittest
from pathlib import Path

from core import config, models, ports
from runtime import trust

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_DIR = REPO_ROOT / "core"
RUNTIME_DIR = REPO_ROOT / "runtime"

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
    "diff_budget",
    "pr-policy",
    "pr_policy",
    "github-issues",
    "github_issues",
    "claude-code",
    "claude_code",
    "starter",
    "docs_only",
    ".github/workflows",
    "acceptance criteria",
    "acceptance_criteria",
    "gitlab",
    "sentry",
    "task-spec",
    "task_spec",
    "jira",
    "bitbucket",
    "windsurf",
    "vscode",
)
FORBIDDEN_WORD_PATTERNS = (
    ("gh", re.compile(r"(?:^|[^a-z0-9])gh(?:$|[^a-z0-9])", re.IGNORECASE)),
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


_OFFICIAL_INDEX_RE = re.compile(
    r"https://raw\.githubusercontent\.com/hanzhad/delivery-gate-apps/[A-Za-z0-9._-]+/index\.json"
)
_CORE_RELEASE_API_URL = "https://api.github.com/repos/hanzhad/delivery-gate/releases/latest"
_STYLE_BLOCK_RE = re.compile(r"<style>(.*?)</style>", re.DOTALL | re.IGNORECASE)
_CSS_CURSOR_RE = re.compile(r"\bcursor\s*:[a-z-]+", re.IGNORECASE)
_RUNTIME_SSH_FUNCS = {
    "runtime/trust.py": frozenset({"normalize_source_url", "_dedupe_sources"}),
    "runtime/marketplace.py": frozenset({"_git_src_url", "_sb", "_infer_repo_slug"}),
}


def _scan_ast_and_comments(rel: str, text: str, *, runtime_exemptions: bool = False) -> list[str]:
    violations: list[str] = []
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == tokenize.COMMENT:
            violations.extend(_scan_token_violations(f"{rel}:{tok.start[0]}:comment", tok.string))

    tree = ast.parse(text, filename=rel)

    def _exempt_ident(ident: str, fn_name: str | None, assign_target: str | None) -> bool:
        if not runtime_exemptions or ident != "_SSH_RE":
            return False
        if rel == "runtime/trust.py":
            return assign_target == "_SSH_RE" or fn_name in _RUNTIME_SSH_FUNCS[rel]
        if rel == "runtime/marketplace.py":
            return fn_name in _RUNTIME_SSH_FUNCS[rel]
        return False

    def _sanitize_str(val: str, fn_name: str | None, assign_target: str | None) -> str:
        if not runtime_exemptions:
            return val
        if rel == "runtime/trust.py":
            if assign_target == "OFFICIAL_INDEX_URL" and _OFFICIAL_INDEX_RE.fullmatch(val):
                return ""
            if assign_target == "_TOK_RES" and val in (r"gh[pousr]_[A-Za-z0-9]{36,}", r"github_pat_[A-Za-z0-9_]{22,}"):
                return ""
            if fn_name in _RUNTIME_SSH_FUNCS[rel] and val in ("ssh", "bad ssh:"):
                return ""
        elif rel == "runtime/marketplace.py":
            if assign_target == "CORE_RELEASE_API" and val == _CORE_RELEASE_API_URL:
                return ""
            if fn_name in _RUNTIME_SSH_FUNCS[rel] and val in ("ssh", "ssh://"):
                return ""
        elif rel == "runtime/app_host.py":
            if assign_target == "_OS_BASE_ENV" and val == "SSH_AUTH_SOCK":
                return ""
        elif rel == "runtime/catalog_ui.py" and assign_target == "_CATALOG_HTML":
            return _STYLE_BLOCK_RE.sub(
                lambda m: "<style>" + _CSS_CURSOR_RE.sub("", m.group(1)) + "</style>",
                val,
            )
        return val

    def _visit(node: ast.AST, fn_name: str | None = None, assign_target: str | None = None) -> None:
        next_fn, next_assign = fn_name, assign_target
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            next_fn, next_assign = node.name, None
            if not _exempt_ident(node.name, fn_name, assign_target):
                violations.extend(_scan_token_violations(f"{rel}:{node.lineno}:ident", node.name))
        elif isinstance(node, ast.ClassDef):
            next_fn, next_assign = None, None
            violations.extend(_scan_token_violations(f"{rel}:{node.lineno}:ident", node.name))
        elif isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if len(targets) == 1:
                next_assign = targets[0]
            elif len(node.targets) == 1 and isinstance(node.targets[0], ast.Tuple):
                elts = node.targets[0].elts
                if (
                    all(isinstance(e, ast.Name) for e in elts)
                    and isinstance(node.value, ast.Tuple)
                    and len(elts) == len(node.value.elts)
                ):
                    for tgt, val_node in zip(elts, node.value.elts):
                        _visit(tgt, fn_name, None)
                        _visit(val_node, fn_name, tgt.id)  # type: ignore[attr-defined]
                    return
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = _sanitize_str(node.value, fn_name, assign_target)
            violations.extend(_scan_token_violations(f"{rel}:{node.lineno}:str", val))
        elif isinstance(node, ast.Name):
            if not _exempt_ident(node.id, fn_name, assign_target):
                violations.extend(_scan_token_violations(f"{rel}:{node.lineno}:ident", node.id))
        elif isinstance(node, ast.Attribute):
            if not _exempt_ident(node.attr, fn_name, assign_target):
                violations.extend(_scan_token_violations(f"{rel}:{node.lineno}:ident", node.attr))
        elif isinstance(node, ast.arg):
            violations.extend(_scan_token_violations(f"{rel}:{node.lineno}:ident", node.arg))
        elif isinstance(node, ast.alias):
            violations.extend(_scan_token_violations(f"{rel}:{node.lineno}:ident", node.name))
            if node.asname:
                violations.extend(_scan_token_violations(f"{rel}:{node.lineno}:ident", node.asname))
        elif isinstance(node, ast.ImportFrom) and node.module:
            violations.extend(_scan_token_violations(f"{rel}:{node.lineno}:ident", node.module))
        elif isinstance(node, ast.keyword) and node.arg:
            violations.extend(_scan_token_violations(f"{rel}:{node.lineno}:ident", node.arg))
        elif isinstance(node, ast.ExceptHandler) and node.name:
            violations.extend(_scan_token_violations(f"{rel}:{node.lineno}:ident", node.name))
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for nm in node.names:
                violations.extend(_scan_token_violations(f"{rel}:{node.lineno}:ident", nm))

        for child in ast.iter_child_nodes(node):
            _visit(child, next_fn, next_assign)

    _visit(tree)
    return violations


def _collect_dispatched_hook_stages(dirs: tuple[Path, ...] = (CORE_DIR, RUNTIME_DIR)) -> set[str]:
    dispatched: set[str] = set()
    for base in dirs:
        for path in sorted(base.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            stage_helpers: dict[str, int] = {}
            for node in tree.body:
                if isinstance(node, ast.FunctionDef) and node.args.args:
                    p0 = node.args.args[0].arg
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "StageHookEvent":
                            st = sub.args[0] if sub.args else next((kw.value for kw in sub.keywords if kw.arg == "stage"), None)
                            if isinstance(st, ast.Name) and st.id == p0:
                                stage_helpers[node.name] = 0
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                fn = node.func
                fname = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else None)
                if fname != "dispatch_hooks":
                    continue
                ev_arg = node.args[1] if len(node.args) >= 2 else next((kw.value for kw in node.keywords if kw.arg == "event"), None)
                if isinstance(ev_arg, ast.Call) and isinstance(ev_arg.func, ast.Name):
                    if ev_arg.func.id == "StageHookEvent":
                        st = ev_arg.args[0] if ev_arg.args else next((kw.value for kw in ev_arg.keywords if kw.arg == "stage"), None)
                        if isinstance(st, ast.Constant) and isinstance(st.value, str):
                            dispatched.add(st.value)
                    elif ev_arg.func.id in stage_helpers:
                        idx = stage_helpers[ev_arg.func.id]
                        st = ev_arg.args[idx] if len(ev_arg.args) > idx else next((kw.value for kw in ev_arg.keywords if kw.arg == "stage"), None)
                        if isinstance(st, ast.Constant) and isinstance(st.value, str):
                            dispatched.add(st.value)
    return dispatched


def _extract_class_members(cls_node: ast.ClassDef) -> tuple[set[str], set[str]]:
    methods: set[str] = set()
    props: set[str] = set()
    for item in cls_node.body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and not item.name.startswith("_"):
            is_prop = any(
                (isinstance(d, ast.Name) and d.id == "property")
                or (isinstance(d, ast.Attribute) and d.attr == "property")
                for d in item.decorator_list
            )
            (props if is_prop else methods).add(item.name)
        elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name) and not item.target.id.startswith("_"):
            props.add(item.target.id)
    return methods, props


def _collect_production_refs(
    *, skip_apphost: bool = False, exclude_files: frozenset[str] = frozenset({"core/ports.py"})
) -> tuple[set[str], set[str]]:
    called: set[str] = set()
    accessed: set[str] = set()
    skip_classes = {
        "SubprocessWorkspaceAdapter",
        "SubprocessForgeAdapter",
        "SubprocessTrackerAdapter",
        "SubprocessReviewerAdapter",
    }
    if skip_apphost:
        skip_classes.add("AppHost")

    def _walk(node: ast.AST, rel: str) -> None:
        if rel == "runtime/app_host.py" and isinstance(node, ast.ClassDef) and node.name in skip_classes:
            return
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Attribute):
                called.add(fn.attr)
            elif (
                isinstance(fn, ast.Name)
                and fn.id == "getattr"
                and len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant)
                and isinstance(node.args[1].value, str)
            ):
                called.add(node.args[1].value)
                accessed.add(node.args[1].value)
        elif isinstance(node, ast.Attribute):
            accessed.add(node.attr)
        for child in ast.iter_child_nodes(node):
            _walk(child, rel)

    for base in (CORE_DIR, RUNTIME_DIR):
        for path in sorted(base.rglob("*.py")):
            rel = path.relative_to(REPO_ROOT).as_posix()
            if rel in exclude_files:
                continue
            _walk(ast.parse(path.read_text(encoding="utf-8"), filename=rel), rel)
    return called, accessed


class RuntimePurityTests(unittest.TestCase):
    def test_runtime_has_zero_unexempted_vendor_or_harness_tokens(self) -> None:
        py_files = sorted(RUNTIME_DIR.rglob("*.py"))
        self.assertGreater(len(py_files), 0)
        violations: list[str] = []
        for path in py_files:
            rel = path.relative_to(REPO_ROOT).as_posix()
            violations.extend(_scan_ast_and_comments(rel, path.read_text(encoding="utf-8"), runtime_exemptions=True))
        self.assertEqual(violations, [], "\n".join(violations))

    def test_core_ast_and_comments_have_zero_forbidden_tokens(self) -> None:
        violations: list[str] = []
        for path in sorted(CORE_DIR.rglob("*.py")):
            rel = path.relative_to(REPO_ROOT).as_posix()
            violations.extend(_scan_ast_and_comments(rel, path.read_text(encoding="utf-8"), runtime_exemptions=False))
        self.assertEqual(violations, [], "\n".join(violations))

    def test_runtime_purity_canary_rejects_unexempted_leaks(self) -> None:
        bad_cases = (
            ("runtime/fake.py", "APP = 'github'\n"),
            ("runtime/fake.py", "def gh_cli(): pass\n"),
            ("runtime/fake.py", "CMD = 'ssh host'\n"),
            ("runtime/fake.py", "IDE = 'cursor'\n"),
            ("runtime/fake.py", "FLAG = 'docs_only'\n"),
            ("runtime/fake.py", "GLOB = '.github/workflows/**'\n"),
            ("runtime/fake.py", "HDR = 'Acceptance Criteria'\n"),
            ("runtime/fake.py", "HDR = 'acceptance_criteria'\n"),
            ("runtime/fake.py", "FORGE = 'gitlab'\n"),
            ("runtime/fake.py", "ERR = 'sentry'\n"),
            ("runtime/fake.py", "SPEC = 'task-spec'\n"),
            ("runtime/fake.py", "SPEC = 'task_spec'\n"),
            ("runtime/fake.py", "TRK = 'jira'\n"),
            ("runtime/fake.py", "FORGE = 'bitbucket'\n"),
            ("runtime/fake.py", "IDE = 'windsurf'\n"),
            ("runtime/fake.py", "IDE = 'vscode'\n"),
            ("runtime/fake.py", "HOOK = 'starter'\n"),
            ("runtime/fake.py", "REV = 'diff_budget'\n"),
            ("runtime/trust.py", "def other(): return 'github'\n"),
            ("runtime/trust.py", "# gh pr view\n"),
            ("runtime/trust.py", "def other(): return 'ssh'\n"),
            ("runtime/catalog_ui.py", "NOTE = 'cursor'\n"),
            ("runtime/catalog_ui.py", "_CATALOG_HTML = '<style>.cursor{color:red}</style>'\n"),
            ("runtime/catalog_ui.py", "_CATALOG_HTML = '<script>let cursor = 1;</script>'\n"),
        )
        for rel, src in bad_cases:
            with self.subTest(rel=rel, src=src):
                self.assertTrue(_scan_ast_and_comments(rel, src, runtime_exemptions=True), f"expected leak in {rel}: {src!r}")
        self.assertEqual(
            _scan_ast_and_comments("runtime/catalog_ui.py", "_CATALOG_HTML = '<style>button{cursor:pointer}</style>'\n", runtime_exemptions=True),
            [],
        )

    def test_hook_stages_match_trust_and_have_live_dispatch_callers(self) -> None:
        self.assertEqual(frozenset(config.HOOK_STAGES), trust._HOOK_STAGES)
        dispatched = _collect_dispatched_hook_stages()
        self.assertEqual(dispatched, set(config.HOOK_STAGES))
        self.assertFalse({"implement", "fix", "triage"} & dispatched)

    def test_protocol_and_apphost_methods_have_live_production_callers(self) -> None:
        ports_tree = ast.parse((CORE_DIR / "ports.py").read_text(encoding="utf-8"), filename="core/ports.py")
        proto_members: dict[str, tuple[set[str], set[str]]] = {}
        for node in ports_tree.body:
            if isinstance(node, ast.ClassDef):
                proto_members[node.name] = _extract_class_members(node)
        self.assertEqual(set(proto_members), {"WorkspacePort", "ForgePort", "TrackerPort", "ReviewerPort"})

        called, accessed = _collect_production_refs(skip_apphost=False)
        for proto_name, (ms, ps) in proto_members.items():
            for m in sorted(ms):
                self.assertIn(m, called, f"{proto_name}.{m} has no production caller")
            for p in sorted(ps):
                self.assertIn(p, accessed, f"{proto_name}.{p} has no production accessor")

        ah_tree = ast.parse((RUNTIME_DIR / "app_host.py").read_text(encoding="utf-8"), filename="runtime/app_host.py")
        adapter_to_proto = {
            "SubprocessWorkspaceAdapter": "WorkspacePort",
            "SubprocessForgeAdapter": "ForgePort",
            "SubprocessTrackerAdapter": "TrackerPort",
            "SubprocessReviewerAdapter": "ReviewerPort",
        }
        apphost_node: ast.ClassDef | None = None
        for node in ah_tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            if node.name in adapter_to_proto:
                ms, ps = _extract_class_members(node)
                proto_ms, proto_ps = proto_members[adapter_to_proto[node.name]]
                self.assertEqual(ms - proto_ms, set(), f"{node.name} exposes non-protocol methods: {ms - proto_ms}")
                self.assertEqual(ps - proto_ps, set(), f"{node.name} exposes non-protocol properties: {ps - proto_ps}")
                for m in sorted(ms):
                    self.assertIn(m, called, f"{node.name}.{m} has no production caller")
                for p in sorted(ps):
                    self.assertIn(p, accessed, f"{node.name}.{p} has no production accessor")
            elif node.name == "AppHost":
                apphost_node = node

        self.assertIsNotNone(apphost_node)
        assert apphost_node is not None
        ah_ms, ah_ps = _extract_class_members(apphost_node)
        ext_called, ext_accessed = _collect_production_refs(skip_apphost=True)
        outside_ah_called, _ = _collect_production_refs(
            skip_apphost=True,
            exclude_files=frozenset({"core/ports.py", "runtime/app_host.py"}),
        )
        self.assertIn("harness_uninstall", outside_ah_called)

        live_ah_methods = {m for m in ah_ms if m in ext_called}
        internal_calls: dict[str, set[str]] = {}
        for item in apphost_node.body:
            if isinstance(item, ast.FunctionDef) and not item.name.startswith("_"):
                internal_calls[item.name] = {
                    sub.func.attr
                    for sub in ast.walk(item)
                    if isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Attribute)
                    and isinstance(sub.func.value, ast.Name)
                    and sub.func.value.id == "self"
                }
        changed = True
        while changed:
            changed = False
            for caller in list(live_ah_methods):
                for target in internal_calls.get(caller, ()):
                    if target in ah_ms and target not in live_ah_methods:
                        live_ah_methods.add(target)
                        changed = True

        self.assertEqual(ah_ms - live_ah_methods, set(), f"Uncalled AppHost methods: {ah_ms - live_ah_methods}")
        self.assertEqual(ah_ps - ext_accessed, set(), f"Unaccessed AppHost properties: {ah_ps - ext_accessed}")


if __name__ == "__main__":
    unittest.main()
