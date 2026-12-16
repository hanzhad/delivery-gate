"""Black-box acceptance and regression tests for Slice S7 delivery engine."""
from __future__ import annotations

import graphlib
import hashlib
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence
from unittest import mock

import subprocess
from core.config import hash_session_id
from core.hook_engine import HookOutcome
from core.models import ExecResult, GateVerdict, WorkspaceLease


class _GitWorktreeDouble:
    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self._lock = threading.Lock()
        self._seq = 0
        self._leases: dict[str, tuple[Path, WorkspaceLease]] = {}

    def acquire(self, project_root: Path, holder: str, session_id: str | None = None, **options: Any) -> WorkspaceLease:
        with self._lock:
            self._seq += 1
            wid = f"wt-{self._seq}"
            wt = self.state_dir / "worktrees" / wid
            wt.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "-C", str(project_root), "worktree", "add", "--detach", str(wt)], check=True, capture_output=True)
            lease = WorkspaceLease(wid, project_root, holder, hash_session_id(session_id or holder), str(options.get("branch") or ""), "active", wt)
            self._leases[wid] = (wt, lease)
            return lease

    def status(self, project_root: Path, wid: str | None = None) -> list[WorkspaceLease]:
        with self._lock:
            return [l for l_id, (_, l) in self._leases.items() if wid is None or l_id == wid]

    def park(self, project_root: Path, wid: str, holder: str, reason: str | None = None) -> WorkspaceLease:
        with self._lock:
            wt, l = self._leases[wid]
            nl = WorkspaceLease(l.workspace_id, l.project_root, l.holder, l.session_sha256, l.branch, "parked", wt)
            self._leases[wid] = (wt, nl)
            return nl

    def release(self, project_root: Path, wid: str, holder: str, discard: bool = False) -> None:
        with self._lock:
            wt, _ = self._leases.pop(wid)
            subprocess.run(["git", "-C", str(project_root), "worktree", "remove", "--force", str(wt)], check=True, capture_output=True)

    def exec(self, project_root: Path, wid: str, command: list[str] | tuple[str, ...], *, cwd: str | None = None, timeout: int | None = None) -> ExecResult:
        wt, _ = self._leases[wid]
        p = subprocess.run(list(command), cwd=cwd or str(wt), capture_output=True, text=True, timeout=timeout)
        return ExecResult(p.returncode, p.stdout, p.stderr)

    def fs_diff(self, project_root: Path, wid: str, *, base_ref: str | None = None) -> dict[str, Any]:
        wt, _ = self._leases[wid]
        p = subprocess.run(["git", "-C", str(wt), "diff", f"origin/{base_ref or 'main'}...HEAD"], capture_output=True, text=True)
        return {"diff": p.stdout}

    def verify_session_lease(self, project_root: Path, head_ref: str, session_id: str) -> bool:
        sha = hash_session_id(session_id)
        with self._lock:
            return any(l.branch == head_ref and l.session_sha256 == sha for _, l in self._leases.values())
from core import delivery_engine as de, hook_engine as he
from core.models import (
    ChangedFile,
    CheckResult,
    CommitInfo,
    ExecResult,
    ForgeConfig,
    GateOverride,
    GatePolicy, GateVerdict, HookSpec,
    PathRule,
    GateReceipt,
    MergeOutcome,
    PRSnapshot,
    ProjectConfig,
    ReviewerConfig,
    ReviewerVerdict,
    SizePolicy,
    StagingRecord,
    TaskNode,
    WorkspaceConfig,
    WorkspaceLease,
)
from core.state_store import StateStore

SHA_BASE = "0" * 40
SHA_TW = "1" * 40
SHA_HEAD = "2" * 40
SHA_MERGE = "3" * 40
SECRET_64 = "deadbeef" * 8
EXEC_BODY = "Summary\n<!-- EXECUTORS:START -->\n- test-agent\n<!-- EXECUTORS:END -->\n"

GOOD_TEST_PATCH = (
    "diff --git a/tests/test_feature.py b/tests/test_feature.py\n"
    "--- /dev/null\n"
    "+++ b/tests/test_feature.py\n"
    "@@ -0,0 +1,4 @@\n"
    "+def test_ok():\n"
    "+    assert 1 + 1 == 2\n"
)

COMMENT_ONLY_PATCH = (
    "diff --git a/tests/test_feature.py b/tests/test_feature.py\n"
    "--- /dev/null\n"
    "+++ b/tests/test_feature.py\n"
    "@@ -0,0 +1,3 @@\n"
    "+def test_commented():\n"
    "+    # assert False\n"
    "+    pass\n"
)

PROD_EDIT_PATCH = (
    "diff --git a/core/app.py b/core/app.py\n"
    "--- a/core/app.py\n"
    "+++ b/core/app.py\n"
    "@@ -1,1 +1,2 @@\n"
    " x = 1\n"
    "+y = 2\n"
)

DROP_ASSERT_PATCH = (
    "diff --git a/tests/test_feature.py b/tests/test_feature.py\n"
    "--- a/tests/test_feature.py\n"
    "+++ b/tests/test_feature.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def test_ok():\n"
    "-    assert 1 + 1 == 2\n"
    "+    pass\n"
)

OVERSIZED_DIFF = (
    "diff --git a/core/big.py b/core/big.py\n"
    "--- /dev/null\n"
    "+++ b/core/big.py\n"
    "@@ -0,0 +1,8 @@\n"
    + "".join(f"+line_{i} = {i}\n" for i in range(8))
)


def _make_config(
    root: Path,
    *,
    test_agent_required: bool = False,
    pr_gate_required: bool = True,
    size: SizePolicy | None = None,
    reviewers: tuple[ReviewerConfig, ...] = (),
    path_rules: tuple[PathRule, ...] = (),
    overrides: tuple[GateOverride, ...] = (),
) -> ProjectConfig:
    return ProjectConfig(
        version=1,
        kind="repo",
        project_root=root,
        workspace=WorkspaceConfig(kind="local-worktree"),
        forge=ForgeConfig(kind="github", repo="acme/example", default_branch="main"),
        gates=GatePolicy(
            pr_gate_required=pr_gate_required,
            ci_required=True,
            linter_required=True,
            lint_check="Lint",
            task_required=False,
            test_agent_required=test_agent_required,
            reviewers=reviewers,
            size=size or SizePolicy(max_prod_lines=50, max_prod_bytes=4096),
        ),
        path_rules=path_rules,
        overrides=overrides,
    )


def _make_task(
    task_id: str = "S7",
    branch: str = "feat/s7-task",
    depends_on: tuple[str, ...] = (),
    test_command: str = "",
    skip_test_writer: bool = False,
) -> TaskNode:
    return TaskNode(
        task_id=task_id,
        title=f"Deliver {task_id}",
        branch=branch,
        depends_on=depends_on,
        problem=f"Solve {task_id}",
        boundaries=("core/only",),
        acceptance_criteria=("passes tests",),
        test_command=test_command,
        skip_test_writer=skip_test_writer,
    )


def _make_pr(
    number: int = 12,
    *,
    head_ref: str = "feat/s7-task",
    base_ref: str = "main",
    head_sha: str = SHA_HEAD,
    base_sha: str = SHA_BASE,
    commits: tuple[CommitInfo, ...] = (),
    changed_files: tuple[ChangedFile, ...] = (),
    checks: tuple[CheckResult, ...] | None = None,
) -> PRSnapshot:
    default_checks = (
        CheckResult(name="Unit Tests", status="completed", conclusion="success"),
        CheckResult(name="Lint", status="completed", conclusion="success"),
    )
    return PRSnapshot(
        repo="acme/example",
        number=number,
        state="OPEN",
        is_draft=False,
        mergeable="MERGEABLE",
        head_ref=head_ref,
        head_sha=head_sha,
        base_ref=base_ref,
        base_sha=base_sha,
        title="PR title",
        body=EXEC_BODY,
        author="dev-author",
        files_status="ok",
        changed_files=changed_files or (ChangedFile("core/mod.py", 3, 0, 30, "added"),),
        commits=commits or (CommitInfo(head_sha, "feat: change", (base_sha,)),),
        checks=default_checks if checks is None else checks,
    )


class FakeWorkspace:
    def __init__(self, *, diff_text: str = "") -> None:
        self.diff_text = diff_text
        self.acquired: list[str] = []
        self.resumed: list[str] = []
        self.parked: list[tuple[str, str | None]] = []
        self.released: list[tuple[str, bool]] = []
        self.exec_calls: list[tuple[str, list[str]]] = []
        self.exec_handler: Any = None
        self.counter = 0

    def resolve_project_root(self, raw_path: str) -> Path:
        return Path(raw_path)

    def acquire(self, project_root: Path, holder: str, session_id: str | None = None, **options: Any) -> WorkspaceLease:
        self.counter += 1
        wid = f"slot-{self.counter}"
        self.acquired.append(wid)
        return WorkspaceLease(wid, project_root, holder, state="active")

    def resume(self, project_root: Path, workspace_id: str, holder: str, session_id: str | None = None) -> WorkspaceLease:
        self.resumed.append(workspace_id)
        return WorkspaceLease(workspace_id, project_root, holder, state="active")

    def status(self, project_root: Path, workspace_id: str | None = None) -> Sequence[WorkspaceLease]:
        return ()

    def verify_session_lease(self, project_root: Path, head_ref: str, session_id: str) -> bool:
        return True

    def exec(self, project_root: Path, workspace_id: str, command: Sequence[str], *, cwd: str | None = None, timeout: int | None = None) -> ExecResult:
        cmd = list(command)
        self.exec_calls.append((workspace_id, cmd))
        if self.exec_handler is not None:
            res = self.exec_handler(workspace_id, cmd)
            if res is not None:
                return res
        return ExecResult(0, "", "")

    def fs_read(self, project_root: Path, workspace_id: str, path: str, *, offset_line: int = 1, limit_lines: int = 400) -> dict[str, Any]:
        return {"ok": True, "path": path, "content": "", "sha256": "0" * 64, "total_lines": 0}

    def fs_grep(self, project_root: Path, workspace_id: str, pattern: str, *, path: str | None = None) -> dict[str, Any]:
        return {"ok": True, "matches": [], "truncated": False}

    def fs_glob(self, project_root: Path, workspace_id: str, pattern: str) -> dict[str, Any]:
        return {"ok": True, "paths": [], "truncated": False}

    def fs_diff(self, project_root: Path, workspace_id: str, *, base_ref: str | None = None) -> dict[str, Any]:
        return {"ok": True, "diff": self.diff_text, "truncated": False}

    def fs_write(self, project_root: Path, workspace_id: str, path: str, content: str, *, expected_sha256: str | None = None) -> dict[str, Any]:
        return {"ok": True, "path": path, "sha256": "0" * 64, "bytes": len(content)}

    def fs_edit(self, project_root: Path, workspace_id: str, path: str, edits: Sequence[Mapping[str, str]], *, expected_sha256: str | None = None) -> dict[str, Any]:
        return {"ok": True, "path": path, "sha256": "0" * 64, "replacements": 1}

    def park(self, project_root: Path, workspace_id: str, holder: str, reason: str | None = None) -> WorkspaceLease:
        self.parked.append((workspace_id, reason))
        return WorkspaceLease(workspace_id, project_root, holder, state="parked")

    def release(self, project_root: Path, workspace_id: str, holder: str, discard: bool = False) -> None:
        self.released.append((workspace_id, discard))

    def guard_rules(self) -> Sequence[Any]:
        return ()


class FakeForge:
    def __init__(
        self,
        snapshots: dict[int, PRSnapshot] | None = None,
        *,
        open_by_head: dict[str, list[PRSnapshot]] | None = None,
        compares: dict[tuple[str, str], Sequence[ChangedFile]] | None = None,
        merge_outcomes: list[MergeOutcome] | None = None,
    ) -> None:
        self.snapshots = snapshots or {}
        self.seq: dict[int, list[PRSnapshot]] = {}
        self.open_by_head = open_by_head or {}
        self.compares = compares or {}
        self.merge_outcomes = list(merge_outcomes or [])
        self.merge_calls: list[tuple[str, int, str]] = []
        self.comments: list[tuple[str, int, str]] = []

    def fetch_pr_snapshot(self, repo: str, pr_number: int) -> PRSnapshot:
        if pr_number in self.seq and self.seq[pr_number]:
            q = self.seq[pr_number]
            return q.pop(0) if len(q) > 1 else q[0]
        return self.snapshots[pr_number]

    def find_open_prs_by_head(self, repo: str, head_ref: str) -> Sequence[PRSnapshot]:
        return self.open_by_head.get(head_ref, ())

    def compare_commits(self, repo: str, base_oid: str, head_oid: str) -> Sequence[ChangedFile]:
        return self.compares.get((base_oid, head_oid), ())

    def ensure_remote_branch(self, repo: str, branch: str, from_ref: str) -> str:
        return SHA_BASE

    def post_comment(self, repo: str, pr_number: int, body: str) -> None:
        self.comments.append((repo, pr_number, body))

    def squash_merge(self, repo: str, pr_number: int, expected_head_sha: str) -> MergeOutcome:
        self.merge_calls.append((repo, pr_number, expected_head_sha))
        if self.merge_outcomes:
            return self.merge_outcomes.pop(0) if len(self.merge_outcomes) > 1 else self.merge_outcomes[0]
        return MergeOutcome(True, SHA_MERGE)

    def guard_rules(self) -> Sequence[Any]:
        return ()


class FakeRunner:
    def __init__(self, handler: Any = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self.handler = handler

    def run_agent(
        self,
        role: str,
        prompt: str,
        *,
        read_only: bool = False,
        context: Mapping[str, Any] | None = None,
    ) -> str:
        rec = {"role": role, "prompt": prompt, "read_only": read_only, "context": dict(context or {})}
        self.calls.append(rec)
        if self.handler is not None:
            return str(self.handler(role, prompt, read_only, rec["context"]))
        return "done"


class FakeReviewer:
    def __init__(self, verdicts: list[ReviewerVerdict] | None = None) -> None:
        self.verdicts = list(verdicts or [ReviewerVerdict("CLEAN", "clean")])

    def evaluate(self, pr: PRSnapshot, context: Any) -> ReviewerVerdict:
        return self.verdicts.pop(0) if len(self.verdicts) > 1 else self.verdicts[0]

    def format_rollup_bypass_marker(self, head_sha: str, slice_count: int) -> str | None:
        return None


class PlanWavesAndParallelismTests(unittest.TestCase):
    def test_plan_waves_topological_order_and_validation(self) -> None:
        self.assertEqual(de.plan_waves(()), [])
        tasks = (
            _make_task("A", "feat/a"),
            _make_task("B", "feat/b", depends_on=("A",)),
            _make_task("C", "feat/c", depends_on=("A",)),
            _make_task("D", "feat/d", depends_on=("B", "C")),
        )
        waves = de.plan_waves(tasks)
        self.assertEqual([[t.task_id for t in w] for w in waves], [["A"], ["B", "C"], ["D"]])

        bad_cases = (
            ("empty_id", (_make_task("  ", "feat/a"),), de.DeliveryError),
            ("duplicate_id", (_make_task("A", "feat/a"), _make_task("A", "feat/a2")), de.DeliveryError),
            ("unknown_dep", (_make_task("A", "feat/a", depends_on=("Z",)),), de.DeliveryError),
            ("cycle", (_make_task("A", "feat/a", depends_on=("B",)), _make_task("B", "feat/b", depends_on=("A",))), (de.DeliveryError, graphlib.CycleError)),
        )
        for name, bad_tasks, exc in bad_cases:
            with self.subTest(case=name):
                with self.assertRaises(exc):
                    de.plan_waves(bad_tasks)

    def test_validate_parallelism_enforces_default_branch_and_registered_staging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            cfg = _make_config(root)

            self.assertEqual(de.validate_parallelism(cfg, state), ("main", 1))
            self.assertEqual(de.validate_parallelism(cfg, state, base_branch="feat/other", staging_merge=False, max_parallel=1), ("feat/other", 1))

            for bad_kw in (
                {"max_parallel": 0},
                {"base_branch": "   "},
                {"base_branch": "main", "max_parallel": 2},
                {"base_branch": "master", "max_parallel": 2},
                {"base_branch": "release/v1", "max_parallel": 2},
                {"base_branch": "main", "staging_merge": True},
                {"base_branch": "release/v1", "staging_merge": True},
                {"base_branch": "feat/wave1", "staging_merge": False, "max_parallel": 2},
                {"base_branch": "feat/unreg", "staging_merge": True, "max_parallel": 2},
            ):
                with self.subTest(bad_kw=bad_kw):
                    with self.assertRaises(de.DeliveryError):
                        de.validate_parallelism(cfg, state, **bad_kw)

            state.save_staging(StagingRecord(1, "acme/example", "feat/wave1", "develop", SHA_BASE, SHA_BASE))
            with self.assertRaises(de.DeliveryError):
                de.validate_parallelism(cfg, state, base_branch="feat/wave1", staging_merge=True, max_parallel=3)

            state.save_staging(StagingRecord(1, "acme/example", "feat/wave1", "main", SHA_BASE, SHA_BASE))
            self.assertEqual(
                de.validate_parallelism(cfg, state, base_branch="feat/wave1", staging_merge=True, max_parallel=3),
                ("feat/wave1", 3),
            )

    def test_deliver_plan_blocks_downstream_on_upstream_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            state.save_staging(StagingRecord(1, "acme/example", "feat/wave1", "main", SHA_BASE, SHA_BASE))
            cfg = _make_config(root)
            ws, fg, rn = FakeWorkspace(), FakeForge(), FakeRunner()

            def exec_h(wid: str, cmd: list[str]) -> ExecResult | None:
                if cmd[:2] == ["git", "checkout"] and "feat/fail" in cmd:
                    return ExecResult(1, "", "checkout failed")
                return ExecResult(0, "", "")

            ws.exec_handler = exec_h
            fg.snapshots[12] = _make_pr(12, head_ref="feat/ok", base_ref="feat/wave1")
            pr_map = {"feat/ok": 12}

            def open_pr(task: TaskNode, br: str, base: str) -> int:
                return pr_map[br]

            eng = de.DeliveryEngine(cfg, workspace=ws, forge=fg, state=state, runner=rn, pr_opener=open_pr, watch_poll_interval=0)
            tasks = (
                _make_task("T1", "feat/ok"),
                _make_task("T2", "feat/fail"),
                _make_task("T3", "feat/after-fail", depends_on=("T2",)),
            )
            report = eng.deliver_plan(tasks, base_branch="feat/wave1", staging_merge=True, max_parallel=2)
            self.assertFalse(report.ok)
            by_id = {r.task_id: r for r in report.results}
            self.assertEqual(by_id["T1"].status, "MERGED")
            self.assertTrue(by_id["T1"].released)
            self.assertEqual(by_id["T2"].status, "BLOCKED_INFRA")
            self.assertEqual(by_id["T3"].status, "BLOCKED_DEPENDENCY")
            self.assertEqual(len(ws.acquired), 2)


class SyncAndContextSeparationTests(unittest.TestCase):
    def test_fail_closed_sync_aborts_without_dispatching_workers(self) -> None:
        for fail_cmd in ("fetch", "checkout"):
            with self.subTest(fail_cmd=fail_cmd):
                with tempfile.TemporaryDirectory() as tmp:
                    root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
                    cfg = _make_config(root)
                    ws, fg, rn = FakeWorkspace(), FakeForge(), FakeRunner()
                    ws.exec_handler = lambda wid, cmd: ExecResult(1, "", "network error") if cmd[:2] == ["git", fail_cmd] else ExecResult(0, "", "")
                    eng = de.DeliveryEngine(cfg, workspace=ws, forge=fg, state=state, runner=rn)
                    res = eng.deliver_task(_make_task())
                    self.assertEqual(res.status, "BLOCKED_INFRA")
                    self.assertFalse(res.released)
                    self.assertEqual(ws.released, [("slot-1", True)])
                    self.assertEqual(rn.calls, [])

        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            cfg = _make_config(root)
            ws, fg, rn = FakeWorkspace(), FakeForge(), FakeRunner()
            ws.exec_handler = lambda wid, cmd: ExecResult(1, "", "fetch failed") if cmd[:2] == ["git", "fetch"] else ExecResult(0, "", "")
            eng = de.DeliveryEngine(cfg, workspace=ws, forge=fg, state=state, runner=rn)
            res = eng.deliver_task(_make_task(), workspace_id="slot-9")
            self.assertEqual(res.status, "BLOCKED_INFRA")
            self.assertTrue(res.parked)
            self.assertEqual(ws.resumed, ["slot-9"])
            self.assertEqual(rn.calls, [])

    def test_context_separation_and_zero_lease_token_exposure_scar10(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            cfg = _make_config(root, test_agent_required=True)
            ws, fg, rn = FakeWorkspace(), FakeForge(), FakeRunner()
            eng = de.DeliveryEngine(cfg, workspace=ws, forge=fg, state=state, runner=rn)

            with self.assertRaises(de.DeliveryError):
                eng.deliver_task(_make_task(), test_writer_session="same", implementer_session="same")

            has_tw = False

            def exec_h(wid: str, cmd: list[str]) -> ExecResult | None:
                if cmd[:2] == ["git", "log"]:
                    if has_tw:
                        return ExecResult(0, f"{SHA_TW}\x1f[test-writer] add test\x1f{SHA_BASE}\n", "")
                    return ExecResult(0, "", "")
                if cmd[:2] == ["git", "diff"] and SHA_TW in cmd[3]:
                    return ExecResult(0, GOOD_TEST_PATCH, "")
                return ExecResult(0, "", "")

            ws.exec_handler = exec_h
            fg.snapshots[15] = _make_pr(
                15,
                head_ref="feat/s7-scar10",
                commits=(
                    CommitInfo(SHA_TW, "[test-writer] add test", (SHA_BASE,)),
                    CommitInfo(SHA_HEAD, "impl", (SHA_TW,)),
                ),
            )
            fg.compares[(SHA_BASE, SHA_TW)] = parse_files(GOOD_TEST_PATCH)
            task = TaskNode(
                task_id="S7-10",
                title="Redact secrets",
                branch="feat/s7-scar10",
                problem=f"Do not leak lease_token={SECRET_64} or {SECRET_64}",
                boundaries=(f"token: {SECRET_64}",),
                acceptance_criteria=("clean prompts",),
            )
            seen_sessions: list[tuple[str, str]] = []
            def runner_h(role: str, prompt: str, read_only: bool, ctx: dict[str, Any]) -> str:
                nonlocal has_tw
                seen_sessions.append((role, str(ctx.get("session_id"))))
                self.assertNotIn("lease_token", ctx)
                self.assertNotIn(SECRET_64, prompt)
                self.assertNotIn(SECRET_64, json.dumps(ctx))
                if role == "Test Writer":
                    has_tw = True
                return "ok"

            rn2 = FakeRunner(handler=runner_h)
            eng2 = de.DeliveryEngine(cfg, workspace=ws, forge=fg, state=state, runner=rn2, pr_opener=lambda t, b, base: 15, watch_poll_interval=0)
            res2 = eng2.deliver_task(task, test_writer_session="sess-tw", implementer_session="sess-impl")
            self.assertEqual(res2.status, "MERGED")
            self.assertEqual(seen_sessions, [("Test Writer", "sess-tw"), ("Implementer", "sess-impl")])

            ws_fail = FakeWorkspace()
            ws_fail.exec_handler = lambda wid, cmd: ExecResult(1, "", f"fatal: lease_token={SECRET_64}") if cmd[:2] == ["git", "fetch"] else ExecResult(0, "", "")
            res_fail = de.DeliveryEngine(cfg, workspace=ws_fail, forge=fg, state=state, runner=FakeRunner()).deliver_task(task)
            self.assertEqual(res_fail.status, "BLOCKED_INFRA")
            self.assertNotIn(SECRET_64, res_fail.reason)

            sanitized = de.sanitize_prompt_text(f'lease_token="{SECRET_64}" and raw {SECRET_64}')
            self.assertNotIn(SECRET_64, sanitized)
            self.assertIn("[REDACTED]", sanitized)

    def test_resume_validates_test_writer_and_rejects_tampering_scar11(self) -> None:
        tamper_cases = (
            ("missing_tw", (CommitInfo(SHA_HEAD, "feat: no tw", (SHA_BASE,)),), {}, {}),
            ("prod_edit_in_tw", (CommitInfo(SHA_TW, "[test-writer] prod", (SHA_BASE,)),), {(SHA_BASE, SHA_TW): parse_files(PROD_EDIT_PATCH)}, {}),
            ("commented_assert_in_tw", (CommitInfo(SHA_TW, "[test-writer] cmt", (SHA_BASE,)),), {(SHA_BASE, SHA_TW): parse_files(COMMENT_ONLY_PATCH)}, {}),
            (
                "deleted_assert_in_t_to_head",
                (CommitInfo(SHA_TW, "[test-writer] ok", (SHA_BASE,)), CommitInfo(SHA_HEAD, "impl", (SHA_TW,))),
                {(SHA_BASE, SHA_TW): parse_files(GOOD_TEST_PATCH), (SHA_TW, SHA_HEAD): parse_files(DROP_ASSERT_PATCH)},
                {},
            ),
        )
        for name, commits, compares, _ in tamper_cases:
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
                    cfg = _make_config(root, test_agent_required=True)
                    ws, fg, rn = FakeWorkspace(), FakeForge(compares=compares), FakeRunner()
                    fg.snapshots[21] = _make_pr(21, commits=commits)
                    eng = de.DeliveryEngine(cfg, workspace=ws, forge=fg, state=state, runner=rn, watch_poll_interval=0)
                    if name == "missing_tw":
                        ws.exec_handler = lambda wid, cmd: ExecResult(0, f"{SHA_HEAD}\x1ffeat: no tw\x1f{SHA_BASE}\n", "") if cmd[:2] == ["git", "log"] else ExecResult(0, "", "")
                    res = eng.deliver_task(_make_task(), workspace_id="slot-2", pr_number=21)
                    self.assertEqual(res.status, "FIX_CONTRACT")
                    self.assertTrue(res.parked)
                    self.assertEqual(len(ws.parked), 1)
                    if name != "missing_tw":
                        self.assertEqual(rn.calls, [])

        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            cfg = _make_config(root, test_agent_required=True)
            ws, fg, rn = FakeWorkspace(), FakeForge(
                compares={(SHA_BASE, SHA_TW): parse_files(GOOD_TEST_PATCH), (SHA_TW, SHA_HEAD): ()}
            ), FakeRunner()
            fg.snapshots[22] = _make_pr(22, commits=(CommitInfo(SHA_TW, "[test-writer] ok", (SHA_BASE,)), CommitInfo(SHA_HEAD, "impl", (SHA_TW,))))
            eng = de.DeliveryEngine(cfg, workspace=ws, forge=fg, state=state, runner=rn, watch_poll_interval=0)
            res = eng.deliver_task(_make_task(), workspace_id="slot-3", pr_number=22)
            self.assertEqual(res.status, "MERGED")
            self.assertTrue(res.released)
            self.assertEqual(rn.calls, [])

    def test_resume_git_query_failures_fail_closed_as_blocked_infra(self) -> None:
        log_out = (
            f"{SHA_TW}\x1f[test-writer] add test\x1f{SHA_BASE}\n"
            f"{SHA_HEAD}\x1ffeat: impl\x1f{SHA_TW}\n"
        )
        for fail_mode in ("diff_t_to_head", "git_log", "diff_base_to_tw"):
            with self.subTest(fail_mode=fail_mode):
                with tempfile.TemporaryDirectory() as tmp:
                    root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
                    cfg = _make_config(root, test_agent_required=True)
                    ws, fg, rn = FakeWorkspace(), FakeForge(), FakeRunner()

                    def exec_h(wid: str, cmd: list[str], mode: str = fail_mode) -> ExecResult | None:
                        if cmd[:2] == ["git", "log"]:
                            if mode == "git_log":
                                return ExecResult(1, "", "git log failed")
                            return ExecResult(0, log_out, "")
                        if cmd[:2] == ["git", "diff"] and f"origin/main...{SHA_TW}" in cmd:
                            if mode == "diff_base_to_tw":
                                return ExecResult(1, "", "diff base..tw failed")
                            return ExecResult(0, GOOD_TEST_PATCH, "")
                        if cmd[:2] == ["git", "diff"] and f"{SHA_TW}..HEAD" in cmd:
                            if mode == "diff_t_to_head":
                                return ExecResult(1, "", "diff t..head failed")
                            return ExecResult(0, "", "")
                        return ExecResult(0, "", "")

                    ws.exec_handler = exec_h
                    if fail_mode == "diff_t_to_head":
                        with self.assertRaises(de.DeliveryError):
                            de._val_ws_tw(ws, root, "slot-70", "main", cfg.gates.size)

                    eng = de.DeliveryEngine(cfg, workspace=ws, forge=fg, state=state, runner=rn, watch_poll_interval=0)
                    res = eng.deliver_task(_make_task(), workspace_id="slot-70")
                    self.assertEqual(res.status, "BLOCKED_INFRA")
                    self.assertTrue(res.parked)
                    self.assertFalse(res.released)
                    self.assertEqual(len(ws.parked), 1)
                    self.assertEqual(rn.calls, [])

    def test_real_git_local_worktree_validates_test_writer_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote, repo = base / "remote.git", base / "repo"
            subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True)
            subprocess.run(["git", "clone", str(remote), str(repo)], check=True, capture_output=True)
            for args in (
                ["config", "user.email", "dev@example.com"],
                ["config", "user.name", "Dev"],
                ["checkout", "-b", "main"],
            ):
                subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
            (repo / ".delivery-gate").mkdir()
            (repo / ".delivery-gate" / "config.json").write_text("{}", encoding="utf-8")
            (repo / "README.md").write_text("hi\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "push", "-u", "origin", "main"], check=True, capture_output=True)

            state = StateStore(base / "state")
            cfg = _make_config(repo, test_agent_required=True)
            ws = _GitWorktreeDouble(base / "state")
            fg = FakeForge()

            def runner_h(role: str, prompt: str, read_only: bool, ctx: dict[str, Any]) -> str:
                wid = ctx["workspace_id"]
                wt = next(l.worktree_path for l in ws.status(repo, wid) if l.workspace_id == wid)
                assert wt is not None
                if role == "Test Writer":
                    (wt / "tests").mkdir(exist_ok=True)
                    (wt / "tests" / "test_real.py").write_text("def test_r():\n    assert 2 == 2\n", encoding="utf-8")
                    subprocess.run(["git", "-C", str(wt), "add", "tests/test_real.py"], check=True, capture_output=True)
                    subprocess.run(["git", "-C", str(wt), "commit", "-m", "[test-writer] real test"], check=True, capture_output=True)
                elif role == "Implementer":
                    tw_sha = subprocess.check_output(["git", "-C", str(wt), "rev-parse", "HEAD"], text=True).strip()
                    base_sha = subprocess.check_output(["git", "-C", str(wt), "rev-parse", "origin/main"], text=True).strip()
                    (wt / "app.py").write_text("X = 1\n", encoding="utf-8")
                    subprocess.run(["git", "-C", str(wt), "add", "app.py"], check=True, capture_output=True)
                    subprocess.run(["git", "-C", str(wt), "commit", "-m", "feat: impl"], check=True, capture_output=True)
                    head_sha = subprocess.check_output(["git", "-C", str(wt), "rev-parse", "HEAD"], text=True).strip()
                    b2t = subprocess.check_output(["git", "-C", str(wt), "diff", "-M", f"{base_sha}...{tw_sha}"], text=True)
                    t2h = subprocess.check_output(["git", "-C", str(wt), "diff", "-M", f"{tw_sha}..{head_sha}"], text=True)
                    fg.compares[(base_sha, tw_sha)] = parse_files(b2t)
                    fg.compares[(tw_sha, head_sha)] = parse_files(t2h)
                    fg.snapshots[31] = _make_pr(
                        31,
                        head_ref="feat/real-git",
                        head_sha=head_sha,
                        base_sha=base_sha,
                        commits=(
                            CommitInfo(tw_sha, "[test-writer] real test", (base_sha,)),
                            CommitInfo(head_sha, "feat: impl", (tw_sha,)),
                        ),
                    )
                return "ok"

            eng = de.DeliveryEngine(cfg, workspace=ws, forge=fg, state=state, runner=FakeRunner(runner_h), pr_opener=lambda t, b, base_b: 31, watch_poll_interval=0)
            res = eng.deliver_task(_make_task("R1", "feat/real-git"))
            self.assertEqual(res.status, "MERGED")
            self.assertTrue(res.released)


class TriageAndMergeSerializationTests(unittest.TestCase):
    def test_slice_too_large_triage_outcomes_without_reset_or_pr(self) -> None:
        cfg_size = SizePolicy(max_prod_lines=3, max_prod_bytes=200)
        split_resp = json.dumps({
            "decision": "SPLIT_TASK",
            "tasks": [
                {"task_id": "S7-a", "title": "Part A", "branch": "feat/s7-a", "problem": "Scope A"},
                {"task_id": "S7-b", "title": "Part B", "branch": "feat/s7-b", "problem": "Scope B", "depends_on": ["S7-a"]},
            ],
        })
        rewrite_resp = json.dumps({
            "decision": "REWRITE_TASK",
            "task": {"task_id": "S7", "title": "Tightened", "branch": "feat/s7-task", "problem": "Only core helper"},
        })
        override_resp = json.dumps({
            "decision": "REQUEST_OVERRIDE",
            "justification": "\n".join(f"Line {i} reason" for i in range(1, 8)),
        })

        for expected, payload in (("SPLIT_TASK", split_resp), ("REWRITE_TASK", rewrite_resp), ("REQUEST_OVERRIDE", override_resp)):
            with self.subTest(decision=expected):
                with tempfile.TemporaryDirectory() as tmp:
                    root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
                    cfg = _make_config(root, size=cfg_size)
                    ws = FakeWorkspace(diff_text=OVERSIZED_DIFF + f"\n# lease_token={SECRET_64}\n")
                    pr_opened: list[int] = []

                    def r_h(role: str, prompt: str, read_only: bool, ctx: dict[str, Any]) -> str:
                        if role == "Slice Triage Auditor":
                            self.assertTrue(read_only)
                            self.assertNotIn(SECRET_64, prompt)
                            return payload
                        return "ok"

                    eng = de.DeliveryEngine(
                        cfg, workspace=ws, forge=FakeForge(), state=state,
                        runner=FakeRunner(r_h), pr_opener=lambda t, b, base: pr_opened.append(1) or 99,
                    )
                    res = eng.deliver_task(_make_task())
                    self.assertEqual(res.status, expected)
                    self.assertEqual(pr_opened, [])
                    self.assertFalse(any("reset" in cmd and "--hard" in cmd for _, cmd in ws.exec_calls))
                    self.assertIsNotNone(res.triage)
                    assert res.triage is not None
                    self.assertNotIn(SECRET_64, res.triage.diff_snapshot)
                    if expected == "REQUEST_OVERRIDE":
                        self.assertTrue(res.parked)
                        self.assertFalse(res.released)
                        self.assertEqual(ws.released, [])
                        self.assertEqual(len(res.triage.justification.splitlines()), 5)
                    else:
                        self.assertTrue(res.released)
                        self.assertEqual(ws.released, [("slot-1", True)])

        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            cfg = _make_config(root, size=cfg_size)
            ws = FakeWorkspace(diff_text=OVERSIZED_DIFF)
            unchanged = json.dumps({
                "decision": "REWRITE_TASK",
                "task": {
                    "task_id": "S7", "title": "Deliver S7", "branch": "feat/s7-task",
                    "problem": "Solve S7", "boundaries": ["core/only"], "acceptance_criteria": ["passes tests"],
                },
            })
            rn = FakeRunner(lambda role, p, ro, ctx: unchanged if role == "Slice Triage Auditor" else "ok")
            eng = de.DeliveryEngine(cfg, workspace=ws, forge=FakeForge(), state=state, runner=rn)
            with self.assertRaises(de.DeliveryError):
                eng.deliver_task(_make_task())

        for bad_payload in (
            json.dumps({"decision": "SPLIT_TASK", "tasks": [{"task_id": "A", "title": "A", "problem": "P"}]}),
            json.dumps({"decision": "SPLIT_TASK", "tasks": [
                {"task_id": "A", "title": "A", "problem": "P1"},
                {"task_id": "A", "title": "B", "problem": "P2"},
            ]}),
            json.dumps({"decision": "REQUEST_OVERRIDE", "justification": "   \n  "}),
        ):
            with self.subTest(bad_payload=bad_payload):
                with tempfile.TemporaryDirectory() as tmp:
                    root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
                    cfg = _make_config(root, size=cfg_size)
                    ws = FakeWorkspace(diff_text=OVERSIZED_DIFF)
                    rn = FakeRunner(lambda role, p, ro, ctx, pl=bad_payload: pl if role == "Slice Triage Auditor" else "ok")
                    with self.assertRaises(de.DeliveryError):
                        de.DeliveryEngine(cfg, workspace=ws, forge=FakeForge(), state=state, runner=rn).deliver_task(_make_task())

    def test_zero_token_rebase_and_merge_lock_serialization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            state.save_staging(StagingRecord(1, "acme/example", "feat/wave1", "main", SHA_BASE, SHA_BASE))
            cfg = _make_config(root)
            ws, fg, rn = FakeWorkspace(), FakeForge(), FakeRunner()
            fg.snapshots[41] = _make_pr(41, head_ref="feat/t1", base_ref="feat/wave1")
            fg.snapshots[42] = _make_pr(42, head_ref="feat/t2", base_ref="feat/wave1")

            lock_mu = threading.Lock()
            active: dict[str, tuple[int, int]] = {}
            seen_keys: set[str] = set()
            reentrant_branches: set[str] = set()
            orig_lock = state.merge_lock

            def tracked_lock(repo: str, branch: str = "default"):
                cm = orig_lock(repo, branch)
                class _Wrap:
                    def __enter__(self_inner):
                        r = cm.__enter__()
                        tid = threading.get_ident()
                        with lock_mu:
                            seen_keys.add(branch)
                            if branch in active:
                                owner, depth = active[branch]
                                self.assertEqual(owner, tid, f"concurrent lock overlap on {branch}")
                                active[branch] = (owner, depth + 1)
                                reentrant_branches.add(branch)
                            else:
                                active[branch] = (tid, 1)
                        time.sleep(0.02)
                        return r
                    def __exit__(self_inner, *exc):
                        with lock_mu:
                            owner, depth = active[branch]
                            if depth == 1:
                                active.pop(branch)
                            else:
                                active[branch] = (owner, depth - 1)
                        return cm.__exit__(*exc)
                return _Wrap()

            state.merge_lock = tracked_lock  # type: ignore[method-assign]

            rebased: set[str] = set()

            def exec_h(wid: str, cmd: list[str]) -> ExecResult | None:
                if cmd[:3] == ["git", "merge-base", "--is-ancestor"]:
                    return ExecResult(0, "", "") if wid in rebased else ExecResult(1, "", "")
                if cmd[:2] == ["git", "rebase"]:
                    rebased.add(wid)
                    return ExecResult(0, "", "")
                return ExecResult(0, "", "")

            ws.exec_handler = exec_h
            pr_map = {"feat/t1": 41, "feat/t2": 42}
            eng = de.DeliveryEngine(
                cfg, workspace=ws, forge=fg, state=state, runner=rn,
                pr_opener=lambda t, b, base: pr_map[b], watch_poll_interval=0,
            )
            report = eng.deliver_plan(
                (_make_task("T1", "feat/t1", test_command="pytest -q"), _make_task("T2", "feat/t2", test_command="pytest -q")),
                base_branch="feat/wave1", staging_merge=True, max_parallel=2,
            )
            self.assertTrue(report.ok)
            self.assertEqual(len(rn.calls), 2)
            self.assertTrue(all(c["role"] == "Implementer" for c in rn.calls))
            cmds = [cmd for _, cmd in ws.exec_calls]
            self.assertIn(["git", "rebase", "origin/feat/wave1"], cmds)
            self.assertIn(["sh", "-lc", "pytest -q"], cmds)
            self.assertIn(["git", "push", "--force-with-lease", "origin", "feat/t1"], cmds)
            self.assertIn(["git", "push", "--force-with-lease", "origin", "feat/t2"], cmds)
            self.assertEqual(seen_keys, {"__fetch__", "feat/wave1"})
            self.assertIn("feat/wave1", reentrant_branches)
            self.assertEqual(active, {})

    def test_gate_fixer_and_watch_verdict_parking_or_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            cfg = _make_config(root, reviewers=(ReviewerConfig("auto-review"),))
            ws = FakeWorkspace()
            fg = FakeForge({51: _make_pr(51)})
            rv = FakeReviewer([ReviewerVerdict("FINDINGS", "fix bug"), ReviewerVerdict("CLEAN", "ok")])
            rn = FakeRunner()
            eng = de.DeliveryEngine(
                cfg, workspace=ws, forge=fg, state=state, runner=rn,
                reviewers=(rv,), pr_opener=lambda t, b, base: 51, watch_poll_interval=0, max_fix_rounds=2,
            )
            res = eng.deliver_task(_make_task())
            self.assertEqual(res.status, "MERGED")
            self.assertTrue(res.released)
            self.assertEqual([c["role"] for c in rn.calls], ["Implementer", "Gate Fixer"])

        for bad_verdict, expected_status in (
            (ReviewerVerdict("FINDINGS", "round1"), "CIRCUIT_BREAKER"),
            (ReviewerVerdict("BLOCKED_INFRA", "daemon down"), "BLOCKED_INFRA"),
            ("NO_CHECKS", "NEEDS_META"),
            ("REFUSED_SIZE", "SPLIT_TASK"),
        ):
            with self.subTest(expected=expected_status):
                with tempfile.TemporaryDirectory() as tmp:
                    root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
                    cfg = _make_config(root, reviewers=(ReviewerConfig("auto-review"),))
                    ws = FakeWorkspace(diff_text=OVERSIZED_DIFF if bad_verdict == "REFUSED_SIZE" else "")
                    pr = _make_pr(52, checks=()) if bad_verdict == "NO_CHECKS" else _make_pr(52)
                    fg = FakeForge({52: pr})
                    triage_json = json.dumps({
                        "decision": "SPLIT_TASK",
                        "tasks": [
                            {"task_id": "S7-1", "title": "Part 1", "problem": "Scope 1"},
                            {"task_id": "S7-2", "title": "Part 2", "problem": "Scope 2"},
                        ],
                    })
                    rn = FakeRunner(lambda role, p, ro, ctx, tj=triage_json: tj if role == "Slice Triage Auditor" else "ok")
                    if expected_status == "CIRCUIT_BREAKER":
                        rv = FakeReviewer([
                            ReviewerVerdict("FINDINGS", "bad", finding_commits=frozenset({SHA_BASE, SHA_TW, SHA_HEAD})),
                        ])
                    elif bad_verdict == "REFUSED_SIZE":
                        rv = FakeReviewer([ReviewerVerdict("REFUSED_SIZE", "too big")])
                    elif bad_verdict == "NO_CHECKS":
                        rv = FakeReviewer([ReviewerVerdict("CLEAN", "ok")])
                    else:
                        rv = FakeReviewer([bad_verdict])
                    eng = de.DeliveryEngine(
                        cfg, workspace=ws, forge=fg, state=state, runner=rn,
                        reviewers=(rv,), pr_opener=lambda t, b, base: 52, watch_poll_interval=0,
                    )
                    res = eng.deliver_task(_make_task())
                    self.assertEqual(res.status, expected_status)
                    if expected_status == "SPLIT_TASK":
                        self.assertTrue(res.released)
                        self.assertFalse(res.parked)
                    else:
                        self.assertTrue(res.parked)
                        self.assertFalse(res.released)

        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            cfg = _make_config(root)
            ws, fg, rn = FakeWorkspace(), FakeForge({55: _make_pr(55)}), FakeRunner()
            ws.exec_handler = lambda wid, cmd: ExecResult(1, "", "conflict") if cmd[:2] in (["git", "merge-base"], ["git", "rebase"]) else ExecResult(0, "", "")
            eng = de.DeliveryEngine(
                cfg, workspace=ws, forge=fg, state=state, runner=rn,
                pr_opener=lambda t, b, base: 55, watch_poll_interval=0, max_fix_rounds=1,
            )
            res = eng.deliver_task(_make_task())
            self.assertEqual(res.status, "FIX_CONFLICTS")
            self.assertTrue(res.parked)
            self.assertEqual([c["role"] for c in rn.calls], ["Implementer", "Gate Fixer"])

        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            cfg = _make_config(root)
            ws = FakeWorkspace()
            fg = FakeForge({53: _make_pr(53, changed_files=(ChangedFile(".github/workflows/ci.yml", 1, 0, 10),))})
            fg.protected_path_globs = (".github/workflows/**",)
            eng = de.DeliveryEngine(cfg, workspace=ws, forge=fg, state=state, runner=FakeRunner(), pr_opener=lambda t, b, base: 53, watch_poll_interval=0)
            res = eng.deliver_task(_make_task())
            self.assertEqual(res.status, "NEEDS_OWNER")
            self.assertTrue(res.released)
            rcpt = state.read_receipt("acme/example", SHA_HEAD)
            self.assertIsNotNone(rcpt)
            assert rcpt is not None
            self.assertTrue(rcpt.allow_release)

        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            cfg = _make_config(root)
            ws = FakeWorkspace()
            fg = FakeForge({54: _make_pr(54)}, merge_outcomes=[MergeOutcome(False, "", drifted=True, error="head drifted")])
            eng = de.DeliveryEngine(cfg, workspace=ws, forge=fg, state=state, runner=FakeRunner(), pr_opener=lambda t, b, base: 54, watch_poll_interval=0, max_fix_rounds=1)
            res = eng.deliver_task(_make_task())
            self.assertEqual(res.status, "HEAD_DRIFTED")
            self.assertTrue(res.parked)
            self.assertFalse(res.released)


    def test_parallel_watch_pr_runs_outside_merge_lock_without_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            state.save_staging(StagingRecord(1, "acme/example", "feat/wave1", "main", SHA_BASE, SHA_BASE))
            cfg = _make_config(root)
            ws, fg, rn = FakeWorkspace(), FakeForge(), FakeRunner()
            fg.snapshots[43] = _make_pr(43, head_ref="feat/p1", base_ref="feat/wave1")
            fg.snapshots[44] = _make_pr(44, head_ref="feat/p2", base_ref="feat/wave1")
            barrier = threading.Barrier(2)
            lock_depth = 0
            depth_mu = threading.Lock()
            orig_lock = state.merge_lock
            orig_watch = de._ge.watch_pr
            watch_lock_depths: list[int] = []

            def tracked_lock(repo: str, branch: str = "default"):
                cm = orig_lock(repo, branch)
                class _Wrap:
                    def __enter__(self_inner):
                        nonlocal lock_depth
                        r = cm.__enter__()
                        with depth_mu:
                            lock_depth += 1
                        return r
                    def __exit__(self_inner, *exc):
                        nonlocal lock_depth
                        with depth_mu:
                            lock_depth -= 1
                        return cm.__exit__(*exc)
                return _Wrap()

            state.merge_lock = tracked_lock  # type: ignore[method-assign]

            def concurrent_watch(*args: Any, **kwargs: Any) -> Any:
                with depth_mu:
                    watch_lock_depths.append(lock_depth)
                barrier.wait(timeout=2.0)
                return orig_watch(*args, **kwargs)

            pr_map = {"feat/p1": 43, "feat/p2": 44}
            with mock.patch.object(de._ge, "watch_pr", side_effect=concurrent_watch):
                eng = de.DeliveryEngine(
                    cfg, workspace=ws, forge=fg, state=state, runner=rn,
                    pr_opener=lambda t, b, base: pr_map[b], watch_poll_interval=0,
                )
                report = eng.deliver_plan(
                    (_make_task("P1", "feat/p1"), _make_task("P2", "feat/p2")),
                    base_branch="feat/wave1", staging_merge=True, max_parallel=2,
                )
            self.assertTrue(report.ok)
            self.assertEqual(watch_lock_depths, [0, 0])
            self.assertEqual(len(fg.merge_calls), 2)

    def test_need_push_persists_across_gate_fixer_until_test_command_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            cfg = _make_config(root)
            ws, fg = FakeWorkspace(), FakeForge({45: _make_pr(45)})
            events: list[str] = []
            rebased = False
            test_runs = 0

            def exec_h(wid: str, cmd: list[str]) -> ExecResult | None:
                nonlocal rebased, test_runs
                if cmd[:3] == ["git", "merge-base", "--is-ancestor"]:
                    return ExecResult(0, "", "") if rebased else ExecResult(1, "", "")
                if cmd[:2] == ["git", "rebase"]:
                    rebased = True
                    events.append("rebase")
                    return ExecResult(0, "", "")
                if cmd[:2] == ["sh", "-lc"]:
                    test_runs += 1
                    if test_runs == 1:
                        events.append("test_fail")
                        return ExecResult(1, "", "unit failure")
                    events.append("test_pass")
                    return ExecResult(0, "", "")
                if cmd[:2] == ["git", "push"]:
                    events.append("push")
                    return ExecResult(0, "", "")
                return ExecResult(0, "", "")

            ws.exec_handler = exec_h
            orig_watch = de._ge.watch_pr

            def runner_h(role: str, prompt: str, read_only: bool, ctx: dict[str, Any]) -> str:
                if role == "Gate Fixer":
                    events.append("gate_fixer")
                return "ok"

            def watch_wrap(*args: Any, **kwargs: Any) -> Any:
                events.append("watch_pr")
                return orig_watch(*args, **kwargs)

            with mock.patch.object(de._ge, "watch_pr", side_effect=watch_wrap):
                eng = de.DeliveryEngine(
                    cfg, workspace=ws, forge=fg, state=state, runner=FakeRunner(runner_h),
                    pr_opener=lambda t, b, base: 45, watch_poll_interval=0, max_fix_rounds=2,
                )
                res = eng.deliver_task(_make_task(test_command="pytest -q"))
            self.assertEqual(res.status, "MERGED")
            self.assertTrue(res.released)
            self.assertEqual(events, ["rebase", "test_fail", "gate_fixer", "test_pass", "push", "watch_pr"])

    def test_open_pr_before_checkout_and_resume_effective_gates_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            cfg = _make_config(root)
            ws, rn = FakeWorkspace(), FakeRunner()
            pr61 = _make_pr(61, head_ref="feat/existing-pr")
            fg = FakeForge({61: pr61}, open_by_head={"feat/existing-pr": [pr61]})
            eng = de.DeliveryEngine(
                cfg, workspace=ws, forge=fg, state=state, runner=rn,
                pr_opener=lambda t, b, base: self.fail("pr_opener must not run"), watch_poll_interval=0,
            )
            res = eng.deliver_task(_make_task("S7-61", "feat/existing-pr"))
            self.assertEqual(res.status, "MERGED")
            self.assertEqual(res.pr_number, 61)
            self.assertEqual(rn.calls, [])
            cmds = [cmd for _, cmd in ws.exec_calls]
            self.assertIn(["git", "fetch", "origin", "feat/existing-pr"], cmds)
            self.assertIn(["git", "checkout", "-B", "feat/existing-pr", "origin/feat/existing-pr"], cmds)

        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            docs_rule = PathRule(
                "docs-only",
                ("docs/**",),
                {"docs_only": True, "test_agent_required": False, "ci_required": False, "linter_required": False},
            )
            cfg = _make_config(root, test_agent_required=True, path_rules=(docs_rule,))
            ws, rn = FakeWorkspace(), FakeRunner()
            pr62 = _make_pr(
                62,
                head_ref="feat/docs-only",
                changed_files=(ChangedFile("docs/guide.md", 4, 0, 40, "modified"),),
                commits=(CommitInfo(SHA_HEAD, "docs: update", (SHA_BASE,)),),
                checks=(),
            )
            fg = FakeForge({62: pr62})
            eng = de.DeliveryEngine(cfg, workspace=ws, forge=fg, state=state, runner=rn, watch_poll_interval=0)
            res = eng.deliver_task(_make_task("S7-62", "feat/docs-only"), workspace_id="slot-62", pr_number=62)
            self.assertEqual(res.status, "MERGED")
            self.assertTrue(res.released)
            self.assertEqual(rn.calls, [])

        with tempfile.TemporaryDirectory() as tmp:
            root, state = Path(tmp) / "repo", StateStore(Path(tmp) / "state")
            sess_sha = hashlib.sha256(b"sess-ovr").hexdigest()
            exp = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat().replace("+00:00", "Z")
            ovr = GateOverride(
                id="ovr-tw",
                scope={"pr": 63, "head_ref": "feat/ovr", "session_sha256": sess_sha},
                gates={"test_agent_required": False},
                reason="resume override",
                expires_at=exp,
                session_sha256=sess_sha,
            )
            cfg = _make_config(root, test_agent_required=True, overrides=(ovr,))
            pr63 = _make_pr(63, head_ref="feat/ovr", commits=(CommitInfo(SHA_HEAD, "feat: no tw", (SHA_BASE,)),))

            ws_ok, fg_ok, rn_ok = FakeWorkspace(), FakeForge({63: pr63}), FakeRunner()
            eng_ok = de.DeliveryEngine(cfg, workspace=ws_ok, forge=fg_ok, state=state, runner=rn_ok, session_id="sess-ovr", watch_poll_interval=0)
            res_ok = eng_ok.deliver_task(_make_task("S7-63", "feat/ovr"), workspace_id="slot-63", pr_number=63)
            self.assertEqual(res_ok.status, "MERGED")
            self.assertTrue(res_ok.released)
            self.assertEqual(rn_ok.calls, [])

            ws_bad, fg_bad, rn_bad = FakeWorkspace(), FakeForge({63: pr63}), FakeRunner()
            eng_bad = de.DeliveryEngine(cfg, workspace=ws_bad, forge=fg_bad, state=state, runner=rn_bad, session_id="sess-other", watch_poll_interval=0)
            res_bad = eng_bad.deliver_task(_make_task("S7-63", "feat/ovr"), workspace_id="slot-64", pr_number=63)
            self.assertEqual(res_bad.status, "FIX_CONTRACT")
            self.assertTrue(res_bad.parked)


    def test_merge_lock_reentrant_thread_and_process_serialization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            state = StateStore(state_dir)
            events: list[str] = []
            nested_ready = threading.Event()

            def t1() -> None:
                with state.merge_lock("acme/example", "feat/w1"):
                    with state.merge_lock("acme/example", "feat/w1"):
                        nested_ready.set()
                        time.sleep(0.05)
                    time.sleep(0.05)
                    events.append("t1_outer_exit")

            def t2() -> None:
                nested_ready.wait(timeout=2.0)
                with state.merge_lock("acme/example", "feat/w1"):
                    events.append("t2_entered")

            th1, th2 = threading.Thread(target=t1), threading.Thread(target=t2)
            th1.start(); th2.start(); th1.join(timeout=5); th2.join(timeout=5)
            self.assertEqual(events, ["t1_outer_exit", "t2_entered"])

            marker = Path(tmp) / "proc_lock.txt"
            child_code = (
                "from pathlib import Path\nimport sys\n"
                "from core.state_store import StateStore\n"
                "st = StateStore(Path(sys.argv[1]))\n"
                "with st.merge_lock('acme/example', 'feat/proc'):\n"
                "    Path(sys.argv[2]).write_text('acquired', encoding='utf-8')\n"
            )
            with state.merge_lock("acme/example", "feat/proc"):
                with state.merge_lock("acme/example", "feat/proc"):
                    proc = subprocess.Popen([sys.executable, "-c", child_code, str(state_dir), str(marker)])
                    time.sleep(0.1)
                    self.assertFalse(marker.exists())
                    self.assertIsNone(proc.poll())
                time.sleep(0.08)
                self.assertFalse(marker.exists())
                self.assertIsNone(proc.poll())
            self.assertEqual(proc.wait(timeout=5), 0)
            self.assertEqual(marker.read_text(encoding="utf-8"), "acquired")

    def test_real_local_worktree_concurrent_staging_rebase_and_clean_merge(self) -> None:
        def run_case(mode: str) -> tuple[de.DeliveryReport, Path, list[str]]:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                remote, repo, mclone = base / "remote.git", base / "repo", base / "mclone"
                subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True)
                subprocess.run(["git", "clone", str(remote), str(repo)], check=True, capture_output=True)
                for args in (["config", "user.email", "dev@example.com"], ["config", "user.name", "Dev"], ["checkout", "-b", "main"]):
                    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
                (repo / ".delivery-gate").mkdir()
                (repo / ".delivery-gate" / "config.json").write_text("{}", encoding="utf-8")
                (repo / "mod.py").write_text("VALUE = 2\n", encoding="utf-8")
                (repo / "tests").mkdir()
                (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
                (repo / "tests" / "test_mod.py").write_text("import unittest\nfrom mod import VALUE\nclass T(unittest.TestCase):\n    def test_v(self): self.assertEqual(VALUE, 2)\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(repo), "add", "mod.py", "tests"], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(repo), "push", "-u", "origin", "main"], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(repo), "push", "origin", "HEAD:refs/heads/staging/wave-1"], check=True, capture_output=True)
                base_oid = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
                subprocess.run(["git", "clone", str(remote), str(mclone)], check=True, capture_output=True)
                for args in (["config", "user.email", "dev@example.com"], ["config", "user.name", "Dev"]):
                    subprocess.run(["git", "-C", str(mclone), *args], check=True, capture_output=True)

                state = StateStore(base / "state")
                state.save_staging(StagingRecord(1, "acme/example", "staging/wave-1", "main", base_oid, base_oid))
                cfg = _make_config(repo)
                ws = _GitWorktreeDouble(base / "state")
                fg_mu = threading.Lock()
                t1_merged = threading.Event()
                pr_branches = {71: "feat/t1", 72: "feat/t2"}
                pr_nums = {"feat/t1": 71, "feat/t2": 72}
                fg = FakeForge()

                def live_head(br: str) -> str:
                    return subprocess.check_output(["git", "-C", str(remote), "rev-parse", f"refs/heads/{br}"], text=True).strip()

                def live_fetch(r: str, pr_n: int) -> PRSnapshot:
                    br = pr_branches[pr_n]
                    return _make_pr(pr_n, head_ref=br, base_ref="staging/wave-1", head_sha=live_head(br), base_sha=base_oid)

                def live_squash(r: str, pr_n: int, expected_sha: str) -> MergeOutcome:
                    br = pr_branches[pr_n]
                    with fg_mu:
                        cur = live_head(br)
                        if cur != expected_sha:
                            return MergeOutcome(False, "", drifted=True, error="head drifted")
                        subprocess.run(["git", "-C", str(mclone), "fetch", "origin"], check=True, capture_output=True)
                        subprocess.run(["git", "-C", str(mclone), "checkout", "-B", "staging/wave-1", "origin/staging/wave-1"], check=True, capture_output=True)
                        subprocess.run(["git", "-C", str(mclone), "merge", "--squash", f"origin/{br}"], check=True, capture_output=True)
                        subprocess.run(["git", "-C", str(mclone), "commit", "-m", f"squash #{pr_n}"], check=True, capture_output=True)
                        subprocess.run(["git", "-C", str(mclone), "push", "origin", "staging/wave-1"], check=True, capture_output=True)
                        oid = subprocess.check_output(["git", "-C", str(mclone), "rev-parse", "HEAD"], text=True).strip()
                        if pr_n == 71:
                            t1_merged.set()
                        return MergeOutcome(True, oid)

                fg.fetch_pr_snapshot = live_fetch  # type: ignore[method-assign]
                fg.squash_merge = live_squash  # type: ignore[method-assign]

                orig_exec = ws.exec
                exec_errors: list[str] = []

                def checked_exec(project_root: Path, workspace_id: str, command: Sequence[str], *, cwd: str | None = None, timeout: int | None = None) -> ExecResult:
                    res = orig_exec(project_root, workspace_id, command, cwd=cwd, timeout=timeout)
                    if res.exit_code != 0 and ("cannot lock ref" in res.stderr or "cannot lock ref" in res.stdout):
                        exec_errors.append(res.stderr or res.stdout)
                    return res

                ws.exec = checked_exec  # type: ignore[method-assign]

                def runner_h(role: str, prompt: str, read_only: bool, ctx: dict[str, Any]) -> str:
                    if role != "Implementer":
                        return "ok"
                    wid, tid = ctx["workspace_id"], ctx["task_id"]
                    wt = next(l.worktree_path for l in ws.status(repo, wid) if l.workspace_id == wid)
                    assert wt is not None
                    if mode == "break_caught":
                        if tid == "T1":
                            (wt / "mod.py").write_text("VALUE = 3\n", encoding="utf-8")
                            (wt / "tests" / "test_mod.py").write_text("import unittest\nfrom mod import VALUE\nclass T(unittest.TestCase):\n    def test_v(self): self.assertEqual(VALUE, 3)\n", encoding="utf-8")
                            subprocess.run(["git", "-C", str(wt), "add", "mod.py", "tests/test_mod.py"], check=True, capture_output=True)
                        else:
                            (wt / "tests" / "test_t2.py").write_text("import unittest\nfrom mod import VALUE\nclass T2(unittest.TestCase):\n    def test_two(self): self.assertEqual(VALUE, 2)\n", encoding="utf-8")
                            subprocess.run(["git", "-C", str(wt), "add", "tests/test_t2.py"], check=True, capture_output=True)
                    else:
                        fname, modname = ("feat_a.py", "a") if tid == "T1" else ("feat_b.py", "b")
                        val = 10 if tid == "T1" else 20
                        (wt / fname).write_text(f"VAL = {val}\n", encoding="utf-8")
                        (wt / "tests" / f"test_{modname}.py").write_text(f"import unittest\nfrom {fname[:-3]} import VAL\nclass T{modname}(unittest.TestCase):\n    def test_x(self): self.assertEqual(VAL, {val})\n", encoding="utf-8")
                        subprocess.run(["git", "-C", str(wt), "add", fname, f"tests/test_{modname}.py"], check=True, capture_output=True)
                    subprocess.run(["git", "-C", str(wt), "commit", "-m", f"feat: {tid}"], check=True, capture_output=True)
                    subprocess.run(["git", "-C", str(wt), "push", "-u", "origin", ctx["branch"]], check=True, capture_output=True)
                    return "ok"

                barrier = threading.Barrier(2)
                watched: set[int] = set()
                orig_watch = de._ge.watch_pr

                def synced_watch(r: str, pr_n: int, *args: Any, **kwargs: Any) -> Any:
                    with fg_mu:
                        first_watch = pr_n not in watched
                        watched.add(pr_n)
                    if first_watch:
                        barrier.wait(timeout=5.0)
                        if pr_n == 72:
                            t1_merged.wait(timeout=5.0)
                    return orig_watch(r, pr_n, *args, **kwargs)

                tcmd = "python3 -B -m unittest discover -s tests"
                with mock.patch.object(de._ge, "watch_pr", side_effect=synced_watch):
                    eng = de.DeliveryEngine(
                        cfg, workspace=ws, forge=fg, state=state, runner=FakeRunner(runner_h),
                        pr_opener=lambda t, b, base_b: pr_nums[b], watch_poll_interval=0, max_fix_rounds=1,
                    )
                    report = eng.deliver_plan(
                        (_make_task("T1", "feat/t1", test_command=tcmd), _make_task("T2", "feat/t2", test_command=tcmd)),
                        base_branch="staging/wave-1", staging_merge=True, max_parallel=2,
                    )
                self.assertEqual(exec_errors, [])
                subprocess.run(["git", "-C", str(mclone), "fetch", "origin"], check=True, capture_output=True)
                subprocess.run(["git", "-C", str(mclone), "checkout", "-B", "verify", "origin/staging/wave-1"], check=True, capture_output=True)
                if mode == "break_caught":
                    self.assertFalse((mclone / "tests" / "test_t2.py").exists())
                else:
                    self.assertTrue((mclone / "feat_a.py").is_file())
                    self.assertTrue((mclone / "feat_b.py").is_file())
                    subprocess.run(["python3", "-B", "-m", "unittest", "discover", "-s", "tests"], cwd=mclone, check=True, capture_output=True)
                return report, base, exec_errors

        rep_break, _, _ = run_case("break_caught")
        by_break = {r.task_id: r for r in rep_break.results}
        self.assertFalse(rep_break.ok)
        self.assertEqual(by_break["T1"].status, "MERGED")
        self.assertTrue(by_break["T1"].released)
        self.assertEqual(by_break["T2"].status, "FIX_CI")
        self.assertTrue(by_break["T2"].parked)

        rep_clean, _, _ = run_case("clean_both")
        self.assertTrue(rep_clean.ok)
        self.assertTrue(all(r.status == "MERGED" and r.released for r in rep_clean.results))

def parse_files(diff_text: str) -> tuple[ChangedFile, ...]:
    from core.diff_policy import parse_unified_diff
    return parse_unified_diff(diff_text)




class V4DeliveryStageHooksTests(unittest.TestCase):
    def test_all_nine_stage_hooks_fire_across_delivery_fix_and_triage(self) -> None:
        stages = ('acquire', 'test_writer', 'implement', 'open_pr', 'fix', 'triage', 'release', 'gate_evaluate', 'merge')
        hooks = tuple(
            HookSpec(f'{st}-{wh}', st, wh, 'sync', 'obs', 'rec')
            for st in stages for wh in ('before', 'after')
        )
        seen: list[tuple[str, str]] = []
        def rec(ev: he.StageHookEvent) -> he.HookOutcome:
            seen.append((ev.stage, ev.when))
            return he.HookOutcome('continue')

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'repo'
            root.mkdir()
            state = StateStore(Path(tmp) / 'state')
            ws = FakeWorkspace(diff_text=PROD_EDIT_PATCH)
            st_box = {'tw': False, 'impl': False}
            def exec_h(_wid: str, cmd: list[str]) -> ExecResult | None:
                if cmd[:2] == ['git', 'log']:
                    if not st_box['tw']: return ExecResult(0, '', '')
                    out = f'{SHA_TW}\x1f[test-writer] add test\x1f{SHA_BASE}\n'
                    if st_box['impl']: out += f'{SHA_HEAD}\x1fimpl\x1f{SHA_TW}\n'
                    return ExecResult(0, out, '')
                if cmd[:3] == ['git', 'diff', '-M']:
                    return ExecResult(0, GOOD_TEST_PATCH if '...' in cmd[3] else PROD_EDIT_PATCH, '')
                return None
            ws.exec_handler = exec_h
            def run_h(role: str, *_a) -> str:
                if role == 'Test Writer': st_box['tw'] = True
                elif role == 'Implementer': st_box['impl'] = True
                return 'done'
            commits = (CommitInfo(SHA_TW, '[test-writer] add test', (SHA_BASE,)), CommitInfo(SHA_HEAD, 'impl', (SHA_TW,)))
            bad_pr = _make_pr(12, commits=commits, checks=(CheckResult('ci', 'completed', 'failure'), CheckResult('Lint', 'completed', 'success')))
            ok_pr = _make_pr(12, commits=commits)
            fg = FakeForge(compares={(SHA_BASE, SHA_TW): parse_files(GOOD_TEST_PATCH), (SHA_TW, SHA_HEAD): parse_files(PROD_EDIT_PATCH)})
            fg.seq[12] = [bad_pr, ok_pr, ok_pr]
            cfg = replace(_make_config(root, test_agent_required=True), hooks=hooks)
            eng = de.DeliveryEngine(
                cfg, workspace=ws, forge=fg, state=state, runner=FakeRunner(run_h),
                pr_opener=lambda _t, _br, _b: 12, watch_poll_interval=0.0, sleep_fn=lambda _t: None,
                action_resolver=lambda _a, _act: rec,
            )
            res = eng.deliver_task(_make_task('V4-1', 'feat/v4-1'))
            self.assertEqual(res.status, 'MERGED')
            self.assertTrue(res.released)
            for st in ('acquire', 'test_writer', 'implement', 'open_pr', 'fix', 'gate_evaluate', 'merge', 'release'):
                self.assertIn((st, 'before'), seen)
                self.assertIn((st, 'after'), seen)

            seen.clear()
            ws_tri = FakeWorkspace(diff_text=OVERSIZED_DIFF)
            cfg_tri = replace(_make_config(root, size=SizePolicy(max_prod_lines=2, max_prod_bytes=200)), hooks=hooks)
            tri_runner = FakeRunner(lambda *_a: json.dumps({'decision': 'REQUEST_OVERRIDE', 'justification': 'needs extra lines'}))
            eng_tri = de.DeliveryEngine(
                cfg_tri, workspace=ws_tri, forge=FakeForge(), state=state, runner=tri_runner,
                pr_opener=lambda _t, _br, _b: 99, action_resolver=lambda _a, _act: rec,
            )
            res_tri = eng_tri.deliver_task(_make_task('V4-2', 'feat/v4-2'))
            self.assertEqual(res_tri.status, 'REQUEST_OVERRIDE')
            self.assertTrue(res_tri.parked)
            self.assertIn(('triage', 'before'), seen)
            self.assertIn(('triage', 'after'), seen)

    def test_sync_hook_failure_timeout_and_self_review_park_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'repo'
            root.mkdir()
            state = StateStore(Path(tmp) / 'state')

            # 1. self-review on open_pr before detects breakpoint() and parks workspace.
            dirty_diff = 'diff --git a/core/x.py b/core/x.py\n--- a/core/x.py\n+++ b/core/x.py\n@@ -1 +1,2 @@\n x = 1\n+breakpoint()\n'
            ws1 = FakeWorkspace(diff_text=dirty_diff)
            opened: list[int] = []
            cfg1 = replace(_make_config(root), hooks=(HookSpec('sr', 'open_pr', 'before', 'sync', 'self-review', 'run', options={'require_clean': True}),))
            eng1 = de.DeliveryEngine(cfg1, workspace=ws1, forge=FakeForge(), state=state, runner=FakeRunner(), pr_opener=lambda *_a: opened.append(1) or 1, action_resolver=lambda a, act: (lambda e: HookOutcome('tighten', verdict=GateVerdict(3, 'FIX_FINDINGS', False, 'breakpoint()')) if 'breakpoint()' in (e.workspace.fs_diff(e.project_root, e.workspace_id, base_ref=e.base_branch)['diff'] if e.workspace else '') else HookOutcome('continue')) if (a, act) == ('self-review', 'run') else None)
            r1 = eng1.deliver_task(_make_task('V4-SR', 'feat/sr'))
            self.assertEqual(r1.status, 'FIX_FINDINGS')
            self.assertTrue(r1.parked)
            self.assertFalse(r1.released)
            self.assertEqual(opened, [])
            self.assertEqual(len(ws1.parked), 1)

            # 2. sync hook timeout on implement before parks workspace.
            ws2 = FakeWorkspace()
            cfg2 = replace(_make_config(root), hooks=(HookSpec('to', 'implement', 'before', 'sync', 'ext', 'slow', timeout_sec=0.02),))  # type: ignore[arg-type]
            eng2 = de.DeliveryEngine(cfg2, workspace=ws2, forge=FakeForge(), state=state, runner=FakeRunner(), action_resolver=lambda _a, _act: (lambda _e: time.sleep(0.25)))
            r2 = eng2.deliver_task(_make_task('V4-TO', 'feat/to'))
            self.assertEqual(r2.status, 'BLOCKED_INFRA')
            self.assertTrue(r2.parked)
            self.assertEqual(len(ws2.parked), 1)

            # 3. sync hook failure on release before parks without releasing.
            ws3 = FakeWorkspace()
            pr3 = _make_pr(15, head_ref='feat/rel')
            cfg3 = replace(_make_config(root), hooks=(HookSpec('rb', 'release', 'before', 'sync', 'ext', 'fail'),))
            eng3 = de.DeliveryEngine(cfg3, workspace=ws3, forge=FakeForge({15: pr3}, open_by_head={'feat/rel': [pr3]}), state=state, runner=FakeRunner(), watch_poll_interval=0.0, sleep_fn=lambda _t: None, action_resolver=lambda _a, _act: (lambda _e: (_ for _ in ()).throw(RuntimeError('notify failed'))))
            r3 = eng3.deliver_task(_make_task('V4-REL', 'feat/rel'))
            self.assertEqual(r3.status, 'BLOCKED_INFRA')
            self.assertTrue(r3.parked)
            self.assertFalse(r3.released)
            self.assertEqual(ws3.released, [])
            self.assertEqual(len(ws3.parked), 1)


if __name__ == "__main__":
    unittest.main()
