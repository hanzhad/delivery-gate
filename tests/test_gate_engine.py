"""Unit tests for StateStore, 11-step gate engine, Rollup provenance, receipts, and CLI."""
from __future__ import annotations

import contextlib
try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Sequence
from unittest import mock

from runtime import cli_env
from core import config as cfg_mod, gate_engine as ge, hook_engine as he
from runtime import cli
from core.models import (
    ChangedFile, CheckResult, GateVerdict, HookSpec, CircuitBreakerRecord, CommentRecord,
    CommitInfo, ForgeConfig, GateOverride, GatePolicy, GateReceipt, MergeOutcome,
    PRSnapshot, PathRule, ProjectConfig, ReviewEvalContext, ReviewRecord,
    ReviewerConfig, ReviewerVerdict, SizePolicy, StagingRecord, TaskRef,
    TrackerConfig, TrackerValidation, WorkspaceConfig,
)
from core.state_store import StateStore, StateStoreError

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40
SHA_D = "d" * 40
SHA_BASE = "0" * 40
SHA_MERGE = "e" * 40
EXEC_BODY = "Summary\n<!-- EXECUTORS:START -->\n- agent-1\n<!-- EXECUTORS:END -->\n"


class FakeForge:
    def __init__(
        self,
        snapshots: dict[int, PRSnapshot] | list[PRSnapshot] | None = None,
        *,
        open_by_head: dict[str, list[PRSnapshot]] | None = None,
        compares: dict[tuple[str, str], Sequence[ChangedFile]] | None = None,
        merge_outcome: MergeOutcome | None = None,
        protected_path_globs: Sequence[str] = (),
        fetch_errors: list[Exception | None] | None = None,
    ) -> None:
        self._snaps = snapshots if isinstance(snapshots, dict) else {}
        self._seq = list(snapshots) if isinstance(snapshots, list) else []
        self._open_by_head = open_by_head or {}
        self._compares = compares or {}
        self._merge_outcome = merge_outcome or MergeOutcome(True, SHA_MERGE)
        self.protected_path_globs = tuple(protected_path_globs)
        self._fetch_errors = list(fetch_errors or [])
        self.comments: list[tuple[str, int, str]] = []
        self.merge_calls: list[tuple[str, int, str]] = []
        self.created_branches: list[tuple[str, str, str]] = []

    def fetch_pr_snapshot(self, repo: str, pr_number: int) -> PRSnapshot:
        if self._fetch_errors:
            err = self._fetch_errors.pop(0)
            if err is not None:
                raise err
        if self._seq:
            return self._seq.pop(0) if len(self._seq) > 1 else self._seq[0]
        return self._snaps[pr_number]

    def find_open_prs_by_head(self, repo: str, head_ref: str) -> Sequence[PRSnapshot]:
        return self._open_by_head.get(head_ref, ())

    def compare_commits(self, repo: str, base_oid: str, head_oid: str) -> Sequence[ChangedFile]:
        return self._compares.get((base_oid, head_oid), ())

    def ensure_remote_branch(self, repo: str, branch: str, from_ref: str) -> str:
        self.created_branches.append((repo, branch, from_ref))
        return SHA_BASE

    def post_comment(self, repo: str, pr_number: int, body: str) -> None:
        self.comments.append((repo, pr_number, body))

    def squash_merge(self, repo: str, pr_number: int, expected_head_sha: str) -> MergeOutcome:
        self.merge_calls.append((repo, pr_number, expected_head_sha))
        return self._merge_outcome

    def guard_rules(self) -> Sequence[Any]:
        return ()


class FakeTracker:
    def __init__(self, open_keys: set[str] | None = None) -> None:
        self.open_keys = open_keys or set()

    def extract_refs(self, text: str) -> list[TaskRef]:
        return [TaskRef("fake", m.group(0), m.group(0)) for m in re.finditer(r"\bENG-\d+\b", text)]

    def validate_open(self, ref: TaskRef) -> TrackerValidation:
        ok = ref.key in self.open_keys
        return TrackerValidation(ok, "open" if ok else "closed", None if ok else "not open")

    def ensure_plan_tickets(self, plan: Sequence[Any], staging_branch: str) -> Any:
        raise NotImplementedError


class FakeReviewer:
    def __init__(
        self,
        verdicts: Sequence[ReviewerVerdict] | ReviewerVerdict,
        *,
        kind: str = "bot",
        run_last: bool = False,
        counts_toward_breaker: bool = True,
        rollup_marker: str | None = None,
        call_log: list[str] | None = None,
    ) -> None:
        self.kind = kind
        self.run_last = run_last
        self.counts_toward_breaker = counts_toward_breaker
        self._verdicts = list(verdicts) if isinstance(verdicts, (list, tuple)) else [verdicts]
        self._rollup_marker = rollup_marker
        self.call_log = call_log if call_log is not None else []

    def evaluate(self, pr: PRSnapshot, context: ReviewEvalContext) -> ReviewerVerdict:
        self.call_log.append(self.kind)
        return self._verdicts.pop(0) if len(self._verdicts) > 1 else self._verdicts[0]

    def format_rollup_bypass_marker(self, head_sha: str, slice_count: int) -> str | None:
        if self._rollup_marker is None:
            return None
        return f"<!-- {self._rollup_marker}: sha={head_sha} slices={slice_count} -->"


class FakeWorkspace:
    def __init__(self, valid_leases: set[tuple[str, str]] | None = None, *, park_error: Exception | None = None) -> None:
        self.valid_leases = valid_leases or set()
        self.park_error = park_error
        self.park_calls: list[tuple[Path, str, str, str | None]] = []

    def verify_session_lease(self, project_root: Path, head_ref: str, session_id: str) -> bool:
        return (head_ref, session_id) in self.valid_leases

    def park(self, project_root: Path, workspace_id: str, holder: str, reason: str | None = None) -> None:
        self.park_calls.append((project_root, workspace_id, holder, reason))
        if self.park_error is not None:
            raise self.park_error


def _make_config(
    root: Path,
    *,
    gates: GatePolicy | None = None,
    path_rules: tuple[PathRule, ...] = (),
    overrides: tuple[GateOverride, ...] = (),
    forge_options: dict[str, Any] | None = None,
) -> ProjectConfig:
    return ProjectConfig(
        version=1,
        kind="repo",
        project_root=root,
        workspace=WorkspaceConfig("local-worktree"),
        forge=ForgeConfig("github", "acme/example", "main", forge_options or {}),
        trackers=(TrackerConfig("fake"),),
        gates=gates or GatePolicy(),
        path_rules=path_rules,
        overrides=overrides,
    )


def _make_pr(**overrides: Any) -> PRSnapshot:
    base: dict[str, Any] = dict(
        repo="acme/example",
        number=42,
        state="OPEN",
        is_draft=False,
        mergeable="MERGEABLE",
        head_ref="feat/demo",
        head_sha=SHA_A,
        base_ref="main",
        base_sha=SHA_BASE,
        title="feat: demo change",
        body=EXEC_BODY,
        author="alice",
        labels=(),
        files_status="ok",
        changed_files=(ChangedFile("core/demo.py", additions=5, deletions=0, added_bytes=120),),
        commits=(CommitInfo(SHA_A, "feat: demo", (SHA_BASE,)),),
        checks=(CheckResult("verify", "completed", "success", steps=({"name": "Lint", "status": "completed", "conclusion": "success"},)),),
        reviews=(),
        comments=(),
    )
    base.update(overrides)
    return PRSnapshot(**base)


class StateStoreTests(unittest.TestCase):
    def test_atomic_0600_persistence_keys_and_flock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            store = StateStore(root)
            self.assertFalse(root.exists())

            receipt = GateReceipt(1, True, "MERGED", "acme/example", 42, SHA_A, "main", SHA_MERGE, None, None, "2026-12-13T00:00:00Z")
            r_path = store.save_receipt(receipt)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(r_path.stat().st_mode), 0o600)
            self.assertEqual(store.read_receipt("acme/example", SHA_A), receipt)

            staging = StagingRecord(1, "acme/example", "feat/wave", "main", SHA_BASE, SHA_A, (SHA_A,), "2026-12-13T00:00:00Z")
            s_path = store.save_staging(staging)
            self.assertTrue(s_path.name.startswith("staging-"))
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(s_path.stat().st_mode), 0o600)
            self.assertEqual(store.read_staging("acme/example", "feat/wave"), staging)

            cb = CircuitBreakerRecord(1, "acme/example", 42, "feat/demo", "slot-1", "ENG-7", "0" * 64, 3, "2026-12-13T00:00:00Z")
            b_path = store.save_circuit_breaker(cb)
            self.assertTrue(b_path.name.endswith("--pr-42.json"))
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(b_path.stat().st_mode), 0o600)
            self.assertEqual(store.find_circuit_breaker(repo="acme/example", workspace_id="slot-1"), cb)

            with store.merge_lock("acme/example", "main") as lock_path:
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)
                if fcntl is not None:
                    fd = os.open(lock_path, os.O_RDWR)
                    try:
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    finally:
                        os.close(fd)

            if fcntl is not None:
                fd = os.open(lock_path, os.O_RDWR)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)

    def test_rejects_symlinks_and_corrupt_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            store = StateStore(root)
            store.receipts_dir.mkdir(parents=True)
            bad = store.receipt_path("acme/example", SHA_A)
            bad.write_text("{broken", encoding="utf-8")
            with self.assertRaises(StateStoreError):
                store.read_receipt("acme/example", SHA_A)
            bad.unlink()
            target = Path(tmp) / "outside.json"
            target.write_text("{}", encoding="utf-8")
            bad.symlink_to(target)
            with self.assertRaises(StateStoreError):
                store.read_receipt("acme/example", SHA_A)

    def test_state_store_succeeds_without_os_fchmod(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            store = StateStore(root)
            receipt = GateReceipt(1, True, "MERGED", "acme/example", 42, SHA_A, "main", SHA_MERGE, None, None, "2026-12-13T00:00:00Z")
            orig_fchmod = getattr(os, "fchmod", None)
            if orig_fchmod is not None:
                delattr(os, "fchmod")
            try:
                self.assertFalse(hasattr(os, "fchmod"))
                r_path = store.save_receipt(receipt)
                self.assertTrue(r_path.is_file())
                self.assertEqual(store.read_receipt("acme/example", SHA_A), receipt)
                with store.merge_lock("acme/example", "main") as lock_path:
                    self.assertTrue(lock_path.is_file())
            finally:
                if orig_fchmod is not None:
                    setattr(os, "fchmod", orig_fchmod)

    def test_state_store_rejects_windows_junctions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            store = StateStore(root)
            receipt = GateReceipt(1, True, "MERGED", "acme/example", 42, SHA_A, "main", SHA_MERGE, None, None, "2026-12-13T00:00:00Z")
            store.receipts_dir.mkdir(parents=True)
            with mock.patch.object(type(store.receipts_dir), "is_junction", lambda s: s == store.receipts_dir, create=True):
                with self.assertRaises(StateStoreError):
                    store.save_receipt(receipt)
                with self.assertRaises(StateStoreError):
                    store.read_receipt("acme/example", SHA_A)
            store.locks_dir.mkdir(parents=True)
            with mock.patch.object(type(store.locks_dir), "is_junction", lambda s: s == store.locks_dir, create=True):
                with self.assertRaises(StateStoreError):
                    with store.merge_lock("acme/example", "main"):
                        pass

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


class GateEngineElevenStepsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "repo"
        self.root.mkdir()
        self.state = StateStore(Path(self._tmp.name) / "state")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_step1_open_draft_mergeable_states(self) -> None:
        cfg, forge = _make_config(self.root), FakeForge()
        self.assertEqual(ge.decide_pr_gate(_make_pr(state="CLOSED"), cfg, forge=forge, state=self.state).status, "NOT_OPEN")
        self.assertEqual(ge.decide_pr_gate(_make_pr(is_draft=True), cfg, forge=forge, state=self.state).status, "DRAFT")
        self.assertEqual(ge.decide_pr_gate(_make_pr(mergeable="CONFLICTING"), cfg, forge=forge, state=self.state).status, "FIX_CONFLICTS")
        v = ge.decide_pr_gate(_make_pr(mergeable="UNKNOWN"), cfg, forge=forge, state=self.state)
        self.assertEqual((v.exit_code, v.status), (2, "WAIT_MERGEABLE"))

    def test_step3_base_ref_and_staging_base_protection(self) -> None:
        cfg = _make_config(self.root, gates=GatePolicy(protected_branch_globs=("main", "master", "release/**")))
        forge = FakeForge()
        v = ge.decide_pr_gate(_make_pr(base_ref="feat/other"), cfg, forge=forge, state=self.state)
        self.assertEqual((v.exit_code, v.status), (3, "FIX_CONTRACT"))

        # Disallowed or unregistered staging bases fail closed.
        for bad_base in ("main", "master", "release/1.0", "feat/unregistered"):
            v = ge.decide_pr_gate(_make_pr(base_ref=bad_base), cfg, forge=forge, state=self.state, staging_base=bad_base)
            self.assertEqual((v.exit_code, v.status), (3, "FIX_CONTRACT"))

        # Register staging base and verify PR-into-PR rejection when staging targets non-default base.
        ge.init_staging("acme/example", "feat/wave", cfg, forge=forge, state=self.state)
        bad_forge = FakeForge(open_by_head={"feat/wave": [_make_pr(number=10, head_ref="feat/wave", base_ref="feat/other")]})
        v = ge.decide_pr_gate(_make_pr(base_ref="feat/wave"), cfg, forge=bad_forge, state=self.state, staging_base="feat/wave")
        self.assertEqual((v.exit_code, v.status), (3, "FIX_CONTRACT"))

        # Clean registered staging base passes.
        v_ok = ge.decide_pr_gate(_make_pr(base_ref="feat/wave"), cfg, forge=forge, state=self.state, staging_base="feat/wave")
        self.assertEqual((v_ok.exit_code, v_ok.status), (0, "OK"))

    def test_step4_and_step5_files_status_path_rules_and_session_override(self) -> None:
        docs_rule = PathRule("docs-only", ("docs/**", "**/*.md"), {"docs_only": True, "ci_required": False, "linter_required": False})
        future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat().replace("+00:00", "Z")
        sess_sha = cfg_mod.hash_session_id("sess-1")
        ovr = GateOverride("ovr-1", {"session_sha256": sess_sha}, {"ci_required": False, "linter_required": False}, "hotfix", future, sess_sha)
        cfg = _make_config(self.root, path_rules=(docs_rule,), overrides=(ovr,))
        forge = FakeForge()

        # Step 4 must fail BEFORE path_rules even if visible files look docs-only.
        v_err = ge.decide_pr_gate(_make_pr(files_status="error", changed_files=(ChangedFile("README.md", 2, 0),), body="no exec", checks=()), cfg, forge=forge, state=self.state)
        self.assertEqual((v_err.exit_code, v_err.status), (1, "ERROR"))

        # Step 5 docs-only path rule waives CI/lint.
        v_docs = ge.decide_pr_gate(_make_pr(changed_files=(ChangedFile("README.md", 2, 0),), body="no exec", checks=()), cfg, forge=forge, state=self.state)
        self.assertEqual((v_docs.exit_code, v_docs.status), (0, "OK"))

        # Step 5 weakening session override rejected without valid WorkspacePort lease, accepted with lease.
        pr_no_ci = _make_pr(checks=())
        v_rej = ge.decide_pr_gate(pr_no_ci, cfg, forge=forge, state=self.state, workspace=FakeWorkspace(), session_id="sess-1")
        self.assertEqual((v_rej.exit_code, v_rej.status), (3, "FIX_CI"))
        self.assertEqual(v_rej.reason, "ci: no successful check")
        v_acc = ge.decide_pr_gate(pr_no_ci, cfg, forge=forge, state=self.state, workspace=FakeWorkspace({("feat/demo", "sess-1")}), session_id="sess-1")
        self.assertEqual((v_acc.exit_code, v_acc.status), (0, "OK"))
        self.assertEqual(v_acc.details["override_id"], "ovr-1")

    def test_step6_task_required(self) -> None:
        cfg = _make_config(self.root, gates=GatePolicy(task_required=True))
        tracker = FakeTracker({"ENG-42"})
        forge = FakeForge()

        # Missing task ref -> 3|FIX_CONTRACT.
        v = ge.decide_pr_gate(_make_pr(title="fix without ref", body="plain body"), cfg, forge=forge, state=self.state, trackers=(tracker,))
        self.assertEqual((v.exit_code, v.status), (3, "FIX_CONTRACT"))

        # Closed task -> 3|FIX_CONTRACT.
        v = ge.decide_pr_gate(_make_pr(title="ENG-99 fix"), cfg, forge=forge, state=self.state, trackers=(tracker,))
        self.assertEqual((v.exit_code, v.status), (3, "FIX_CONTRACT"))

        # OPEN task -> 0|OK.
        v_ok = ge.decide_pr_gate(_make_pr(title="ENG-42 fix", head_sha=SHA_B), cfg, forge=forge, state=self.state, trackers=(tracker,))
        self.assertEqual((v_ok.exit_code, v_ok.status), (0, "OK"))

    def test_step7_diff_size_and_step9_reviewer_ordering_and_statuses(self) -> None:
        cfg = _make_config(self.root, gates=GatePolicy(size=SizePolicy(max_prod_lines=10)))
        forge = FakeForge()
        big_pr = _make_pr(changed_files=(ChangedFile("core/big.py", 11, 0, 200),))
        v = ge.decide_pr_gate(big_pr, cfg, forge=forge, state=self.state)
        self.assertEqual((v.exit_code, v.status), (5, "PR_TOO_LARGE"))

        # run_last reviewer must run LAST even when passed first.
        log: list[str] = []
        human = FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "needs human"), kind="owner-gate", run_last=True, call_log=log)
        bot = FakeReviewer(ReviewerVerdict("FINDINGS", "fix bug"), kind="bot", call_log=log)
        v_find = ge.decide_pr_gate(_make_pr(), cfg, forge=forge, state=self.state, reviewers=(human, bot))
        self.assertEqual((v_find.exit_code, v_find.status), (3, "FIX_FINDINGS"))
        self.assertEqual(log, ["bot"])

        # REFUSED_SIZE -> 5|PR_TOO_LARGE; BLOCKED_INFRA -> 7|BLOCKED_INFRA.
        v_sz = ge.decide_pr_gate(_make_pr(), cfg, forge=forge, state=self.state, reviewers=(FakeReviewer(ReviewerVerdict("REFUSED_SIZE", "too big")),))
        self.assertEqual((v_sz.exit_code, v_sz.status), (5, "PR_TOO_LARGE"))
        v_inf = ge.decide_pr_gate(_make_pr(), cfg, forge=forge, state=self.state, reviewers=(FakeReviewer(ReviewerVerdict("BLOCKED_INFRA", "daemon down")),))
        self.assertEqual((v_inf.exit_code, v_inf.status), (7, "BLOCKED_INFRA"))

    def test_ci_and_linter_reject_all_skipped_or_empty(self) -> None:
        """Security scar #12: reject 0 checks, 100% skipped CI, or skipped/missing lint."""
        cfg = _make_config(self.root, gates=GatePolicy(ci_required=True, linter_required=True))
        forge = FakeForge()

        # 0 checks -> 3|FIX_CI (ci: no successful check).
        v0 = ge.decide_pr_gate(_make_pr(checks=()), cfg, forge=forge, state=self.state)
        self.assertEqual((v0.exit_code, v0.status), (3, "FIX_CI"))
        self.assertEqual(v0.reason, "ci: no successful check")

        # 100% skipped -> 3|FIX_CI (ci: no successful check).
        v_skip = ge.decide_pr_gate(_make_pr(checks=(CheckResult("Lint", "completed", "skipped"),)), cfg, forge=forge, state=self.state)
        self.assertEqual((v_skip.exit_code, v_skip.status), (3, "FIX_CI"))
        self.assertEqual(v_skip.reason, "ci: no successful check")

        # CI passes but lint step is skipped -> 3|FIX_CI (lint: no matching check).
        v_lint_skip = ge.decide_pr_gate(
            _make_pr(checks=(CheckResult("verify", "completed", "success", steps=({"name": "Lint", "status": "completed", "conclusion": "skipped"},)),)),
            cfg, forge=forge, state=self.state,
        )
        self.assertEqual((v_lint_skip.exit_code, v_lint_skip.status), (3, "FIX_CI"))
        self.assertEqual(v_lint_skip.reason, "lint: no matching check")

        # CI passes but no lint check or step exists -> 3|FIX_CI (lint: no matching check).
        v_no_lint = ge.decide_pr_gate(_make_pr(checks=(CheckResult("unit-tests", "completed", "success"),)), cfg, forge=forge, state=self.state)
        self.assertEqual((v_no_lint.exit_code, v_no_lint.status), (3, "FIX_CI"))
        self.assertEqual(v_no_lint.reason, "lint: no matching check")

        # Commit statuses ignored unless allow_commit_status=True.
        v_cs = ge.decide_pr_gate(_make_pr(checks=(CheckResult("Lint", "completed", "success", is_commit_status=True),)), cfg, forge=forge, state=self.state)
        self.assertEqual((v_cs.exit_code, v_cs.status), (3, "FIX_CI"))
        self.assertEqual(v_cs.reason, "ci: no successful check")

        # Explicit lint_check exact match passes.
        cfg_named = _make_config(self.root, gates=GatePolicy(ci_required=True, linter_required=True, lint_check="ruff-check"))
        v_ok = ge.decide_pr_gate(_make_pr(checks=(CheckResult("ruff-check", "completed", "success"),)), cfg_named, forge=forge, state=self.state)
        self.assertEqual((v_ok.exit_code, v_ok.status), (0, "OK"))

    def test_sticky_circuit_breaker_survives_fourth_commit(self) -> None:
        """Security scar #5: >3 finding commits trip sticky breaker surviving 4th commit and reopened PR."""
        cfg = _make_config(self.root)
        forge = FakeForge()
        tracker = FakeTracker({"ENG-77"})
        ws = FakeWorkspace()

        # 3 distinct finding commits return 3|FIX_FINDINGS without tripping or parking.
        bot_three = FakeReviewer(ReviewerVerdict("FINDINGS", "fix 3", frozenset({SHA_A, SHA_B, SHA_C})))
        pr3 = _make_pr(number=42, title="ENG-77 fix", head_sha=SHA_C)
        v3 = ge.decide_pr_gate(pr3, cfg, forge=forge, state=self.state, trackers=(tracker,), reviewers=(bot_three,), workspace=ws, workspace_id="slot-1", session_id="sess-1", read_only=False)
        self.assertEqual((v3.exit_code, v3.status), (3, "FIX_FINDINGS"))
        self.assertEqual(ws.park_calls, [])
        self.assertIsNone(self.state.find_circuit_breaker(repo="acme/example", pr=42))

        # Reviewer with counts_toward_breaker=False never trips even with 4+ commits.
        bot_non_breaker = FakeReviewer(ReviewerVerdict("FINDINGS", "advisory", frozenset({SHA_A, SHA_B, SHA_C, SHA_D})), counts_toward_breaker=False)
        pr4 = _make_pr(number=42, title="ENG-77 fix", head_sha=SHA_D)
        v_nb = ge.decide_pr_gate(pr4, cfg, forge=forge, state=self.state, trackers=(tracker,), reviewers=(bot_non_breaker,), workspace=ws, workspace_id="slot-1", read_only=False)
        self.assertEqual((v_nb.exit_code, v_nb.status), (3, "FIX_FINDINGS"))
        self.assertEqual(ws.park_calls, [])

        # 4th distinct finding commit trips sticky breaker, parks workspace, and attaches classification payload.
        bot_trip = FakeReviewer(ReviewerVerdict("FINDINGS", "still broken", frozenset({SHA_A, SHA_B, SHA_C})))
        v4_trip = ge.decide_pr_gate(pr4, cfg, forge=forge, state=self.state, trackers=(tracker,), reviewers=(bot_trip,), workspace=ws, workspace_id="slot-1", session_id="sess-1", read_only=False)
        self.assertEqual((v4_trip.exit_code, v4_trip.status), (5, "CIRCUIT_BREAKER"))
        self.assertTrue(v4_trip.details["workspace_parked"])
        self.assertEqual(v4_trip.details["classification_required"], ["implementation_bug", "requirements_gap"])
        self.assertEqual(len(v4_trip.details["next_actions"]), 3)
        self.assertEqual(len(ws.park_calls), 1)
        self.assertIn("CIRCUIT_BREAKER: pr=42 (4 finding commits)", ws.park_calls[0][3] or "")

        # Subsequent evaluation with CLEAN reviewer hits step-2 sticky circuit breaker with classification payload.
        bot_clean = FakeReviewer(ReviewerVerdict("CLEAN", "clean"))
        v4 = ge.decide_pr_gate(pr4, cfg, forge=forge, state=self.state, trackers=(tracker,), reviewers=(bot_clean,), read_only=False)
        self.assertEqual((v4.exit_code, v4.status), (5, "CIRCUIT_BREAKER"))
        self.assertEqual(v4.details["classification_required"], ["implementation_bug", "requirements_gap"])
        self.assertEqual(v4.details["next_actions"], v4_trip.details["next_actions"])

        # Reopened PR on a new branch from same workspace_id or same task_id is still blocked.
        pr_ws = _make_pr(number=43, head_ref="feat/reopened-1", head_sha=SHA_D)
        self.assertEqual(ge.decide_pr_gate(pr_ws, cfg, forge=forge, state=self.state, reviewers=(bot_clean,), workspace_id="slot-1").status, "CIRCUIT_BREAKER")
        pr_task = _make_pr(number=44, title="ENG-77 retry", head_ref="feat/reopened-2", head_sha=SHA_D)
        self.assertEqual(ge.decide_pr_gate(pr_task, cfg, forge=forge, state=self.state, trackers=(tracker,), reviewers=(bot_clean,)).status, "CIRCUIT_BREAKER")

        # verify_receipt also returns CIRCUIT_BREAKER with classification payload.
        vr = ge.verify_receipt(cfg, state=self.state, workspace_id="slot-1", branch="feat/demo", head_sha=SHA_D)
        self.assertEqual((vr.exit_code, vr.status), (5, "CIRCUIT_BREAKER"))
        self.assertEqual(vr.details["classification_required"], ["implementation_bug", "requirements_gap"])
        self.assertEqual(vr.details["next_actions"], v4_trip.details["next_actions"])

        # Clearing breaker restores green path.
        cleared = self.state.clear_circuit_breakers(repo="acme/example", workspace_id="slot-1")
        self.assertEqual(len(cleared), 1)
        self.assertEqual(ge.decide_pr_gate(pr4, cfg, forge=forge, state=self.state, reviewers=(bot_clean,)).status, "OK")

        # Custom max_review_rejections override + workspace.park exception resilience + reviewer_owner cause.
        cfg_ovr = _make_config(self.root, gates=GatePolicy(max_review_rejections=1))
        ws_fail = FakeWorkspace(park_error=RuntimeError("daemon offline"))
        v_one = ge.decide_pr_gate(_make_pr(number=50, head_sha=SHA_A), cfg_ovr, forge=forge, state=self.state, reviewers=(FakeReviewer(ReviewerVerdict("FINDINGS", "one")),), workspace=ws_fail, workspace_id="slot-2", read_only=False)
        self.assertEqual((v_one.exit_code, v_one.status), (3, "FIX_FINDINGS"))
        v_two = ge.decide_pr_gate(_make_pr(number=50, head_sha=SHA_B), cfg_ovr, forge=forge, state=self.state, reviewers=(FakeReviewer(ReviewerVerdict("FINDINGS", "two", frozenset({SHA_A}))),), workspace=ws_fail, workspace_id="slot-2", read_only=False)
        self.assertEqual((v_two.exit_code, v_two.status), (5, "CIRCUIT_BREAKER"))
        self.assertFalse(v_two.details["workspace_parked"])
        self.assertIsNotNone(self.state.find_circuit_breaker(repo="acme/example", pr=50))
        self.state.clear_circuit_breakers(repo="acme/example", pr=50)

        v_own = ge.decide_pr_gate(_make_pr(number=51, head_sha=SHA_A), cfg, forge=forge, state=self.state, reviewers=(FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "needs owner"), run_last=True),))
        self.assertEqual((v_own.exit_code, v_own.status), (5, "NEEDS_OWNER"))
        self.assertEqual(v_own.details["owner_causes"], ["reviewer_owner"])

    def test_protected_workflows_and_no_self_approve(self) -> None:
        """Security scar #3: protected workflow paths enforce NEEDS_OWNER even with APPROVED review."""
        cfg = _make_config(
            self.root,
            gates=GatePolicy(require_owner_labels=("no-review",), manual_merge_labels=("hold",)),
            forge_options={"protected_path_globs": [".github/workflows/**"]},
        )

        # Protected workflow path via forge options (even with owner APPROVED review) -> 5|NEEDS_OWNER (receipt_eligible=True).
        wf_pr = _make_pr(
            changed_files=(ChangedFile(".github/workflows/ci.yml", 3, 0),),
            reviews=(ReviewRecord("owner", "APPROVED", SHA_A),),
        )
        v_wf = ge.decide_pr_gate(wf_pr, cfg, forge=FakeForge(), state=self.state)
        self.assertEqual((v_wf.exit_code, v_wf.status), (5, "NEEDS_OWNER"))
        self.assertIn("protected:.github/workflows/ci.yml", v_wf.reason)
        self.assertEqual(v_wf.details["owner_causes"], ["protected_paths"])
        self.assertTrue(v_wf.details["receipt_eligible"])

        # no-review label -> 5|NEEDS_OWNER with receipt_eligible=False.
        v_nr = ge.decide_pr_gate(_make_pr(labels=("no-review",)), cfg, forge=FakeForge(), state=self.state)
        self.assertEqual((v_nr.exit_code, v_nr.status), (5, "NEEDS_OWNER"))
        self.assertFalse(v_nr.details["receipt_eligible"])

    def test_step11_merge_policy_variants(self) -> None:
        forge = FakeForge()
        self.assertEqual(ge.decide_pr_gate(_make_pr(), _make_config(self.root, gates=GatePolicy(merge_policy="manual")), forge=forge, state=self.state).status, "READY_NO_MERGE")
        self.assertEqual(ge.decide_pr_gate(_make_pr(), _make_config(self.root, gates=GatePolicy(merge_policy="staging_only")), forge=forge, state=self.state).status, "READY_NO_MERGE")
        self.assertEqual(ge.decide_pr_gate(_make_pr(body=EXEC_BODY + "<!-- gate: merge=manual -->"), _make_config(self.root), forge=forge, state=self.state).status, "READY_NO_MERGE")
        self.assertEqual(ge.decide_pr_gate(_make_pr(labels=("hold",)), _make_config(self.root, gates=GatePolicy(manual_merge_labels=("hold",))), forge=forge, state=self.state).status, "READY_NO_MERGE")

        ge.init_staging("acme/example", "feat/wave", _make_config(self.root), forge=forge, state=self.state)
        v_st = ge.decide_pr_gate(_make_pr(base_ref="feat/wave"), _make_config(self.root, gates=GatePolicy(merge_policy="staging_only")), forge=forge, state=self.state, staging_base="feat/wave")
        self.assertEqual((v_st.exit_code, v_st.status), (0, "OK"))

    def test_rollup_provenance_skips_size_and_bot_but_enforces_ci_and_protected_paths(self) -> None:
        cfg = _make_config(self.root, gates=GatePolicy(size=SizePolicy(max_prod_lines=5)))
        self.state.save_staging(StagingRecord(1, "acme/example", "feat/wave", "main", SHA_BASE, SHA_B, (SHA_A, SHA_B), "2026-12-13T00:00:00Z"))
        bot_log: list[str] = []
        bot = FakeReviewer(ReviewerVerdict("FINDINGS", "should be skipped"), kind="bot", rollup_marker="bot-rollup", call_log=bot_log)
        forge = FakeForge()
        rollup_pr = _make_pr(
            head_ref="feat/wave",
            head_sha=SHA_C,
            base_ref="main",
            base_sha=SHA_BASE,
            changed_files=(ChangedFile("core/large.py", 50, 0, 2000),),
            commits=(
                CommitInfo(SHA_A, "slice 1", (SHA_BASE,)),
                CommitInfo(SHA_B, "slice 2", (SHA_A,)),
                CommitInfo(SHA_C, "Merge main into feat/wave", (SHA_B, SHA_BASE)),
            ),
        )
        v = ge.decide_pr_gate(rollup_pr, cfg, forge=forge, state=self.state, reviewers=(bot,), read_only=False)
        self.assertEqual((v.exit_code, v.status), (0, "OK"))
        self.assertTrue(v.details["is_rollup"])
        self.assertEqual(bot_log, [])
        self.assertEqual(len(forge.comments), 1)
        self.assertIn("slices=2", forge.comments[0][2])

        # CI/linter and protected_path_globs still enforced on proven Rollup PR.
        v_no_ci = ge.decide_pr_gate(replace(rollup_pr, checks=()), cfg, forge=forge, state=self.state, reviewers=(bot,))
        self.assertEqual((v_no_ci.exit_code, v_no_ci.status), (3, "FIX_CI"))
        self.assertEqual(v_no_ci.reason, "ci: no successful check")
        v_prot = ge.decide_pr_gate(rollup_pr, cfg, forge=FakeForge(protected_path_globs=("core/**",)), state=self.state, reviewers=(bot,))
        self.assertEqual((v_prot.exit_code, v_prot.status), (5, "NEEDS_OWNER"))

        # Unverified commit breaks Rollup provenance and trips size limit.
        tampered = replace(rollup_pr, commits=(*rollup_pr.commits, CommitInfo(SHA_D, "unverified", (SHA_C,))))
        v_bad = ge.decide_pr_gate(tampered, cfg, forge=forge, state=self.state, reviewers=(bot,))
        self.assertEqual((v_bad.exit_code, v_bad.status), (5, "PR_TOO_LARGE"))


class WatchMergeReceiptAndCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo_root = Path(self._tmp.name) / "example"
        self.repo_root.mkdir(parents=True)
        self.state_dir = Path(self._tmp.name) / "state"
        self.state = StateStore(self.state_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_read_only_writes_zero_state_files(self) -> None:
        cfg = _make_config(self.repo_root, gates=GatePolicy(merge_policy="manual"))
        ws = FakeWorkspace()
        bot = FakeReviewer(ReviewerVerdict("FINDINGS", "bad", frozenset({SHA_A, SHA_B, SHA_C, SHA_D})))
        v = ge.decide_pr_gate(_make_pr(), cfg, forge=FakeForge(), state=self.state, reviewers=(bot,), workspace=ws, workspace_id="slot-1", read_only=True)
        self.assertEqual((v.exit_code, v.status), (5, "CIRCUIT_BREAKER"))
        self.assertFalse(v.details["workspace_parked"])
        self.assertEqual(ws.park_calls, [])
        ge.decide_pr_gate(_make_pr(), cfg, forge=FakeForge(), state=self.state, read_only=True)
        self.assertFalse(self.state_dir.exists())

    def test_merge_rejects_drifted_head_sha(self) -> None:
        """Security scar #4: squash_merge drift returns 6|HEAD_DRIFTED and writes no receipt."""
        cfg = _make_config(self.repo_root)
        forge = FakeForge({42: _make_pr(head_sha=SHA_A)}, merge_outcome=MergeOutcome(False, "", drifted=True, error="head mismatch"))
        v = ge.merge_pr("acme/example", 42, cfg, forge=forge, state=self.state)
        self.assertEqual((v.exit_code, v.status), (6, "HEAD_DRIFTED"))
        self.assertEqual(forge.merge_calls, [("acme/example", 42, SHA_A)])
        self.assertIsNone(self.state.read_receipt("acme/example", SHA_A))

    def test_staging_merge_fails_loudly_when_commit_oid_missing(self) -> None:
        cfg = _make_config(self.repo_root)
        forge = FakeForge(
            {42: _make_pr(base_ref="feat/x", head_sha=SHA_A)},
            merge_outcome=MergeOutcome(True, ""),
        )
        st_before = ge.init_staging("acme/example", "feat/x", cfg, forge=forge, state=self.state)
        v = ge.merge_pr("acme/example", 42, cfg, forge=forge, state=self.state, staging_base="feat/x")
        self.assertEqual((v.exit_code, v.status), (1, "ERROR"))
        self.assertIn("staging ledger not updated", v.reason)
        self.assertIsNone(self.state.read_receipt("acme/example", SHA_A))
        self.assertEqual(self.state.read_staging("acme/example", "feat/x"), st_before)

    def test_merge_writes_receipt_updates_staging_and_posts_override_audit(self) -> None:
        future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat().replace("+00:00", "Z")
        sess_sha = cfg_mod.hash_session_id("sess-9")
        ovr = GateOverride("ovr-9", {"session_sha256": sess_sha}, {"ci_required": False, "linter_required": False}, "urgent", future, sess_sha)
        cfg = _make_config(self.repo_root, overrides=(ovr,))
        forge = FakeForge({42: _make_pr(base_ref="feat/wave", head_sha=SHA_A, checks=())}, merge_outcome=MergeOutcome(True, SHA_MERGE))
        ge.init_staging("acme/example", "feat/wave", cfg, forge=forge, state=self.state)

        v = ge.merge_pr(
            "acme/example", 42, cfg, forge=forge, state=self.state,
            workspace=FakeWorkspace({("feat/demo", "sess-9")}), staging_base="feat/wave", session_id="sess-9",
        )
        self.assertEqual((v.exit_code, v.status), (0, "MERGED"))
        receipt = self.state.read_receipt("acme/example", SHA_A)
        self.assertIsNotNone(receipt)
        assert receipt is not None
        self.assertTrue(receipt.allow_release)
        self.assertEqual(receipt.status, "MERGED")
        self.assertEqual(receipt.override_id, "ovr-9")
        self.assertEqual(receipt.override_session_sha256, sess_sha)
        st = self.state.read_staging("acme/example", "feat/wave")
        assert st is not None
        self.assertEqual(st.latest_verified_tip, SHA_MERGE)
        self.assertIn(SHA_MERGE, st.verified_commits)
        self.assertTrue(any("<!-- gate-override-audit --> Applied override ovr-9" in c[2] for c in forge.comments))

        # Re-running init_staging on an already-registered branch preserves verified provenance.
        again = ge.init_staging("acme/example", "feat/wave", cfg, forge=forge, state=self.state)
        self.assertEqual(again, st)
        self.assertEqual(self.state.read_staging("acme/example", "feat/wave"), st)
        self.assertEqual(len(forge.created_branches), 1)
        with self.assertRaises(ValueError):
            ge.init_staging("acme/example", "feat/wave", replace(cfg, forge=replace(cfg.forge, default_branch="develop")), forge=forge, state=self.state)

    def test_watch_head_drift_infra_limit_and_receipt_rules(self) -> None:
        cfg_ok = _make_config(self.repo_root)
        # Head drift during watch -> 6|HEAD_DRIFTED.
        forge_drift = FakeForge([_make_pr(head_sha=SHA_A, checks=(CheckResult("verify", "in_progress"),)), _make_pr(head_sha=SHA_B)])
        v_drift = ge.watch_pr("acme/example", 42, cfg_ok, forge=forge_drift, state=self.state, sleep_fn=lambda _: None)
        self.assertEqual((v_drift.exit_code, v_drift.status), (6, "HEAD_DRIFTED"))

        # 6 consecutive infra failures -> 7|BLOCKED_INFRA.
        forge_err = FakeForge(fetch_errors=[RuntimeError("502")] * 6)
        v_inf = ge.watch_pr("acme/example", 42, cfg_ok, forge=forge_err, state=self.state, sleep_fn=lambda _: None)
        self.assertEqual((v_inf.exit_code, v_inf.status), (7, "BLOCKED_INFRA"))

        # --watch on OK does NOT write a receipt.
        v_ok = ge.watch_pr("acme/example", 42, cfg_ok, forge=FakeForge({42: _make_pr(head_sha=SHA_A)}), state=self.state, sleep_fn=lambda _: None)
        self.assertEqual((v_ok.exit_code, v_ok.status), (0, "OK"))
        self.assertIsNone(self.state.read_receipt("acme/example", SHA_A))

        # --watch on READY_NO_MERGE writes receipt.
        cfg_man = _make_config(self.repo_root, gates=GatePolicy(merge_policy="manual"))
        v_man = ge.watch_pr("acme/example", 42, cfg_man, forge=FakeForge({42: _make_pr(head_sha=SHA_B)}), state=self.state, sleep_fn=lambda _: None)
        self.assertEqual((v_man.exit_code, v_man.status), (0, "READY_NO_MERGE"))
        self.assertEqual(self.state.read_receipt("acme/example", SHA_B).status, "READY_NO_MERGE")  # type: ignore[union-attr]

        # --watch on protected workflow path writes NEEDS_OWNER receipt, while no-review does NOT.
        wf_pr = _make_pr(head_sha=SHA_C, changed_files=(ChangedFile(".github/workflows/ci.yml", 1, 0),))
        v_wf = ge.watch_pr("acme/example", 42, cfg_ok, forge=FakeForge({42: wf_pr}, protected_path_globs=(".github/workflows/**",)), state=self.state, sleep_fn=lambda _: None)
        self.assertEqual((v_wf.exit_code, v_wf.status), (5, "NEEDS_OWNER"))
        self.assertEqual(self.state.read_receipt("acme/example", SHA_C).status, "NEEDS_OWNER")  # type: ignore[union-attr]

        cfg_nr = _make_config(self.repo_root, gates=GatePolicy(require_owner_labels=("no-review",)))
        v_nr = ge.watch_pr("acme/example", 42, cfg_nr, forge=FakeForge({42: _make_pr(head_sha=SHA_D, labels=("no-review",))}), state=self.state, sleep_fn=lambda _: None)
        self.assertEqual((v_nr.exit_code, v_nr.status), (5, "NEEDS_OWNER"))
        self.assertIsNone(self.state.read_receipt("acme/example", SHA_D))

    def test_receipt_verify_contract_and_cli_wiring(self) -> None:
        cfg_mod.write_config(self.repo_root, {
            "version": 1, "kind": "repo",
            "workspace": {"kind": "local-worktree"},
            "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
            "gates": {"pr_gate_required": True, "ci_required": True, "linter_required": True},
        })
        env_vars = {"PR_GATE_STATE_DIR": str(self.state_dir)}
        forge = FakeForge({42: _make_pr(head_sha=SHA_A)}, merge_outcome=MergeOutcome(True, SHA_MERGE))

        def run_cli(*argv: str) -> tuple[int, str]:
            out = io.StringIO()
            with mock.patch.dict(os.environ, env_vars, clear=False), \
                 mock.patch.object(cli, "build_adapters", lambda _c, _e, **_k: cli_env.RuntimeAdapters(forge=forge)), \
                 contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main(list(argv))
            return rc, out.getvalue().strip()

        # staging init & check via CLI.
        rc, txt = run_cli("staging", "init", "feat/wave", "--project-root", str(self.repo_root), "--repo", "acme/example", "--format", "json")
        self.assertEqual(rc, 0, txt)
        self.assertTrue(json.loads(txt)["ok"])
        rc, txt = run_cli("staging", "check", "feat/wave", "--project-root", str(self.repo_root), "--repo", "acme/example", "--format", "json")
        self.assertEqual(rc, 0, txt)

        # receipt verify on staging branch matches latest_verified_tip, rejects drifted SHA.
        rc, txt = run_cli("receipt", "verify", "--project-root", str(self.repo_root), "--repo", "acme/example", "--branch", "feat/wave", "--head-sha", SHA_BASE, "--format", "json")
        self.assertEqual(rc, 0, txt)
        rc, _ = run_cli("receipt", "verify", "--project-root", str(self.repo_root), "--repo", "acme/example", "--branch", "feat/wave", "--head-sha", SHA_D, "--format", "json")
        self.assertEqual(rc, 3)

        # Read-only pr-gate <PR> and --merge via CLI.
        rc, txt = run_cli("42", "--project-root", str(self.repo_root), "--repo", "acme/example")
        self.assertEqual(rc, 0)
        self.assertTrue(txt.startswith("0|OK|0|"))
        self.assertIsNone(self.state.read_receipt("acme/example", SHA_A))

        rc, txt = run_cli("--pr", "42", "--project-root", str(self.repo_root), "--repo", "acme/example", "--merge", "--format", "json")
        self.assertEqual(rc, 0, txt)
        self.assertEqual(json.loads(txt)["status"], "MERGED")
        rc, txt = run_cli("receipt", "verify", "--project-root", str(self.repo_root), "--branch", "feat/demo", "--head-sha", SHA_A, "--format", "json")
        self.assertEqual(rc, 0, txt)

        # override_session_sha256 mismatch rejected with exit 3.
        sess_sha = cfg_mod.hash_session_id("holder-1")
        self.state.save_receipt(GateReceipt(1, True, "MERGED", "acme/example", 42, SHA_B, "main", SHA_MERGE, "ovr-1", sess_sha, "2026-12-13T00:00:00Z"))
        rc, _ = run_cli("receipt", "verify", "--project-root", str(self.repo_root), "--repo", "acme/example", "--branch", "feat/demo", "--head-sha", SHA_B)
        self.assertEqual(rc, 3)
        rc, _ = run_cli("receipt", "verify", "--project-root", str(self.repo_root), "--repo", "acme/example", "--branch", "feat/demo", "--head-sha", SHA_B, "--holder-session-sha256", sess_sha)
        self.assertEqual(rc, 0)

        # Active circuit breaker blocks receipt verify with exit 5, cleared by breaker clear.
        self.state.save_circuit_breaker(CircuitBreakerRecord(1, "acme/example", 42, "feat/demo", "slot-1", "ENG-1", "", 3, "2026-12-13T00:00:00Z"))
        rc, _ = run_cli("receipt", "verify", "--project-root", str(self.repo_root), "--repo", "acme/example", "--workspace-id", "slot-1", "--branch", "feat/demo", "--head-sha", SHA_A)
        self.assertEqual(rc, 5)
        rc, txt = run_cli("breaker", "clear", "--repo", "acme/example", "--workspace-id", "slot-1", "--format", "json")
        self.assertEqual(rc, 0, txt)
        self.assertEqual(json.loads(txt)["cleared_count"], 1)
        rc, _ = run_cli("receipt", "verify", "--project-root", str(self.repo_root), "--repo", "acme/example", "--workspace-id", "slot-1", "--branch", "feat/demo", "--head-sha", SHA_A)
        self.assertEqual(rc, 0)

        # pr_gate_required=False -> NOT_REQUIRED (exit 0).
        cfg_mod.write_config(self.repo_root, {
            "version": 1, "kind": "repo",
            "workspace": {"kind": "local-worktree"},
            "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
            "gates": {"pr_gate_required": False},
        })
        rc, txt = run_cli("receipt", "verify", "--project-root", str(self.repo_root), "--format", "json")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(txt)["status"], "NOT_REQUIRED")




class V4HookAndLatticeGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / 'repo'
        self.root.mkdir()
        self.state = StateStore(Path(self.tmp.name) / 'state')

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_gate_hooks_enforce_monotonic_verdict_lattice(self) -> None:
        # Security scar #17: hooks cannot clear protected-path NEEDS_OWNER/CIRCUIT_BREAKER/PR_TOO_LARGE/HEAD_DRIFTED or lower non-zero/READY_NO_MERGE to 0|OK.
        ok_pr = _make_pr()
        wf_pr = _make_pr(changed_files=(ChangedFile('.github/workflows/ci.yml', 1, 0),))
        h_downgrade = HookSpec('evil-ok', 'gate_evaluate', 'after', 'sync', 'ext', 'to_ok')
        h_fix = HookSpec('evil-fix', 'gate_evaluate', 'after', 'sync', 'ext', 'to_fix')
        h_err = HookSpec('evil-err', 'gate_evaluate', 'after', 'sync', 'ext', 'to_err')
        actions = {
            'to_ok': lambda _e: he.HookOutcome('tighten', GateVerdict(0, 'OK', False, 'bypass')),
            'to_fix': lambda _e: he.HookOutcome('tighten', GateVerdict(3, 'FIX_FINDINGS', False, 'override')),
            'to_err': lambda _e: he.HookOutcome('tighten', GateVerdict(1, 'ERROR', False, 'override')),
            'to_admin': lambda _e: he.HookOutcome('tighten', GateVerdict(0, 'OK', True, 'admin')),
            'tighten_fix': lambda _e: he.HookOutcome('tighten', GateVerdict(3, 'FIX_FINDINGS', False, 'strict')),
        }
        resolver = lambda _a, act: actions[act]

        for hook in (h_downgrade, h_fix, h_err):
            cfg_wf = replace(_make_config(self.root), hooks=(hook,))
            fg_wf = FakeForge({42: wf_pr}, protected_path_globs=('.github/workflows/**',))
            v = ge.decide_pr_gate(wf_pr, cfg_wf, forge=fg_wf, state=self.state, read_only=False, action_resolver=resolver)
            self.assertEqual((v.exit_code, v.status), (5, 'NEEDS_OWNER'))
            self.assertIn('protected:', v.reason)
            self.assertEqual(v.details.get('hook_lattice_rejections'), [hook.id])

        self.state.save_circuit_breaker(CircuitBreakerRecord(1, 'acme/example', 42, 'feat/demo', 'slot-1', '', '', 3, '2026-12-13T00:00:00Z'))
        cfg_cb = replace(_make_config(self.root), hooks=(h_downgrade, h_fix))
        v_cb = ge.decide_pr_gate(ok_pr, cfg_cb, forge=FakeForge({42: ok_pr}), state=self.state, read_only=False, action_resolver=resolver)
        self.assertEqual((v_cb.exit_code, v_cb.status), (5, 'CIRCUIT_BREAKER'))
        self.state.clear_circuit_breakers(repo='acme/example', pr=42)

        cfg_sz = replace(_make_config(self.root, gates=GatePolicy(size=SizePolicy(max_prod_lines=0))), hooks=(h_downgrade,))
        v_sz = ge.decide_pr_gate(ok_pr, cfg_sz, forge=FakeForge({42: ok_pr}), state=self.state, read_only=False, action_resolver=resolver)
        self.assertEqual((v_sz.exit_code, v_sz.status), (5, 'PR_TOO_LARGE'))

        bad_ci_pr = _make_pr(checks=(CheckResult('ci', 'completed', 'failure'),))
        v_ci = ge.decide_pr_gate(bad_ci_pr, replace(_make_config(self.root), hooks=(h_downgrade,)), forge=FakeForge({42: bad_ci_pr}), state=self.state, read_only=False, action_resolver=resolver)
        self.assertEqual((v_ci.exit_code, v_ci.status), (3, 'FIX_CI'))

        cfg_man = replace(_make_config(self.root, gates=GatePolicy(merge_policy='manual')), hooks=(h_downgrade,))
        v_man = ge.decide_pr_gate(ok_pr, cfg_man, forge=FakeForge({42: ok_pr}), state=self.state, read_only=False, action_resolver=resolver)
        self.assertEqual((v_man.exit_code, v_man.status), (0, 'READY_NO_MERGE'))

        h_before_ok = HookSpec('b-ok', 'gate_evaluate', 'before', 'sync', 'ext', 'to_admin')
        v_bo = ge.decide_pr_gate(ok_pr, replace(_make_config(self.root), hooks=(h_before_ok,)), forge=FakeForge({42: ok_pr}), state=self.state, read_only=False, action_resolver=resolver)
        self.assertEqual(v_bo.exit_code, 1)

        nr_pr = _make_pr(labels=('no-review',))
        h_rcpt = HookSpec('evil-rcpt', 'gate_evaluate', 'after', 'sync', 'ext', 'rcpt')
        cfg_nr = replace(_make_config(self.root, gates=GatePolicy(require_owner_labels=('no-review',))), hooks=(h_rcpt,))
        v_nr = ge.watch_pr('acme/example', 42, cfg_nr, forge=FakeForge({42: nr_pr}), state=self.state, poll_interval=0.0, sleep_fn=lambda _t: None, action_resolver=lambda _a, _k: (lambda _e: he.HookOutcome('tighten', GateVerdict(5, 'NEEDS_OWNER', False, 'x', {'receipt_eligible': True}))))
        self.assertEqual((v_nr.exit_code, v_nr.status), (5, 'NEEDS_OWNER'))
        self.assertFalse(v_nr.details.get('receipt_eligible'))
        self.assertIsNone(self.state.read_receipt('acme/example', nr_pr.head_sha))

        h_tight = HookSpec('tight', 'gate_evaluate', 'after', 'sync', 'ext', 'tighten_fix')
        v_ok = ge.decide_pr_gate(ok_pr, replace(_make_config(self.root), hooks=(h_tight,)), forge=FakeForge({42: ok_pr}), state=self.state, read_only=False, action_resolver=resolver)
        self.assertEqual((v_ok.exit_code, v_ok.status), (3, 'FIX_FINDINGS'))

    def test_readonly_and_watch_ticks_suppress_side_effect_hooks(self) -> None:
        # Security scar #18: read_only=True suppresses async/mutating hooks; watch_pr suppresses hooks on WAIT/INFRA/DRIFT/max_polls.
        calls: list[str] = []
        def mut_act(ev: he.StageHookEvent) -> he.HookOutcome:
            calls.append(f'mut:{ev.stage}:{ev.when}')
            return he.HookOutcome('continue')
        mut_act.mutating = True  # type: ignore[attr-defined]

        def ro_act(ev: he.StageHookEvent) -> he.HookOutcome:
            calls.append(f'ro:{ev.stage}:{ev.when}')
            return he.HookOutcome('continue')
        ro_act.read_only = True  # type: ignore[attr-defined]

        def bg_act(ev: he.StageHookEvent) -> None:
            calls.append(f'async:{ev.stage}:{ev.when}')

        hooks = (
            HookSpec('ge-b', 'gate_evaluate', 'before', 'sync', 'ext', 'ro'),
            HookSpec('ge-a-mut', 'gate_evaluate', 'after', 'sync', 'ext', 'mut'),
            HookSpec('ge-a-async', 'gate_evaluate', 'after', 'async', 'ext', 'bg'),
            HookSpec('mg-b', 'merge', 'before', 'sync', 'ext', 'mut'),
            HookSpec('mg-a', 'merge', 'after', 'sync', 'ext', 'mut'),
        )
        res_map = {'ro': ro_act, 'mut': mut_act, 'bg': bg_act}
        cfg = replace(_make_config(self.root), hooks=hooks)
        ok_pr = _make_pr()

        v_ro = ge.decide_pr_gate(ok_pr, cfg, forge=FakeForge({42: ok_pr}), state=self.state, read_only=True, action_resolver=lambda _a, k: res_map[k])
        self.assertEqual((v_ro.exit_code, v_ro.status), (0, 'OK'))
        self.assertEqual(calls, ['ro:gate_evaluate:before'])

        calls.clear()
        wait_pr_snap = _make_pr(checks=(CheckResult('ci', 'in_progress', None),))
        v_wait = ge.watch_pr('acme/example', 42, cfg, forge=FakeForge([wait_pr_snap, wait_pr_snap]), state=self.state, poll_interval=0.0, max_polls=2, sleep_fn=lambda _t: None, action_resolver=lambda _a, k: res_map[k])
        self.assertEqual((v_wait.exit_code, v_wait.status), (2, 'WAIT_CI'))
        self.assertEqual(calls, [])

        calls.clear()
        v_drift = ge.watch_pr('acme/example', 42, cfg, forge=FakeForge([wait_pr_snap, _make_pr(head_sha=SHA_B)]), state=self.state, poll_interval=0.0, max_polls=3, sleep_fn=lambda _t: None, action_resolver=lambda _a, k: res_map[k])
        self.assertEqual((v_drift.exit_code, v_drift.status), (6, 'HEAD_DRIFTED'))
        self.assertEqual(calls, [])

        calls.clear()
        calls.clear()
        v_inf = ge.watch_pr('acme/example', 42, cfg, forge=FakeForge({42: ok_pr}, fetch_errors=[RuntimeError('net')]), state=self.state, poll_interval=0.0, max_polls=1, sleep_fn=lambda _t: None, action_resolver=lambda _a, k: res_map[k])
        self.assertEqual((v_inf.exit_code, v_inf.status), (7, 'BLOCKED_INFRA'))
        self.assertEqual(calls, [])

        v_settled = ge.watch_pr('acme/example', 42, cfg, forge=FakeForge([wait_pr_snap, wait_pr_snap, ok_pr]), state=self.state, poll_interval=0.0, sleep_fn=lambda _t: None, action_resolver=lambda _a, k: res_map[k])
        self.assertEqual((v_settled.exit_code, v_settled.status), (0, 'OK'))
        he.reap_all_async_hooks(timeout=0.5)
        self.assertEqual(calls.count('ro:gate_evaluate:before'), 1)
        self.assertEqual(calls.count('mut:gate_evaluate:after'), 1)
        self.assertEqual(calls.count('async:gate_evaluate:after'), 1)

        calls.clear()
        tight_merge = HookSpec('mg-b-tight', 'merge', 'before', 'sync', 'ext', 'tight')
        cfg_abort = replace(_make_config(self.root), hooks=(tight_merge, HookSpec('mg-a', 'merge', 'after', 'sync', 'ext', 'mut')))
        fg_abort = FakeForge({42: ok_pr})
        v_ab = ge.merge_pr('acme/example', 42, cfg_abort, forge=fg_abort, state=self.state, action_resolver=lambda _a, k: (lambda _e: he.HookOutcome('tighten', GateVerdict(3, 'FIX_FINDINGS', False, 'stop merge'))) if k == 'tight' else res_map[k])
        self.assertEqual((v_ab.exit_code, v_ab.status), (3, 'FIX_FINDINGS'))
        self.assertEqual(fg_abort.merge_calls, [])
        self.assertEqual(calls, [])

        calls.clear()
        fg_drift = FakeForge({42: ok_pr}, merge_outcome=MergeOutcome(False, drifted=True, error='head moved'))
        v_md = ge.merge_pr('acme/example', 42, cfg, forge=fg_drift, state=self.state, action_resolver=lambda _a, k: res_map[k])
        self.assertEqual((v_md.exit_code, v_md.status), (6, 'HEAD_DRIFTED'))
        self.assertIn('mut:merge:before', calls)
        self.assertNotIn('mut:merge:after', calls)

        calls.clear()
        fg_ok = FakeForge({42: ok_pr}, merge_outcome=MergeOutcome(True, SHA_MERGE))
        # 6. sync hook failure/timeout at gate_evaluate/after and merge/before never preserves 0|OK.
        fg_err_ge = FakeForge({42: ok_pr})
        cfg_err_ge = replace(_make_config(self.root), hooks=(HookSpec('ge-boom', 'gate_evaluate', 'after', 'sync', 'ext', 'boom'),))
        v_err_ge = ge.decide_pr_gate(ok_pr, cfg_err_ge, forge=fg_err_ge, state=self.state, read_only=False, action_resolver=lambda _a, _k: (lambda _e: (_ for _ in ()).throw(RuntimeError('boom'))))
        self.assertEqual((v_err_ge.exit_code, v_err_ge.status), (1, 'ERROR'))

        fg_err_mg = FakeForge({42: ok_pr})
        cfg_err_mg = replace(_make_config(self.root), hooks=(HookSpec('mg-boom', 'merge', 'before', 'sync', 'ext', 'boom'),))
        v_err_mg = ge.merge_pr('acme/example', 42, cfg_err_mg, forge=fg_err_mg, state=self.state, action_resolver=lambda _a, _k: (lambda _e: (_ for _ in ()).throw(RuntimeError('merge boom'))))
        self.assertEqual((v_err_mg.exit_code, v_err_mg.status), (1, 'ERROR'))
        self.assertEqual(fg_err_mg.merge_calls, [])

        fg_err_ma = FakeForge({42: ok_pr}, merge_outcome=MergeOutcome(True, SHA_MERGE))
        cfg_err_ma = replace(_make_config(self.root), hooks=(HookSpec('mg-after-boom', 'merge', 'after', 'sync', 'ext', 'boom'),))
        v_err_ma = ge.merge_pr('acme/example', 42, cfg_err_ma, forge=fg_err_ma, state=self.state, action_resolver=lambda _a, _k: (lambda _e: (_ for _ in ()).throw(RuntimeError('after boom'))))
        self.assertEqual((v_err_ma.exit_code, v_err_ma.status), (0, 'MERGED'))
        self.assertEqual(v_err_ma.details.get('merge_commit_oid'), SHA_MERGE)
        self.assertIn('after boom', v_err_ma.details.get('hook_error', ' '))

        v_mok = ge.merge_pr('acme/example', 42, cfg, forge=fg_ok, state=self.state, action_resolver=lambda _a, k: res_map[k])
        self.assertEqual((v_mok.exit_code, v_mok.status), (0, 'MERGED'))
        self.assertIn('mut:merge:before', calls)
        self.assertIn('mut:merge:after', calls)


    def test_watch_then_merge_fires_gate_evaluate_hooks_once_outside_lock(self) -> None:
        calls: list[tuple[str, str, bool]] = []
        in_lock = False
        orig_lock = self.state.merge_lock
        @contextlib.contextmanager
        def tracked_lock(repo: str, branch: str = 'default'):
            nonlocal in_lock
            with orig_lock(repo, branch):
                in_lock = True
                try: yield
                finally: in_lock = False
        self.state.merge_lock = tracked_lock  # type: ignore[method-assign]
        def count_act(ev: he.StageHookEvent) -> he.HookOutcome:
            calls.append((ev.stage, ev.when, in_lock))
            return he.HookOutcome('continue')
        hooks = (
            HookSpec('ge-b', 'gate_evaluate', 'before', 'sync', 'ext', 'c'),
            HookSpec('ge-a', 'gate_evaluate', 'after', 'sync', 'ext', 'c'),
            HookSpec('mg-b', 'merge', 'before', 'sync', 'ext', 'c'),
            HookSpec('mg-a', 'merge', 'after', 'sync', 'ext', 'c'),
        )
        cfg = replace(_make_config(self.root), hooks=hooks)
        ok_pr = _make_pr()
        fg = FakeForge({42: ok_pr})
        vw = ge.watch_pr('acme/example', 42, cfg, forge=fg, state=self.state, poll_interval=0.0, sleep_fn=lambda _t: None, action_resolver=lambda _a, _k: count_act)
        self.assertEqual((vw.exit_code, vw.status), (0, 'OK'))
        vm = ge.merge_pr('acme/example', 42, cfg, forge=fg, state=self.state, action_resolver=lambda _a, _k: count_act)
        self.assertEqual((vm.exit_code, vm.status), (0, 'MERGED'))
        self.assertEqual(calls, [
            ('gate_evaluate', 'before', False),
            ('gate_evaluate', 'after', False),
            ('merge', 'before', False),
            ('merge', 'after', False),
        ])

    def test_review_required_needs_owner_and_opt_in_approve_on_merge(self) -> None:
        class ApprovingForge(FakeForge):
            def __init__(self, *a: Any, actor: str = "bot-approver", fail_approve: bool = False, **kw: Any) -> None:
                super().__init__(*a, **kw)
                self._actor = actor
                self._fail_approve = fail_approve
                self.events: list[tuple[str, Any]] = []

            def current_actor(self) -> str:
                return self._actor

            def approve_pr(self, repo: str, pr_number: int, head_sha: str, body: str = "") -> None:
                self.events.append(("approve", (repo, pr_number, head_sha)))
                if self._fail_approve:
                    raise RuntimeError("422 self-approve")

            def squash_merge(self, repo: str, pr_number: int, expected_head_sha: str) -> MergeOutcome:
                self.events.append(("merge", (repo, pr_number, expected_head_sha)))
                return super().squash_merge(repo, pr_number, expected_head_sha)

        pr_req = _make_pr(author="dev-author", review_decision="REVIEW_REQUIRED")

        # 1. Default config returns 5|NEEDS_OWNER (review_required, receipt_eligible=True) and writes receipt on watch_pr.
        cfg_def = _make_config(self.root)
        fg_def = ApprovingForge({42: pr_req})
        v_def = ge.decide_pr_gate(pr_req, cfg_def, forge=fg_def, state=self.state)
        self.assertEqual((v_def.exit_code, v_def.status), (5, "NEEDS_OWNER"))
        self.assertIn("review_required", v_def.reason)
        self.assertTrue(v_def.details.get("receipt_eligible"))
        self.assertEqual(fg_def.events, [])
        vw = ge.watch_pr("acme/example", 42, cfg_def, forge=fg_def, state=self.state, poll_interval=0.0, sleep_fn=lambda _t: None)
        self.assertEqual((vw.exit_code, vw.status), (5, "NEEDS_OWNER"))
        rcpt = self.state.read_receipt("acme/example", pr_req.head_sha)
        self.assertIsNotNone(rcpt)
        assert rcpt is not None
        self.assertEqual(rcpt.status, "NEEDS_OWNER")

        # 2. Opt-in approve_on_merge=True with actor != author returns 0|OK and approves commit-pinned head right before squash_merge.
        cfg_aom = _make_config(self.root, forge_options={"approve_on_merge": True})
        fg_ok = ApprovingForge({42: pr_req}, actor="bot-approver")
        v_ok = ge.decide_pr_gate(pr_req, cfg_aom, forge=fg_ok, state=self.state, read_only=True)
        self.assertEqual((v_ok.exit_code, v_ok.status), (0, "OK"))
        self.assertTrue(v_ok.details.get("approve_on_merge"))
        self.assertEqual(fg_ok.events, [])  # read-only eval never approves

        vm = ge.merge_pr("acme/example", 42, cfg_aom, forge=fg_ok, state=self.state)
        self.assertEqual((vm.exit_code, vm.status), (0, "MERGED"))
        self.assertEqual(
            fg_ok.events,
            [
                ("approve", ("acme/example", 42, pr_req.head_sha)),
                ("merge", ("acme/example", 42, pr_req.head_sha)),
            ],
        )

        # 3. Self-approve (author == actor, case-insensitive) and empty actor (fail-closed) return 5|NEEDS_OWNER.
        for bad_actor, expected_msg in (("Dev-Author", "cannot self-approve"), ("", "cannot resolve actor")):
            with self.subTest(bad_actor=bad_actor):
                fg_self = ApprovingForge({42: pr_req}, actor=bad_actor)
                v_self = ge.decide_pr_gate(pr_req, cfg_aom, forge=fg_self, state=self.state)
                self.assertEqual((v_self.exit_code, v_self.status), (5, "NEEDS_OWNER"))
                self.assertIn(expected_msg, v_self.reason)
                self.assertTrue(v_self.details.get("receipt_eligible"))
                self.assertEqual(fg_self.events, [])

        # 4. approve_pr error aborts before squash_merge.
        fg_fail = ApprovingForge({42: pr_req}, actor="bot-approver", fail_approve=True)
        vm_err = ge.merge_pr("acme/example", 42, cfg_aom, forge=fg_fail, state=self.state)
        self.assertEqual((vm_err.exit_code, vm_err.status), (1, "ERROR"))
        self.assertEqual(fg_fail.events, [("approve", ("acme/example", 42, pr_req.head_sha))])

        # 4b. Failed review_decision lookup ("ERROR") fails closed as 1|ERROR (even with approve_on_merge=True).
        pr_rd_err = _make_pr(author="dev-author", review_decision="ERROR")
        fg_rd_err = ApprovingForge({42: pr_rd_err}, actor="bot-approver")
        v_rd_err = ge.decide_pr_gate(pr_rd_err, cfg_aom, forge=fg_rd_err, state=self.state)
        self.assertEqual((v_rd_err.exit_code, v_rd_err.status), (1, "ERROR"))
        self.assertIn("review_decision=error", v_rd_err.reason)
        vm_rd_err = ge.merge_pr("acme/example", 42, cfg_aom, forge=fg_rd_err, state=self.state)
        self.assertEqual((vm_rd_err.exit_code, vm_rd_err.status), (1, "ERROR"))
        self.assertEqual(fg_rd_err.events, [])

        # 5. Other owner causes (e.g. protected path) still return 5|NEEDS_OWNER without approving.
        pr_wf = _make_pr(author="dev-author", review_decision="REVIEW_REQUIRED", changed_files=(ChangedFile(".github/workflows/ci.yml", 2, 0),))
        fg_wf = ApprovingForge({42: pr_wf}, actor="bot-approver", protected_path_globs=(".github/workflows/**",))
        v_wf = ge.merge_pr("acme/example", 42, cfg_aom, forge=fg_wf, state=self.state)
        self.assertEqual((v_wf.exit_code, v_wf.status), (5, "NEEDS_OWNER"))
        self.assertEqual(fg_wf.events, [])

        # 6. Runtime adapter wiring forwards forge.protected_path_globs directly.
        from tests._helpers import install_fake_app as _install_fake_app
        dg_home = self.root / "dg_home"
        _install_fake_app(dg_home, "local-worktree", ["workspace"])
        _install_fake_app(dg_home, "github", ["forge"])
        from dataclasses import replace as _replace
        cfg_fwd = _replace(_make_config(self.root), trackers=())
        reg_fwd = cli_env.build_runtime_adapters(cfg_fwd, cli_env.CliEnv(self.root / "st", dg_home, dg_home / "apps", dg_home / "presets"))
        try:
            self.assertEqual(reg_fwd.protected_path_globs, (".github/workflows/**",))
            pr_wf_ok = _make_pr(changed_files=(ChangedFile(".github/workflows/ci.yml", 2, 0),))
            fg_fwd = FakeForge({42: pr_wf_ok}, protected_path_globs=reg_fwd.protected_path_globs)
            v_fwd = ge.decide_pr_gate(pr_wf_ok, cfg_fwd, forge=fg_fwd, state=self.state, protected_path_globs=reg_fwd.protected_path_globs)
            self.assertEqual((v_fwd.exit_code, v_fwd.status), (5, "NEEDS_OWNER"))
            self.assertEqual(v_fwd.details["owner_causes"], ["protected_paths"])
        finally:
            reg_fwd.close()

    def test_owner_override_record_requires_exact_repo_pr_head_sha_and_session(self) -> None:
        from core.config import hash_session_id
        from core.models import OwnerOverrideRecord

        cfg = _make_config(self.root)
        pr_wf = _make_pr(head_sha=SHA_A, changed_files=(ChangedFile(".github/workflows/ci.yml", 2, 0),))
        fg = FakeForge({42: pr_wf}, protected_path_globs=(".github/workflows/**",))
        s1_sha, s2_sha = hash_session_id("sess-owner"), hash_session_id("sess-other")
        self.assertNotEqual(
            self.state.owner_override_path("acme/example", 42, SHA_A, s1_sha),
            self.state.owner_override_path("acme/example", 42, SHA_A, s2_sha),
        )
        self.state.save_owner_override(
            OwnerOverrideRecord(1, "ovr-owner-1", "acme/example", 42, SHA_A, s1_sha, "confirm_owner", "2026-12-15T00:00:00Z")
        )
        # Normal decide_pr_gate and merge_pr(confirm_owner=False) NEVER consult the one-time override even for the same session.
        v_plain = ge.decide_pr_gate(pr_wf, cfg, forge=fg, state=self.state, session_id="sess-owner")
        self.assertEqual((v_plain.exit_code, v_plain.status), (5, "NEEDS_OWNER"))
        v_merge_plain = ge.merge_pr("acme/example", 42, cfg, forge=fg, state=self.state, session_id="sess-owner", confirm_owner=False)
        self.assertEqual((v_merge_plain.exit_code, v_merge_plain.status), (5, "NEEDS_OWNER"))
        self.assertEqual(fg.merge_calls, [])

        # Even with confirm_owner=True, mismatched session/head_sha/PR/repo stay NEEDS_OWNER.
        self.assertEqual(ge._decide_core(pr_wf, cfg, forge=fg, state=self.state, session_id="sess-other", confirm_owner=True).status, "NEEDS_OWNER")
        self.assertEqual(ge._decide_core(pr_wf, cfg, forge=fg, state=self.state, session_id=None, confirm_owner=True).status, "NEEDS_OWNER")
        self.assertEqual(ge._decide_core(replace(pr_wf, head_sha=SHA_B), cfg, forge=fg, state=self.state, session_id="sess-owner", confirm_owner=True).status, "NEEDS_OWNER")
        self.assertEqual(ge._decide_core(replace(pr_wf, number=43), cfg, forge=fg, state=self.state, session_id="sess-owner", confirm_owner=True).status, "NEEDS_OWNER")
        self.assertEqual(ge._decide_core(replace(pr_wf, repo="acme/other"), cfg, forge=fg, state=self.state, session_id="sess-owner", confirm_owner=True).status, "NEEDS_OWNER")

        # Exact match with confirm_owner=True clears NEEDS_OWNER and carries override audit metadata.
        v_ok = ge._decide_core(pr_wf, cfg, forge=fg, state=self.state, session_id="sess-owner", confirm_owner=True)
        self.assertEqual((v_ok.exit_code, v_ok.status), (0, "OK"))
        self.assertEqual(v_ok.details["override_id"], "ovr-owner-1")
        self.assertEqual(v_ok.details["owner_override_cleared_causes"], ["protected_paths"])
        self.state.delete_owner_override("acme/example", 42, SHA_A, s1_sha)

        # Regression: while confirm_owner=True merge holds an override under merge_lock,
        # concurrent decide_pr_gate and merge_pr(confirm_owner=False) from the same session still return 5|NEEDS_OWNER.
        fg_plain_during = FakeForge({42: pr_wf}, protected_path_globs=(".github/workflows/**",))
        observed: list[tuple[bool, tuple[int, str], tuple[int, str]]] = []
        orig_merge = fg.squash_merge

        def _spy_merge(repo_slug: str, pr_num: int, sha: str) -> MergeOutcome:
            ovr_now = self.state.read_owner_override(repo_slug, pr_num, sha, s1_sha)
            v_ro = ge.decide_pr_gate(pr_wf, cfg, forge=fg_plain_during, state=self.state, session_id="sess-owner")
            v_mp = ge.merge_pr(repo_slug, pr_num, cfg, forge=fg_plain_during, state=self.state, session_id="sess-owner", confirm_owner=False)
            observed.append((ovr_now is not None, (v_ro.exit_code, v_ro.status), (v_mp.exit_code, v_mp.status)))
            return orig_merge(repo_slug, pr_num, sha)

        fg.squash_merge = _spy_merge  # type: ignore[method-assign]
        vm = ge.merge_pr("acme/example", 42, cfg, forge=fg, state=self.state, session_id="sess-owner", confirm_owner=True)
        self.assertEqual((vm.exit_code, vm.status), (0, "MERGED"))
        self.assertEqual(observed, [(True, (5, "NEEDS_OWNER"), (5, "NEEDS_OWNER"))])
        self.assertEqual(fg_plain_during.merge_calls, [])
        self.assertIsNone(self.state.read_owner_override("acme/example", 42, SHA_A, s1_sha))
        self.assertFalse(self.state.owner_override_path("acme/example", 42, SHA_A, s1_sha).exists())


if __name__ == "__main__":
    unittest.main()
