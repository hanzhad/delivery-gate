"""Unit tests for StateStore, v3 two-phase gate engine, Rollup provenance, hooks, and receipts."""
from __future__ import annotations

import contextlib
try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]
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
from typing import Any, Mapping, Sequence
from unittest import mock

from core import config as cfg_mod, gate_engine as ge, hook_engine as he
from core.models import (
    AppBinding, ChangedFile, CheckResult, CircuitBreakerRecord, CommitInfo,
    GateEvalRecord, GateOverride, GatePolicy, GateReceipt, GateVerdict, HookSpec, MergeOutcome,
    PRSnapshot, PathRule, ProjectConfig, ReviewEvalContext, ReviewRecord,
    ReviewerVerdict, RoleOverride, StagingRecord, TaskRef, TrackerValidation,
    WorkspaceLease,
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
        fetch_errors: list[Exception | None] | None = None,
        actor: str = "bot-approver",
        fail_approve: bool = False,
        protected_path_globs: Sequence[str] = (),
        next_pr_number: int = 101,
    ) -> None:
        self._snaps = snapshots if isinstance(snapshots, dict) else {}
        self._seq = list(snapshots) if isinstance(snapshots, list) else []
        self._open_by_head = open_by_head or {}
        self._compares = compares or {}
        self._merge_outcome = merge_outcome or MergeOutcome(True, SHA_MERGE)
        self._fetch_errors = list(fetch_errors or [])
        self._actor = actor
        self._fail_approve = fail_approve
        self.protected_path_globs = tuple(protected_path_globs)
        self._next_pr_number = next_pr_number
        self.comments: list[tuple[str, int, str]] = []
        self.merge_calls: list[tuple[str, int, str]] = []
        self.events: list[tuple[str, Any]] = []
        self.created_branches: list[tuple[str, str, str]] = []
        self.created_prs: list[tuple[str, str, str, str, str]] = []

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

    def create_pr(self, repo: str, head: str, base: str, title: str, body: str = "") -> int:
        self.created_prs.append((repo, head, base, title, body))
        num = self._next_pr_number
        self._next_pr_number += 1
        return num

    def assign_pr(self, repo: str, pr_number: int, assignees: Sequence[str]) -> None:
        self.events.append(("assign", (repo, pr_number, tuple(assignees))))

    def post_comment(self, repo: str, pr_number: int, body: str) -> None:
        self.comments.append((repo, pr_number, body))

    def current_actor(self) -> str:
        return self._actor

    def approve_pr(self, repo: str, pr_number: int, head_sha: str, body: str = "") -> None:
        self.events.append(("approve", (repo, pr_number, head_sha)))
        if self._fail_approve:
            raise RuntimeError("422 self-approve")

    def squash_merge(self, repo: str, pr_number: int, expected_head_sha: str) -> MergeOutcome:
        self.events.append(("merge", (repo, pr_number, expected_head_sha)))
        self.merge_calls.append((repo, pr_number, expected_head_sha))
        return self._merge_outcome

    def guard_rules(self) -> Sequence[Any]:
        return ()


class FakeTracker:
    def __init__(
        self,
        open_keys: set[str] | None = None,
        *,
        id: str = "",
        pattern: str = r"\bENG-\d+\b",
        validations: Mapping[str, TrackerValidation] | None = None,
        options: Mapping[str, Any] | None = None,
    ) -> None:
        self.id = id
        self.open_keys = open_keys or set()
        self._pattern = pattern
        self._validations = dict(validations or {})
        self.options = dict(options or {})
        self.extract_calls: list[tuple[str, dict[str, Any] | None]] = []
        self.validate_calls: list[tuple[str, dict[str, Any] | None]] = []

    def health(self, config: ProjectConfig) -> Mapping[str, Any]:
        return {self.id or "fake": {"ok": True}}

    def extract_refs(self, text: str, options: Mapping[str, Any] | None = None) -> list[TaskRef]:
        self.extract_calls.append((text, dict(options) if options is not None else None))
        return [TaskRef(self.id or "fake", m.group(0), m.group(0)) for m in re.finditer(self._pattern, text)]

    def validate_open(self, ref: TaskRef, options: Mapping[str, Any] | None = None) -> TrackerValidation:
        self.validate_calls.append((ref.key, dict(options) if options is not None else None))
        if ref.key in self._validations:
            return self._validations[ref.key]
        ok = ref.key in self.open_keys
        return TrackerValidation(ok, "open" if ok else "closed", None if ok else "not open", status="VALID" if ok else "INVALID")


class FakeReviewer:
    def __init__(
        self,
        verdicts: Sequence[ReviewerVerdict] | ReviewerVerdict,
        *,
        kind: str = "bot",
        id: str | None = None,
        priority: int = 100,
        run_last: bool = False,
        evaluates_on_findings: bool = False,
        counts_toward_breaker: bool = True,
        rollup_marker: str | None = None,
        call_log: list[str] | None = None,
        contexts: list[ReviewEvalContext] | None = None,
    ) -> None:
        self.kind = kind
        self.id = id or kind
        self.priority = priority
        self.run_last = run_last
        self.evaluates_on_findings = evaluates_on_findings
        self.counts_toward_breaker = counts_toward_breaker
        self._verdicts = list(verdicts) if isinstance(verdicts, (list, tuple)) else [verdicts]
        self._rollup_marker = rollup_marker
        self.call_log = call_log if call_log is not None else []
        self.contexts = contexts if contexts is not None else []

    def evaluate(self, pr: PRSnapshot, context: ReviewEvalContext) -> ReviewerVerdict:
        self.call_log.append(self.id)
        self.contexts.append(context)
        return self._verdicts.pop(0) if len(self._verdicts) > 1 else self._verdicts[0]

    def format_rollup_bypass_marker(self, head_sha: str, slice_count: int) -> str | None:
        if self._rollup_marker is None:
            return None
        return f"<!-- {self._rollup_marker}: sha={head_sha} slices={slice_count} -->"


class FakeWorkspace:
    def __init__(
        self,
        valid_leases: set[tuple[str, str]] | None = None,
        *,
        park_error: Exception | None = None,
        leases: Sequence[WorkspaceLease] = (),
        commits: Sequence[CommitInfo] = (),
        acquire_branch: str = "feat/demo",
    ) -> None:
        self.valid_leases = valid_leases or set()
        self.park_error = park_error
        self._leases = list(leases)
        self._commits = list(commits)
        self._acquire_branch = acquire_branch
        self.park_calls: list[tuple[Path, str, str, str | None]] = []
        self.acquire_calls: list[tuple[Path, str, str | None, dict[str, Any]]] = []
        self.status_calls: list[tuple[Path, str | None]] = []
        self.commit_log_calls: list[tuple[Path, str, str | None]] = []
        self.release_calls: list[dict[str, Any]] = []

    def acquire(
        self,
        project_root: Path,
        holder: str,
        session_id: str | None = None,
        **options: Any,
    ) -> WorkspaceLease:
        self.acquire_calls.append((project_root, holder, session_id, dict(options)))
        lease = WorkspaceLease(
            workspace_id="slot-acq",
            project_root=project_root,
            holder=holder,
            branch=self._acquire_branch,
            state="active",
        )
        self._leases.append(lease)
        return lease

    def status(self, project_root: Path, workspace_id: str | None = None) -> Sequence[WorkspaceLease]:
        self.status_calls.append((project_root, workspace_id))
        if workspace_id is None:
            return tuple(self._leases)
        return tuple(l for l in self._leases if l.workspace_id == workspace_id)

    def commit_log(
        self, project_root: Path, workspace_id: str, *, base_ref: str | None = None, **_kw: Any
    ) -> Sequence[CommitInfo]:
        self.commit_log_calls.append((project_root, workspace_id, base_ref))
        return tuple(self._commits)

    def verify_session_lease(self, project_root: Path, head_ref: str, session_id: str) -> bool:
        return (head_ref, session_id) in self.valid_leases

    def park(self, project_root: Path, workspace_id: str, holder: str, reason: str | None = None) -> None:
        self.park_calls.append((project_root, workspace_id, holder, reason))
        if self.park_error is not None:
            raise self.park_error

    def release(
        self,
        project_root: Path,
        workspace_id: str,
        holder: str,
        discard: bool = False,
        receipt_verified: bool = False,
        repo: str = "",
        branch: str = "",
        state_dir: Path | None = None,
    ) -> None:
        self.release_calls.append(
            {
                "project_root": project_root,
                "workspace_id": workspace_id,
                "holder": holder,
                "discard": discard,
                "receipt_verified": receipt_verified,
                "repo": repo,
                "branch": branch,
                "state_dir": state_dir,
            }
        )


def _make_config(
    root: Path,
    *,
    pr_gate_required: bool = True,
    apps: tuple[AppBinding, ...] | None = None,
    path_rules: tuple[PathRule, ...] = (),
    overrides: tuple[GateOverride, ...] = (),
    roles: dict[str, RoleOverride] | None = None,
    forge_options: dict[str, Any] | None = None,
) -> ProjectConfig:
    default_apps = (
        AppBinding("ws", "ws-app", True, {}, (), ("workspace",), 50, singleton=True),
        AppBinding("forge", "forge-app", True, dict(forge_options or {}), (), ("forge",), 60, singleton=True, option_weakening={"approve_on_merge": "any_change"}),
        AppBinding("ci", "check-app", True, {"require_ci": True}, (), ("reviewer",), 20, option_weakening={"require_ci": "false"}),
    )
    return ProjectConfig(
        version=3,
        kind="repo",
        project_root=root,
        repo="acme/example",
        default_branch="main",
        gates=GatePolicy(pr_gate_required=pr_gate_required),
        apps=default_apps if apps is None else apps,
        path_rules=path_rules,
        overrides=overrides,
        roles=roles or {},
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


class GateEngineV3Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "repo"
        self.root.mkdir()
        self.state = StateStore(Path(self._tmp.name) / "state")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_pr_state_and_staging_branch_validator(self) -> None:
        cfg, forge = _make_config(self.root), FakeForge()
        self.assertEqual(ge.decide_pr_gate(_make_pr(state="CLOSED"), cfg, forge=forge, state=self.state).status, "NOT_OPEN")
        self.assertEqual(ge.decide_pr_gate(_make_pr(is_draft=True), cfg, forge=forge, state=self.state).status, "DRAFT")
        self.assertEqual(ge.decide_pr_gate(_make_pr(mergeable="CONFLICTING"), cfg, forge=forge, state=self.state).status, "FIX_CONFLICTS")
        v = ge.decide_pr_gate(_make_pr(mergeable="UNKNOWN"), cfg, forge=forge, state=self.state)
        self.assertEqual((v.exit_code, v.status), (2, "WAIT_MERGEABLE"))

        # Base mismatch against default branch.
        self.assertEqual(ge.decide_pr_gate(_make_pr(base_ref="feat/other"), cfg, forge=forge, state=self.state).status, "FIX_CONTRACT")

        validator = lambda br: f"protected branch '{br}'" if br == "master" or br.startswith("release/") else None
        for bad_base in ("main", "master", "release/1.0"):
            with self.assertRaises(ValueError):
                ge.init_staging("acme/example", bad_base, cfg, forge=forge, state=self.state, branch_validator=validator)
            vc = ge.check_staging("acme/example", bad_base, cfg, state=self.state, forge=forge, branch_validator=validator)
            self.assertEqual((vc.exit_code, vc.status), (3, "FIX_CONTRACT"))
            vd = ge.decide_pr_gate(_make_pr(base_ref=bad_base), cfg, forge=forge, state=self.state, staging_base=bad_base, branch_validator=validator)
            self.assertEqual((vd.exit_code, vd.status), (3, "FIX_CONTRACT"))

        # Unregistered staging base fails closed.
        self.assertEqual(ge.check_staging("acme/example", "feat/unreg", cfg, state=self.state, forge=forge, branch_validator=validator).status, "FIX_CONTRACT")

        # Registered staging base rejects PR targeting non-default base and passes when clean.
        ge.init_staging("acme/example", "feat/wave", cfg, forge=forge, state=self.state, branch_validator=validator)
        bad_forge = FakeForge(open_by_head={"feat/wave": [_make_pr(number=10, head_ref="feat/wave", base_ref="feat/other")]})
        self.assertEqual(ge.check_staging("acme/example", "feat/wave", cfg, state=self.state, forge=bad_forge, branch_validator=validator).status, "FIX_CONTRACT")
        self.assertEqual(ge.decide_pr_gate(_make_pr(base_ref="feat/wave"), cfg, forge=bad_forge, state=self.state, staging_base="feat/wave", branch_validator=validator).status, "FIX_CONTRACT")
        self.assertEqual(ge.check_staging("acme/example", "feat/wave", cfg, state=self.state, forge=forge, branch_validator=validator).status, "OK")
        self.assertEqual(ge.decide_pr_gate(_make_pr(base_ref="feat/wave"), cfg, forge=forge, state=self.state, staging_base="feat/wave", branch_validator=validator).status, "OK")

    def test_files_status_path_rules_and_session_override(self) -> None:
        docs_rule = PathRule("docs-only", ("docs/**", "**/*.md"), apps={"ci": {"enabled": False}}, roles={"tracker": {"enabled": False}})
        future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat().replace("+00:00", "Z")
        sess_sha = cfg_mod.hash_session_id("sess-1")
        ovr = GateOverride("ovr-1", {"session_sha256": sess_sha}, apps={"ci": {"options": {"require_ci": False}}}, reason="hotfix", expires_at=future, session_sha256=sess_sha)
        tracker_app = AppBinding("issues", "tracker-app", True, {}, (), ("tracker",), 80)
        cfg = _make_config(
            self.root,
            apps=(
                AppBinding("forge", "forge-app", True, {}, (), ("forge",), 60, singleton=True),
                tracker_app,
                AppBinding("ci", "check-app", True, {"require_ci": True}, (), ("reviewer",), 20, option_weakening={"require_ci": "false"}),
            ),
            path_rules=(docs_rule,),
            overrides=(ovr,),
        )
        forge, tracker = FakeForge(), FakeTracker({"ENG-1"})

        # files_status != ok must fail BEFORE path_rules or tracker check.
        v_err = ge.decide_pr_gate(_make_pr(files_status="error", changed_files=(ChangedFile("README.md", 2, 0),), title="plain"), cfg, forge=forge, state=self.state, trackers=(tracker,))
        self.assertEqual((v_err.exit_code, v_err.status), (1, "ERROR"))

        # docs-only path rule disables tracker role and ci app -> passes without task ref and passes effective config to reviewers.
        seen_ctx: list[ReviewEvalContext] = []
        rev = FakeReviewer(ReviewerVerdict("CLEAN", "ok"), kind="rev", contexts=seen_ctx)
        v_docs = ge.decide_pr_gate(_make_pr(changed_files=(ChangedFile("README.md", 2, 0),), title="docs update"), cfg, forge=forge, state=self.state, trackers=(tracker,), reviewers=(rev,))
        self.assertEqual((v_docs.exit_code, v_docs.status), (0, "OK"))
        self.assertEqual(v_docs.details["matched_path_rules"], ["docs-only"])
        self.assertNotIn("check-app", seen_ctx[0].active_apps)
        self.assertNotIn("tracker-app", seen_ctx[0].active_apps)

        # Weakening session override rejected without valid WorkspacePort lease, accepted with lease.
        pr_task = _make_pr(title="ENG-1 fix")
        v_rej = ge.decide_pr_gate(pr_task, cfg, forge=forge, state=self.state, trackers=(tracker,), reviewers=(rev,), workspace=FakeWorkspace(), session_id="sess-1")
        self.assertEqual((v_rej.exit_code, v_rej.status), (0, "OK"))
        self.assertIsNone(v_rej.details["override_id"])
        self.assertEqual(v_rej.details["skipped_overrides"][0]["reason"], "session_lease_mismatch")
        self.assertTrue(next(b for b in seen_ctx[-1].config.apps if b.id == "ci").options["require_ci"])

        v_acc = ge.decide_pr_gate(pr_task, cfg, forge=forge, state=self.state, trackers=(tracker,), reviewers=(rev,), workspace=FakeWorkspace({("feat/demo", "sess-1")}), session_id="sess-1")
        self.assertEqual((v_acc.exit_code, v_acc.status), (0, "OK"))
        self.assertEqual(v_acc.details["override_id"], "ovr-1")
        self.assertFalse(next(b for b in seen_ctx[-1].config.apps if b.id == "ci").options["require_ci"])

    def test_auto_tracker_enforcement(self) -> None:
        tr_binding = AppBinding("issues", "tracker-app", True, {}, (), ("tracker",), 80)
        cfg_on = _make_config(self.root, apps=(AppBinding("forge", "forge-app", True, {}, (), ("forge",), 60, singleton=True), tr_binding))
        cfg_off = _make_config(self.root, apps=(AppBinding("forge", "forge-app", True, {}, (), ("forge",), 60, singleton=True), replace(tr_binding, enabled=False)))
        tracker = FakeTracker({"ENG-42"})
        forge = FakeForge()

        # Active tracker binding requires OPEN task ref.
        self.assertEqual(ge.decide_pr_gate(_make_pr(title="no ref"), cfg_on, forge=forge, state=self.state, trackers=(tracker,)).reason, "no task")
        self.assertEqual(ge.decide_pr_gate(_make_pr(title="ENG-99 closed"), cfg_on, forge=forge, state=self.state, trackers=(tracker,)).reason, "no OPEN task")
        self.assertEqual(ge.decide_pr_gate(_make_pr(title="ENG-42 open"), cfg_on, forge=forge, state=self.state, trackers=(tracker,)).status, "OK")
        # Miswired active tracker binding without TrackerPort fails closed.
        self.assertEqual(ge.decide_pr_gate(_make_pr(title="ENG-42 open"), cfg_on, forge=forge, state=self.state, trackers=()).status, "FIX_CONTRACT")

        # Disabled tracker binding skips tracker validation even when tracker adapter is passed.
        self.assertEqual(ge.decide_pr_gate(_make_pr(title="no ref"), cfg_off, forge=forge, state=self.state, trackers=(tracker,)).status, "OK")

    def test_two_phase_reviewer_loop_ordering_verdict_status_and_breaker(self) -> None:
        cfg = _make_config(self.root)
        forge = FakeForge()
        tracker = FakeTracker({"ENG-77"})
        ws = FakeWorkspace()

        # Phase 1 deterministic ordering: (run_last, priority, index, id).
        log: list[str] = []
        r_last = FakeReviewer(ReviewerVerdict("CLEAN", "last"), id="z-last", priority=1, run_last=True, call_log=log)
        r_p20 = FakeReviewer(ReviewerVerdict("CLEAN", "p20"), id="p20", priority=20, call_log=log)
        r_p10_b = FakeReviewer(ReviewerVerdict("CLEAN", "p10b"), id="b", priority=10, call_log=log)
        r_p10_a = FakeReviewer(ReviewerVerdict("CLEAN", "p10a"), id="a", priority=10, call_log=log)
        v_ord = ge.decide_pr_gate(_make_pr(), cfg, forge=forge, state=self.state, reviewers=(r_last, r_p20, r_p10_b, r_p10_a))
        self.assertEqual((v_ord.exit_code, v_ord.status), (0, "OK"))
        self.assertEqual(log, ["b", "a", "p20", "z-last"])

        # Phase 1 stops at first stop and preserves verdict_status; Phase 1 run_last skipped after stop.
        log.clear()
        bot_ci = FakeReviewer(ReviewerVerdict("FINDINGS", "ci failed", verdict_status="FIX_CI"), id="ci", priority=20, counts_toward_breaker=False, call_log=log)
        human_p1 = FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "needs human"), id="owner", run_last=True, call_log=log)
        v_ci = ge.decide_pr_gate(_make_pr(), cfg, forge=forge, state=self.state, reviewers=(human_p1, bot_ci))
        self.assertEqual((v_ci.exit_code, v_ci.status), (3, "FIX_CI"))
        self.assertEqual(log, ["ci"])

        # REFUSED_SIZE -> 5|PR_TOO_LARGE; BLOCKED_INFRA -> 7|BLOCKED_INFRA; WAIT + WAIT_CI -> 2|WAIT_CI.
        self.assertEqual(ge.decide_pr_gate(_make_pr(), cfg, forge=forge, state=self.state, reviewers=(FakeReviewer(ReviewerVerdict("REFUSED_SIZE", "too big")),)).status, "PR_TOO_LARGE")
        self.assertEqual(ge.decide_pr_gate(_make_pr(), cfg, forge=forge, state=self.state, reviewers=(FakeReviewer(ReviewerVerdict("BLOCKED_INFRA", "down")),)).status, "BLOCKED_INFRA")
        self.assertEqual(ge.decide_pr_gate(_make_pr(), cfg, forge=forge, state=self.state, reviewers=(FakeReviewer(ReviewerVerdict("WAIT", "pending", verdict_status="WAIT_CI")),)).status, "WAIT_CI")

        # Phase 2 (evaluates_on_findings=True) ALWAYS runs after Phase 1 FINDINGS with finding_commits + active_apps.
        p1_findings = FakeReviewer(ReviewerVerdict("FINDINGS", "bug", frozenset({SHA_A, SHA_B, SHA_C})), id="bot", priority=30)
        p1_advisory = FakeReviewer(ReviewerVerdict("CLEAN", "adv", frozenset({SHA_D})), id="adv", priority=10, counts_toward_breaker=False)
        p2_ctxs: list[ReviewEvalContext] = []
        p2_policy = FakeReviewer(ReviewerVerdict("CLEAN", "ok"), id="policy", priority=950, run_last=True, evaluates_on_findings=True, contexts=p2_ctxs)
        v_p1_stop = ge.decide_pr_gate(_make_pr(number=42, title="ENG-77 fix", head_sha=SHA_C), cfg, forge=forge, state=self.state, trackers=(tracker,), reviewers=(p1_advisory, p1_findings, p2_policy))
        self.assertEqual((v_p1_stop.exit_code, v_p1_stop.status), (3, "FIX_FINDINGS"))
        self.assertEqual(len(p2_ctxs), 1)
        self.assertEqual(p2_ctxs[0].finding_commits, (SHA_A, SHA_B, SHA_C))
        self.assertEqual(p2_ctxs[0].active_apps, ("ws-app", "forge-app", "check-app"))

        # Phase 2 CIRCUIT_BREAKER preempts Phase 1 first_stop, saves CircuitBreakerRecord, and parks workspace when not read_only.
        p2_breaker = FakeReviewer(ReviewerVerdict("CIRCUIT_BREAKER", "4 rounds"), id="policy", priority=950, run_last=True, evaluates_on_findings=True)
        pr4 = _make_pr(number=42, title="ENG-77 fix", head_sha=SHA_D)
        v_trip = ge.decide_pr_gate(pr4, cfg, forge=forge, state=self.state, trackers=(tracker,), reviewers=(p1_findings, p2_breaker), workspace=ws, workspace_id="slot-1", session_id="sess-1", read_only=False)
        self.assertEqual((v_trip.exit_code, v_trip.status), (5, "CIRCUIT_BREAKER"))
        self.assertTrue(v_trip.details["workspace_parked"])
        self.assertEqual(v_trip.details["classification_required"], ["implementation_bug", "requirements_gap"])
        self.assertEqual(len(v_trip.details["next_actions"]), 3)
        self.assertEqual(len(ws.park_calls), 1)
        self.assertIn("CIRCUIT_BREAKER: pr=42 (4 finding commits)", ws.park_calls[0][3] or "")

        # Sticky breaker blocks subsequent CLEAN PRs by PR, workspace_id, task_id, and verify_receipt.
        clean_bot = FakeReviewer(ReviewerVerdict("CLEAN", "clean"))
        self.assertEqual(ge.decide_pr_gate(pr4, cfg, forge=forge, state=self.state, trackers=(tracker,), reviewers=(clean_bot,)).status, "CIRCUIT_BREAKER")
        self.assertEqual(ge.decide_pr_gate(_make_pr(number=43, head_ref="feat/r1"), cfg, forge=forge, state=self.state, reviewers=(clean_bot,), workspace_id="slot-1").status, "CIRCUIT_BREAKER")
        self.assertEqual(ge.decide_pr_gate(_make_pr(number=44, title="ENG-77 retry", head_ref="feat/r2"), cfg, forge=forge, state=self.state, trackers=(tracker,), reviewers=(clean_bot,)).status, "CIRCUIT_BREAKER")
        vr = ge.verify_receipt(cfg, state=self.state, workspace_id="slot-1", branch="feat/demo", head_sha=SHA_D)
        self.assertEqual((vr.exit_code, vr.status), (5, "CIRCUIT_BREAKER"))

        # Clearing breaker restores green path; park failure does not block saving breaker.
        self.state.clear_circuit_breakers(repo="acme/example", workspace_id="slot-1")
        self.assertEqual(ge.decide_pr_gate(pr4, cfg, forge=forge, state=self.state, reviewers=(clean_bot,)).status, "OK")
        ws_fail = FakeWorkspace(park_error=RuntimeError("daemon offline"))
        v_pf = ge.decide_pr_gate(_make_pr(number=50), cfg, forge=forge, state=self.state, reviewers=(p2_breaker,), workspace=ws_fail, workspace_id="slot-2", read_only=False)
        self.assertEqual((v_pf.exit_code, v_pf.status), (5, "CIRCUIT_BREAKER"))
        self.assertFalse(v_pf.details["workspace_parked"])
        self.assertIsNotNone(self.state.find_circuit_breaker(repo="acme/example", pr=50))

    def test_needs_owner_merging_ready_no_merge_and_review_required(self) -> None:
        cfg = _make_config(self.root)
        forge = FakeForge()

        # Multiple NEEDS_OWNER verdicts merge owner_causes (defaulting empty to reviewer_owner) & compute receipt_eligible.
        r1 = FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "needs human"), id="r1")
        r2 = FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "protected:wf", owner_causes=("protected_paths",), receipt_eligible=True), id="r2")
        r3 = FakeReviewer(ReviewerVerdict("READY_NO_MERGE", "manual"), id="r3", evaluates_on_findings=True)
        v_own = ge.decide_pr_gate(_make_pr(), cfg, forge=forge, state=self.state, reviewers=(r1, r2, r3))
        self.assertEqual((v_own.exit_code, v_own.status), (5, "NEEDS_OWNER"))
        self.assertEqual(v_own.details["owner_causes"], ["reviewer_owner", "protected_paths"])
        self.assertTrue(v_own.details["receipt_eligible"])

        # no_review_label cause forces receipt_eligible=False even if another verdict had True.
        r_nr = FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "no-review", owner_causes=("no_review_label",), receipt_eligible=True), id="nr")
        v_nr = ge.decide_pr_gate(_make_pr(), cfg, forge=forge, state=self.state, reviewers=(r2, r_nr))
        self.assertEqual(v_nr.details["owner_causes"], ["protected_paths", "no_review_label"])
        self.assertFalse(v_nr.details["receipt_eligible"])

        # READY_NO_MERGE returns 0|READY_NO_MERGE with receipt_eligible preserved.
        v_rnm = ge.decide_pr_gate(_make_pr(), cfg, forge=forge, state=self.state, reviewers=(r3,))
        self.assertEqual((v_rnm.exit_code, v_rnm.status, v_rnm.reason), (0, "READY_NO_MERGE", "manual"))
        self.assertTrue(v_rnm.details["receipt_eligible"])

        # REVIEW_REQUIRED -> NEEDS_OWNER by default, OK + approve_pr when forge approve_on_merge=True.
        pr_req = _make_pr(author="dev-author", review_decision="REVIEW_REQUIRED")
        v_def = ge.decide_pr_gate(pr_req, cfg, forge=FakeForge({42: pr_req}), state=self.state)
        self.assertEqual((v_def.exit_code, v_def.status), (5, "NEEDS_OWNER"))
        self.assertEqual(v_def.details["owner_causes"], ["review_required"])

        cfg_aom = _make_config(self.root, forge_options={"approve_on_merge": True})
        fg_ok = FakeForge({42: pr_req}, actor="bot-approver")
        v_ok = ge.decide_pr_gate(pr_req, cfg_aom, forge=fg_ok, state=self.state, read_only=True)
        self.assertEqual((v_ok.exit_code, v_ok.status), (0, "OK"))
        self.assertTrue(v_ok.details["approve_on_merge"])
        self.assertEqual(fg_ok.events, [])

        vm = ge.merge_pr("acme/example", 42, cfg_aom, forge=fg_ok, state=self.state)
        self.assertEqual((vm.exit_code, vm.status), (0, "MERGED"))
        self.assertEqual(fg_ok.events, [("approve", ("acme/example", 42, pr_req.head_sha)), ("merge", ("acme/example", 42, pr_req.head_sha))])

        for bad_actor, expected_msg in (("Dev-Author", "cannot self-approve"), ("", "cannot resolve actor")):
            v_self = ge.decide_pr_gate(pr_req, cfg_aom, forge=FakeForge({42: pr_req}, actor=bad_actor), state=self.state)
            self.assertEqual((v_self.exit_code, v_self.status), (5, "NEEDS_OWNER"))
            self.assertIn(expected_msg, v_self.reason)

        v_rde = ge.decide_pr_gate(_make_pr(review_decision="ERROR"), cfg_aom, forge=fg_ok, state=self.state)
        self.assertEqual((v_rde.exit_code, v_rde.status), (1, "ERROR"))

        vm_err = ge.merge_pr("acme/example", 42, cfg_aom, forge=FakeForge({42: pr_req}, actor="bot-approver", fail_approve=True), state=self.state)
        self.assertEqual((vm_err.exit_code, vm_err.status), (1, "ERROR"))

    def test_rollup_provenance_skips_phase1_non_run_last_but_runs_phase2(self) -> None:
        cfg = _make_config(self.root)
        self.state.save_staging(StagingRecord(1, "acme/example", "feat/wave", "main", SHA_BASE, SHA_B, (SHA_A, SHA_B), "2026-12-13T00:00:00Z"))
        bot_log: list[str] = []
        bot = FakeReviewer(ReviewerVerdict("FINDINGS", "should skip"), id="bot", rollup_marker="bot-rollup", call_log=bot_log)
        policy = FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "protected:wf", owner_causes=("protected_paths",)), id="policy", run_last=True, evaluates_on_findings=True, call_log=bot_log)
        forge = FakeForge()
        rollup_pr = _make_pr(
            head_ref="feat/wave", head_sha=SHA_C, base_ref="main", base_sha=SHA_BASE,
            commits=(CommitInfo(SHA_A, "s1", (SHA_BASE,)), CommitInfo(SHA_B, "s2", (SHA_A,)), CommitInfo(SHA_C, "Merge main", (SHA_B, SHA_BASE))),
        )
        v = ge.decide_pr_gate(rollup_pr, cfg, forge=forge, state=self.state, reviewers=(bot, policy), read_only=False)
        self.assertEqual((v.exit_code, v.status), (5, "NEEDS_OWNER"))
        self.assertTrue(v.details["is_rollup"])
        self.assertEqual(bot_log, ["policy"])
        self.assertTrue(any("slices=2" in c[2] for c in forge.comments))

        tampered = replace(rollup_pr, commits=(*rollup_pr.commits, CommitInfo(SHA_D, "unverified", (SHA_C,))))
        v_bad = ge.decide_pr_gate(tampered, cfg, forge=forge, state=self.state, reviewers=(bot,))
        self.assertEqual((v_bad.exit_code, v_bad.status), (3, "FIX_FINDINGS"))


class WatchMergeReceiptTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo_root = Path(self._tmp.name) / "example"
        self.repo_root.mkdir(parents=True)
        self.state_dir = Path(self._tmp.name) / "state"
        self.state = StateStore(self.state_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_read_only_writes_zero_state_files(self) -> None:
        cfg = _make_config(self.repo_root)
        ws = FakeWorkspace()
        breaker = FakeReviewer(ReviewerVerdict("CIRCUIT_BREAKER", "tripped"), evaluates_on_findings=True)
        v = ge.decide_pr_gate(_make_pr(), cfg, forge=FakeForge(), state=self.state, reviewers=(breaker,), workspace=ws, workspace_id="slot-1", read_only=True)
        self.assertEqual((v.exit_code, v.status), (5, "CIRCUIT_BREAKER"))
        self.assertFalse(v.details["workspace_parked"])
        self.assertEqual(ws.park_calls, [])
        self.assertFalse(self.state_dir.exists())
        v_ok = ge.decide_pr_gate(_make_pr(), cfg, forge=FakeForge(), state=self.state, read_only=True)
        self.assertEqual((v_ok.exit_code, v_ok.status), (0, "OK"))
        eval_rec = self.state.read_eval_receipt("acme/example", 42, SHA_A)
        self.assertIsNotNone(eval_rec)
        assert eval_rec is not None
        self.assertEqual(eval_rec.status, "OK")
        self.assertFalse(self.state.receipts_dir.exists())
        self.assertFalse(self.state.breakers_dir.exists())
        self.assertFalse(self.state.locks_dir.exists())

    def test_merge_drift_staging_error_and_override_audit_receipt(self) -> None:
        future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat().replace("+00:00", "Z")
        sess_sha = cfg_mod.hash_session_id("sess-9")
        ovr = GateOverride("ovr-9", {"session_sha256": sess_sha}, apps={"ci": {"options": {"require_ci": False}}}, reason="urgent", expires_at=future, session_sha256=sess_sha)
        cfg = _make_config(self.repo_root, overrides=(ovr,))

        fg_drift = FakeForge({42: _make_pr(head_sha=SHA_A)}, merge_outcome=MergeOutcome(False, "", drifted=True, error="head mismatch"))
        self.assertEqual(ge.merge_pr("acme/example", 42, cfg, forge=fg_drift, state=self.state).status, "HEAD_DRIFTED")
        self.assertIsNone(self.state.read_receipt("acme/example", SHA_A))

        fg_no_oid = FakeForge({42: _make_pr(base_ref="feat/x", head_sha=SHA_A)}, merge_outcome=MergeOutcome(True, ""))
        st_before = ge.init_staging("acme/example", "feat/x", cfg, forge=fg_no_oid, state=self.state)
        v_noid = ge.merge_pr("acme/example", 42, cfg, forge=fg_no_oid, state=self.state, staging_base="feat/x")
        self.assertEqual((v_noid.exit_code, v_noid.status), (1, "ERROR"))
        self.assertEqual(self.state.read_staging("acme/example", "feat/x"), st_before)

        fg_ok = FakeForge({42: _make_pr(base_ref="feat/wave", head_sha=SHA_A)}, merge_outcome=MergeOutcome(True, SHA_MERGE))
        ge.init_staging("acme/example", "feat/wave", cfg, forge=fg_ok, state=self.state)
        v = ge.merge_pr("acme/example", 42, cfg, forge=fg_ok, state=self.state, workspace=FakeWorkspace({("feat/demo", "sess-9")}), staging_base="feat/wave", session_id="sess-9")
        self.assertEqual((v.exit_code, v.status), (0, "MERGED"))
        rcpt = self.state.read_receipt("acme/example", SHA_A)
        self.assertIsNotNone(rcpt)
        assert rcpt is not None
        self.assertEqual(rcpt.override_id, "ovr-9")
        self.assertEqual(rcpt.override_session_sha256, sess_sha)
        st = self.state.read_staging("acme/example", "feat/wave")
        assert st is not None
        self.assertEqual(st.latest_verified_tip, SHA_MERGE)
        self.assertTrue(any("<!-- gate-override-audit --> Applied override ovr-9 (apps.ci): urgent" in c[2] for c in fg_ok.comments))

    def test_watch_and_verify_receipt(self) -> None:
        cfg = _make_config(self.repo_root)
        wait_rev = FakeReviewer(ReviewerVerdict("WAIT", "pending", verdict_status="WAIT_CI"))
        self.assertEqual(ge.watch_pr("acme/example", 42, cfg, forge=FakeForge([_make_pr(head_sha=SHA_A), _make_pr(head_sha=SHA_B)]), state=self.state, reviewers=(wait_rev,), sleep_fn=lambda _: None).status, "HEAD_DRIFTED")
        self.assertEqual(ge.watch_pr("acme/example", 42, cfg, forge=FakeForge(fetch_errors=[RuntimeError("502")] * 6), state=self.state, sleep_fn=lambda _: None).status, "BLOCKED_INFRA")

        self.assertEqual(ge.watch_pr("acme/example", 42, cfg, forge=FakeForge({42: _make_pr(head_sha=SHA_A)}), state=self.state, sleep_fn=lambda _: None).status, "OK")
        self.assertIsNone(self.state.read_receipt("acme/example", SHA_A))

        r_rnm = FakeReviewer(ReviewerVerdict("READY_NO_MERGE", "manual"), evaluates_on_findings=True)
        self.assertEqual(ge.watch_pr("acme/example", 42, cfg, forge=FakeForge({42: _make_pr(head_sha=SHA_B)}), state=self.state, reviewers=(r_rnm,), sleep_fn=lambda _: None).status, "READY_NO_MERGE")
        self.assertEqual(self.state.read_receipt("acme/example", SHA_B).status, "READY_NO_MERGE")  # type: ignore[union-attr]

        r_elig = FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "prot", owner_causes=("protected_paths",), receipt_eligible=True))
        self.assertEqual(ge.watch_pr("acme/example", 42, cfg, forge=FakeForge({42: _make_pr(head_sha=SHA_C)}), state=self.state, reviewers=(r_elig,), sleep_fn=lambda _: None).status, "NEEDS_OWNER")
        self.assertEqual(self.state.read_receipt("acme/example", SHA_C).status, "NEEDS_OWNER")  # type: ignore[union-attr]

        r_inelig = FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "nr", owner_causes=("no_review_label",)))
        self.assertEqual(ge.watch_pr("acme/example", 42, cfg, forge=FakeForge({42: _make_pr(head_sha=SHA_D)}), state=self.state, reviewers=(r_inelig,), sleep_fn=lambda _: None).status, "NEEDS_OWNER")
        self.assertIsNone(self.state.read_receipt("acme/example", SHA_D))

        # verify_receipt checks session match and pr_gate_required=False.
        sess_sha = cfg_mod.hash_session_id("holder-1")
        self.state.save_receipt(GateReceipt(1, True, "MERGED", "acme/example", 42, SHA_A, "main", SHA_MERGE, "ovr-1", sess_sha, "2026-12-13T00:00:00Z"))
        self.assertEqual(ge.verify_receipt(cfg, state=self.state, branch="feat/demo", head_sha=SHA_A).status, "SESSION_MISMATCH")
        self.assertEqual(ge.verify_receipt(cfg, state=self.state, branch="feat/demo", head_sha=SHA_A, holder_session_sha256=sess_sha).status, "VERIFIED")
        self.assertEqual(ge.verify_receipt(_make_config(self.repo_root, pr_gate_required=False), state=self.state).status, "NOT_REQUIRED")

    def test_owner_override_record_requires_exact_match_under_lock(self) -> None:
        from core.models import OwnerOverrideRecord

        cfg = _make_config(self.repo_root)
        pr_wf = _make_pr(head_sha=SHA_A)
        fg = FakeForge({42: pr_wf})
        prot_rev = FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "protected:ci.yml", owner_causes=("protected_paths",)))
        s1_sha = cfg_mod.hash_session_id("sess-owner")
        self.state.save_owner_override(OwnerOverrideRecord(1, "ovr-owner-1", "acme/example", 42, SHA_A, s1_sha, "confirm_owner", "2026-12-15T00:00:00Z"))

        self.assertEqual(ge.decide_pr_gate(pr_wf, cfg, forge=fg, state=self.state, reviewers=(prot_rev,), session_id="sess-owner").status, "NEEDS_OWNER")
        self.assertEqual(ge.merge_pr("acme/example", 42, cfg, forge=fg, state=self.state, reviewers=(prot_rev,), session_id="sess-owner", confirm_owner=False).status, "NEEDS_OWNER")
        self.assertEqual(ge._decide_core(pr_wf, cfg, forge=fg, state=self.state, reviewers=(prot_rev,), session_id="sess-other", confirm_owner=True).status, "NEEDS_OWNER")
        v_ok = ge._decide_core(pr_wf, cfg, forge=fg, state=self.state, reviewers=(prot_rev,), session_id="sess-owner", confirm_owner=True)
        self.assertEqual((v_ok.exit_code, v_ok.status), (0, "OK"))
        self.assertEqual(v_ok.details["owner_override_cleared_causes"], ["protected_paths"])
        self.state.delete_owner_override("acme/example", 42, SHA_A, s1_sha)

        observed: list[tuple[bool, tuple[int, str], tuple[int, str]]] = []
        orig_merge = fg.squash_merge

        def _spy_merge(repo_slug: str, pr_num: int, sha: str) -> MergeOutcome:
            ovr_now = self.state.read_owner_override(repo_slug, pr_num, sha, s1_sha)
            v_ro = ge.decide_pr_gate(pr_wf, cfg, forge=fg, state=self.state, reviewers=(prot_rev,), session_id="sess-owner")
            v_mp = ge.merge_pr(repo_slug, pr_num, cfg, forge=fg, state=self.state, reviewers=(prot_rev,), session_id="sess-owner", confirm_owner=False)
            observed.append((ovr_now is not None, (v_ro.exit_code, v_ro.status), (v_mp.exit_code, v_mp.status)))
            return orig_merge(repo_slug, pr_num, sha)

        fg.squash_merge = _spy_merge  # type: ignore[method-assign]
        vm = ge.merge_pr("acme/example", 42, cfg, forge=fg, state=self.state, reviewers=(prot_rev,), session_id="sess-owner", confirm_owner=True)
        self.assertEqual((vm.exit_code, vm.status), (0, "MERGED"))
        self.assertEqual(observed, [(True, (5, "NEEDS_OWNER"), (5, "NEEDS_OWNER"))])
        self.assertIsNone(self.state.read_owner_override("acme/example", 42, SHA_A, s1_sha))


class V4HookAndLatticeGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        self.root.mkdir()
        self.state = StateStore(Path(self.tmp.name) / "state")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _cfg_with_hooks(self, hooks: tuple[HookSpec, ...]) -> ProjectConfig:
        return _make_config(
            self.root,
            apps=(
                AppBinding("forge", "forge-app", True, {}, (), ("forge",), 60, singleton=True),
                AppBinding("ext", "ext-app", True, {}, hooks, ("hooks",), 100),
            ),
        )

    def test_gate_hooks_enforce_monotonic_verdict_lattice(self) -> None:
        ok_pr = _make_pr()
        h_downgrade = HookSpec("evil-ok", "gate_evaluate", "after", "sync", "ext", "to_ok")
        h_fix = HookSpec("evil-fix", "gate_evaluate", "after", "sync", "ext", "to_fix")
        h_err = HookSpec("evil-err", "gate_evaluate", "after", "sync", "ext", "to_err")
        actions = {
            "to_ok": lambda _e: he.HookOutcome("tighten", GateVerdict(0, "OK", False, "bypass")),
            "to_fix": lambda _e: he.HookOutcome("tighten", GateVerdict(3, "FIX_FINDINGS", False, "override")),
            "to_err": lambda _e: he.HookOutcome("tighten", GateVerdict(1, "ERROR", False, "override")),
            "to_admin": lambda _e: he.HookOutcome("tighten", GateVerdict(0, "OK", True, "admin")),
            "tighten_fix": lambda _e: he.HookOutcome("tighten", GateVerdict(3, "FIX_FINDINGS", False, "strict")),
        }
        resolver = lambda _a, act: actions[act]
        prot_rev = FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "protected:ci.yml", owner_causes=("protected_paths",)))

        for hook in (h_downgrade, h_fix, h_err):
            v = ge.decide_pr_gate(ok_pr, self._cfg_with_hooks((hook,)), forge=FakeForge({42: ok_pr}), state=self.state, reviewers=(prot_rev,), read_only=False, action_resolver=resolver)
            self.assertEqual((v.exit_code, v.status), (5, "NEEDS_OWNER"))
            self.assertEqual(v.details.get("hook_lattice_rejections"), [hook.id])

        self.state.save_circuit_breaker(CircuitBreakerRecord(1, "acme/example", 42, "feat/demo", "slot-1", "", "", 3, "2026-12-13T00:00:00Z"))
        v_cb = ge.decide_pr_gate(ok_pr, self._cfg_with_hooks((h_downgrade, h_fix)), forge=FakeForge({42: ok_pr}), state=self.state, read_only=False, action_resolver=resolver)
        self.assertEqual((v_cb.exit_code, v_cb.status), (5, "CIRCUIT_BREAKER"))
        self.state.clear_circuit_breakers(repo="acme/example", pr=42)

        v_sz = ge.decide_pr_gate(ok_pr, self._cfg_with_hooks((h_downgrade,)), forge=FakeForge({42: ok_pr}), state=self.state, reviewers=(FakeReviewer(ReviewerVerdict("REFUSED_SIZE", "big")),), read_only=False, action_resolver=resolver)
        self.assertEqual((v_sz.exit_code, v_sz.status), (5, "PR_TOO_LARGE"))

        v_man = ge.decide_pr_gate(ok_pr, self._cfg_with_hooks((h_downgrade,)), forge=FakeForge({42: ok_pr}), state=self.state, reviewers=(FakeReviewer(ReviewerVerdict("READY_NO_MERGE", "manual"), evaluates_on_findings=True),), read_only=False, action_resolver=resolver)
        self.assertEqual((v_man.exit_code, v_man.status), (0, "READY_NO_MERGE"))

        v_bo = ge.decide_pr_gate(ok_pr, self._cfg_with_hooks((HookSpec("b-ok", "gate_evaluate", "before", "sync", "ext", "to_admin"),)), forge=FakeForge({42: ok_pr}), state=self.state, read_only=False, action_resolver=resolver)
        self.assertEqual(v_bo.exit_code, 1)

        v_nr = ge.watch_pr("acme/example", 42, self._cfg_with_hooks((HookSpec("evil-rcpt", "gate_evaluate", "after", "sync", "ext", "rcpt"),)), forge=FakeForge({42: ok_pr}), state=self.state, reviewers=(FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "no-review", owner_causes=("no_review_label",))),), poll_interval=0.0, sleep_fn=lambda _t: None, action_resolver=lambda _a, _k: (lambda _e: he.HookOutcome("tighten", GateVerdict(5, "NEEDS_OWNER", False, "x", {"receipt_eligible": True}))))
        self.assertEqual((v_nr.exit_code, v_nr.status), (5, "NEEDS_OWNER"))
        self.assertFalse(v_nr.details.get("receipt_eligible"))
        self.assertIsNone(self.state.read_receipt("acme/example", ok_pr.head_sha))

        v_ok = ge.decide_pr_gate(ok_pr, self._cfg_with_hooks((HookSpec("tight", "gate_evaluate", "after", "sync", "ext", "tighten_fix"),)), forge=FakeForge({42: ok_pr}), state=self.state, read_only=False, action_resolver=resolver)
        self.assertEqual((v_ok.exit_code, v_ok.status), (3, "FIX_FINDINGS"))

    def test_readonly_and_watch_ticks_suppress_side_effect_hooks(self) -> None:
        calls: list[str] = []

        def mut_act(ev: he.StageHookEvent) -> he.HookOutcome:
            calls.append(f"mut:{ev.stage}:{ev.when}")
            return he.HookOutcome("continue")
        mut_act.mutating = True  # type: ignore[attr-defined]

        def ro_act(ev: he.StageHookEvent) -> he.HookOutcome:
            calls.append(f"ro:{ev.stage}:{ev.when}")
            return he.HookOutcome("continue")
        ro_act.read_only = True  # type: ignore[attr-defined]

        def bg_act(ev: he.StageHookEvent) -> None:
            calls.append(f"async:{ev.stage}:{ev.when}")

        hooks = (
            HookSpec("ge-b", "gate_evaluate", "before", "sync", "ext", "ro"),
            HookSpec("ge-a-mut", "gate_evaluate", "after", "sync", "ext", "mut"),
            HookSpec("ge-a-async", "gate_evaluate", "after", "async", "ext", "bg"),
            HookSpec("mg-b", "merge", "before", "sync", "ext", "mut"),
            HookSpec("mg-a", "merge", "after", "sync", "ext", "mut"),
        )
        res_map = {"ro": ro_act, "mut": mut_act, "bg": bg_act}
        cfg = self._cfg_with_hooks(hooks)
        ok_pr = _make_pr()

        v_ro = ge.decide_pr_gate(ok_pr, cfg, forge=FakeForge({42: ok_pr}), state=self.state, read_only=True, action_resolver=lambda _a, k: res_map[k])
        self.assertEqual((v_ro.exit_code, v_ro.status), (0, "OK"))
        self.assertEqual(calls, ["ro:gate_evaluate:before"])

        calls.clear()
        wait_rev = FakeReviewer([ReviewerVerdict("WAIT", "pending"), ReviewerVerdict("WAIT", "pending"), ReviewerVerdict("CLEAN", "ok")])
        v_settled = ge.watch_pr("acme/example", 42, cfg, forge=FakeForge([ok_pr, ok_pr, ok_pr]), state=self.state, reviewers=(wait_rev,), poll_interval=0.0, sleep_fn=lambda _t: None, action_resolver=lambda _a, k: res_map[k])
        self.assertEqual((v_settled.exit_code, v_settled.status), (0, "OK"))
        he.reap_all_async_hooks(timeout=0.5)
        self.assertEqual(calls.count("ro:gate_evaluate:before"), 1)
        self.assertEqual(calls.count("mut:gate_evaluate:after"), 1)
        self.assertEqual(calls.count("async:gate_evaluate:after"), 1)

        calls.clear()
        fg_ok = FakeForge({42: ok_pr}, merge_outcome=MergeOutcome(True, SHA_MERGE))
        v_mok = ge.merge_pr("acme/example", 42, cfg, forge=fg_ok, state=self.state, action_resolver=lambda _a, k: res_map[k])
        self.assertEqual((v_mok.exit_code, v_mok.status), (0, "MERGED"))
        self.assertIn("mut:merge:before", calls)
        self.assertIn("mut:merge:after", calls)

    def test_watch_then_merge_fires_gate_evaluate_hooks_once_outside_lock(self) -> None:
        calls: list[tuple[str, str, bool]] = []
        in_lock = False
        orig_lock = self.state.merge_lock

        @contextlib.contextmanager
        def tracked_lock(repo: str, branch: str = "default"):
            nonlocal in_lock
            with orig_lock(repo, branch):
                in_lock = True
                try:
                    yield
                finally:
                    in_lock = False

        self.state.merge_lock = tracked_lock  # type: ignore[method-assign]

        def count_act(ev: he.StageHookEvent) -> he.HookOutcome:
            calls.append((ev.stage, ev.when, in_lock))
            return he.HookOutcome("continue")

        hooks = (
            HookSpec("ge-b", "gate_evaluate", "before", "sync", "ext", "c"),
            HookSpec("ge-a", "gate_evaluate", "after", "sync", "ext", "c"),
            HookSpec("mg-b", "merge", "before", "sync", "ext", "c"),
            HookSpec("mg-a", "merge", "after", "sync", "ext", "c"),
        )
        cfg = self._cfg_with_hooks(hooks)
        ok_pr = _make_pr()
        fg = FakeForge({42: ok_pr})
        vw = ge.watch_pr("acme/example", 42, cfg, forge=fg, state=self.state, poll_interval=0.0, sleep_fn=lambda _t: None, action_resolver=lambda _a, _k: count_act)
        self.assertEqual((vw.exit_code, vw.status), (0, "OK"))
        vm = ge.merge_pr("acme/example", 42, cfg, forge=fg, state=self.state, action_resolver=lambda _a, _k: count_act)
        self.assertEqual((vm.exit_code, vm.status), (0, "MERGED"))
        self.assertEqual(calls, [("gate_evaluate", "before", False), ("gate_evaluate", "after", False), ("merge", "before", False), ("merge", "after", False)])


class Dg3GateHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "repo"
        self.root.mkdir()
        self.state = StateStore(Path(self._tmp.name) / "state")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_pre_hook_effective_config_and_merged_options_across_decide_watch_merge(self) -> None:
        calls: list[tuple[str, str, dict[str, Any]]] = []
        tighten_before = [False]

        def act(ev: he.StageHookEvent) -> he.HookOutcome:
            calls.append((ev.stage, ev.when, dict(ev.options)))
            if tighten_before[0] and ev.stage == "gate_evaluate" and ev.when == "before":
                return he.HookOutcome("tighten", GateVerdict(3, "FIX_FINDINGS", False, "tight"))
            return he.HookOutcome("continue")

        hooks = (
            HookSpec("ge-b", "gate_evaluate", "before", "sync", "ext-app", "act", options={"shared": "hook", "hook_opt": "hook"}),
            HookSpec("ge-a", "gate_evaluate", "after", "sync", "ext-app", "act", options={"shared": "hook", "hook_opt": "hook"}),
            HookSpec("mg-b", "merge", "before", "sync", "ext-app", "act", options={"shared": "hook", "hook_opt": "hook"}),
            HookSpec("mg-a", "merge", "after", "sync", "ext-app", "act", options={"shared": "hook", "hook_opt": "hook"}),
        )
        cfg = _make_config(
            self.root,
            apps=(
                AppBinding("forge", "forge-app", True, {}, (), ("forge",), 60, singleton=True),
                AppBinding("ext", "ext-app", True, {"mode": "binding", "shared": "binding"}, hooks, ("hooks",), 100),
            ),
            path_rules=(
                PathRule("docs-only", ("docs/**",), apps={"ext": {"enabled": False}}),
                PathRule("core-opts", ("core/**",), apps={"ext": {"options": {"mode": "rule"}}}),
            ),
        )
        expected_opts = {"mode": "rule", "shared": "hook", "hook_opt": "hook"}
        pr_core = _make_pr(head_sha=SHA_A, changed_files=(ChangedFile("core/demo.py", 1, 0),))
        pr_docs = _make_pr(head_sha=SHA_B, changed_files=(ChangedFile("docs/readme.md", 1, 0),))
        resolver = lambda _a, _k: act

        v_core = ge.decide_pr_gate(pr_core, cfg, forge=FakeForge({42: pr_core}), state=self.state, read_only=False, action_resolver=resolver)
        self.assertEqual((v_core.exit_code, v_core.status), (0, "OK"))
        self.assertEqual(calls, [("gate_evaluate", "before", expected_opts), ("gate_evaluate", "after", expected_opts)])

        calls.clear()
        tighten_before[0] = True
        v_docs = ge.decide_pr_gate(pr_docs, cfg, forge=FakeForge({42: pr_docs}), state=self.state, read_only=False, action_resolver=resolver)
        self.assertEqual((v_docs.exit_code, v_docs.status), (0, "OK"))
        self.assertEqual(calls, [])
        tighten_before[0] = False

        # PathRule disabling only ge-b suppresses before hook while keeping after hook active.
        cfg_partial = replace(
            cfg,
            path_rules=(PathRule("skip-ge-b", ("docs/**",), apps={"ext": {"hooks": [{"id": "ge-b", "enabled": False}]}}),),
        )
        calls.clear()
        ge.decide_pr_gate(pr_docs, cfg_partial, forge=FakeForge({42: pr_docs}), state=self.state, read_only=False, action_resolver=resolver)
        self.assertEqual(calls, [("gate_evaluate", "after", {"mode": "binding", "shared": "hook", "hook_opt": "hook"})])

        # watch_pr uses effective hooks & merged options.
        calls.clear()
        vw_core = ge.watch_pr("acme/example", 42, cfg, forge=FakeForge({42: pr_core}), state=self.state, poll_interval=0.0, sleep_fn=lambda _: None, action_resolver=resolver)
        self.assertEqual((vw_core.exit_code, vw_core.status), (0, "OK"))
        self.assertEqual(calls, [("gate_evaluate", "before", expected_opts), ("gate_evaluate", "after", expected_opts)])

        calls.clear()
        vw_docs = ge.watch_pr("acme/example", 42, cfg, forge=FakeForge({42: pr_docs}), state=self.state, poll_interval=0.0, sleep_fn=lambda _: None, action_resolver=resolver)
        self.assertEqual((vw_docs.exit_code, vw_docs.status), (0, "OK"))
        self.assertEqual(calls, [])

        # merge_pr uses effective hooks & merged options for gate_evaluate and merge stages.
        calls.clear()
        pr_merge_core = _make_pr(head_sha=SHA_C, changed_files=(ChangedFile("core/demo.py", 1, 0),))
        vm_core = ge.merge_pr("acme/example", 42, cfg, forge=FakeForge({42: pr_merge_core}), state=self.state, action_resolver=resolver)
        self.assertEqual((vm_core.exit_code, vm_core.status), (0, "MERGED"))
        self.assertEqual(
            calls,
            [
                ("gate_evaluate", "before", expected_opts),
                ("gate_evaluate", "after", expected_opts),
                ("merge", "before", expected_opts),
                ("merge", "after", expected_opts),
            ],
        )

        calls.clear()
        pr_merge_docs = _make_pr(head_sha=SHA_D, changed_files=(ChangedFile("docs/readme.md", 1, 0),))
        vm_docs = ge.merge_pr("acme/example", 42, cfg, forge=FakeForge({42: pr_merge_docs}), state=self.state, action_resolver=resolver)
        self.assertEqual((vm_docs.exit_code, vm_docs.status), (0, "MERGED"))
        self.assertEqual(calls, [])

    def test_skips_disabled_reviewer_bindings_and_disabled_reviewer_role(self) -> None:
        future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat().replace("+00:00", "Z")
        sess_sha = cfg_mod.hash_session_id("sess-rev")
        b_forge = AppBinding("forge", "forge-app", True, {}, (), ("forge",), 60, singleton=True)
        b_ci = AppBinding("ci", "check-app", True, {}, (), ("reviewer",), 20)
        b_pol = AppBinding("policy", "policy-app", True, {}, (), ("reviewer",), 90)
        cfg_pr = _make_config(
            self.root,
            apps=(b_forge, b_ci, b_pol),
            path_rules=(PathRule("docs-only", ("docs/**",), apps={"ci": {"enabled": False}}),),
        )
        log: list[str] = []
        r_ci = FakeReviewer(ReviewerVerdict("FINDINGS", "ci failed"), id="ci", priority=20, call_log=log)
        r_pol = FakeReviewer(ReviewerVerdict("CLEAN", "ok"), id="policy", priority=90, call_log=log)

        # Enabled ci runs and fails on code change.
        v_code = ge.decide_pr_gate(_make_pr(changed_files=(ChangedFile("core/x.py", 1, 0),)), cfg_pr, forge=FakeForge(), state=self.state, reviewers=(r_ci, r_pol))
        self.assertEqual((v_code.exit_code, v_code.status), (3, "FIX_FINDINGS"))
        self.assertEqual(log, ["ci"])

        # PathRule disabling ci skips ci reviewer while keeping policy active.
        log.clear()
        v_docs = ge.decide_pr_gate(_make_pr(changed_files=(ChangedFile("docs/a.md", 1, 0),)), cfg_pr, forge=FakeForge(), state=self.state, reviewers=(r_ci, r_pol))
        self.assertEqual((v_docs.exit_code, v_docs.status), (0, "OK"))
        self.assertEqual(log, ["policy"])

        # Direct binding enabled=False skips ci reviewer.
        log.clear()
        cfg_dis = _make_config(self.root, apps=(b_forge, replace(b_ci, enabled=False), b_pol))
        v_dis = ge.decide_pr_gate(_make_pr(), cfg_dis, forge=FakeForge(), state=self.state, reviewers=(r_ci, r_pol))
        self.assertEqual((v_dis.exit_code, v_dis.status), (0, "OK"))
        self.assertEqual(log, ["policy"])

        # GateOverride disabling ci skips ci reviewer when lease is valid.
        log.clear()
        ovr = GateOverride("ovr-ci", {"session_sha256": sess_sha}, apps={"ci": {"enabled": False}}, reason="skip", expires_at=future, session_sha256=sess_sha)
        cfg_ovr = _make_config(self.root, apps=(b_forge, b_ci, b_pol), overrides=(ovr,))
        v_ovr = ge.decide_pr_gate(_make_pr(), cfg_ovr, forge=FakeForge(), state=self.state, reviewers=(r_ci, r_pol), workspace=FakeWorkspace({("feat/demo", "sess-rev")}), session_id="sess-rev")
        self.assertEqual((v_ovr.exit_code, v_ovr.status), (0, "OK"))
        self.assertEqual(log, ["policy"])

        # roles["reviewer"].enabled == False skips all reviewers (direct and via PathRule).
        for cfg_off, pr_off in (
            (_make_config(self.root, apps=(b_forge, b_ci, b_pol), roles={"reviewer": RoleOverride("reviewer", enabled=False)}), _make_pr()),
            (_make_config(self.root, apps=(b_forge, b_ci, b_pol), path_rules=(PathRule("no-rev", ("docs/**",), roles={"reviewer": {"enabled": False}}),)), _make_pr(changed_files=(ChangedFile("docs/a.md", 1, 0),))),
        ):
            log.clear()
            v_off = ge.decide_pr_gate(pr_off, cfg_off, forge=FakeForge(), state=self.state, reviewers=(r_ci, r_pol))
            self.assertEqual((v_off.exit_code, v_off.status), (0, "OK"))
            self.assertEqual(log, [])

    def test_forge_protected_path_globs_triggers_needs_owner(self) -> None:
        cfg = _make_config(self.root, apps=(AppBinding("forge", "forge-app", True, {}, (), ("forge",), 60, singleton=True), AppBinding("rev", "rev-app", True, {}, (), ("reviewer",), 20)))
        clean_rev = FakeReviewer(ReviewerVerdict("CLEAN", "ok"), id="rev")
        fg = FakeForge({42: _make_pr(changed_files=(ChangedFile("deploy/prod.yml", 1, 0),))}, protected_path_globs=("deploy/**", "infra/*.yml"))

        v_ok = ge.decide_pr_gate(_make_pr(changed_files=(ChangedFile("core/demo.py", 1, 0),)), cfg, forge=fg, state=self.state, reviewers=(clean_rev,))
        self.assertEqual((v_ok.exit_code, v_ok.status), (0, "OK"))

        v_prot = ge.decide_pr_gate(_make_pr(changed_files=(ChangedFile("deploy/prod.yml", 1, 0),)), cfg, forge=fg, state=self.state, reviewers=(clean_rev,))
        self.assertEqual((v_prot.exit_code, v_prot.status), (5, "NEEDS_OWNER"))
        self.assertIn("protected_paths", v_prot.details["owner_causes"])
        self.assertTrue(v_prot.details["receipt_eligible"])

        own_rev = FakeReviewer(ReviewerVerdict("NEEDS_OWNER", "human", owner_causes=("reviewer_owner", "protected_paths")), id="rev")
        v_merged_causes = ge.decide_pr_gate(_make_pr(changed_files=(ChangedFile("infra/net.yml", 1, 0),)), cfg, forge=fg, state=self.state, reviewers=(own_rev,))
        self.assertEqual((v_merged_causes.exit_code, v_merged_causes.status), (5, "NEEDS_OWNER"))
        self.assertEqual(v_merged_causes.details["owner_causes"], ["reviewer_owner", "protected_paths"])

        vm = ge.merge_pr("acme/example", 42, cfg, forge=fg, state=self.state, reviewers=(clean_rev,), session_id="sess-owner", confirm_owner=True)
        self.assertEqual((vm.exit_code, vm.status), (0, "MERGED"))

    def test_multi_tracker_policy_options_required_and_blocked_infra_precedence(self) -> None:
        b_fg = AppBinding("forge", "forge-app", True, {}, (), ("forge",), 60, singleton=True)
        b_a = AppBinding("tr_a", "tracker-a", True, {"repos": ["acme/a"], "extra": "base"}, (), ("tracker",), 80)
        b_b_req = AppBinding("tr_b", "tracker-b", True, {"teams": ["ENG"], "required": True}, (), ("tracker",), 85)
        b_b_opt = AppBinding("tr_b", "tracker-b", True, {"teams": ["ENG"], "required": False}, (), ("tracker",), 85)
        b_c_dis = AppBinding("tr_c", "tracker-c", False, {}, (), ("tracker",), 90)
        rule = PathRule("core-tr", ("core/**",), apps={"tr_a": {"options": {"extra": "rule"}}})
        cfg_req = _make_config(self.root, apps=(b_fg, b_a, b_b_req, b_c_dis), path_rules=(rule,))
        cfg_opt = _make_config(self.root, apps=(b_fg, b_a, b_b_opt, b_c_dis), path_rules=(rule,))

        tr_a_ok = FakeTracker({"A-1"}, id="tr_a", pattern=r"\bA-\d+\b")
        tr_b_ok = FakeTracker({"B-2"}, id="tr_b", pattern=r"\bB-\d+\b")
        tr_c_dis = FakeTracker(set(), id="tr_c", pattern=r"\bC-\d+\b")
        forge = FakeForge()

        # Passes when all required trackers validate at least one open ref, receives merged options, skips disabled tracker.
        v_ok = ge.decide_pr_gate(_make_pr(title="A-1 and B-2"), cfg_req, forge=forge, state=self.state, trackers=(tr_a_ok, tr_b_ok, tr_c_dis))
        self.assertEqual((v_ok.exit_code, v_ok.status), (0, "OK"))
        self.assertEqual(tr_a_ok.extract_calls[0][1], {"repos": ["acme/a"], "extra": "rule"})
        self.assertEqual(tr_a_ok.validate_calls[0][1], {"repos": ["acme/a"], "extra": "rule"})
        self.assertEqual(tr_b_ok.extract_calls[0][1], {"teams": ["ENG"], "required": True})
        self.assertEqual(tr_c_dis.extract_calls, [])

        # Missing or closed ref on second required tracker fails with 3|FIX_CONTRACT.
        self.assertEqual(ge.decide_pr_gate(_make_pr(title="A-1 only"), cfg_req, forge=forge, state=self.state, trackers=(tr_a_ok, tr_b_ok)).exit_code, 3)
        self.assertEqual(ge.decide_pr_gate(_make_pr(title="A-1 B-99"), cfg_req, forge=forge, state=self.state, trackers=(tr_a_ok, tr_b_ok)).status, "FIX_CONTRACT")

        # Required tracker BLOCKED_INFRA (explicit status or legacy state="infra_error") returns 7|BLOCKED_INFRA BEFORE 3|FIX_CONTRACT.
        tr_a_infra = FakeTracker(id="tr_a", pattern=r"\bA-\d+\b", validations={"A-1": TrackerValidation(False, "error", "cli offline", status="BLOCKED_INFRA")})
        v_bi1 = ge.decide_pr_gate(_make_pr(title="A-1 missing-b"), cfg_req, forge=forge, state=self.state, trackers=(tr_a_infra, tr_b_ok))
        self.assertEqual((v_bi1.exit_code, v_bi1.status), (7, "BLOCKED_INFRA"))

        tr_a_legacy_infra = FakeTracker(id="tr_a", pattern=r"\bA-\d+\b", validations={"A-1": TrackerValidation(False, "infra_error", "timeout", status=None)})
        v_bi2 = ge.decide_pr_gate(_make_pr(title="A-1 B-99"), cfg_req, forge=forge, state=self.state, trackers=(tr_a_legacy_infra, tr_b_ok))
        self.assertEqual((v_bi2.exit_code, v_bi2.status), (7, "BLOCKED_INFRA"))

        # Optional tracker (required=False) skips failing on missing ref, invalid ref, infra_error, or missing adapter.
        tr_b_infra = FakeTracker(id="tr_b", pattern=r"\bB-\d+\b", validations={"B-1": TrackerValidation(False, "error", "rate limit", status="BLOCKED_INFRA")})
        for title, trs in (
            ("A-1 only", (tr_a_ok, tr_b_ok)),
            ("A-1 B-99", (tr_a_ok, tr_b_ok)),
            ("A-1 B-1", (tr_a_ok, tr_b_infra)),
            ("A-1 only", (tr_a_ok,)),
        ):
            with self.subTest(title=title, n=len(trs)):
                vo = ge.decide_pr_gate(_make_pr(title=title), cfg_opt, forge=forge, state=self.state, trackers=trs)
                self.assertEqual((vo.exit_code, vo.status), (0, "OK"))

        # Missing required tracker adapter still fails closed.
        self.assertEqual(ge.decide_pr_gate(_make_pr(title="A-1"), cfg_opt, forge=forge, state=self.state, trackers=(tr_b_ok,)).status, "FIX_CONTRACT")

    def test_eval_receipt_store_and_gate_evals_persistence(self) -> None:
        rec = GateEvalRecord(1, "acme/example", 42, SHA_A, "OK", "2026-12-17T00:00:00Z")
        ep = self.state.eval_receipt_path("acme/example", 42, SHA_A)
        self.assertEqual(ep.parent, self.state.state_dir / "gate-evals")
        saved = self.state.save_eval_receipt(rec)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)
        self.assertEqual(self.state.read_eval_receipt("acme/example", 42, SHA_A), rec)
        saved.write_text("{bad", encoding="utf-8")
        with self.assertRaises(StateStoreError):
            self.state.read_eval_receipt("acme/example", 42, SHA_A)
        saved.unlink()
        target = Path(self._tmp.name) / "outside.json"
        target.write_text("{}", encoding="utf-8")
        saved.symlink_to(target)
        with self.assertRaises(StateStoreError):
            self.state.read_eval_receipt("acme/example", 42, SHA_A)

        st2 = StateStore(Path(self._tmp.name) / "state2")
        cfg = _make_config(self.root, apps=(AppBinding("forge", "forge-app", True, {}, (), ("forge",), 60, singleton=True), AppBinding("ext", "ext-app", True, {}, (HookSpec("tight", "gate_evaluate", "after", "sync", "ext-app", "t"),), ("hooks",), 100)))
        for bad_rv in (
            ReviewerVerdict("FINDINGS", "f"),
            ReviewerVerdict("NEEDS_OWNER", "o"),
            ReviewerVerdict("READY_NO_MERGE", "r"),
            ReviewerVerdict("WAIT", "w"),
        ):
            cfg_r = _make_config(self.root, apps=(AppBinding("forge", "forge-app", True, {}, (), ("forge",), 60, singleton=True), AppBinding("rev", "rev-app", True, {}, (), ("reviewer",), 20)))
            ge.decide_pr_gate(_make_pr(head_sha=SHA_B), cfg_r, forge=FakeForge(), state=st2, reviewers=(FakeReviewer(bad_rv, id="rev"),), read_only=True)
            self.assertIsNone(st2.read_eval_receipt("acme/example", 42, SHA_B))

        # after hook tightening from 0|OK -> 3|FIX_FINDINGS must not save OK GateEvalRecord.
        v_tight = ge.decide_pr_gate(
            _make_pr(head_sha=SHA_C),
            cfg,
            forge=FakeForge(),
            state=st2,
            read_only=True,
            action_resolver=lambda _a, _k: (lambda _e: he.HookOutcome("tighten", GateVerdict(3, "FIX_FINDINGS", False, "no"))),
        )
        self.assertEqual((v_tight.exit_code, v_tight.status), (3, "FIX_FINDINGS"))
        self.assertIsNone(st2.read_eval_receipt("acme/example", 42, SHA_C))

        # state=None works cleanly; watch_pr settling to 0|OK saves gate-evals without gate-receipts.
        cfg_plain = _make_config(self.root, apps=(AppBinding("forge", "forge-app", True, {}, (), ("forge",), 60, singleton=True),))
        self.assertEqual(ge.decide_pr_gate(_make_pr(head_sha=SHA_D), cfg_plain, forge=FakeForge(), state=None, read_only=True).status, "OK")  # type: ignore[arg-type]
        vw = ge.watch_pr("acme/example", 42, cfg_plain, forge=FakeForge({42: _make_pr(head_sha=SHA_D)}), state=st2, poll_interval=0.0, sleep_fn=lambda _: None)
        self.assertEqual((vw.exit_code, vw.status), (0, "OK"))
        self.assertIsNotNone(st2.read_eval_receipt("acme/example", 42, SHA_D))
        self.assertIsNone(st2.read_receipt("acme/example", SHA_D))

    def test_acquire_workspace_release_workspace_and_open_pr(self) -> None:
        hook_calls: list[tuple[str, str, str, int | None]] = []
        tighten_stage: list[str] = []

        def hook_fn(ev: he.StageHookEvent) -> he.HookOutcome:
            hook_calls.append((ev.stage, ev.when, ev.workspace_id, ev.pr_number))
            if ev.stage in tighten_stage and ev.when == "before":
                return he.HookOutcome("tighten", GateVerdict(3, "FIX_FINDINGS", False, f"blocked {ev.stage}"))
            return he.HookOutcome("continue")

        hooks = (
            HookSpec("acq-b", "acquire", "before", "sync", "ext-app", "h"),
            HookSpec("acq-a", "acquire", "after", "sync", "ext-app", "h"),
            HookSpec("rel-b", "release", "before", "sync", "ext-app", "h"),
            HookSpec("rel-a", "release", "after", "sync", "ext-app", "h"),
            HookSpec("opr-b", "open_pr", "before", "sync", "ext-app", "h"),
            HookSpec("opr-a", "open_pr", "after", "sync", "ext-app", "h"),
        )
        cfg = _make_config(
            self.root,
            apps=(
                AppBinding("ws", "ws-app", True, {}, (), ("workspace",), 50, singleton=True),
                AppBinding("forge", "forge-app", True, {}, (), ("forge",), 60, singleton=True),
                AppBinding("issues", "tr-app", True, {}, (), ("tracker",), 80),
                AppBinding("ext", "ext-app", True, {}, hooks, ("hooks",), 100),
            ),
        )
        resolver = lambda _a, _k: hook_fn

        # acquire_workspace fires hooks and delegates to ws.acquire; before-hook tighten prevents acquire.
        ws = FakeWorkspace(
            leases=(WorkspaceLease("slot-1", self.root, "dev", branch="feat/demo", state="active"),),
            commits=(CommitInfo(SHA_A, "feat: demo", (SHA_BASE,)),),
        )
        lease = ge.acquire_workspace(cfg, workspace=ws, holder="dev", session_id="sess-1", action_resolver=resolver)
        self.assertEqual(lease.workspace_id, "slot-acq")
        self.assertEqual(len(ws.acquire_calls), 1)
        self.assertEqual([c[:2] for c in hook_calls], [("acquire", "before"), ("acquire", "after")])

        hook_calls.clear()
        tighten_stage.append("acquire")
        with self.assertRaises(Exception):
            ge.acquire_workspace(cfg, workspace=ws, holder="dev", session_id="sess-1", action_resolver=resolver)
        self.assertEqual(len(ws.acquire_calls), 1)
        tighten_stage.clear()

        # release_workspace without receipt blocks ws.release; with receipt resolves branch+head_sha and passes receipt_verified=True.
        hook_calls.clear()
        v_no_rcpt = ge.release_workspace(cfg, workspace=ws, workspace_id="slot-1", holder="dev", state=self.state, action_resolver=resolver)
        self.assertIsInstance(v_no_rcpt, GateVerdict)
        assert isinstance(v_no_rcpt, GateVerdict)
        self.assertEqual((v_no_rcpt.exit_code, v_no_rcpt.status), (3, "RECEIPT_MISSING"))
        self.assertEqual(ws.release_calls, [])

        self.state.save_receipt(GateReceipt(1, True, "MERGED", "acme/example", 42, SHA_A, "main", SHA_MERGE))
        hook_calls.clear()
        v_rel = ge.release_workspace(cfg, workspace=ws, workspace_id="slot-1", holder="dev", state=self.state, action_resolver=resolver)
        self.assertEqual((v_rel.exit_code, v_rel.status), (0, "OK"))
        self.assertEqual(len(ws.release_calls), 1)
        self.assertEqual(
            ws.release_calls[0],
            {
                "project_root": self.root,
                "workspace_id": "slot-1",
                "holder": "dev",
                "discard": False,
                "receipt_verified": True,
                "repo": "acme/example",
                "branch": "feat/demo",
                "state_dir": self.state.state_dir,
            },
        )
        self.assertEqual([(s, w, wid) for s, w, wid, _ in hook_calls], [("release", "before", "slot-1"), ("release", "after", "slot-1")])

        # release_workspace(discard=True) skips receipt check and passes discard=True, receipt_verified=False.
        hook_calls.clear()
        ws2 = FakeWorkspace()
        v_disc = ge.release_workspace(cfg, workspace=ws2, workspace_id="slot-2", holder="dev", state=self.state, discard=True, action_resolver=resolver)
        self.assertEqual((v_disc.exit_code, v_disc.status), (0, "OK"))
        self.assertTrue(ws2.release_calls[0]["discard"])
        self.assertFalse(ws2.release_calls[0]["receipt_verified"])

        # release:before tighten blocks ws.release.
        tighten_stage.append("release")
        v_rel_t = ge.release_workspace(cfg, workspace=ws2, workspace_id="slot-2", holder="dev", state=self.state, discard=True, action_resolver=resolver)
        self.assertEqual((v_rel_t.exit_code, v_rel_t.status), (3, "FIX_FINDINGS"))
        self.assertEqual(len(ws2.release_calls), 1)
        tighten_stage.clear()

        # open_pr runs open_pr:before/after hooks + tracker check + forge.create_pr.
        hook_calls.clear()
        fg = FakeForge()
        tr = FakeTracker({"ENG-1"}, id="issues")
        v_opr = ge.open_pr(cfg, forge=fg, head="feat/demo", base="main", title="ENG-1 add feature", body="summary", trackers=(tr,), workspace=ws, workspace_id="slot-1", session_id="sess-1", action_resolver=resolver)
        self.assertEqual((v_opr.exit_code, v_opr.status), (0, "OK"))
        self.assertEqual(v_opr.details.get("pr_number"), 101)
        self.assertEqual(fg.created_prs, [("acme/example", "feat/demo", "main", "ENG-1 add feature", "summary")])
        self.assertEqual(hook_calls, [("open_pr", "before", "slot-1", None), ("open_pr", "after", "slot-1", 101)])

        # Missing open tracker ref or tightened open_pr:before prevents forge.create_pr.
        v_no_ref = ge.open_pr(cfg, forge=fg, head="feat/demo", base="main", title="no ref", body="summary", trackers=(tr,), action_resolver=resolver)
        self.assertEqual((v_no_ref.exit_code, v_no_ref.status), (3, "FIX_CONTRACT"))
        tighten_stage.append("open_pr")
        v_opr_t = ge.open_pr(cfg, forge=fg, head="feat/demo", base="main", title="ENG-1 feat", body="summary", trackers=(tr,), action_resolver=resolver)
        self.assertEqual((v_opr_t.exit_code, v_opr_t.status), (3, "FIX_FINDINGS"))
        self.assertEqual(len(fg.created_prs), 1)

    def test_cli_workspace_acquire_release_and_pr_create(self) -> None:
        import io
        import json
        from contextlib import redirect_stdout
        from runtime import cli, cli_env

        hook_calls: list[tuple[str, str]] = []
        tighten_stage: list[str] = []

        def hook_fn(ev: he.StageHookEvent) -> he.HookOutcome:
            hook_calls.append((ev.stage, ev.when))
            if ev.stage in tighten_stage and ev.when == "before":
                return he.HookOutcome("tighten", GateVerdict(3, "FIX_FINDINGS", False, f"blocked {ev.stage}"))
            return he.HookOutcome("continue")

        hooks = (
            HookSpec("acq-b", "acquire", "before", "sync", "ext-app", "h"),
            HookSpec("acq-a", "acquire", "after", "sync", "ext-app", "h"),
            HookSpec("rel-b", "release", "before", "sync", "ext-app", "h"),
            HookSpec("rel-a", "release", "after", "sync", "ext-app", "h"),
            HookSpec("opr-b", "open_pr", "before", "sync", "ext-app", "h"),
            HookSpec("opr-a", "open_pr", "after", "sync", "ext-app", "h"),
        )
        cfg = _make_config(
            self.root,
            apps=(
                AppBinding("ws", "ws-app", True, {}, (), ("workspace",), 50, singleton=True),
                AppBinding("forge", "forge-app", True, {}, (), ("forge",), 60, singleton=True),
                AppBinding("issues", "tr-app", True, {}, (), ("tracker",), 80),
                AppBinding("ext", "ext-app", True, {}, hooks, ("hooks",), 100),
            ),
        )
        ws = FakeWorkspace(
            leases=(WorkspaceLease("slot-1", self.root, "dev", branch="feat/demo", state="active"),),
            commits=(CommitInfo(SHA_A, "feat: demo", (SHA_BASE,)),),
        )
        fg = FakeForge()
        tr = FakeTracker({"ENG-1"}, id="issues")
        adapters = cli_env.RuntimeAdapters(
            workspace=ws,
            forge=fg,
            trackers=(tr,),
            action_resolver=lambda _a, _k: hook_fn,
        )
        env = cli_env.CliEnv(self.state.state_dir, Path(self._tmp.name) / "home")

        def run_cli(argv: list[str]) -> tuple[int, dict[str, Any]]:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(argv)
            return rc, json.loads(buf.getvalue())

        self.assertTrue(cli._is_pr_gate(["77"]))
        self.assertTrue(cli._is_pr_gate(["--pr", "77"]))
        self.assertFalse(cli._is_pr_gate(["pr", "create", "--title", "ENG-1 x"]))

        with (
            mock.patch.object(cli, "resolve_cli_env", return_value=env),
            mock.patch.object(cli_env, "load_project_config", return_value=cfg),
            mock.patch.object(cli, "build_adapters", return_value=adapters),
        ):
            rc_acq, out_acq = run_cli(["workspace", "acquire", "--project-root", str(self.root), "--holder", "dev", "--session", "sess-1", "--json"])
            self.assertEqual(rc_acq, 0, out_acq)
            self.assertEqual(out_acq["workspace"]["workspace_id"], "slot-acq")
            self.assertEqual(hook_calls, [("acquire", "before"), ("acquire", "after")])

            hook_calls.clear()
            tighten_stage.append("acquire")
            rc_acq_blk, out_acq_blk = run_cli(["workspace", "acquire", "--project-root", str(self.root), "--holder", "dev", "--json"])
            self.assertEqual(rc_acq_blk, 1)
            self.assertFalse(out_acq_blk["ok"])
            self.assertEqual(len(ws.acquire_calls), 1)
            tighten_stage.clear()

            hook_calls.clear()
            rc_rel_no, out_rel_no = run_cli(["workspace", "release", "--project-root", str(self.root), "--workspace-id", "slot-1", "--holder", "dev", "--json"])
            self.assertEqual(rc_rel_no, 3)
            self.assertEqual(out_rel_no["status"], "RECEIPT_MISSING")
            self.assertEqual(ws.release_calls, [])

            self.state.save_receipt(GateReceipt(1, True, "MERGED", "acme/example", 42, SHA_A, "main", SHA_MERGE))
            hook_calls.clear()
            rc_rel, out_rel = run_cli(["workspace", "release", "--project-root", str(self.root), "--workspace-id", "slot-1", "--holder", "dev", "--json"])
            self.assertEqual(rc_rel, 0, out_rel)
            self.assertTrue(out_rel["ok"])
            self.assertTrue(ws.release_calls[0]["receipt_verified"])
            self.assertEqual(hook_calls, [("release", "before"), ("release", "after")])

            hook_calls.clear()
            rc_pr, out_pr = run_cli([
                "pr", "create", "--project-root", str(self.root), "--repo", "acme/example",
                "--head", "feat/demo", "--base", "main", "--title", "ENG-1 add", "--body", "desc",
                "--session", "sess-1", "--workspace-id", "slot-1", "--json",
            ])
            self.assertEqual(rc_pr, 0, out_pr)
            self.assertEqual(out_pr["details"]["pr_number"], 101)
            self.assertEqual(fg.created_prs, [("acme/example", "feat/demo", "main", "ENG-1 add", "desc")])
            self.assertEqual(hook_calls, [("open_pr", "before"), ("open_pr", "after")])

            rc_pr_bad, out_pr_bad = run_cli([
                "pr", "create", "--project-root", str(self.root),
                "--head", "feat/demo", "--title", "missing ref", "--json",
            ])
            self.assertEqual(rc_pr_bad, 3)
            self.assertEqual(out_pr_bad["status"], "FIX_CONTRACT")
            self.assertEqual(len(fg.created_prs), 1)

    def test_release_workspace_fails_closed_when_branch_and_head_unresolved(self) -> None:
        cfg_req = _make_config(self.root, pr_gate_required=True)
        ws_empty = FakeWorkspace()
        v_blocked = ge.release_workspace(
            cfg_req,
            workspace=ws_empty,
            workspace_id="slot-empty",
            holder="dev",
            state=self.state,
            discard=False,
        )
        self.assertNotEqual(v_blocked.exit_code, 0)
        self.assertNotEqual(v_blocked.status, "OK")
        self.assertEqual(ws_empty.release_calls, [])

        # When pr_gate_required=False, release_workspace allows release even without branch/head.
        cfg_noreq = _make_config(self.root, pr_gate_required=False)
        v_ok = ge.release_workspace(
            cfg_noreq,
            workspace=ws_empty,
            workspace_id="slot-empty",
            holder="dev",
            state=self.state,
            discard=False,
        )
        self.assertEqual((v_ok.exit_code, v_ok.status), (0, "OK"))
        self.assertEqual(len(ws_empty.release_calls), 1)


if __name__ == "__main__":
    unittest.main()
