"""Protocol contracts for the five adapter axes and subagent runner."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from core.models import (
    ChangedFile,
    CommandGuardRule,
    CommitInfo,
    ExecResult,
    MergeOutcome,
    PRSnapshot,
    PlanTicketMapping,
    ReviewEvalContext,
    ReviewerVerdict,
    TaskNode,
    TaskRef,
    TrackerValidation,
    WorkspaceLease,
)


@runtime_checkable
class WorkspacePort(Protocol):
    """Isolated workspace lifecycle, filesystem access, and command execution."""

    def resolve_project_root(self, raw_path: str) -> Path: ...

    def acquire(
        self,
        project_root: Path,
        holder: str,
        session_id: str | None = None,
        **options: Any,
    ) -> WorkspaceLease: ...

    def resume(
        self,
        project_root: Path,
        workspace_id: str,
        holder: str,
        session_id: str | None = None,
    ) -> WorkspaceLease: ...

    def status(
        self, project_root: Path, workspace_id: str | None = None
    ) -> Sequence[WorkspaceLease]: ...

    def verify_session_lease(
        self, project_root: Path, head_ref: str, session_id: str
    ) -> bool: ...

    def exec(
        self,
        project_root: Path,
        workspace_id: str,
        command: Sequence[str],
        *,
        cwd: str | None = None,
        timeout: int | None = None,
    ) -> ExecResult: ...

    def fs_read(
        self,
        project_root: Path,
        workspace_id: str,
        path: str,
        *,
        offset_line: int = 1,
        limit_lines: int = 400,
    ) -> dict[str, Any]: ...

    def fs_grep(
        self,
        project_root: Path,
        workspace_id: str,
        pattern: str,
        *,
        path: str | None = None,
    ) -> dict[str, Any]: ...

    def fs_glob(
        self, project_root: Path, workspace_id: str, pattern: str
    ) -> dict[str, Any]: ...

    def fs_diff(
        self, project_root: Path, workspace_id: str, *, base_ref: str | None = None
    ) -> dict[str, Any]: ...

    def fs_write(
        self,
        project_root: Path,
        workspace_id: str,
        path: str,
        content: str,
        *,
        expected_sha256: str | None = None,
    ) -> dict[str, Any]: ...

    def fs_edit(
        self,
        project_root: Path,
        workspace_id: str,
        path: str,
        edits: Sequence[Mapping[str, str]],
        *,
        expected_sha256: str | None = None,
    ) -> dict[str, Any]: ...

    def commit_log(
        self, project_root: Path, workspace_id: str, *, base_ref: str | None = None
    ) -> Sequence[CommitInfo]: ...

    def compare_commits(
        self, project_root: Path, workspace_id: str, base_oid: str, head_oid: str
    ) -> Sequence[ChangedFile]: ...

    def fetch(
        self, project_root: Path, workspace_id: str, ref: str, *, remote: str = "origin"
    ) -> None: ...

    def checkout(
        self,
        project_root: Path,
        workspace_id: str,
        branch: str,
        *,
        start_point: str | None = None,
        create: bool = False,
    ) -> None: ...

    def is_ancestor(
        self,
        project_root: Path,
        workspace_id: str,
        ancestor_ref: str,
        descendant_ref: str = "HEAD",
    ) -> bool: ...

    def rebase(
        self, project_root: Path, workspace_id: str, onto_ref: str
    ) -> ExecResult: ...

    def push(
        self,
        project_root: Path,
        workspace_id: str,
        branch: str,
        *,
        remote: str = "origin",
        force_with_lease: bool = False,
    ) -> None: ...

    def park(
        self,
        project_root: Path,
        workspace_id: str,
        holder: str,
        reason: str | None = None,
    ) -> WorkspaceLease: ...

    def release(
        self,
        project_root: Path,
        workspace_id: str,
        holder: str,
        discard: bool = False,
    ) -> None: ...

    def guard_rules(self) -> Sequence[CommandGuardRule]: ...

    def writable_roots(self, project_root: Path) -> Sequence[Path]:
        return ()


@runtime_checkable
class ForgePort(Protocol):
    """Source forge metadata, branch management, and merge operations."""

    def fetch_pr_snapshot(self, repo: str, pr_number: int) -> PRSnapshot: ...

    def find_open_prs_by_head(self, repo: str, head_ref: str) -> Sequence[PRSnapshot]: ...

    def compare_commits(
        self, repo: str, base_oid: str, head_oid: str
    ) -> Sequence[ChangedFile]: ...

    def ensure_remote_branch(self, repo: str, branch: str, from_ref: str) -> str: ...

    def post_comment(self, repo: str, pr_number: int, body: str) -> None: ...

    def current_actor(self) -> str: ...

    def approve_pr(
        self, repo: str, pr_number: int, head_sha: str, body: str = ""
    ) -> None: ...

    def squash_merge(
        self, repo: str, pr_number: int, expected_head_sha: str
    ) -> MergeOutcome: ...

    def guard_rules(self) -> Sequence[CommandGuardRule]: ...


@runtime_checkable
class TrackerPort(Protocol):
    """Issue tracker reference extraction, validation, and plan sync."""

    def extract_refs(self, text: str) -> list[TaskRef]: ...

    def validate_open(self, ref: TaskRef) -> TrackerValidation: ...

    def ensure_plan_tickets(
        self, plan: Sequence[TaskNode], staging_branch: str
    ) -> PlanTicketMapping: ...


@runtime_checkable
class ReviewerPort(Protocol):
    """External or automated pull request reviewer contract."""

    evaluates_on_findings: bool = False
    priority: int = 100
    run_last: bool = False
    counts_toward_breaker: bool = True

    def evaluate(
        self, pr: PRSnapshot, context: ReviewEvalContext
    ) -> ReviewerVerdict: ...

    def format_rollup_bypass_marker(
        self, head_sha: str, slice_count: int
    ) -> str | None: ...


@runtime_checkable
class SubagentRunner(Protocol):
    """Harness-provided callback to execute an isolated worker turn."""

    def run_agent(
        self,
        role: str,
        prompt: str,
        *,
        read_only: bool = False,
        context: Mapping[str, Any] | None = None,
    ) -> str: ...
