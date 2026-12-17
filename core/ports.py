"""Protocol contracts for the four adapter axes."""

from __future__ import annotations

from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from core.models import (
    ChangedFile,
    CommandGuardRule,
    CommitInfo,
    ExecResult,
    MergeOutcome,
    PRSnapshot,
    ProjectConfig,
    ReviewEvalContext,
    ReviewerVerdict,
    TaskRef,
    TrackerValidation,
    WorkspaceLease,
)


@runtime_checkable
class WorkspacePort(Protocol):
    """Isolated workspace lifecycle, diff/log inspection, and command execution."""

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

    def fs_diff(
        self, project_root: Path, workspace_id: str, *, base_ref: str | None = None
    ) -> dict[str, Any]: ...

    def commit_log(
        self, project_root: Path, workspace_id: str, *, base_ref: str | None = None
    ) -> Sequence[CommitInfo]: ...

    def compare_commits(
        self, project_root: Path, workspace_id: str, base_oid: str, head_oid: str
    ) -> Sequence[ChangedFile]: ...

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
        receipt_verified: bool = False,
        repo: str = "",
        branch: str = "",
        state_dir: Path | None = None,
    ) -> None: ...

    def guard_rules(self) -> Sequence[CommandGuardRule]: ...

    def writable_roots(self, project_root: Path) -> Sequence[Path]:
        return ()


@runtime_checkable
class ForgePort(Protocol):
    """Source forge metadata, branch management, and merge operations."""

    @property
    def protected_path_globs(self) -> Sequence[str]: ...

    def fetch_pr_snapshot(self, repo: str, pr_number: int) -> PRSnapshot: ...

    def find_open_prs_by_head(self, repo: str, head_ref: str) -> Sequence[PRSnapshot]: ...

    def compare_commits(
        self, repo: str, base_oid: str, head_oid: str
    ) -> Sequence[ChangedFile]: ...

    def ensure_remote_branch(self, repo: str, branch: str, from_ref: str) -> str: ...

    def create_pr(
        self, repo: str, head: str, base: str, title: str, body: str = ""
    ) -> int: ...

    def assign_pr(
        self, repo: str, pr_number: int, assignees: Sequence[str]
    ) -> None: ...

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
    """Issue tracker reference extraction, validation, and health."""

    id: str = ""
    options: Mapping[str, Any] = MappingProxyType({})

    def health(self, config: ProjectConfig) -> Mapping[str, Any]: ...

    def extract_refs(
        self, text: str, options: Mapping[str, Any] | None = None
    ) -> list[TaskRef]: ...

    def validate_open(
        self, ref: TaskRef, options: Mapping[str, Any] | None = None
    ) -> TrackerValidation: ...

    def get_tickets(
        self, refs: Sequence[TaskRef], options: Mapping[str, Any] | None = None
    ) -> TrackerValidation: ...


@runtime_checkable
class ReviewerPort(Protocol):
    """External or automated pull request reviewer contract."""

    id: str = ""
    options: Mapping[str, Any] = MappingProxyType({})
    evaluates_on_findings: bool = False
    priority: int = 100
    run_last: bool = False
    counts_toward_breaker: bool = True

    def evaluate(
        self, pr: PRSnapshot, context: ReviewEvalContext
    ) -> ReviewerVerdict: ...

    def health(self, config: ProjectConfig) -> Mapping[str, Any]: ...

    def format_rollup_bypass_marker(
        self, head_sha: str, slice_count: int
    ) -> str | None: ...
