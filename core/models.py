"""Immutable domain models for the vendor-neutral merge gate core."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Literal, Mapping, Sequence

MergePolicy = Literal["auto", "manual", "staging_only"]
FilesStatus = Literal["ok", "error"]
ReviewerStatus = Literal[
    "CLEAN", "WAIT", "FINDINGS", "REFUSED_SIZE", "NEEDS_OWNER", "BLOCKED_INFRA", "ERROR"
]
GuardAction = Literal["allow", "ask", "deny", "rewrite"]


@dataclass(frozen=True)
class SizePolicy:
    max_prod_lines: int = 600
    max_prod_bytes: int = 24576
    max_test_lines: int = 1500
    max_test_bytes: int = 61440
    max_zero_bucket_bytes: int = 2097152
    test_globs: tuple[str, ...] = ()
    generated_globs: tuple[str, ...] = ()
    fixture_globs: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReviewerConfig:
    kind: str
    options: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GatePolicy:
    pr_gate_required: bool = True
    ci_required: bool = True
    linter_required: bool = True
    lint_check: str | None = None
    task_required: bool = False
    merge_policy: MergePolicy = "auto"
    allow_commit_status: bool = False
    docs_only: bool = False
    reviewers: tuple[ReviewerConfig, ...] = ()
    size: SizePolicy = field(default_factory=SizePolicy)
    protected_path_globs: tuple[str, ...] = ()
    protected_branch_globs: tuple[str, ...] = ()
    require_owner_labels: tuple[str, ...] = ()
    manual_merge_labels: tuple[str, ...] = ()
    max_review_rejections: int = 3


@dataclass(frozen=True)
class WorkspaceConfig:
    kind: str
    options: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ForgeConfig:
    kind: str
    repo: str
    default_branch: str = "main"
    options: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class TrackerConfig:
    kind: str
    options: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PathRule:
    name: str
    when_all_files_match: tuple[str, ...]
    gates: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GateOverride:
    id: str
    scope: Mapping[str, Any]
    gates: Mapping[str, Any]
    reason: str
    expires_at: str | None = None
    session_sha256: str | None = None


@dataclass(frozen=True)
class PresetRef:
    app: str
    name: str


@dataclass(frozen=True)
class HookSpec:
    id: str
    stage: str
    when: str
    mode: str
    app: str
    action: str
    timeout_sec: int = 30
    enabled: bool = True
    options: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ProjectConfig:
    version: int
    kind: Literal["repo", "workspace"]
    project_root: Path
    workspace: WorkspaceConfig
    forge: ForgeConfig
    trackers: tuple[TrackerConfig, ...] = ()
    gates: GatePolicy = field(default_factory=GatePolicy)
    path_rules: tuple[PathRule, ...] = ()
    overrides: tuple[GateOverride, ...] = ()
    presets: tuple[PresetRef, ...] = ()
    hooks: tuple[HookSpec, ...] = ()


@dataclass(frozen=True)
class ChangedFile:
    path: str
    additions: int
    deletions: int
    added_bytes: int = 0
    status: str = "modified"
    previous_path: str | None = None
    patch: str = ""


@dataclass(frozen=True)
class CommitInfo:
    sha: str
    message: str
    parents: tuple[str, ...] = ()


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: str
    conclusion: str | None = None
    steps: tuple[Mapping[str, Any], ...] = ()
    is_commit_status: bool = False


@dataclass(frozen=True)
class ReviewRecord:
    author: str
    state: str
    commit_oid: str = ""
    is_bot: bool = False
    body: str = ""
    submitted_at: str = ""


@dataclass(frozen=True)
class CommentRecord:
    id: str
    author: str
    body: str
    created_at: str = ""


@dataclass(frozen=True)
class PRSnapshot:
    repo: str
    number: int
    state: str
    is_draft: bool
    mergeable: str
    head_ref: str
    head_sha: str
    base_ref: str
    base_sha: str
    title: str
    body: str
    author: str
    labels: tuple[str, ...] = ()
    files_status: FilesStatus = "ok"
    changed_files: tuple[ChangedFile, ...] = ()
    commits: tuple[CommitInfo, ...] = ()
    checks: tuple[CheckResult, ...] = ()
    reviews: tuple[ReviewRecord, ...] = ()
    comments: tuple[CommentRecord, ...] = ()
    review_decision: str = ""


@dataclass(frozen=True)
class DiffBudgetSummary:
    zero_lines: int = 0
    zero_bytes: int = 0
    test_lines: int = 0
    test_bytes: int = 0
    prod_lines: int = 0
    prod_bytes: int = 0
    exceeded_bucket: str | None = None
    top_files: tuple[Mapping[str, Any], ...] = ()


@dataclass(frozen=True)
class TaskRef:
    tracker_kind: str
    key: str
    raw: str


@dataclass(frozen=True)
class TrackerValidation:
    valid: bool
    state: str = ""
    error: str | None = None


@dataclass(frozen=True)
class PlanTicketMapping:
    parent_id: str
    slice_tickets: Mapping[str, str]
    mode: str


@dataclass(frozen=True)
class ReviewEvalContext:
    repo: str
    pr_number: int
    head_sha: str
    docs_only: bool
    is_rollup: bool
    config: ProjectConfig
    base_sha: str = ""
    effective_size: SizePolicy | None = None


@dataclass(frozen=True)
class ReviewerVerdict:
    status: ReviewerStatus
    reason: str
    finding_commits: frozenset[str] = field(default_factory=frozenset)
    health: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class MergeOutcome:
    merged: bool
    merge_commit_oid: str = ""
    drifted: bool = False
    error: str | None = None


@dataclass(frozen=True)
class GateVerdict:
    exit_code: int
    status: str
    allow_admin: bool
    reason: str
    details: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GateReceipt:
    schema: int
    allow_release: bool
    status: Literal["OK", "MERGED", "READY_NO_MERGE", "NEEDS_OWNER"]
    repo: str
    pr: int
    head_sha: str
    base_ref: str
    merge_commit_oid: str | None = None
    override_id: str | None = None
    override_session_sha256: str | None = None
    recorded_at: str = ""


@dataclass(frozen=True)
class OwnerOverrideRecord:
    schema: int
    id: str
    repo: str
    pr: int
    head_sha: str
    session_sha256: str
    reason: str = "confirm_owner"
    recorded_at: str = ""


@dataclass(frozen=True)
class StagingRecord:
    schema: int
    repo: str
    staging_branch: str
    default_branch: str
    initial_base_oid: str
    latest_verified_tip: str
    verified_commits: tuple[str, ...] = ()
    created_at: str = ""


@dataclass(frozen=True)
class CircuitBreakerRecord:
    schema: int
    repo: str
    pr: int
    branch: str
    workspace_id: str
    task_id: str
    session_sha256: str
    finding_rounds: int
    tripped_at: str


@dataclass(frozen=True)
class WorkspaceLease:
    workspace_id: str
    project_root: Path
    holder: str
    session_sha256: str = ""
    branch: str = ""
    state: Literal["active", "parked", "released"] = "active"
    workspace_path: Path | None = None


@dataclass(frozen=True)
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class GuardDecision:
    action: GuardAction
    reason: str = ""
    rewritten_command: str | None = None
    rewritten_args: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class CommandGuardRule:
    name: str
    matcher: Callable[..., GuardDecision | None] | None = None
    mcp_matcher: Callable[..., GuardDecision | None] | None = None


@dataclass(frozen=True)
class AdapterMcpTool:
    name: str
    mode: Literal["ro", "rw"]
    description: str
    input_schema: Mapping[str, Any]
    app: str
    action: str

    @property
    def app_name(self) -> str:
        return self.app


@dataclass(frozen=True)
class TaskNode:
    task_id: str
    title: str
    branch: str
    depends_on: tuple[str, ...] = ()
    problem: str = ""
    boundaries: tuple[str, ...] = ()
    acceptance_criteria: tuple[str, ...] = ()
    test_command: str = ""
