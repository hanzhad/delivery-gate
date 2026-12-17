"""Immutable domain models for the vendor-neutral merge gate core."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Literal, Mapping

FilesStatus = Literal["ok", "error"]
ReviewerStatus = Literal[
    "CLEAN",
    "WAIT",
    "FINDINGS",
    "REFUSED_SIZE",
    "NEEDS_OWNER",
    "BLOCKED_INFRA",
    "CIRCUIT_BREAKER",
    "READY_NO_MERGE",
    "ERROR",
]
GuardAction = Literal["allow", "ask", "deny", "rewrite"]


@dataclass(frozen=True)
class GatePolicy:
    pr_gate_required: bool = True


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
class AppBinding:
    id: str
    app: str
    enabled: bool = True
    options: Mapping[str, Any] = field(default_factory=dict)
    hooks: tuple[HookSpec, ...] = ()
    provides: tuple[str, ...] = ()
    priority: int = 100
    run_last: bool = False
    evaluates_on_findings: bool = False
    singleton: bool = False
    option_weakening: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RoleOverride:
    role: str
    enabled: bool | None = None
    options: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PathRule:
    name: str
    when_all_files_match: tuple[str, ...]
    apps: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    roles: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)


@dataclass(frozen=True)
class GateOverride:
    id: str
    scope: Mapping[str, Any]
    apps: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    roles: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    pr_gate_required: bool | None = None
    reason: str = ""
    expires_at: str | None = None
    session_sha256: str | None = None


@dataclass(frozen=True)
class ProjectConfig:
    version: int
    kind: Literal["repo", "workspace"]
    project_root: Path
    repo: str = ""
    default_branch: str = "main"
    gates: GatePolicy = field(default_factory=GatePolicy)
    apps: tuple[AppBinding, ...] = ()
    path_rules: tuple[PathRule, ...] = ()
    overrides: tuple[GateOverride, ...] = ()
    presets: tuple[PresetRef, ...] = ()
    roles: Mapping[str, RoleOverride] = field(default_factory=dict)

    @property
    def hooks(self) -> tuple[HookSpec, ...]:
        return tuple(
            replace(h, options={**a.options, **h.options}) if a.options else h
            for a in self.apps
            if a.enabled
            for h in a.hooks
        )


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
class TaskRef:
    tracker_kind: str
    key: str
    raw: str


@dataclass(frozen=True)
class TrackerValidation:
    valid: bool
    state: str = ""
    error: str | None = None
    status: Literal["VALID", "INVALID", "BLOCKED_INFRA"] | None = None
    tickets: tuple[Mapping[str, Any], ...] = ()


@dataclass(frozen=True)
class ReviewEvalContext:
    repo: str
    pr_number: int
    head_sha: str
    is_rollup: bool
    config: ProjectConfig
    base_sha: str = ""
    finding_commits: tuple[str, ...] = ()
    active_apps: tuple[str, ...] = ()
    tickets: tuple[Mapping[str, Any], ...] = ()
    active_roles: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)


@dataclass(frozen=True)
class ReviewerVerdict:
    status: ReviewerStatus
    reason: str
    finding_commits: frozenset[str] = field(default_factory=frozenset)
    health: Mapping[str, Any] = field(default_factory=dict)
    verdict_status: str | None = None
    owner_causes: tuple[str, ...] = ()
    receipt_eligible: bool = True
    details: Mapping[str, Any] = field(default_factory=dict)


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
class GateEvalRecord:
    schema: int = 1
    repo: str = ""
    pr: int = 0
    head_sha: str = ""
    status: str = "OK"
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
