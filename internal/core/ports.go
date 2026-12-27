package core

import "context"

// ExecOptions configures optional parameters for WorkspacePort.Exec.
type ExecOptions struct {
	Cwd        *string
	TimeoutSec *int
}

// ReleaseOptions configures parameters for WorkspacePort.Release.
type ReleaseOptions struct {
	ProjectRoot     string
	WorkspaceID     string
	Holder          string
	Discard         bool
	Repo            string
	Branch          string
	StateDir        *string
}

// WorkspacePort defines isolated workspace lifecycle, inspection, and command execution.
type WorkspacePort interface {
	Acquire(ctx context.Context, projectRoot, holder string, sessionID *string, options map[string]any) (WorkspaceLease, error)
	Resume(ctx context.Context, projectRoot, workspaceID, holder string, sessionID *string) (WorkspaceLease, error)
	Status(ctx context.Context, projectRoot string, workspaceID *string) ([]WorkspaceLease, error)
	VerifySessionLease(ctx context.Context, projectRoot, headRef, sessionID string) (bool, error)
	Exec(ctx context.Context, projectRoot, workspaceID string, command []string, opts ExecOptions) (ExecResult, error)
	FSDiff(ctx context.Context, projectRoot, workspaceID string, baseRef *string) (map[string]any, error)
	CommitLog(ctx context.Context, projectRoot, workspaceID string, baseRef *string) ([]CommitInfo, error)
	CompareCommits(ctx context.Context, projectRoot, workspaceID, baseOID, headOID string) ([]ChangedFile, error)
	Park(ctx context.Context, projectRoot, workspaceID, holder string, reason *string) (WorkspaceLease, error)
	Release(ctx context.Context, req ReleaseOptions) error
	WritableRoots(projectRoot string) []string
}

// ForgePort defines source forge metadata, branch management, and merge operations.
type ForgePort interface {
	FetchPRSnapshot(ctx context.Context, repo string, prNumber int) (PRSnapshot, error)
	CompareCommits(ctx context.Context, repo, baseOID, headOID string) ([]ChangedFile, error)
	GetCommitTree(ctx context.Context, repo, sha string) (string, error)
	GetMergeBase(ctx context.Context, repo, baseOID, headOID string) (string, error)
	CreatePR(ctx context.Context, repo, head, base, title, body string) (int, error)
	AssignPR(ctx context.Context, repo string, prNumber int, assignees []string) error
	PostComment(ctx context.Context, repo string, prNumber int, body string) error
	SquashMerge(ctx context.Context, repo string, prNumber int, expectedHeadSHA string) (MergeOutcome, error)
}

// BranchForgePort defines optional remote branch and pull request creation operations.
type BranchForgePort interface {
	EnsureRemoteBranch(ctx context.Context, repo, branch, fromRef, baseOID string, failIfExists bool) (BranchRefResult, error)
	CompareRefs(ctx context.Context, repo, baseRef, headRef string) (RefCompareResult, error)
	MergeBranch(ctx context.Context, repo, base, head, commitMessage string) (BranchMergeResult, error)
	CreatePROptions(ctx context.Context, repo, head, base, title, body string, draft bool) (PRCreateResult, error)
	DeleteBranch(ctx context.Context, repo, branch string) (BranchDeleteResult, error)
}

// TrackerPort defines issue tracker reference extraction, validation, and health checks.
type TrackerPort interface {
	ID() string
	Options() map[string]any
	Health(ctx context.Context, config ProjectConfig) (map[string]any, error)
	ExtractRefs(ctx context.Context, text string, options map[string]any) ([]TaskRef, error)
	ValidateOpen(ctx context.Context, ref TaskRef, options map[string]any) (TrackerValidation, error)
	GetTickets(ctx context.Context, refs []TaskRef, options map[string]any) (TrackerValidation, error)
}

// ReviewerPort defines external or automated pull request reviewer contracts.
type ReviewerPort interface {
	ID() string
	Options() map[string]any
	EvaluatesOnFindings() bool
	Priority() int
	RunLast() bool
	CountsTowardBreaker() bool
	Evaluate(ctx context.Context, pr PRSnapshot, evalCtx ReviewEvalContext) (ReviewerVerdict, error)
	Health(ctx context.Context, config ProjectConfig) (map[string]any, error)
}
