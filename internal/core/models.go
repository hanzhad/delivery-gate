// Package core defines pure, vendor-neutral domain models and port contracts.
package core

// ConfigVersion is the active project configuration schema version.
const ConfigVersion = 4

// HookStages lists all live hook lifecycle stages dispatched by production code.
var HookStages = [5]string{
	"acquire",
	"open_pr",
	"release",
	"gate_evaluate",
	"merge",
}

// FilesStatus represents the fetch status of changed files on a pull request.
type FilesStatus string

const (
	FilesStatusOK    FilesStatus = "ok"
	FilesStatusError FilesStatus = "error"
)

// ReviewerStatus represents the verdict status returned by a reviewer adapter.
type ReviewerStatus string

const (
	ReviewerStatusClean          ReviewerStatus = "CLEAN"
	ReviewerStatusWait           ReviewerStatus = "WAIT"
	ReviewerStatusFindings       ReviewerStatus = "FINDINGS"
	ReviewerStatusRefusedSize    ReviewerStatus = "REFUSED_SIZE"
	ReviewerStatusNeedsOwner     ReviewerStatus = "NEEDS_OWNER"
	ReviewerStatusBlockedInfra   ReviewerStatus = "BLOCKED_INFRA"
	ReviewerStatusCircuitBreaker ReviewerStatus = "CIRCUIT_BREAKER"
	ReviewerStatusReadyNoMerge   ReviewerStatus = "READY_NO_MERGE"
	ReviewerStatusError          ReviewerStatus = "ERROR"
)

// GuardAction represents the enforcement decision of the command guard engine.
type GuardAction string

const (
	GuardActionAllow   GuardAction = "allow"
	GuardActionAsk     GuardAction = "ask"
	GuardActionDeny    GuardAction = "deny"
	GuardActionRewrite GuardAction = "rewrite"
)

// ProjectKind distinguishes repository configs from multi-repo workspace configs.
type ProjectKind string

const (
	ProjectKindRepo      ProjectKind = "repo"
	ProjectKindWorkspace ProjectKind = "workspace"
	ProjectKindGlobal    ProjectKind = "global"
)

// TrackerStatus distinguishes valid, invalid, and infrastructure-blocked tracker checks.
type TrackerStatus string

const (
	TrackerStatusValid        TrackerStatus = "VALID"
	TrackerStatusInvalid      TrackerStatus = "INVALID"
	TrackerStatusBlockedInfra TrackerStatus = "BLOCKED_INFRA"
)

// ReceiptStatus represents the recorded status of a gate receipt.
type ReceiptStatus string

const (
	ReceiptStatusOK           ReceiptStatus = "OK"
	ReceiptStatusMerged       ReceiptStatus = "MERGED"
	ReceiptStatusReadyNoMerge ReceiptStatus = "READY_NO_MERGE"
	ReceiptStatusNeedsOwner   ReceiptStatus = "NEEDS_OWNER"
)

// LeaseState represents the lifecycle state of an isolated workspace lease.
type LeaseState string

const (
	LeaseStateActive   LeaseState = "active"
	LeaseStateParked   LeaseState = "parked"
	LeaseStateReleased LeaseState = "released"
)

// ToolMode classifies an adapter MCP tool as read-only or read-write.
type ToolMode string

const (
	ToolModeRO ToolMode = "ro"
	ToolModeRW ToolMode = "rw"
)

// PresetRef identifies an installed preset by app identifier and preset name.
type PresetRef struct {
	App     string `json:"app"`
	Name    string `json:"name"`
	Enabled *bool  `json:"enabled,omitempty"`
}

// Key returns the canonical "app/name" identifier for this preset reference.
func (r PresetRef) Key() string { return r.App + "/" + r.Name }

// IsEnabled reports whether this preset reference is enabled (defaults to true).
func (r PresetRef) IsEnabled() bool { return r.Enabled == nil || *r.Enabled }

// HookSpec declares a stage hook bound to an installed app action.
type HookSpec struct {
	ID         string         `json:"id"`
	Stage      string         `json:"stage"`
	When       string         `json:"when"`
	Mode       string         `json:"mode"`
	App        string         `json:"app"`
	Action     string         `json:"action"`
	TimeoutSec int            `json:"timeout_sec"`
	Enabled    bool           `json:"enabled"`
	Options    map[string]any `json:"options,omitempty"`
}

// AppBinding configures an external app instance inside a project configuration.
type AppBinding struct {
	ID                  string         `json:"id"`
	App                 string         `json:"app"`
	Enabled             bool           `json:"enabled"`
	Options             map[string]any `json:"options,omitempty"`
	Hooks               []HookSpec     `json:"hooks,omitempty"`
	Provides            []string       `json:"provides,omitempty"`
	Priority            int            `json:"priority"`
	RunLast             bool           `json:"run_last"`
	EvaluatesOnFindings bool           `json:"evaluates_on_findings"`
	Singleton           bool           `json:"singleton"`
	OptionWeakening     map[string]any `json:"option_weakening,omitempty"`
}

// RoleOverride applies role-wide enablement and option overrides.
type RoleOverride struct {
	Role    string         `json:"role"`
	Enabled *bool          `json:"enabled,omitempty"`
	Options map[string]any `json:"options,omitempty"`
}

// PathRule overrides app or role settings when all changed files match the globs.
type PathRule struct {
	Name              string                    `json:"name"`
	WhenAllFilesMatch []string                  `json:"when_all_files_match"`
	Apps              map[string]map[string]any `json:"apps,omitempty"`
	Roles             map[string]map[string]any `json:"roles,omitempty"`
}

// GateOverride defines a scoped temporary override of gate policy or app options.
type GateOverride struct {
	ID             string                    `json:"id"`
	Scope          map[string]any            `json:"scope"`
	Apps           map[string]map[string]any `json:"apps,omitempty"`
	Roles          map[string]map[string]any `json:"roles,omitempty"`
	Reason         string                    `json:"reason"`
	ExpiresAt      *string                   `json:"expires_at,omitempty"`
	SessionSHA256  *string                   `json:"session_sha256,omitempty"`
}

// ProjectConfig holds the resolved v4 delivery-gate configuration for a project.
type ProjectConfig struct {
	Version         int                     `json:"version"`
	Kind            ProjectKind             `json:"kind"`
	ProjectRoot     string                  `json:"project_root"`
	Repo            string                  `json:"repo"`
	DefaultBranch       string                  `json:"default_branch"`
	AllowedBaseBranches []string                `json:"allowed_base_branches,omitempty"`
	Apps            []AppBinding            `json:"apps,omitempty"`
	PathRules       []PathRule              `json:"path_rules,omitempty"`
	Overrides       []GateOverride          `json:"overrides,omitempty"`
	Presets            []PresetRef             `json:"presets,omitempty"`
	Roles              map[string]RoleOverride `json:"roles,omitempty"`
	GuidancePresets    []PresetRef             `json:"guidance_presets,omitempty"`
	LocalOverlayActive bool                    `json:"local_overlay_active,omitempty"`
	PresetDependents   map[string][]string     `json:"preset_dependents,omitempty"`
	PresetWarnings     []string                `json:"preset_warnings,omitempty"`
}

// Hooks returns hooks from enabled app bindings with merged app and hook options.
func (c ProjectConfig) Hooks() []HookSpec {
	var out []HookSpec
	for _, app := range c.Apps {
		if !app.Enabled {
			continue
		}
		for _, h := range app.Hooks {
			if len(app.Options) > 0 {
				merged := make(map[string]any, len(app.Options)+len(h.Options))
				for k, v := range app.Options {
					merged[k] = v
				}
				for k, v := range h.Options {
					merged[k] = v
				}
				h.Options = merged
			}
			out = append(out, h)
		}
	}
	return out
}

// ChangedFile describes a single file modified in a pull request or commit range.
type ChangedFile struct {
	Path         string  `json:"path"`
	Additions    int     `json:"additions"`
	Deletions    int     `json:"deletions"`
	AddedBytes   int     `json:"added_bytes"`
	Status       string  `json:"status"`
	PreviousPath *string `json:"previous_path,omitempty"`
	Patch        string  `json:"patch,omitempty"`
}

// CommitInfo describes a commit in a pull request or branch history.
type CommitInfo struct {
	SHA                string   `json:"sha"`
	Message            string   `json:"message"`
	Parents            []string `json:"parents,omitempty"`
	Verified           *bool    `json:"verified,omitempty"`
	VerificationReason string   `json:"verification_reason,omitempty"`
}

// CheckResult represents a CI check run or commit status on a pull request head.
type CheckResult struct {
	Name           string           `json:"name"`
	Status         string           `json:"status"`
	Conclusion     *string          `json:"conclusion,omitempty"`
	Steps          []map[string]any `json:"steps,omitempty"`
	IsCommitStatus bool             `json:"is_commit_status"`
	AppSlug        string           `json:"app_slug,omitempty"`
}

// ReviewRecord represents a submitted pull request review.
type ReviewRecord struct {
	Author      string `json:"author"`
	State       string `json:"state"`
	CommitOID   string `json:"commit_oid"`
	IsBot       bool   `json:"is_bot"`
	Body        string `json:"body"`
	SubmittedAt string `json:"submitted_at"`
}

// CommentRecord represents a pull request issue comment.
type CommentRecord struct {
	ID        string `json:"id"`
	Author    string `json:"author"`
	Body      string `json:"body"`
	CreatedAt string `json:"created_at"`
}

// PRSnapshot captures the point-in-time state of a pull request from a forge adapter.
type PRSnapshot struct {
	Repo           string          `json:"repo"`
	Number         int             `json:"number"`
	State          string          `json:"state"`
	IsDraft        bool            `json:"is_draft"`
	Mergeable      string          `json:"mergeable"`
	HeadRef        string          `json:"head_ref"`
	HeadSHA        string          `json:"head_sha"`
	BaseRef        string          `json:"base_ref"`
	BaseSHA        string          `json:"base_sha"`
	Title          string          `json:"title"`
	Body           string          `json:"body"`
	Author         string          `json:"author"`
	Labels         []string        `json:"labels,omitempty"`
	FilesStatus    FilesStatus     `json:"files_status"`
	ChangedFiles   []ChangedFile   `json:"changed_files,omitempty"`
	Commits        []CommitInfo    `json:"commits,omitempty"`
	Checks         []CheckResult   `json:"checks,omitempty"`
	Reviews        []ReviewRecord  `json:"reviews,omitempty"`
	Comments       []CommentRecord `json:"comments,omitempty"`
	ReviewDecision string          `json:"review_decision"`
}

// TaskRef identifies a parsed issue tracker reference from pull request text.
type TaskRef struct {
	TrackerKind string `json:"tracker_kind"`
	Key         string `json:"key"`
	Raw         string `json:"raw"`
}

// TrackerValidation reports the result of validating or fetching issue tickets.
type TrackerValidation struct {
	Valid   bool             `json:"valid"`
	State   string           `json:"state"`
	Error   *string          `json:"error,omitempty"`
	Status  *TrackerStatus   `json:"status,omitempty"`
	Tickets []map[string]any `json:"tickets,omitempty"`
}

// ReviewEvalContext passes resolved gate context to a reviewer adapter.
type ReviewEvalContext struct {
	Repo           string                    `json:"repo"`
	PRNumber       int                       `json:"pr_number"`
	HeadSHA        string                    `json:"head_sha"`
	Config         ProjectConfig             `json:"config"`
	BaseSHA        string                    `json:"base_sha"`
	FindingCommits []string                  `json:"finding_commits,omitempty"`
	ActiveApps     []string                  `json:"active_apps,omitempty"`
	Tickets        []map[string]any          `json:"tickets,omitempty"`
	ActiveRoles    map[string]map[string]any `json:"active_roles,omitempty"`
}

// ReviewerVerdict represents the outcome returned by a reviewer adapter.
type ReviewerVerdict struct {
	Status          ReviewerStatus `json:"status"`
	Reason          string         `json:"reason"`
	FindingCommits  []string       `json:"finding_commits,omitempty"`
	Health          map[string]any `json:"health,omitempty"`
	VerdictStatus   *string        `json:"verdict_status,omitempty"`
	OwnerCauses     []string       `json:"owner_causes,omitempty"`
	ReceiptEligible bool           `json:"receipt_eligible"`
	Details         map[string]any `json:"details,omitempty"`
}

// MergeOutcome reports the result of a forge squash-merge request.
type MergeOutcome struct {
	Merged         bool    `json:"merged"`
	MergeCommitOID string  `json:"merge_commit_oid"`
	Drifted        bool    `json:"drifted"`
	Error          *string `json:"error,omitempty"`
}

// BranchRefResult reports the outcome of ensuring a remote branch reference.
type BranchRefResult struct {
	Branch  string `json:"branch"`
	SHA     string `json:"sha"`
	Created bool   `json:"created"`
}

// RefCompareResult reports divergence and commits between two remote references.
type RefCompareResult struct {
	Status        string       `json:"status"`
	AheadBy       int          `json:"ahead_by"`
	BehindBy      int          `json:"behind_by"`
	TotalCommits  int          `json:"total_commits"`
	BaseCommitSHA string       `json:"base_commit_sha,omitempty"`
	MergeBaseSHA  string       `json:"merge_base_sha,omitempty"`
	Truncated     bool         `json:"truncated,omitempty"`
	Commits       []CommitInfo `json:"commits,omitempty"`
}

// BranchMergeResult reports the outcome of merging a head ref into a base branch.
type BranchMergeResult struct {
	Status         string `json:"status"`
	MergeCommitSHA string `json:"merge_commit_sha,omitempty"`
	Conflict       bool   `json:"conflict,omitempty"`
	Details        string `json:"details,omitempty"`
}

// PRCreateResult reports the pull request number and URL created by a forge.
type PRCreateResult struct {
	Number int    `json:"number"`
	URL    string `json:"url,omitempty"`
}

// BranchDeleteResult reports the outcome of deleting a remote branch.
type BranchDeleteResult struct {
	Deleted       bool `json:"deleted"`
	AlreadyAbsent bool `json:"already_absent,omitempty"`
}

// GateVerdict represents the final merge gate decision and exit code.
type GateVerdict struct {
	ExitCode   int            `json:"exit_code"`
	Status     string         `json:"status"`
	AllowAdmin bool           `json:"allow_admin"`
	Reason     string         `json:"reason"`
	Details    map[string]any `json:"details,omitempty"`
}

// GateReceipt persists an auditable record of a passing or merged gate evaluation.
type GateReceipt struct {
	Schema                int           `json:"schema"`
	AllowRelease          bool          `json:"allow_release"`
	Status                ReceiptStatus `json:"status"`
	Repo                  string        `json:"repo"`
	PR                    int           `json:"pr"`
	HeadSHA               string        `json:"head_sha"`
	BaseRef               string        `json:"base_ref"`
	MergeCommitOID        *string       `json:"merge_commit_oid,omitempty"`
	OverrideID            *string       `json:"override_id,omitempty"`
	OverrideSessionSHA256 *string       `json:"override_session_sha256,omitempty"`
	RecordedAt            string        `json:"recorded_at"`
}

// GateEvalRecord persists a lightweight record of a gate evaluation.
type GateEvalRecord struct {
	Schema     int    `json:"schema"`
	Repo       string `json:"repo"`
	PR         int    `json:"pr"`
	HeadSHA    string `json:"head_sha"`
	Status     string `json:"status"`
	RecordedAt string `json:"recorded_at"`
}

// OwnerOverrideRecord persists an explicit owner confirmation for a head commit.
type OwnerOverrideRecord struct {
	Schema        int    `json:"schema"`
	ID            string `json:"id"`
	Repo          string `json:"repo"`
	PR            int    `json:"pr"`
	HeadSHA       string `json:"head_sha"`
	SessionSHA256 string `json:"session_sha256"`
	Reason        string `json:"reason"`
	RecordedAt    string `json:"recorded_at"`
}


// CircuitBreakerRecord persists a tripped review rejection circuit breaker.
type CircuitBreakerRecord struct {
	Schema        int    `json:"schema"`
	Repo          string `json:"repo"`
	PR            int    `json:"pr"`
	Branch        string `json:"branch"`
	WorkspaceID   string `json:"workspace_id"`
	TaskID        string `json:"task_id"`
	SessionSHA256 string `json:"session_sha256"`
	FindingRounds int    `json:"finding_rounds"`
	TrippedAt     string `json:"tripped_at"`
}

// WorkspaceLease describes an active, parked, or released workspace lease.
type WorkspaceLease struct {
	WorkspaceID   string     `json:"workspace_id"`
	ProjectRoot   string     `json:"project_root"`
	Holder        string     `json:"holder"`
	SessionSHA256 string     `json:"session_sha256"`
	Branch        string     `json:"branch"`
	State         LeaseState `json:"state"`
	WorkspacePath *string    `json:"workspace_path,omitempty"`
	Repo          string     `json:"repo,omitempty"`
}

// ExecResult captures the exit code and output streams of a workspace command.
type ExecResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

// GuardDecision represents the outcome of evaluating a tool or command guard rule.
type GuardDecision struct {
	Action           GuardAction    `json:"action"`
	Reason           string         `json:"reason"`
	RewrittenCommand *string        `json:"rewritten_command,omitempty"`
	RewrittenArgs    map[string]any `json:"rewritten_args,omitempty"`
}

// CommandMatcher inspects a shell command and returns an optional guard decision.
type CommandMatcher func(command string, args map[string]any) *GuardDecision

// MCPMatcher inspects an MCP tool call and returns an optional guard decision.
type MCPMatcher func(toolName string, args map[string]any) *GuardDecision

// CommandGuardRule pairs a rule name with optional command and MCP matchers.
type CommandGuardRule struct {
	Name       string         `json:"name"`
	Matcher    CommandMatcher `json:"-"`
	MCPMatcher MCPMatcher     `json:"-"`
}

// AdapterMCPTool describes a declarative MCP tool exposed by an external app.
type AdapterMCPTool struct {
	Name        string         `json:"name"`
	Mode        ToolMode       `json:"mode"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
	App         string         `json:"app"`
	Action      string         `json:"action"`
}

// AppName returns the owning app identifier for this adapter MCP tool.
func (t AdapterMCPTool) AppName() string {
	return t.App
}
