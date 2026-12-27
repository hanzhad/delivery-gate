// Package sdk defines the public stdlib-only plugin contract and stdio server.
package sdk

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
)

const (
	APIVersion                                                = 1
	ErrCodeMethodNotFound, ErrCodeUnsupportedCapability       = "METHOD_NOT_FOUND", "UNSUPPORTED_CAPABILITY"
	ErrCodeCapabilityMismatch, ErrCodeBlockedInfra            = "CAPABILITY_MISMATCH", "BLOCKED_INFRA"
	ErrCodeInvalid, ErrCodeFindings, ErrCodeNotFound          = "INVALID", "FINDINGS", "NOT_FOUND"
	ErrCodePermissionDenied, ErrCodeInvalidParams             = "PERMISSION_DENIED", "INVALID_PARAMS"
	ErrCodeConfigError, ErrCodeUnsupportedAPIVersion          = "CONFIG_ERROR", "UNSUPPORTED_API_VERSION"
	ErrCodeInternalError, ErrCodeForgeError                   = "INTERNAL_ERROR", "FORGE_ERROR"
	ErrCodeUnsupportedOperation, ErrCodeConflict              = "UNSUPPORTED_OPERATION", "CONFLICT"
	CapGlobalRulesSync, CapSessionTranscript, CapSessionSpawn = "global_rules_sync", "session_transcript", "session_spawn"
	CapPlanSync, CapDiffCheck                                 = "plan_sync", "diff_check"
)

type Error struct { Code string `json:"code"`; Message string `json:"message"`; Details map[string]any `json:"details,omitempty"` }

func (e *Error) Error() string                                { return fmt.Sprintf("%s: %s", e.Code, e.Message) }
func NewError(code, msg string, details map[string]any) *Error { return &Error{Code: code, Message: msg, Details: details} }
func ErrUnsupportedCapability(c string) *Error                { return NewError(ErrCodeUnsupportedCapability, "unsupported capability: "+c, map[string]any{"capability": c}) }
func ErrMethodNotFound(m string) *Error                       { return NewError(ErrCodeMethodNotFound, "unknown method: "+m, nil) }
func ErrInvalidParams(m string) *Error                        { return NewError(ErrCodeInvalidParams, m, nil) }
func ErrBlockedInfra(m string) *Error                         { return NewError(ErrCodeBlockedInfra, m, nil) }
func ErrInvalid(m string) *Error                              { return NewError(ErrCodeInvalid, m, nil) }
func ErrNotFound(m string) *Error                             { return NewError(ErrCodeNotFound, m, nil) }
func ErrPermissionDenied(m string) *Error                     { return NewError(ErrCodePermissionDenied, m, nil) }
func ErrForgeError(m string) *Error                           { return NewError(ErrCodeForgeError, m, nil) }
func ErrUnsupportedOperation(m string) *Error                 { return NewError(ErrCodeUnsupportedOperation, m, nil) }
func ErrConflict(m string) *Error                             { return NewError(ErrCodeConflict, m, nil) }
func GuardAllowResult(r string) GuardResult                   { return GuardResult{Decision: &GuardDecision{Action: "allow", Reason: r}} }
func GuardDenyResult(r string) GuardResult                    { return GuardResult{Decision: &GuardDecision{Action: "deny", Reason: r}} }
func GuardAskResult(r string) GuardResult                     { return GuardResult{Decision: &GuardDecision{Action: "ask", Reason: r}} }

type (
	AppMeta                   struct { Name string `json:"name"`; Version string `json:"version,omitempty"`; Actions map[string]any `json:"actions,omitempty"`; RunLast bool `json:"run_last,omitempty"`; CountsTowardBreaker bool `json:"counts_toward_breaker,omitempty"`; EvaluatesOnFindings bool `json:"evaluates_on_findings,omitempty"`; Priority int `json:"priority,omitempty"` }
	ChangedFile               struct { Path string `json:"path"`; PreviousPath *string `json:"previous_path,omitempty"`; Status string `json:"status,omitempty"`; Additions int `json:"additions,omitempty"`; Deletions int `json:"deletions,omitempty"`; Patch string `json:"patch,omitempty"` }
	CommitInfo                struct { OID string `json:"oid"`; Message string `json:"message"`; AuthorLogin string `json:"author_login,omitempty"`; AuthorEmail string `json:"author_email,omitempty"`; CommitterLogin string `json:"committer_login,omitempty"`; CommitterEmail string `json:"committer_email,omitempty"`; Signed bool `json:"signed,omitempty"`; SignatureValid bool `json:"signature_valid,omitempty"` }
	WorkspaceLease            struct { WorkspaceID string `json:"workspace_id"`; ProjectRoot string `json:"project_root"`; Holder string `json:"holder"`; SessionSHA256 string `json:"session_sha256,omitempty"`; Branch string `json:"branch,omitempty"`; State string `json:"state"`; WorkspacePath *string `json:"workspace_path,omitempty"`; Repo string `json:"repo,omitempty"` }
	ExecResult                struct { ExitCode int `json:"exit_code"`; Stdout string `json:"stdout"`; Stderr string `json:"stderr"` }
	TaskRef                   struct { TrackerKind string `json:"tracker_kind,omitempty"`; Key string `json:"key"`; Raw string `json:"raw,omitempty"`; Repo string `json:"repo,omitempty"` }
	TrackerValidation         struct { Valid bool `json:"valid"`; Status string `json:"status,omitempty"`; Reason string `json:"reason,omitempty"`; Tickets []map[string]any `json:"tickets,omitempty"` }
	ReviewerVerdict           struct { Status string `json:"status"`; Reason string `json:"reason,omitempty"`; Details map[string]any `json:"details,omitempty"`; ReceiptEligible bool `json:"receipt_eligible"` }
	MergeOutcome              struct { Merged bool `json:"merged"`; MergeCommitOID string `json:"merge_commit_oid"`; Drifted bool `json:"drifted"`; Error *string `json:"error,omitempty"` }
	RefCompareCommit          struct { SHA string `json:"sha"`; Parents []string `json:"parents,omitempty"`; Verified *bool `json:"verified,omitempty"`; VerificationReason string `json:"verification_reason,omitempty"` }
	BranchRefResult           struct { Branch string `json:"branch"`; SHA string `json:"sha"`; Created bool `json:"created"` }
	RefCompareResult          struct { Status string `json:"status"`; AheadBy int `json:"ahead_by"`; BehindBy int `json:"behind_by"`; TotalCommits int `json:"total_commits"`; BaseCommitSHA string `json:"base_commit_sha,omitempty"`; MergeBaseSHA string `json:"merge_base_sha,omitempty"`; Truncated bool `json:"truncated,omitempty"`; Commits []RefCompareCommit `json:"commits,omitempty"` }
	BranchMergeResult         struct { Status string `json:"status"`; MergeCommitSHA string `json:"merge_commit_sha,omitempty"`; Conflict bool `json:"conflict,omitempty"`; Details string `json:"details,omitempty"` }
	PRCreateResult            struct { Number int `json:"number"`; URL string `json:"url,omitempty"` }
	BranchDeleteResult        struct { Deleted bool `json:"deleted"`; AlreadyAbsent bool `json:"already_absent,omitempty"` }
	HookOutcome               struct { Decision string `json:"decision"`; Reason string `json:"reason,omitempty"`; Verdict map[string]any `json:"verdict,omitempty"`; Extra map[string]any `json:"-"` }
	GuardDecision             struct { Action string `json:"action"`; Reason string `json:"reason,omitempty"`; RewrittenCommand *string `json:"rewritten_command,omitempty"`; RewrittenArgs map[string]any `json:"rewritten_args,omitempty"` }
	GuardResult               struct { Decision *GuardDecision `json:"decision,omitempty"`; Metadata map[string]any `json:"metadata,omitempty"`; Warnings []string `json:"warnings,omitempty"` }
	SessionTranscriptRequest  struct { SessionID string `json:"session_id,omitempty"`; InputPath string `json:"input_path,omitempty"`; OutputPath string `json:"output_path,omitempty"`; OutputFilename string `json:"output_filename,omitempty"`; NoWrite bool `json:"no_write,omitempty"`; ExcludeAssistant bool `json:"exclude_assistant,omitempty"`; MaxAssistantTurnChars int `json:"max_assistant_turn_chars,omitempty"`; MaxOutputBytes int `json:"max_output_bytes,omitempty"`; Options map[string]any `json:"options,omitempty"` }
	SessionTranscriptResponse struct { SessionID string `json:"session_id,omitempty"`; OutputPath string `json:"output_path,omitempty"`; Markdown string `json:"markdown,omitempty"`; OwnerTurns int `json:"owner_turns,omitempty"`; TotalDialogueTurns int `json:"total_dialogue_turns,omitempty"`; CompactionsCrossed int `json:"compactions_crossed,omitempty"`; DroppedGenericSteps int `json:"dropped_generic_steps,omitempty"`; Truncated bool `json:"truncated,omitempty"`; Metadata map[string]any `json:"metadata,omitempty"` }
	SessionSpawnRequest       struct { Title string `json:"title,omitempty"`; ModelTier string `json:"model_tier,omitempty"`; Model string `json:"model,omitempty"`; Prompt string `json:"prompt,omitempty"`; Tags []string `json:"tags,omitempty"`; ProjectID string `json:"project_id,omitempty"`; EnvironmentID string `json:"environment_id,omitempty"`; WorkspaceHint string `json:"workspace_hint,omitempty"`; Attachments []string `json:"attachments,omitempty"`; ParentSessionID string `json:"parent_session_id,omitempty"`; Options map[string]any `json:"options,omitempty"` }
	SessionSpawnResponse      struct { SessionID string `json:"session_id,omitempty"`; URL string `json:"url,omitempty"`; Model string `json:"model,omitempty"`; ModelTier string `json:"model_tier,omitempty"`; ProjectID string `json:"project_id,omitempty"`; Title string `json:"title,omitempty"`; Tags []string `json:"tags,omitempty"`; Metadata map[string]any `json:"metadata,omitempty"` }
	Forge interface {
		FetchPRSnapshot(context.Context, map[string]any) (any, error)
		CompareCommits(context.Context, map[string]any) ([]ChangedFile, error)
		CreatePR(context.Context, map[string]any) (any, error)
		AssignPR(context.Context, map[string]any) error
		PostComment(context.Context, map[string]any) error
		SquashMerge(context.Context, map[string]any) (MergeOutcome, error)
	}
	CommitGraphForge interface {
		GetCommitTree(context.Context, map[string]any) (string, error)
		GetMergeBase(context.Context, map[string]any) (string, error)
	}
	BranchForge interface {
		EnsureRemoteBranch(context.Context, map[string]any) (BranchRefResult, error)
		CompareRefs(context.Context, map[string]any) (RefCompareResult, error)
		MergeBranch(context.Context, map[string]any) (BranchMergeResult, error)
		DeleteBranch(context.Context, map[string]any) (BranchDeleteResult, error)
	}
	Workspace interface {
		Acquire(context.Context, map[string]any) (WorkspaceLease, error)
		Resume(context.Context, map[string]any) (WorkspaceLease, error)
		Status(context.Context, map[string]any) ([]WorkspaceLease, error)
		VerifySessionLease(context.Context, map[string]any) (bool, error)
		Exec(context.Context, map[string]any) (ExecResult, error)
		FSDiff(context.Context, map[string]any) (map[string]any, error)
		CommitLog(context.Context, map[string]any) ([]CommitInfo, error)
		CompareCommits(context.Context, map[string]any) ([]ChangedFile, error)
		Park(context.Context, map[string]any) (WorkspaceLease, error)
		Release(context.Context, map[string]any) error
		WritableRoots(context.Context, map[string]any) ([]string, error)
	}
	Tracker                  interface { Health(context.Context, map[string]any) (map[string]any, error); ExtractRefs(context.Context, map[string]any) ([]TaskRef, error); ValidateOpen(context.Context, map[string]any) (TrackerValidation, error); GetTickets(context.Context, map[string]any) (TrackerValidation, error) }
	Reviewer                 interface { Health(context.Context, map[string]any) (map[string]any, error); Evaluate(context.Context, map[string]any) (ReviewerVerdict, error) }
	Hooks                    interface { RunAction(context.Context, string, map[string]any) (HookOutcome, error) }
	Guard                    interface { Eval(context.Context, map[string]any) (GuardResult, error) }
	Harness                  interface { Install(context.Context, map[string]any) (any, error); Uninstall(context.Context, map[string]any) (any, error); Status(context.Context, map[string]any) (any, error); SyncRules(context.Context, map[string]any) (any, error) }
	GlobalRulesHarness       interface { SyncGlobalRules(context.Context, map[string]any) (any, error) }
	SessionTranscriptHarness interface { SessionTranscript(context.Context, SessionTranscriptRequest) (SessionTranscriptResponse, error) }
	SessionSpawnHarness      interface { SessionSpawn(context.Context, SessionSpawnRequest) (SessionSpawnResponse, error) }
	PlanSyncTracker          interface { EnsurePlanTickets(context.Context, map[string]any) (any, error) }
	DiffCheckReviewer        interface { DiffCheck(context.Context, map[string]any) (any, error) }
	StopGuard                interface { Stop(context.Context, map[string]any) (GuardResult, error) }
	ProjectCloneWorkspace    interface { ProjectClone(context.Context, map[string]any) (any, error) }
	Initializer              interface { Initialize(context.Context, map[string]any) error }
)

func (h HookOutcome) MarshalJSON() ([]byte, error) {
	out := make(map[string]any, len(h.Extra)+3)
	maps.Copy(out, h.Extra)
	if h.Decision != "" {
		out["decision"] = h.Decision
	} else if _, exists := out["decision"]; !exists {
		out["decision"] = ""
	}
	if h.Reason != "" {
		out["reason"] = h.Reason
	}
	if len(h.Verdict) > 0 {
		out["verdict"] = h.Verdict
	}
	return json.Marshal(out)
}

// GuardCommandSegment describes one parsed and unwrapped command segment passed in params.context.
type GuardCommandSegment struct {
	Tokens         []string `json:"tokens,omitempty"`
	RawTokens      []string `json:"raw_tokens,omitempty"`
	JoinerAfter    string   `json:"joiner_after,omitempty"`
	HasRedirect    bool     `json:"has_redirect,omitempty"`
	Redirections   []string `json:"redirections,omitempty"`
	WrapperPrefix  []string `json:"wrapper_prefix,omitempty"`
	EnvAssignments []string `json:"env_assignments,omitempty"`
	Cwd            string   `json:"cwd,omitempty"`
	Dialect        string   `json:"dialect,omitempty"`
	ParseAmbiguous bool     `json:"parse_ambiguous,omitempty"`
	HasSubexpr     bool     `json:"has_subexpr,omitempty"`
	HasBacktick    bool     `json:"has_backtick,omitempty"`
}

// GuardEvalContext holds the normalized execution analysis decoded from guard.eval params.
type GuardEvalContext struct {
	IsExec          bool                  `json:"is_exec,omitempty"`
	ShellDialect    string                `json:"shell_dialect,omitempty"`
	ParseStatus     string                `json:"parse_status,omitempty"`
	ParseAmbiguous  bool                  `json:"parse_ambiguous,omitempty"`
	ParseReasons    []string              `json:"parse_reasons,omitempty"`
	RawCommands     []string              `json:"raw_commands,omitempty"`
	ExecPipeline    []string              `json:"exec_pipeline,omitempty"`
	CommandSegments []GuardCommandSegment `json:"command_segments,omitempty"`
}

func decodeGuardStrSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		if len(s) == 0 {
			return nil
		}
		out := make([]string, len(s))
		copy(out, s)
		return out
	case []any:
		if len(s) == 0 {
			return nil
		}
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}

// ParseGuardEvalContext decodes params.context from guard.eval with legacy top-level fallback.
func ParseGuardEvalContext(params map[string]any) GuardEvalContext {
	var out GuardEvalContext
	if params == nil {
		return out
	}
	if v, ok := params["parse_ambiguous"].(bool); ok {
		out.ParseAmbiguous = v
	}
	if pipe := decodeGuardStrSlice(params["exec_pipeline"]); len(pipe) > 0 {
		out.ExecPipeline = pipe
	}
	ctxMap, ok := params["context"].(map[string]any)
	if !ok || ctxMap == nil {
		return out
	}
	if v, ok := ctxMap["is_exec"].(bool); ok {
		out.IsExec = v
	}
	if v, ok := ctxMap["shell_dialect"].(string); ok {
		out.ShellDialect = v
	}
	if v, ok := ctxMap["parse_status"].(string); ok {
		out.ParseStatus = v
	}
	if v, ok := ctxMap["parse_ambiguous"].(bool); ok {
		out.ParseAmbiguous = v
	}
	if v := decodeGuardStrSlice(ctxMap["parse_reasons"]); len(v) > 0 {
		out.ParseReasons = v
	}
	if v := decodeGuardStrSlice(ctxMap["raw_commands"]); len(v) > 0 {
		out.RawCommands = v
	}
	if v, exists := ctxMap["exec_pipeline"]; exists {
		out.ExecPipeline = decodeGuardStrSlice(v)
	}
	if rawSegs, ok := ctxMap["command_segments"].([]any); ok && len(rawSegs) > 0 {
		out.CommandSegments = make([]GuardCommandSegment, 0, len(rawSegs))
		for _, item := range rawSegs {
			sm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			var seg GuardCommandSegment
			seg.Tokens = decodeGuardStrSlice(sm["tokens"])
			seg.RawTokens = decodeGuardStrSlice(sm["raw_tokens"])
			seg.Redirections = decodeGuardStrSlice(sm["redirections"])
			seg.WrapperPrefix = decodeGuardStrSlice(sm["wrapper_prefix"])
			seg.EnvAssignments = decodeGuardStrSlice(sm["env_assignments"])
			seg.JoinerAfter, _ = sm["joiner_after"].(string)
			seg.Cwd, _ = sm["cwd"].(string)
			seg.Dialect, _ = sm["dialect"].(string)
			seg.HasRedirect, _ = sm["has_redirect"].(bool)
			seg.ParseAmbiguous, _ = sm["parse_ambiguous"].(bool)
			seg.HasSubexpr, _ = sm["has_subexpr"].(bool)
			seg.HasBacktick, _ = sm["has_backtick"].(bool)
			out.CommandSegments = append(out.CommandSegments, seg)
		}
	}
	return out
}
