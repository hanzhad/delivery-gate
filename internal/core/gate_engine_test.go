package core

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

type stubForge struct {
	ForgePort
	actor string
}

func (f *stubForge) CurrentActor(_ context.Context) (string, error) { return f.actor, nil }
func (f *stubForge) CompareCommits(_ context.Context, _, _, _ string) ([]ChangedFile, error) {
	return []ChangedFile{{Path: "a.go", Additions: 1}}, nil
}
func (f *stubForge) GetCommitTree(_ context.Context, _, sha string) (string, error) {
	return "tree-" + sha, nil
}
func (f *stubForge) GetMergeBase(_ context.Context, _, baseOID, headOID string) (string, error) {
	return "mb-" + baseOID + "-" + headOID, nil
}
func (f *stubForge) AssignPR(_ context.Context, _ string, _ int, _ []string) error { return nil }
func (f *stubForge) GuardRules() []CommandGuardRule                                { return nil }

type stubReviewer struct {
	id                  string
	priority            int
	runLast             bool
	evalOnFindings      bool
	countsTowardBreaker bool
	verdict             ReviewerVerdict
	evalFn              func(pr PRSnapshot, evalCtx ReviewEvalContext) ReviewerVerdict
}

func (r *stubReviewer) ID() string              { return r.id }
func (r *stubReviewer) Options() map[string]any { return nil }
func (r *stubReviewer) EvaluatesOnFindings() bool {
	return r.evalOnFindings
}
func (r *stubReviewer) Priority() int             { return r.priority }
func (r *stubReviewer) RunLast() bool             { return r.runLast }
func (r *stubReviewer) CountsTowardBreaker() bool { return r.countsTowardBreaker }
func (r *stubReviewer) Evaluate(_ context.Context, pr PRSnapshot, evalCtx ReviewEvalContext) (ReviewerVerdict, error) {
	if r.evalFn != nil {
		return r.evalFn(pr, evalCtx), nil
	}
	return r.verdict, nil
}
func (r *stubReviewer) Health(_ context.Context, _ ProjectConfig) (map[string]any, error) {
	return map[string]any{"ok": true}, nil
}

type stubParkWorkspace struct {
	WorkspacePort
	parkedIDs []string
}

func (w *stubParkWorkspace) Park(_ context.Context, _, wsID, _ string, _ *string) (WorkspaceLease, error) {
	w.parkedIDs = append(w.parkedIDs, wsID)
	return WorkspaceLease{WorkspaceID: wsID, State: LeaseStateParked}, nil
}

func baseGateConfig(root string) ProjectConfig {
	return ProjectConfig{
		Version:       ConfigVersion,
		Kind:          ProjectKindRepo,
		ProjectRoot:   root,
		Repo:          "acme/example",
		DefaultBranch: "main",
		Apps: []AppBinding{
			{ID: "forge", App: "forge-app", Enabled: true, Provides: []string{"forge"}, Options: map[string]any{}},
			{ID: "rev1", App: "rev-app", Enabled: true, Provides: []string{"reviewer"}, Priority: 20},
			{ID: "pol", App: "pol-app", Enabled: true, Provides: []string{"reviewer"}, Priority: 950, RunLast: true, EvaluatesOnFindings: true},
		},
	}
}

func baseOpenPR() PRSnapshot {
	return PRSnapshot{
		Repo:         "acme/example",
		Number:       42,
		State:        "OPEN",
		Mergeable:    "MERGEABLE",
		HeadRef:      "feat/slice",
		HeadSHA:      strings.Repeat("a", 40),
		BaseRef:      "main",
		BaseSHA:      strings.Repeat("b", 40),
		Title:        "feat: sample",
		Body:         "Fixes #1",
		Author:       "alice",
		FilesStatus:  FilesStatusOK,
		ChangedFiles: []ChangedFile{{Path: "internal/core/app.go", Additions: 10}},
	}
}

func TestFormatVerdictAndPRStatePreflight(t *testing.T) {
	v := GateVerdict{ExitCode: 0, Status: "OK", AllowAdmin: false, Reason: "ok"}
	if got := FormatVerdict(v); got != "0|OK|0|ok" {
		t.Errorf("FormatVerdict = %q, want 0|OK|0|ok", got)
	}

	root := t.TempDir()
	cfg := baseGateConfig(root)
	st := NewStateStore(t.TempDir())
	fg := &stubForge{}
	opts := GateEvalOptions{Forge: fg, State: st, ReadOnly: true}

	prClosed := baseOpenPR()
	prClosed.State = "CLOSED"
	if got := DecidePRGate(context.Background(), prClosed, cfg, opts); got.Status != "NOT_OPEN" || got.ExitCode != 3 {
		t.Errorf("closed PR = %+v, want 3/NOT_OPEN", got)
	}

	prDraft := baseOpenPR()
	prDraft.IsDraft = true
	if got := DecidePRGate(context.Background(), prDraft, cfg, opts); got.Status != "DRAFT" || got.ExitCode != 3 {
		t.Errorf("draft PR = %+v, want 3/DRAFT", got)
	}

	prConflict := baseOpenPR()
	prConflict.Mergeable = "CONFLICTING"
	if got := DecidePRGate(context.Background(), prConflict, cfg, opts); got.Status != "FIX_CONFLICTS" || got.ExitCode != 3 {
		t.Errorf("conflicting PR = %+v, want 3/FIX_CONFLICTS", got)
	}

	prUnknown := baseOpenPR()
	prUnknown.Mergeable = "UNKNOWN"
	if got := DecidePRGate(context.Background(), prUnknown, cfg, opts); got.Status != "WAIT_MERGEABLE" || got.ExitCode != 2 {
		t.Errorf("unknown mergeable PR = %+v, want 2/WAIT_MERGEABLE", got)
	}

	prWrongBase := baseOpenPR()
	prWrongBase.BaseRef = "develop"
	if got := DecidePRGate(context.Background(), prWrongBase, cfg, opts); got.Status != "FIX_CONTRACT" || got.Reason != "base!=default" {
		t.Errorf("wrong base PR = %+v, want FIX_CONTRACT base!=default", got)
	}

	prBadFiles := baseOpenPR()
	prBadFiles.FilesStatus = FilesStatusError
	if got := DecidePRGate(context.Background(), prBadFiles, cfg, opts); got.Status != "ERROR" || got.ExitCode != 1 {
		t.Errorf("files error PR = %+v, want 1/ERROR", got)
	}
}

func TestDecidePRGateTwoPhaseReviewersAndCircuitBreaker(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	st := NewStateStore(t.TempDir())
	fg := &stubForge{}
	ws := &stubParkWorkspace{}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	p1 := &stubReviewer{
		id: "rev1", priority: 20, countsTowardBreaker: true,
		verdict: ReviewerVerdict{Status: ReviewerStatusFindings, Reason: "2 findings", FindingCommits: []string{"c1", "c2"}},
	}
	p2 := &stubReviewer{
		id: "pol", priority: 950, runLast: true, evalOnFindings: true, countsTowardBreaker: true,
		evalFn: func(_ PRSnapshot, evalCtx ReviewEvalContext) ReviewerVerdict {
			if len(evalCtx.FindingCommits) < 3 {
				return ReviewerVerdict{Status: ReviewerStatusClean, Reason: "ok"}
			}
			return ReviewerVerdict{Status: ReviewerStatusCircuitBreaker, Reason: "3 finding commits"}
		},
	}

	pr := baseOpenPR()
	v := DecidePRGate(context.Background(), pr, cfg, GateEvalOptions{
		Forge: fg, State: st, Reviewers: []ReviewerPort{p2, p1}, Workspace: ws,
		WorkspaceID: "ws-1", ReadOnly: false, Now: &now,
	})
	if v.Status != "CIRCUIT_BREAKER" || v.ExitCode != 5 {
		t.Fatalf("expected 5/CIRCUIT_BREAKER, got %+v", v)
	}
	if len(ws.parkedIDs) != 0 {
		t.Errorf("expected tripCircuitBreaker not to park workspace, got %v", ws.parkedIDs)
	}
	cb, err := st.FindCircuitBreaker(CircuitBreakerFilter{Repo: pr.Repo, PR: &pr.Number})
	if err != nil || cb == nil {
		t.Fatalf("expected persisted circuit breaker, got (%v, %v)", cb, err)
	}

	// Subsequent evaluation hits persisted circuit breaker immediately.
	vPersisted := DecidePRGate(context.Background(), pr, cfg, GateEvalOptions{
		Forge: fg, State: st, ReadOnly: true, Now: &now,
	})
	if vPersisted.Status != "CIRCUIT_BREAKER" || vPersisted.ExitCode != 5 {
		t.Errorf("expected persisted 5/CIRCUIT_BREAKER, got %+v", vPersisted)
	}
}

func TestDecidePRGateOwnerCausesConfirmOwnerAndReadyNoMerge(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	st := NewStateStore(t.TempDir())
	fg := &stubForge{actor: "reviewer-bot"}
	ownerRev := &stubReviewer{
		id: "pol", priority: 950, runLast: true, evalOnFindings: true,
		verdict: ReviewerVerdict{Status: ReviewerStatusNeedsOwner, Reason: "protected paths", OwnerCauses: []string{"protected_paths"}, ReceiptEligible: true},
	}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	pr := baseOpenPR()

	// Protected path reviewer cause triggers NEEDS_OWNER.
	vOwner := DecidePRGate(context.Background(), pr, cfg, GateEvalOptions{
		Forge: fg, State: st, Reviewers: []ReviewerPort{ownerRev}, ReadOnly: true, Now: &now,
	})
	if vOwner.Status != "NEEDS_OWNER" || vOwner.ExitCode != 5 {
		t.Fatalf("protected path verdict = %+v, want 5/NEEDS_OWNER", vOwner)
	}

	// ConfirmOwner with matching OwnerOverrideRecord clears causes.
	sessID := "owner-sess"
	if _, err := st.SaveOwnerOverride(OwnerOverrideRecord{
		Schema: 1, ID: "ovr-owner", Repo: pr.Repo, PR: pr.Number, HeadSHA: pr.HeadSHA,
		SessionSHA256: HashSessionID(sessID), Reason: "confirm_owner", RecordedAt: "2026-12-16T12:00:00Z",
	}); err != nil {
		t.Fatalf("SaveOwnerOverride: %v", err)
	}
	vCleared := DecidePRGate(context.Background(), pr, cfg, GateEvalOptions{
		Forge: fg, State: st, Reviewers: []ReviewerPort{ownerRev}, SessionID: &sessID, ConfirmOwner: true, ReadOnly: false, Now: &now,
	})
	if vCleared.Status != "OK" || vCleared.ExitCode != 0 {
		t.Fatalf("ConfirmOwner verdict = %+v, want 0/OK", vCleared)
	}
	evalRec, err := st.ReadEvalReceipt(pr.Repo, pr.Number, pr.HeadSHA)
	if err != nil || evalRec == nil || evalRec.Status != "OK" {
		t.Errorf("expected persisted GateEvalRecord, got (%v, %v)", evalRec, err)
	}

	// READY_NO_MERGE reviewer status returns 0/READY_NO_MERGE.
	fgClean := &stubForge{}
	rnmRev := &stubReviewer{
		id: "pol", priority: 950, runLast: true, evalOnFindings: true,
		verdict: ReviewerVerdict{Status: ReviewerStatusReadyNoMerge, Reason: "manual merge", ReceiptEligible: true},
	}
	prClean := baseOpenPR()
	vRNM := DecidePRGate(context.Background(), prClean, cfg, GateEvalOptions{
		Forge: fgClean, State: st, Reviewers: []ReviewerPort{rnmRev}, ReadOnly: true, Now: &now,
	})
	if vRNM.Status != "READY_NO_MERGE" || vRNM.ExitCode != 0 {
		t.Errorf("READY_NO_MERGE verdict = %+v, want 0/READY_NO_MERGE", vRNM)
	}
}

func TestDecidePRGateMonotonicHooks(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	cfg.Apps[0].Hooks = []HookSpec{
		{ID: "after-tighten", Stage: "gate_evaluate", When: "after", Mode: "sync", App: "forge-app", Action: "tighten", TimeoutSec: 5, Enabled: true},
	}
	st := NewStateStore(t.TempDir())
	fg := &stubForge{}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	resolver := func(_, action string) (HookAction, error) {
		return HookAction{
			Fn: func(_ context.Context, _ StageHookEvent) (HookOutcome, error) {
				if action == "tighten" {
					v := GateVerdict{ExitCode: 5, Status: "NEEDS_OWNER", Reason: "hook owner gate"}
					return HookOutcome{Decision: HookDecisionTighten, Verdict: &v}, nil
				}
				return HookOutcome{Decision: HookDecisionContinue}, nil
			},
		}, nil
	}

	v := DecidePRGate(context.Background(), baseOpenPR(), cfg, GateEvalOptions{
		Forge: fg, State: st, ActionResolver: resolver, ReadOnly: true, Now: &now,
	})
	if v.Status != "NEEDS_OWNER" || v.ExitCode != 5 || v.Reason != "hook owner gate" {
		t.Fatalf("after hook tighten = %+v, want 5/NEEDS_OWNER", v)
	}
}

func TestDecidePRGateStateWriteErrorReturnsError(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	fg := &stubForge{}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	// Unwritable EvalsDir (regular file blocking directory creation) fails SaveEvalReceipt with 1|ERROR.
	stEval := NewStateStore(t.TempDir())
	if err := os.WriteFile(stEval.EvalsDir, []byte("block"), 0o600); err != nil {
		t.Fatalf("write blocking EvalsDir file: %v", err)
	}
	vEval := DecidePRGate(context.Background(), baseOpenPR(), cfg, GateEvalOptions{
		Forge: fg, State: stEval, ReadOnly: true, Now: &now,
	})
	if vEval.ExitCode != 1 || vEval.Status != "ERROR" {
		t.Errorf("SaveEvalReceipt failure = %+v, want 1/ERROR", vEval)
	}

	// Unwritable BreakersDir fails SaveCircuitBreaker with 1|ERROR instead of returning CIRCUIT_BREAKER.
	stCB := NewStateStore(t.TempDir())
	if err := os.WriteFile(stCB.BreakersDir, []byte("block"), 0o600); err != nil {
		t.Fatalf("write blocking BreakersDir file: %v", err)
	}
	cbRev := &stubReviewer{
		id: "pol", priority: 950, runLast: true, evalOnFindings: true,
		verdict: ReviewerVerdict{Status: ReviewerStatusCircuitBreaker, Reason: "tripped"},
	}
	vCB := DecidePRGate(context.Background(), baseOpenPR(), cfg, GateEvalOptions{
		Forge: fg, State: stCB, Reviewers: []ReviewerPort{cbRev}, ReadOnly: false, Now: &now,
	})
	if vCB.ExitCode != 1 || vCB.Status != "ERROR" {
		t.Errorf("SaveCircuitBreaker failure = %+v, want 1/ERROR", vCB)
	}
}

func TestDecidePRGateAllowedBaseBranches(t *testing.T) {
	root := t.TempDir()
	st := NewStateStore(t.TempDir())
	fg := &stubForge{}
	opts := GateEvalOptions{Forge: fg, State: st, ReadOnly: true}

	// Empty allowed_base_branches rejects non-default base with FIX_CONTRACT (base!=default).
	defaultCfg := baseGateConfig(root)
	prEpic := baseOpenPR()
	prEpic.BaseRef = "epic/payments"
	if got := DecidePRGate(context.Background(), prEpic, defaultCfg, opts); got.ExitCode != 3 || got.Status != "FIX_CONTRACT" || got.Reason != "base!=default" {
		t.Errorf("empty allowed_base_branches on epic/payments = %+v, want 3/FIX_CONTRACT/base!=default", got)
	}

	// Configured allowed_base_branches accepts default_branch, glob matches, and exact names, while rejecting non-matches.
	raw := baseRepoRaw()
	raw["allowed_base_branches"] = []any{"epic/**", "release/v1"}
	cfg, err := ParseConfig(raw, root, baseParseOpts())
	if err != nil {
		t.Fatalf("ParseConfig(allowed_base_branches) failed: %v", err)
	}

	cases := []struct {
		baseRef    string
		wantCode   int
		wantStatus string
	}{
		{"main", 0, "OK"},
		{"epic/payments", 0, "OK"},
		{"epic/team/sub", 0, "OK"},
		{"release/v1", 0, "OK"},
		{"develop", 3, "FIX_CONTRACT"},
		{"epic", 3, "FIX_CONTRACT"},
		{"release/v2", 3, "FIX_CONTRACT"},
	}
	for _, tc := range cases {
		pr := baseOpenPR()
		pr.BaseRef = tc.baseRef
		got := DecidePRGate(context.Background(), pr, cfg, opts)
		if got.ExitCode != tc.wantCode || got.Status != tc.wantStatus {
			t.Errorf("DecidePRGate(base=%q) = %+v, want %d/%s", tc.baseRef, got, tc.wantCode, tc.wantStatus)
		}
	}
}

