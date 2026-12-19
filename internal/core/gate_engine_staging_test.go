package core

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type stubStagingForge struct {
	stubForge
	openPRs        []PRSnapshot
	openPRsErr     error
	remoteBranchID string
	postedComments []string
}

func (f *stubStagingForge) FindOpenPRsByHead(_ context.Context, _, _ string) ([]PRSnapshot, error) {
	return f.openPRs, f.openPRsErr
}
func (f *stubStagingForge) EnsureRemoteBranch(_ context.Context, _, _, _ string) (string, error) {
	return f.remoteBranchID, nil
}
func (f *stubStagingForge) PostComment(_ context.Context, _ string, _ int, body string) error {
	f.postedComments = append(f.postedComments, body)
	return nil
}

type stubTracker struct {
	TrackerPort
	id      string
	options map[string]any
	refs    []TaskRef
	val     TrackerValidation
}

func (t *stubTracker) ID() string              { return t.id }
func (t *stubTracker) Options() map[string]any { return t.options }
func (t *stubTracker) ExtractRefs(_ context.Context, _ string, _ map[string]any) ([]TaskRef, error) {
	return t.refs, nil
}
func (t *stubTracker) ValidateOpen(_ context.Context, _ TaskRef, _ map[string]any) (TrackerValidation, error) {
	return t.val, nil
}
func (t *stubTracker) Health(_ context.Context, _ ProjectConfig) (map[string]any, error) {
	return map[string]any{"ok": true}, nil
}
func (t *stubTracker) GetTickets(_ context.Context, _ []TaskRef, _ map[string]any) (TrackerValidation, error) {
	return t.val, nil
}

type stubBypassReviewer struct {
	stubReviewer
	marker  *string
	seenCtx *ReviewEvalContext
}

func (r *stubBypassReviewer) FormatRollupBypassMarker(_ string, _ int) *string { return r.marker }
func (r *stubBypassReviewer) Evaluate(ctx context.Context, pr PRSnapshot, evalCtx ReviewEvalContext) (ReviewerVerdict, error) {
	cp := evalCtx
	r.seenCtx = &cp
	return r.stubReviewer.Evaluate(ctx, pr, evalCtx)
}

func TestDecidePRGateTrackersAndTaskScopedOverride(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	cfg.Apps = append(cfg.Apps, AppBinding{ID: "tr", App: "tr-app", Enabled: true, Provides: []string{"tracker"}, Options: map[string]any{"required": true}})
	st := NewStateStore(t.TempDir())
	fg := &stubStagingForge{}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	// No refs -> FIX_CONTRACT.
	vNoTask := DecidePRGate(context.Background(), baseOpenPR(), cfg, GateEvalOptions{
		Forge: fg, State: st, Trackers: []TrackerPort{&stubTracker{id: "tr"}}, ReadOnly: true, Now: &now,
	})
	if vNoTask.Status != "FIX_CONTRACT" || vNoTask.Reason != "no task" {
		t.Errorf("no task verdict = %+v, want FIX_CONTRACT no task", vNoTask)
	}

	// Tracker BLOCKED_INFRA -> exit 7.
	infraStatus := TrackerStatusBlockedInfra
	infraErr := "tracker unreachable"
	vInfra := DecidePRGate(context.Background(), baseOpenPR(), cfg, GateEvalOptions{
		Forge: fg, State: st,
		Trackers: []TrackerPort{&stubTracker{
			id: "tr", refs: []TaskRef{{TrackerKind: "tr", Key: "#1", Raw: "#1"}},
			val: TrackerValidation{Valid: false, Status: &infraStatus, Error: &infraErr},
		}},
		ReadOnly: true, Now: &now,
	})
	if vInfra.Status != "BLOCKED_INFRA" || vInfra.ExitCode != 7 {
		t.Errorf("infra verdict = %+v, want 7/BLOCKED_INFRA", vInfra)
	}

	// Valid tracker passes tickets into ReviewEvalContext and auto-discovers task-scoped override.
	validStatus := TrackerStatusValid
	okTr := &stubTracker{
		id:   "tr",
		refs: []TaskRef{{TrackerKind: "tr", Key: "TASK-9", Raw: "TASK-9"}},
		val:  TrackerValidation{Valid: true, Status: &validStatus, Tickets: []map[string]any{{"key": "TASK-9"}}},
	}
	exp := now.Add(time.Hour).Format(time.RFC3339)
	cfg.Overrides = []GateOverride{{
		ID: "task-ovr", Scope: map[string]any{"task": "TASK-9"},
		Apps: map[string]map[string]any{"rev1": {"enabled": false}}, Reason: "task waiver", ExpiresAt: &exp,
	}}
	rev := &stubBypassReviewer{stubReviewer: stubReviewer{id: "pol", priority: 950, runLast: true, evalOnFindings: true, verdict: ReviewerVerdict{Status: ReviewerStatusClean, Reason: "ok"}}}
	vOK := DecidePRGate(context.Background(), baseOpenPR(), cfg, GateEvalOptions{
		Forge: fg, State: st, Trackers: []TrackerPort{okTr}, Reviewers: []ReviewerPort{rev}, ReadOnly: true, Now: &now,
	})
	if vOK.Status != "OK" || vOK.ExitCode != 0 {
		t.Fatalf("valid tracker verdict = %+v, want 0/OK", vOK)
	}
	if rev.seenCtx == nil || len(rev.seenCtx.Tickets) != 1 || rev.seenCtx.Tickets[0]["key"] != "TASK-9" {
		t.Errorf("expected tickets in ReviewEvalContext, got %+v", rev.seenCtx)
	}
	if applied, ok := vOK.Details["applied_overrides"].([]map[string]any); !ok || len(applied) != 1 || applied[0]["id"] != "task-ovr" {
		t.Errorf("expected task-ovr applied via tracker discovery, got %v", vOK.Details["applied_overrides"])
	}
}

func TestDecidePRGateRollupBypassAndStagingBase(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	st := NewStateStore(t.TempDir())
	fg := &stubStagingForge{}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	c1 := strings.Repeat("1", 40)
	baseOID := strings.Repeat("b", 40)
	if _, err := st.SaveStaging(StagingRecord{
		Schema: 1, Repo: cfg.Repo, StagingBranch: "staging/feat", DefaultBranch: "main",
		InitialBaseOID: baseOID, LatestVerifiedTip: c1, VerifiedCommits: []string{c1}, CreatedAt: "2026-12-16T00:00:00Z",
	}); err != nil {
		t.Fatalf("SaveStaging: %v", err)
	}

	marker := "<!-- bypass:rollup -->"
	p1 := &stubBypassReviewer{
		stubReviewer: stubReviewer{id: "rev1", priority: 20, verdict: ReviewerVerdict{Status: ReviewerStatusFindings, Reason: "should skip"}},
		marker:       &marker,
	}
	prRollup := baseOpenPR()
	prRollup.HeadRef = "staging/feat"
	prRollup.HeadSHA = c1
	prRollup.Commits = []CommitInfo{{SHA: c1, Parents: []string{baseOID}}}

	vRollup := DecidePRGate(context.Background(), prRollup, cfg, GateEvalOptions{
		Forge: fg, State: st, Reviewers: []ReviewerPort{p1}, ReadOnly: false, Now: &now,
	})
	if vRollup.Status != "OK" || vRollup.ExitCode != 0 || vRollup.Details["is_rollup"] != true {
		t.Fatalf("rollup verdict = %+v, want 0/OK is_rollup=true", vRollup)
	}
	if len(fg.postedComments) != 1 || fg.postedComments[0] != marker {
		t.Errorf("expected bypass marker comment, got %v", fg.postedComments)
	}

	// StagingBase evaluation: valid registered staging passes, unregistered fails.
	sb := "staging/feat"
	prSlice := baseOpenPR()
	prSlice.BaseRef = sb
	vSlice := DecidePRGate(context.Background(), prSlice, cfg, GateEvalOptions{
		Forge: fg, State: st, StagingBase: &sb, ReadOnly: true, Now: &now,
	})
	if vSlice.Status != "OK" || vSlice.ExitCode != 0 {
		t.Errorf("staging slice verdict = %+v, want 0/OK", vSlice)
	}

	unreg := "staging/missing"
	prUnreg := baseOpenPR()
	prUnreg.BaseRef = unreg
	vUnreg := DecidePRGate(context.Background(), prUnreg, cfg, GateEvalOptions{
		Forge: fg, State: st, StagingBase: &unreg, ReadOnly: true, Now: &now,
	})
	if vUnreg.Status != "FIX_CONTRACT" || vUnreg.ExitCode != 3 {
		t.Errorf("unregistered staging verdict = %+v, want 3/FIX_CONTRACT", vUnreg)
	}
}

func TestInitStagingCheckStagingAndVerifyReceipt(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	st := NewStateStore(t.TempDir())
	tipOID := strings.Repeat("d", 40)
	fg := &stubStagingForge{remoteBranchID: tipOID}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	// Disallowed default branch rejected.
	if _, err := InitStaging(context.Background(), cfg.Repo, "main", cfg, fg, st, &now, nil); err == nil {
		t.Errorf("InitStaging on default branch unexpectedly succeeded")
	}

	rec, err := InitStaging(context.Background(), cfg.Repo, "staging/s1", cfg, fg, st, &now, nil)
	if err != nil || rec.LatestVerifiedTip != tipOID {
		t.Fatalf("InitStaging = (%+v, %v), want tip %s", rec, err, tipOID)
	}

	// CheckStaging returns 0/OK for registered branch, 3/FIX_CONTRACT when open PR targets non-default.
	vCheck := CheckStaging(context.Background(), cfg.Repo, "staging/s1", cfg, st, fg, nil)
	if vCheck.Status != "OK" || vCheck.ExitCode != 0 {
		t.Errorf("CheckStaging clean = %+v, want 0/OK", vCheck)
	}
	fg.openPRs = []PRSnapshot{{State: "OPEN", BaseRef: "develop"}}
	vBadPR := CheckStaging(context.Background(), cfg.Repo, "staging/s1", cfg, st, fg, nil)
	if vBadPR.Status != "FIX_CONTRACT" || vBadPR.ExitCode != 3 {
		t.Errorf("CheckStaging with non-default open PR = %+v, want 3/FIX_CONTRACT", vBadPR)
	}

	// VerifyReceipt: staging tip match, mismatch, receipt valid, and session mismatch.
	vStOK := VerifyReceipt(cfg, st, VerifyReceiptOptions{Branch: "staging/s1", HeadSHA: tipOID})
	if vStOK.Status != "VERIFIED" || vStOK.Reason != "staging" {
		t.Errorf("VerifyReceipt staging match = %+v, want VERIFIED staging", vStOK)
	}
	otherSHA := strings.Repeat("e", 40)
	vStMiss := VerifyReceipt(cfg, st, VerifyReceiptOptions{Branch: "staging/s1", HeadSHA: otherSHA})
	if vStMiss.Status != "RECEIPT_MISSING" || vStMiss.ExitCode != 3 {
		t.Errorf("VerifyReceipt staging mismatch = %+v, want 3/RECEIPT_MISSING", vStMiss)
	}

	sessSHA := HashSessionID("sess-1")
	wrongSHA := HashSessionID("sess-2")
	if _, err := st.SaveReceipt(GateReceipt{
		Schema: 1, AllowRelease: true, Status: ReceiptStatusMerged, Repo: cfg.Repo, PR: 42,
		HeadSHA: otherSHA, BaseRef: "main", OverrideSessionSHA256: &sessSHA, RecordedAt: "2026-12-16T12:00:00Z",
	}); err != nil {
		t.Fatalf("SaveReceipt: %v", err)
	}
	vSessBad := VerifyReceipt(cfg, st, VerifyReceiptOptions{Branch: "feat/x", HeadSHA: otherSHA, HolderSessionSHA256: &wrongSHA})
	if vSessBad.Status != "SESSION_MISMATCH" || vSessBad.ExitCode != 3 {
		t.Errorf("VerifyReceipt wrong session = %+v, want 3/SESSION_MISMATCH", vSessBad)
	}
	vSessOK := VerifyReceipt(cfg, st, VerifyReceiptOptions{Branch: "feat/x", HeadSHA: otherSHA, HolderSessionSHA256: &sessSHA})
	if vSessOK.Status != "VERIFIED" || vSessOK.ExitCode != 0 {
		t.Errorf("VerifyReceipt matching session = %+v, want 0/VERIFIED", vSessOK)
	}
	vBadArgs := VerifyReceipt(cfg, st, VerifyReceiptOptions{Branch: "feat/x"})
	if vBadArgs.Status != "ERROR" || vBadArgs.ExitCode != 1 {
		t.Errorf("VerifyReceipt bad args = %+v, want 1/ERROR", vBadArgs)
	}
}

func TestStagingErrorsReturnErrorNotFixContract(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	st := NewStateStore(t.TempDir())
	tipOID := strings.Repeat("d", 40)
	fg := &stubStagingForge{remoteBranchID: tipOID}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	if _, err := InitStaging(context.Background(), cfg.Repo, "staging/s1", cfg, fg, st, &now, nil); err != nil {
		t.Fatalf("InitStaging: %v", err)
	}
	fg.openPRsErr = errors.New("forge api failed")
	sb := "staging/s1"
	pr := baseOpenPR()
	pr.BaseRef = sb

	if v := CheckStaging(context.Background(), cfg.Repo, sb, cfg, st, fg, nil); v.ExitCode != 1 || v.Status != "ERROR" {
		t.Errorf("CheckStaging forge error = %+v, want 1/ERROR", v)
	}
	if v := DecidePRGate(context.Background(), pr, cfg, GateEvalOptions{Forge: fg, State: st, StagingBase: &sb, ReadOnly: true, Now: &now}); v.ExitCode != 1 || v.Status != "ERROR" {
		t.Errorf("DecidePRGate forge error = %+v, want 1/ERROR", v)
	}

	// Corrupt staging JSON also returns 1/ERROR instead of 3/FIX_CONTRACT.
	fg.openPRsErr = nil
	if err := os.WriteFile(st.StagingPath(cfg.Repo, sb), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt staging json: %v", err)
	}
	if v := CheckStaging(context.Background(), cfg.Repo, sb, cfg, st, fg, nil); v.ExitCode != 1 || v.Status != "ERROR" {
		t.Errorf("CheckStaging corrupt json = %+v, want 1/ERROR", v)
	}
	if v := DecidePRGate(context.Background(), pr, cfg, GateEvalOptions{Forge: fg, State: st, StagingBase: &sb, ReadOnly: true, Now: &now}); v.ExitCode != 1 || v.Status != "ERROR" {
		t.Errorf("DecidePRGate corrupt json = %+v, want 1/ERROR", v)
	}
}
