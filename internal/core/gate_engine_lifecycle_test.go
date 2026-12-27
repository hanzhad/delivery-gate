package core

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type stubLifecycleForge struct {
	stubEvalForge
	snapshots    []PRSnapshot
	fetchIdx     int
	fetchErr     error
	mergeOut     MergeOutcome
	mergeErr     error
	mergeCalls   int
	createdPRNum int
	createErr    error
}

func (f *stubLifecycleForge) FetchPRSnapshot(_ context.Context, _ string, _ int) (PRSnapshot, error) {
	if f.fetchErr != nil {
		return PRSnapshot{}, f.fetchErr
	}
	idx := f.fetchIdx
	if idx >= len(f.snapshots) {
		idx = len(f.snapshots) - 1
	}
	f.fetchIdx++
	return f.snapshots[idx], nil
}
func (f *stubLifecycleForge) SquashMerge(_ context.Context, _ string, _ int, _ string) (MergeOutcome, error) {
	f.mergeCalls++
	return f.mergeOut, f.mergeErr
}
func (f *stubLifecycleForge) CreatePR(_ context.Context, _, _, _, _, _ string) (int, error) {
	return f.createdPRNum, f.createErr
}

type stubLifecycleWorkspace struct {
	WorkspacePort
	lease        WorkspaceLease
	acquireErr   error
	statusLeases []WorkspaceLease
	commits      []CommitInfo
	releasedReqs []ReleaseOptions
	releaseErr   error
}

func (w *stubLifecycleWorkspace) Acquire(_ context.Context, _, _ string, _ *string, _ map[string]any) (WorkspaceLease, error) {
	return w.lease, w.acquireErr
}
func (w *stubLifecycleWorkspace) Status(_ context.Context, _ string, _ *string) ([]WorkspaceLease, error) {
	return w.statusLeases, nil
}
func (w *stubLifecycleWorkspace) CommitLog(_ context.Context, _, _ string, _ *string) ([]CommitInfo, error) {
	return w.commits, nil
}
func (w *stubLifecycleWorkspace) Release(_ context.Context, req ReleaseOptions) error {
	w.releasedReqs = append(w.releasedReqs, req)
	return w.releaseErr
}
func (w *stubLifecycleWorkspace) Resume(_ context.Context, _, wsID, _ string, _ *string) (WorkspaceLease, error) {
	l := w.lease
	if wsID != "" {
		l.WorkspaceID = wsID
	}
	return l, nil
}
func (w *stubLifecycleWorkspace) VerifySessionLease(_ context.Context, _, _, _ string) (bool, error) {
	return true, nil
}
func (w *stubLifecycleWorkspace) Exec(_ context.Context, _, _ string, _ []string, _ ExecOptions) (ExecResult, error) {
	return ExecResult{ExitCode: 0, Stdout: "ok\n"}, nil
}
func (w *stubLifecycleWorkspace) FSDiff(_ context.Context, _, _ string, _ *string) (map[string]any, error) {
	return map[string]any{"diff": ""}, nil
}
func (w *stubLifecycleWorkspace) CompareCommits(_ context.Context, _, _, _, _ string) ([]ChangedFile, error) {
	return []ChangedFile{{Path: "a.go", Additions: 1}}, nil
}
func (w *stubLifecycleWorkspace) Park(_ context.Context, _, wsID, _ string, _ *string) (WorkspaceLease, error) {
	return WorkspaceLease{WorkspaceID: wsID, State: LeaseStateParked}, nil
}
func (w *stubLifecycleWorkspace) GuardRules() []CommandGuardRule  { return nil }
func (w *stubLifecycleWorkspace) WritableRoots(_ string) []string { return nil }

func TestWatchPRPollsDriftsAndCapsInfraFailures(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	st := NewStateStore(t.TempDir())
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	prWait := baseOpenPR()
	prWait.Mergeable = "UNKNOWN"
	prReady := baseOpenPR()
	fg := &stubLifecycleForge{snapshots: []PRSnapshot{prWait, prReady}}
	ticks := 0
	v := WatchPR(context.Background(), cfg.Repo, prReady.Number, cfg, WatchPROptions{
		GateEvalOptions: GateEvalOptions{Forge: fg, State: st},
		PollInterval:    time.Millisecond,
		SleepFn:         func(time.Duration) {},
		OnTick:          func(GateVerdict) { ticks++ },
		NowFn:           func() time.Time { return now },
	})
	if v.Status != "OK" || v.ExitCode != 0 || ticks != 1 {
		t.Fatalf("WatchPR poll = (%+v, ticks=%d), want 0/OK ticks=1", v, ticks)
	}

	// Head drift stops immediately with 6/HEAD_DRIFTED.
	prDrifted := baseOpenPR()
	prDrifted.HeadSHA = strings.Repeat("f", 40)
	fgDrift := &stubLifecycleForge{snapshots: []PRSnapshot{prWait, prDrifted}}
	vDrift := WatchPR(context.Background(), cfg.Repo, prReady.Number, cfg, WatchPROptions{
		GateEvalOptions: GateEvalOptions{Forge: fgDrift, State: st},
		SleepFn:         func(time.Duration) {},
		NowFn:           func() time.Time { return now },
	})
	if vDrift.Status != "HEAD_DRIFTED" || vDrift.ExitCode != 6 {
		t.Errorf("WatchPR drift = %+v, want 6/HEAD_DRIFTED", vDrift)
	}

	// Consecutive infra errors cap at MaxInfraFailures.
	fgErr := &stubLifecycleForge{fetchErr: errors.New("network down")}
	vInfra := WatchPR(context.Background(), cfg.Repo, prReady.Number, cfg, WatchPROptions{
		GateEvalOptions: GateEvalOptions{Forge: fgErr, State: st},
		SleepFn:         func(time.Duration) {},
		NowFn:           func() time.Time { return now },
	})
	if vInfra.Status != "BLOCKED_INFRA" || vInfra.ExitCode != 7 {
		t.Errorf("WatchPR infra cap = %+v, want 7/BLOCKED_INFRA", vInfra)
	}
}

func TestMergePRConfirmOwnerAndStaging(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	st := NewStateStore(t.TempDir())
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	pr := baseOpenPR()
	mergeOID := strings.Repeat("c", 40)
	fg := &stubLifecycleForge{
		stubEvalForge: stubEvalForge{stubForge: stubForge{actor: "reviewer-bot"}},
		snapshots:     []PRSnapshot{pr, pr},
		mergeOut:      MergeOutcome{Merged: true, MergeCommitOID: mergeOID},
	}
	ownerRev := &stubReviewer{
		id: "pol", priority: 950, runLast: true, evalOnFindings: true,
		verdict: ReviewerVerdict{Status: ReviewerStatusNeedsOwner, Reason: "protected paths", OwnerCauses: []string{"protected_paths"}, ReceiptEligible: true},
	}

	// ConfirmOwner without session fails.
	vNoSess := MergePR(context.Background(), cfg.Repo, pr.Number, cfg, MergePROptions{
		GateEvalOptions: GateEvalOptions{Forge: fg, State: st, Reviewers: []ReviewerPort{ownerRev}, ConfirmOwner: true, Now: &now},
	})
	if vNoSess.ExitCode != 1 || vNoSess.Status != "ERROR" {
		t.Errorf("confirm_owner without session = %+v, want 1/ERROR", vNoSess)
	}

	// ExpectedHeadSHA mismatch returns 6/HEAD_DRIFTED.
	wrongSHA := strings.Repeat("9", 40)
	vDrift := MergePR(context.Background(), cfg.Repo, pr.Number, cfg, MergePROptions{
		GateEvalOptions: GateEvalOptions{Forge: fg, State: st, Reviewers: []ReviewerPort{ownerRev}, Now: &now},
		ExpectedHeadSHA: &wrongSHA,
	})
	if vDrift.ExitCode != 6 || vDrift.Status != "HEAD_DRIFTED" {
		t.Errorf("expected_head_sha mismatch = %+v, want 6/HEAD_DRIFTED", vDrift)
	}

	// Full merge with confirm_owner.
	fg.fetchIdx = 0
	sessID := "owner-session"
	vMerged := MergePR(context.Background(), cfg.Repo, pr.Number, cfg, MergePROptions{
		GateEvalOptions: GateEvalOptions{Forge: fg, State: st, Reviewers: []ReviewerPort{ownerRev}, SessionID: &sessID, ConfirmOwner: true, Now: &now},
		ExpectedHeadSHA: &pr.HeadSHA,
	})
	if vMerged.ExitCode != 0 || vMerged.Status != "MERGED" {
		t.Fatalf("MergePR = %+v, want 0/MERGED", vMerged)
	}
	// Owner override must be cleaned up after merge.
	if ovr, err := st.ReadOwnerOverride(cfg.Repo, pr.Number, pr.HeadSHA, HashSessionID(sessID)); err != nil || ovr != nil {
		t.Errorf("owner override not cleaned up: (%v, %v)", ovr, err)
	}
	// Receipt must be persisted with MERGED status.
	rcpt, err := st.ReadReceipt(cfg.Repo, pr.HeadSHA)
	if err != nil || rcpt == nil || rcpt.Status != ReceiptStatusMerged {
		t.Errorf("expected MERGED receipt, got (%v, %v)", rcpt, err)
	}


}

func TestAcquireReleaseWorkspaceAndOpenPR(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	st := NewStateStore(t.TempDir())
	headSHA := strings.Repeat("a", 40)
	ws := &stubLifecycleWorkspace{
		lease:        WorkspaceLease{WorkspaceID: "ws-1", Branch: "feat/x", State: LeaseStateActive},
		statusLeases: []WorkspaceLease{{WorkspaceID: "ws-1", Branch: "feat/x"}},
		commits:      []CommitInfo{{SHA: headSHA}},
	}

	lease, err := AcquireWorkspace(context.Background(), cfg, AcquireWorkspaceOptions{Workspace: ws, Holder: "agent"})
	if err != nil || lease.WorkspaceID != "ws-1" {
		t.Fatalf("AcquireWorkspace = (%+v, %v), want ws-1", lease, err)
	}

	// ReleaseWorkspace resolves empty branch/head_sha before before-release hooks and passes branch to Release.
	cfgHook := baseGateConfig(root)
	cfgHook.Apps[0].Hooks = []HookSpec{
		{ID: "release-check", Stage: "release", When: "before", Mode: "sync", App: "forge-app", Action: "check_release", TimeoutSec: 5, Enabled: true},
	}
	var hookEv StageHookEvent
	resolver := func(_, _ string) (HookAction, error) {
		return HookAction{
			Fn: func(_ context.Context, ev StageHookEvent) (HookOutcome, error) {
				hookEv = ev
				return HookOutcome{Decision: HookDecisionContinue}, nil
			},
		}, nil
	}
	vRel := ReleaseWorkspace(context.Background(), cfgHook, ReleaseWorkspaceOptions{
		Workspace: ws, WorkspaceID: "ws-1", Holder: "agent", State: st, ActionResolver: resolver,
	})
	if vRel.Status != "OK" || vRel.ExitCode != 0 || len(ws.releasedReqs) != 1 {
		t.Errorf("ReleaseWorkspace = (%+v, reqs=%+v)", vRel, ws.releasedReqs)
	}
	if hookEv.Branch != "feat/x" || hookEv.HeadSHA != headSHA {
		t.Errorf("before-release hook event = (branch=%q, head_sha=%q), want (%q, %q)", hookEv.Branch, hookEv.HeadSHA, "feat/x", headSHA)
	}
	if ws.releasedReqs[0].Branch != "feat/x" || vRel.Details["branch"] != "feat/x" || vRel.Details["head_sha"] != headSHA {
		t.Errorf("release branch/head_sha not propagated: req=%+v details=%v", ws.releasedReqs[0], vRel.Details)
	}

	// OpenPR checks trackers and creates PR.
	cfgTr := baseGateConfig(root)
	cfgTr.Apps = append(cfgTr.Apps, AppBinding{ID: "tr", App: "tr-app", Enabled: true, Provides: []string{"tracker"}, Options: map[string]any{"required": true}})
	fg := &stubLifecycleForge{createdPRNum: 99}
	vNoTask := OpenPR(context.Background(), cfgTr, OpenPROptions{
		Forge: fg, Head: "feat/x", Title: "no ref", Trackers: []TrackerPort{&stubTracker{id: "tr"}},
	})
	if vNoTask.Status != "FIX_CONTRACT" || vNoTask.ExitCode != 3 {
		t.Errorf("OpenPR without task = %+v, want 3/FIX_CONTRACT", vNoTask)
	}
	validStatus := TrackerStatusValid
	vOpen := OpenPR(context.Background(), cfgTr, OpenPROptions{
		Forge: fg, Head: "feat/x", Title: "feat: ok", Body: "Fixes #1",
		Trackers: []TrackerPort{&stubTracker{
			id: "tr", refs: []TaskRef{{TrackerKind: "tr", Key: "#1", Raw: "#1"}},
			val: TrackerValidation{Valid: true, Status: &validStatus},
		}},
	})
	if vOpen.Status != "OK" || vOpen.ExitCode != 0 || vOpen.Details["pr_number"] != 99 {
		t.Errorf("OpenPR valid = %+v, want 0/OK pr_number=99", vOpen)
	}
}

func TestMergePRPerBaseLockReceiptAndBaseDrift(t *testing.T) {
	root := t.TempDir()
	raw := baseRepoRaw()
	raw["allowed_base_branches"] = []any{"epic/**"}
	cfg, err := ParseConfig(raw, root, baseParseOpts())
	if err != nil {
		t.Fatalf("ParseConfig(allowed_base_branches) failed: %v", err)
	}
	st := NewStateStore(t.TempDir())
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	mergeOID := strings.Repeat("d", 40)

	// 1. Holding MergeLock on default_branch ("main") must NOT block merging a PR targeting "epic/payments".
	_, unlockDefault, err := st.MergeLock(context.Background(), cfg.Repo, cfg.DefaultBranch)
	if err != nil {
		t.Fatalf("MergeLock(default_branch) failed: %v", err)
	}
	defer func() { _ = unlockDefault() }()

	prEpic := baseOpenPR()
	prEpic.BaseRef = "epic/payments"
	fgEpic := &stubLifecycleForge{
		snapshots: []PRSnapshot{prEpic, prEpic},
		mergeOut:  MergeOutcome{Merged: true, MergeCommitOID: mergeOID},
	}
	ctxMerge, cancelMerge := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelMerge()
	vMerged := MergePR(ctxMerge, cfg.Repo, prEpic.Number, cfg, MergePROptions{
		GateEvalOptions: GateEvalOptions{Forge: fgEpic, State: st, Now: &now},
	})
	if vMerged.ExitCode != 0 || vMerged.Status != "MERGED" {
		t.Fatalf("MergePR(base=epic/payments) while default_branch locked = %+v, want 0/MERGED", vMerged)
	}
	rcpt, err := st.ReadReceipt(cfg.Repo, prEpic.HeadSHA)
	if err != nil || rcpt == nil || rcpt.Status != ReceiptStatusMerged {
		t.Fatalf("expected MERGED receipt, got (%+v, %v)", rcpt, err)
	}
	if rcpt.BaseRef != "epic/payments" {
		t.Errorf("GateReceipt.BaseRef = %q, want %q", rcpt.BaseRef, "epic/payments")
	}

	// 2. Holding MergeLock on pr.BaseRef ("epic/payments") MUST block merging another PR on the same base.
	_, unlockEpic, err := st.MergeLock(context.Background(), cfg.Repo, "epic/payments")
	if err != nil {
		t.Fatalf("MergeLock(epic/payments) failed: %v", err)
	}
	defer func() { _ = unlockEpic() }()

	prEpic2 := baseOpenPR()
	prEpic2.Number = 43
	prEpic2.BaseRef = "epic/payments"
	prEpic2.HeadSHA = strings.Repeat("e", 40)
	fgBlocked := &stubLifecycleForge{
		snapshots: []PRSnapshot{prEpic2, prEpic2},
		mergeOut:  MergeOutcome{Merged: true, MergeCommitOID: mergeOID},
	}
	ctxShort, cancelShort := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancelShort()
	vBlocked := MergePR(ctxShort, cfg.Repo, prEpic2.Number, cfg, MergePROptions{
		GateEvalOptions: GateEvalOptions{Forge: fgBlocked, State: st, Now: &now},
	})
	if vBlocked.ExitCode == 0 || vBlocked.Status == "MERGED" {
		t.Errorf("MergePR(base=epic/payments) while base locked unexpectedly succeeded: %+v", vBlocked)
	}
	if fgBlocked.mergeCalls != 0 {
		t.Errorf("SquashMerge called %d times while base lock was held, want 0", fgBlocked.mergeCalls)
	}

	// 3. BaseRef drift between pre-lock pr0 ("epic/alpha") and post-lock pr ("epic/beta") must abort merge.
	prDrift0 := baseOpenPR()
	prDrift0.Number = 44
	prDrift0.BaseRef = "epic/alpha"
	prDrift0.HeadSHA = strings.Repeat("1", 40)
	prDrift1 := prDrift0
	prDrift1.BaseRef = "epic/beta"

	fgDrift := &stubLifecycleForge{
		snapshots: []PRSnapshot{prDrift0, prDrift1},
		mergeOut:  MergeOutcome{Merged: true, MergeCommitOID: mergeOID},
	}
	vDrift := MergePR(context.Background(), cfg.Repo, prDrift0.Number, cfg, MergePROptions{
		GateEvalOptions: GateEvalOptions{Forge: fgDrift, State: st, Now: &now},
	})
	if vDrift.ExitCode == 0 || vDrift.Status == "MERGED" {
		t.Errorf("MergePR with BaseRef drift (epic/alpha -> epic/beta) unexpectedly succeeded: %+v", vDrift)
	}
	if fgDrift.mergeCalls != 0 {
		t.Errorf("SquashMerge called %d times on BaseRef drift, want 0", fgDrift.mergeCalls)
	}
	if driftRcpt, err := st.ReadReceipt(cfg.Repo, prDrift0.HeadSHA); err != nil || driftRcpt != nil {
		t.Errorf("expected no receipt on BaseRef drift, got (%+v, %v)", driftRcpt, err)
	}
}

