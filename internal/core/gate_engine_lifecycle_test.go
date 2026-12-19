package core

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type stubLifecycleForge struct {
	stubStagingForge
	snapshots    []PRSnapshot
	fetchIdx     int
	fetchErr     error
	approvedSHAs []string
	approveErr   error
	mergeOut     MergeOutcome
	mergeErr     error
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
func (f *stubLifecycleForge) ApprovePR(_ context.Context, _ string, _ int, headSHA, _ string) error {
	if f.approveErr != nil {
		return f.approveErr
	}
	f.approvedSHAs = append(f.approvedSHAs, headSHA)
	return nil
}
func (f *stubLifecycleForge) SquashMerge(_ context.Context, _ string, _ int, _ string) (MergeOutcome, error) {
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

func TestMergePRConfirmOwnerApproveStagingAndPostMergeSync(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	cfg.Apps[0].Options = map[string]any{"approve_on_merge": true}
	st := NewStateStore(t.TempDir())
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	pr := baseOpenPR()
	pr.ReviewDecision = "REVIEW_REQUIRED"
	mergeOID := strings.Repeat("c", 40)
	fg := &stubLifecycleForge{
		stubStagingForge: stubStagingForge{stubForge: stubForge{protectedGlobs: []string{"internal/core/*.go"}, actor: "reviewer-bot"}},
		snapshots:        []PRSnapshot{pr, pr},
		mergeOut:         MergeOutcome{Merged: true, MergeCommitOID: mergeOID},
	}

	// ConfirmOwner without session fails.
	vNoSess := MergePR(context.Background(), cfg.Repo, pr.Number, cfg, MergePROptions{
		GateEvalOptions: GateEvalOptions{Forge: fg, State: st, ConfirmOwner: true, Now: &now},
	})
	if vNoSess.ExitCode != 1 || vNoSess.Status != "ERROR" {
		t.Errorf("confirm_owner without session = %+v, want 1/ERROR", vNoSess)
	}

	// ExpectedHeadSHA mismatch returns 6/HEAD_DRIFTED.
	wrongSHA := strings.Repeat("9", 40)
	vDrift := MergePR(context.Background(), cfg.Repo, pr.Number, cfg, MergePROptions{
		GateEvalOptions: GateEvalOptions{Forge: fg, State: st, Now: &now},
		ExpectedHeadSHA: &wrongSHA,
	})
	if vDrift.ExitCode != 6 || vDrift.Status != "HEAD_DRIFTED" {
		t.Errorf("expected_head_sha mismatch = %+v, want 6/HEAD_DRIFTED", vDrift)
	}

	// Full merge with confirm_owner, approve_on_merge, and non-blocking post_merge_sync warning.
	fg.fetchIdx = 0
	sessID := "owner-session"
	vMerged := MergePR(context.Background(), cfg.Repo, pr.Number, cfg, MergePROptions{
		GateEvalOptions: GateEvalOptions{Forge: fg, State: st, SessionID: &sessID, ConfirmOwner: true, Now: &now},
		ExpectedHeadSHA: &pr.HeadSHA,
		PostMergeSync:   func(_, _ string) (string, error) { return "", errors.New("dirty worktree") },
	})
	if vMerged.ExitCode != 0 || vMerged.Status != "MERGED" {
		t.Fatalf("MergePR = %+v, want 0/MERGED", vMerged)
	}
	if len(fg.approvedSHAs) != 1 || fg.approvedSHAs[0] != pr.HeadSHA {
		t.Errorf("expected ApprovePR for %s, got %v", pr.HeadSHA, fg.approvedSHAs)
	}
	if warn, _ := vMerged.Details["sync_warning"].(string); !strings.Contains(warn, "dirty worktree") {
		t.Errorf("expected sync_warning in details, got %v", vMerged.Details)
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

	// Staging merge updates StagingRecord verified_commits and latest_verified_tip.
	st2 := NewStateStore(t.TempDir())
	initOID := strings.Repeat("1", 40)
	if _, err := st2.SaveStaging(StagingRecord{
		Schema: 1, Repo: cfg.Repo, StagingBranch: "staging/s1", DefaultBranch: "main",
		InitialBaseOID: initOID, LatestVerifiedTip: initOID, CreatedAt: "2026-12-16T00:00:00Z",
	}); err != nil {
		t.Fatalf("SaveStaging: %v", err)
	}
	sb := "staging/s1"
	prSt := baseOpenPR()
	prSt.BaseRef = sb
	fgSt := &stubLifecycleForge{
		snapshots: []PRSnapshot{prSt, prSt},
		mergeOut:  MergeOutcome{Merged: true, MergeCommitOID: mergeOID},
	}
	vSt := MergePR(context.Background(), cfg.Repo, prSt.Number, cfg, MergePROptions{
		GateEvalOptions: GateEvalOptions{Forge: fgSt, State: st2, StagingBase: &sb, Now: &now},
	})
	if vSt.ExitCode != 0 || vSt.Status != "MERGED" {
		t.Fatalf("staging MergePR = %+v, want 0/MERGED", vSt)
	}
	stRec, err := st2.ReadStaging(cfg.Repo, sb)
	if err != nil || stRec == nil || stRec.LatestVerifiedTip != mergeOID || len(stRec.VerifiedCommits) != 1 {
		t.Errorf("staging ledger not updated: (%+v, %v)", stRec, err)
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

	// Release without receipt fails with RECEIPT_MISSING.
	vMiss := ReleaseWorkspace(context.Background(), cfg, ReleaseWorkspaceOptions{
		Workspace: ws, WorkspaceID: "ws-1", Holder: "agent", State: st,
	})
	if vMiss.Status != "RECEIPT_MISSING" || vMiss.ExitCode != 3 {
		t.Errorf("ReleaseWorkspace without receipt = %+v, want 3/RECEIPT_MISSING", vMiss)
	}

	// Save valid receipt -> ReleaseWorkspace succeeds.
	if _, err := st.SaveReceipt(GateReceipt{
		Schema: 1, AllowRelease: true, Status: ReceiptStatusMerged, Repo: cfg.Repo, PR: 42,
		HeadSHA: headSHA, BaseRef: "main", RecordedAt: "2026-12-16T12:00:00Z",
	}); err != nil {
		t.Fatalf("SaveReceipt: %v", err)
	}
	vRel := ReleaseWorkspace(context.Background(), cfg, ReleaseWorkspaceOptions{
		Workspace: ws, WorkspaceID: "ws-1", Holder: "agent", State: st,
	})
	if vRel.Status != "OK" || vRel.ExitCode != 0 || len(ws.releasedReqs) != 1 || !ws.releasedReqs[0].ReceiptVerified {
		t.Errorf("ReleaseWorkspace verified = (%+v, reqs=%+v)", vRel, ws.releasedReqs)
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
