package coretest

import (
	"context"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// RunForgePortContract verifies that any ForgePort implementation satisfies the core port contract.
func RunForgePortContract(t *testing.T, makeForge func(t *testing.T) core.ForgePort) {
	t.Helper()
	ctx := context.Background()
	fg := makeForge(t)

	_ = fg.ProtectedPathGlobs()
	_ = fg.GuardRules()

	snap, err := fg.FetchPRSnapshot(ctx, "acme/demo", 7)
	if err != nil {
		t.Fatalf("FetchPRSnapshot failed: %v", err)
	}
	if snap.Number != 7 || snap.Repo == "" || snap.HeadSHA == "" || snap.State == "" {
		t.Errorf("FetchPRSnapshot returned incomplete snapshot: %+v", snap)
	}

	prs, err := fg.FindOpenPRsByHead(ctx, "acme/demo", "feat/x")
	if err != nil {
		t.Fatalf("FindOpenPRsByHead failed: %v", err)
	}
	if len(prs) == 0 {
		t.Errorf("FindOpenPRsByHead returned empty slice")
	}

	files, err := fg.CompareCommits(ctx, "acme/demo", "111", "222")
	if err != nil {
		t.Fatalf("CompareCommits failed: %v", err)
	}
	if len(files) == 0 || files[0].Path == "" {
		t.Errorf("CompareCommits returned invalid files: %+v", files)
	}

	oid, err := fg.EnsureRemoteBranch(ctx, "acme/demo", "staging/plan-1", "main")
	if err != nil || oid == "" {
		t.Fatalf("EnsureRemoteBranch = (%q, %v), want non-empty oid", oid, err)
	}

	prNum, err := fg.CreatePR(ctx, "acme/demo", "feat/x", "main", "feat: contract", "Refs #1")
	if err != nil || prNum <= 0 {
		t.Fatalf("CreatePR = (%d, %v), want positive PR number", prNum, err)
	}

	if err := fg.AssignPR(ctx, "acme/demo", 7, []string{"alice"}); err != nil {
		t.Fatalf("AssignPR failed: %v", err)
	}
	if err := fg.PostComment(ctx, "acme/demo", 7, "contract comment"); err != nil {
		t.Fatalf("PostComment failed: %v", err)
	}

	actor, err := fg.CurrentActor(ctx)
	if err != nil || actor == "" {
		t.Fatalf("CurrentActor = (%q, %v), want non-empty actor", actor, err)
	}

	if err := fg.ApprovePR(ctx, "acme/demo", 7, snap.HeadSHA, "approved"); err != nil {
		t.Fatalf("ApprovePR failed: %v", err)
	}

	out, err := fg.SquashMerge(ctx, "acme/demo", 7, snap.HeadSHA)
	if err != nil || !out.Merged || out.MergeCommitOID == "" {
		t.Fatalf("SquashMerge = (%+v, %v), want merged with commit oid", out, err)
	}
}

// RunTrackerPortContract verifies that any TrackerPort implementation satisfies the core port contract.
func RunTrackerPortContract(t *testing.T, makeTracker func(t *testing.T) core.TrackerPort) {
	t.Helper()
	ctx := context.Background()
	tr := makeTracker(t)

	if tr.ID() == "" {
		t.Errorf("TrackerPort.ID() returned empty string")
	}
	_ = tr.Options()

	health, err := tr.Health(ctx, core.ProjectConfig{Repo: "acme/demo"})
	if err != nil || health == nil {
		t.Fatalf("Health = (%v, %v), want non-nil map", health, err)
	}

	refs, err := tr.ExtractRefs(ctx, "Refs #168", nil)
	if err != nil || len(refs) == 0 || refs[0].Raw == "" {
		t.Fatalf("ExtractRefs = (%+v, %v), want at least one ref", refs, err)
	}

	val, err := tr.ValidateOpen(ctx, refs[0], nil)
	if err != nil || val.Status == nil {
		t.Fatalf("ValidateOpen = (%+v, %v), want non-nil status", val, err)
	}

	tickets, err := tr.GetTickets(ctx, refs, nil)
	if err != nil || tickets.Status == nil {
		t.Fatalf("GetTickets = (%+v, %v), want non-nil status", tickets, err)
	}
}

// RunWorkspacePortContract verifies that any WorkspacePort implementation satisfies the core port contract.
func RunWorkspacePortContract(t *testing.T, makeWorkspace func(t *testing.T) core.WorkspacePort) {
	t.Helper()
	ctx := context.Background()
	ws := makeWorkspace(t)

	_ = ws.GuardRules()
	_ = ws.WritableRoots("/repo")

	sess := "sess-1"
	lease, err := ws.Acquire(ctx, "/repo", "agent", &sess, nil)
	if err != nil || lease.WorkspaceID == "" || lease.State == "" {
		t.Fatalf("Acquire = (%+v, %v), want valid lease", lease, err)
	}

	resumed, err := ws.Resume(ctx, "/repo", lease.WorkspaceID, "agent", &sess)
	if err != nil || resumed.WorkspaceID != lease.WorkspaceID {
		t.Fatalf("Resume = (%+v, %v), want workspace_id=%q", resumed, err, lease.WorkspaceID)
	}

	leases, err := ws.Status(ctx, "/repo", &lease.WorkspaceID)
	if err != nil || len(leases) == 0 {
		t.Fatalf("Status = (%+v, %v), want non-empty leases", leases, err)
	}

	ok, err := ws.VerifySessionLease(ctx, "/repo", "feat/x", sess)
	if err != nil || !ok {
		t.Fatalf("VerifySessionLease = (%v, %v), want true", ok, err)
	}

	execRes, err := ws.Exec(ctx, "/repo", lease.WorkspaceID, []string{"echo", "ok"}, core.ExecOptions{})
	if err != nil || execRes.ExitCode != 0 {
		t.Fatalf("Exec = (%+v, %v), want exit_code=0", execRes, err)
	}

	diffMap, err := ws.FSDiff(ctx, "/repo", lease.WorkspaceID, nil)
	if err != nil || diffMap == nil {
		t.Fatalf("FSDiff = (%v, %v), want non-nil map", diffMap, err)
	}

	commits, err := ws.CommitLog(ctx, "/repo", lease.WorkspaceID, nil)
	if err != nil || len(commits) == 0 || commits[0].SHA == "" {
		t.Fatalf("CommitLog = (%+v, %v), want at least one commit", commits, err)
	}

	changed, err := ws.CompareCommits(ctx, "/repo", lease.WorkspaceID, "111", "222")
	if err != nil || len(changed) == 0 || changed[0].Path == "" {
		t.Fatalf("CompareCommits = (%+v, %v), want changed files", changed, err)
	}

	reason := "contract-check"
	parked, err := ws.Park(ctx, "/repo", lease.WorkspaceID, "agent", &reason)
	if err != nil || parked.WorkspaceID != lease.WorkspaceID {
		t.Fatalf("Park = (%+v, %v), want workspace_id=%q", parked, err, lease.WorkspaceID)
	}

	if err := ws.Release(ctx, core.ReleaseOptions{
		ProjectRoot: "/repo",
		WorkspaceID: lease.WorkspaceID,
		Holder:      "agent",
	}); err != nil {
		t.Fatalf("Release failed: %v", err)
	}
}

// RunReviewerPortContract verifies that any ReviewerPort implementation satisfies the core port contract.
func RunReviewerPortContract(t *testing.T, makeReviewer func(t *testing.T) core.ReviewerPort) {
	t.Helper()
	ctx := context.Background()
	rev := makeReviewer(t)

	if rev.ID() == "" {
		t.Errorf("ReviewerPort.ID() returned empty string")
	}
	_ = rev.Options()
	_ = rev.EvaluatesOnFindings()
	_ = rev.Priority()
	_ = rev.RunLast()
	_ = rev.CountsTowardBreaker()
	_ = rev.FormatRollupBypassMarker("222", 2)

	health, err := rev.Health(ctx, core.ProjectConfig{Repo: "acme/demo"})
	if err != nil || health == nil {
		t.Fatalf("Health = (%v, %v), want non-nil map", health, err)
	}

	verdict, err := rev.Evaluate(
		ctx,
		core.PRSnapshot{Repo: "acme/demo", Number: 7, BaseSHA: "111", HeadSHA: "222"},
		core.ReviewEvalContext{Repo: "acme/demo", PRNumber: 7, HeadSHA: "222"},
	)
	if err != nil || verdict.Status == "" {
		t.Fatalf("Evaluate = (%+v, %v), want non-empty status", verdict, err)
	}
}
