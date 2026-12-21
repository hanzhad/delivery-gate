package core

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestTripCircuitBreakerPassesReviewerDetailsAndDoesNotPark(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	st := NewStateStore(t.TempDir())
	fg := &stubForge{}
	ws := &stubParkWorkspace{}
	now := time.Date(2026, 12, 21, 14, 0, 0, 0, time.UTC)

	rev := &stubReviewer{
		id: "pol", priority: 950, runLast: true, evalOnFindings: true, countsTowardBreaker: true,
		verdict: ReviewerVerdict{
			Status: ReviewerStatusCircuitBreaker,
			Reason: "3 finding commits",
			Details: map[string]any{
				"reviewer_source": "custom-policy",
				"finding_rounds":  3,
			},
		},
	}

	pr := baseOpenPR()
	v := DecidePRGate(context.Background(), pr, cfg, GateEvalOptions{
		Forge: fg, State: st, Reviewers: []ReviewerPort{rev}, Workspace: ws,
		WorkspaceID: "ws-s9", ReadOnly: false, Now: &now,
	})
	if v.Status != "CIRCUIT_BREAKER" || v.ExitCode != 5 {
		t.Fatalf("DecidePRGate = %+v, want 5/CIRCUIT_BREAKER", v)
	}
	if len(ws.parkedIDs) != 0 {
		t.Errorf("tripCircuitBreaker must not call Workspace.Park, got parkedIDs=%v", ws.parkedIDs)
	}
	if v.Details["reviewer_source"] != "custom-policy" {
		t.Errorf("expected reviewer Details pass-through, got %v", v.Details)
	}
	if _, exists := v.Details["classification_required"]; exists {
		t.Errorf("tripCircuitBreaker must not inject hardcoded classification_required, got %v", v.Details)
	}
	if _, exists := v.Details["next_actions"]; exists {
		t.Errorf("tripCircuitBreaker must not inject hardcoded next_actions, got %v", v.Details)
	}

	// Persisted breaker on subsequent evaluation must not inject hardcoded circuitBreakerDetails.
	vPersisted := DecidePRGate(context.Background(), pr, cfg, GateEvalOptions{
		Forge: fg, State: st, ReadOnly: true, Now: &now,
	})
	if vPersisted.Status != "CIRCUIT_BREAKER" || vPersisted.ExitCode != 5 {
		t.Fatalf("persisted DecidePRGate = %+v, want 5/CIRCUIT_BREAKER", vPersisted)
	}
	if _, exists := vPersisted.Details["classification_required"]; exists {
		t.Errorf("persisted breaker must not inject hardcoded classification_required, got %v", vPersisted.Details)
	}
	if _, exists := vPersisted.Details["next_actions"]; exists {
		t.Errorf("persisted breaker must not inject hardcoded next_actions, got %v", vPersisted.Details)
	}
}

func TestReleaseWorkspaceDelegatesReceiptToBeforeReleaseHook(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	st := NewStateStore(t.TempDir())
	headSHA := strings.Repeat("c", 40)

	ws := &stubLifecycleWorkspace{
		lease:        WorkspaceLease{WorkspaceID: "ws-s9", Branch: "feat/s9", State: LeaseStateActive},
		statusLeases: []WorkspaceLease{{WorkspaceID: "ws-s9", Branch: "feat/s9"}},
		commits:      []CommitInfo{{SHA: headSHA}},
	}

	// Without a saved receipt and without a blocking before-release hook, release succeeds.
	vOK := ReleaseWorkspace(context.Background(), cfg, ReleaseWorkspaceOptions{
		Workspace: ws, WorkspaceID: "ws-s9", Holder: "agent", State: st,
	})
	if vOK.ExitCode != 0 || vOK.Status != "OK" {
		t.Fatalf("ReleaseWorkspace without receipt or hook = %+v, want 0/OK", vOK)
	}
	if len(ws.releasedReqs) != 1 || ws.releasedReqs[0].WorkspaceID != "ws-s9" {
		t.Errorf("expected workspace ws-s9 to be released, got %+v", ws.releasedReqs)
	}

	// A before-release hook tightening with RECEIPT_MISSING blocks release cleanly.
	cfgHook := baseGateConfig(root)
	cfgHook.Apps[0].Hooks = []HookSpec{
		{ID: "receipt-gate", Stage: "release", When: "before", Mode: "sync", App: "forge-app", Action: "verify_receipt", TimeoutSec: 5, Enabled: true},
	}
	wsBlocked := &stubLifecycleWorkspace{
		lease:        WorkspaceLease{WorkspaceID: "ws-s9-blocked", Branch: "feat/s9", State: LeaseStateActive},
		statusLeases: []WorkspaceLease{{WorkspaceID: "ws-s9-blocked", Branch: "feat/s9"}},
		commits:      []CommitInfo{{SHA: headSHA}},
	}
	resolver := func(_, _ string) (HookAction, error) {
		return HookAction{
			Fn: func(_ context.Context, _ StageHookEvent) (HookOutcome, error) {
				verdict := GateVerdict{ExitCode: 3, Status: "RECEIPT_MISSING", Reason: "missing receipt"}
				return HookOutcome{Decision: HookDecisionTighten, Verdict: &verdict}, nil
			},
		}, nil
	}
	vBlocked := ReleaseWorkspace(context.Background(), cfgHook, ReleaseWorkspaceOptions{
		Workspace: wsBlocked, WorkspaceID: "ws-s9-blocked", Holder: "agent", State: st, ActionResolver: resolver,
	})
	if vBlocked.ExitCode != 3 || vBlocked.Status != "RECEIPT_MISSING" {
		t.Fatalf("ReleaseWorkspace with blocking before-release hook = %+v, want 3/RECEIPT_MISSING", vBlocked)
	}
	if len(wsBlocked.releasedReqs) != 0 {
		t.Errorf("ReleaseWorkspace must not release when before-release hook blocks, got %+v", wsBlocked.releasedReqs)
	}
}
