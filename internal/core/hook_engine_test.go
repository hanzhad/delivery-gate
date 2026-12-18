package core

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestEnforceMonotonicVerdictLatticeAndProtectedStates(t *testing.T) {
	candErr := GateVerdict{ExitCode: 1, Status: "ERROR", AllowAdmin: false, Reason: "hook error"}

	protectedBases := []GateVerdict{
		{ExitCode: 5, Status: "NEEDS_OWNER", Reason: "protected_paths", Details: map[string]any{"owner_causes": []string{"protected_paths"}}},
		{ExitCode: 5, Status: "NEEDS_OWNER", Reason: "protected:.github/workflows/ci.yml"},
		{ExitCode: 6, Status: "CIRCUIT_BREAKER", Reason: "tripped"},
		{ExitCode: 3, Status: "PR_TOO_LARGE", Reason: "oversized"},
		{ExitCode: 7, Status: "HEAD_DRIFTED", Reason: "drifted"},
		{ExitCode: 0, Status: "MERGED", Reason: "done"},
	}
	for _, base := range protectedBases {
		if _, err := EnforceMonotonicVerdict(base, candErr); err == nil {
			t.Errorf("expected HookLatticeError for protected base %s", base.Status)
		} else {
			var le *HookLatticeError
			if !errors.As(err, &le) {
				t.Errorf("expected *HookLatticeError for %s, got %T", base.Status, err)
			}
		}
	}

	humanOwner := GateVerdict{
		ExitCode: 5,
		Status:   "NEEDS_OWNER",
		Reason:   "reviewer_owner",
		Details:  map[string]any{"owner_causes": []string{"reviewer_owner"}, "receipt_eligible": true},
	}
	tightened, err := EnforceMonotonicVerdict(humanOwner, GateVerdict{
		ExitCode: 1,
		Status:   "ERROR",
		Reason:   "hook error",
		Details:  map[string]any{"extra": "kept", "owner_causes": []string{"forged"}, "override_id": "forged"},
	})
	if err != nil {
		t.Fatalf("EnforceMonotonicVerdict(humanOwner) unexpected err: %v", err)
	}
	if tightened.ExitCode != 1 || tightened.Status != "ERROR" {
		t.Errorf("tightened = (%d, %s), want (1, ERROR)", tightened.ExitCode, tightened.Status)
	}
	if !reflect.DeepEqual(tightened.Details["owner_causes"], []string{"reviewer_owner"}) {
		t.Errorf("base owner_causes overwritten: %#v", tightened.Details["owner_causes"])
	}
	if tightened.Details["extra"] != "kept" {
		t.Errorf("candidate non-protected detail missing: %#v", tightened.Details)
	}
	if _, forged := tightened.Details["override_id"]; forged {
		t.Errorf("protected key override_id leaked from candidate")
	}

	downgradeCases := []struct {
		name      string
		base      GateVerdict
		candidate GateVerdict
	}{
		{"nonzero_to_zero", GateVerdict{ExitCode: 3, Status: "FIX_FINDINGS"}, GateVerdict{ExitCode: 0, Status: "OK"}},
		{"ready_no_merge_to_ok", GateVerdict{ExitCode: 0, Status: "READY_NO_MERGE"}, GateVerdict{ExitCode: 0, Status: "OK"}},
		{"escalate_admin", GateVerdict{ExitCode: 0, Status: "OK", AllowAdmin: false}, GateVerdict{ExitCode: 3, Status: "FIX_FINDINGS", AllowAdmin: true}},
		{"lower_rank", GateVerdict{ExitCode: 5, Status: "NEEDS_OWNER"}, GateVerdict{ExitCode: 2, Status: "WAIT"}},
		{"enable_receipt_eligible", GateVerdict{ExitCode: 3, Status: "FIX_FINDINGS", Details: map[string]any{"receipt_eligible": false}}, GateVerdict{ExitCode: 5, Status: "NEEDS_OWNER", Details: map[string]any{"receipt_eligible": true}}},
	}
	for _, tc := range downgradeCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := EnforceMonotonicVerdict(tc.base, tc.candidate); err == nil {
				t.Errorf("expected HookLatticeError for %s", tc.name)
			}
		})
	}
}

func TestDispatchHooksSyncTimeoutErrorAndResolution(t *testing.T) {
	ev := StageHookEvent{Stage: "open_pr", When: "before", Repo: "acme/api"}

	hSlow := HookSpec{ID: "slow", Stage: "open_pr", When: "before", Mode: "sync", App: "ext", Action: "slow", TimeoutSec: 1, Enabled: true}
	resTO := DispatchHooks(context.Background(), []HookSpec{hSlow}, ev, HookDispatchOptions{
		TimeoutOverride: 40 * time.Millisecond,
		ActionResolver: func(_, _ string) (HookAction, error) {
			return HookAction{Fn: func(ctx context.Context, _ StageHookEvent) (HookOutcome, error) {
				select {
				case <-time.After(300 * time.Millisecond):
					return HookOutcome{Decision: HookDecisionContinue}, nil
				case <-ctx.Done():
					return HookOutcome{}, ctx.Err()
				}
			}}, nil
		},
	})
	if resTO.OK || !strings.Contains(resTO.Error, "timed out") {
		t.Errorf("timeout result = %#v, want !OK with 'timed out'", resTO)
	}

	hErr := HookSpec{ID: "err", Stage: "open_pr", When: "before", Mode: "sync", App: "ext", Action: "boom", Enabled: true}
	resErr := DispatchHooks(context.Background(), []HookSpec{hErr}, ev, HookDispatchOptions{
		ActionResolver: func(_, _ string) (HookAction, error) {
			return HookAction{Fn: func(_ context.Context, _ StageHookEvent) (HookOutcome, error) {
				return HookOutcome{}, errors.New("kaboom")
			}}, nil
		},
	})
	if resErr.OK || !strings.Contains(resErr.Error, "kaboom") {
		t.Errorf("error result = %#v, want !OK with 'kaboom'", resErr)
	}

	hMiss := HookSpec{ID: "miss", Stage: "open_pr", When: "before", Mode: "sync", App: "ext", Action: "missing", Enabled: true}
	resMiss := DispatchHooks(context.Background(), []HookSpec{hMiss}, ev, HookDispatchOptions{
		ActionResolver: func(_, _ string) (HookAction, error) {
			return HookAction{}, errors.New("missing")
		},
	})
	if resMiss.OK || !strings.Contains(resMiss.Error, "resolve failed") {
		t.Errorf("resolve failure = %#v, want !OK with 'resolve failed'", resMiss)
	}

	hOK := HookSpec{ID: "ok", Stage: "open_pr", When: "before", Mode: "sync", App: "ext", Action: "ok", Enabled: true}
	resNoAR := DispatchHooks(context.Background(), []HookSpec{hOK}, ev, HookDispatchOptions{})
	if resNoAR.OK || !strings.Contains(resNoAR.Error, "missing action_resolver") {
		t.Errorf("missing resolver = %#v, want !OK with 'missing action_resolver'", resNoAR)
	}

	resOK := DispatchHooks(context.Background(), []HookSpec{hOK}, ev, HookDispatchOptions{
		ActionResolver: func(_, _ string) (HookAction, error) {
			return HookAction{Fn: func(_ context.Context, _ StageHookEvent) (HookOutcome, error) {
				return HookOutcome{}, nil
			}}, nil
		},
	})
	if !resOK.OK || resOK.Outcome.Decision != HookDecisionContinue {
		t.Errorf("default continue = %#v, want OK continue", resOK)
	}
}

func TestDispatchHooksReadOnlySuppressesAsyncAndMutating(t *testing.T) {
	var calls []string
	roTrue := true
	roFalse := false

	actions := map[string]HookAction{
		"bg":      {Fn: func(_ context.Context, _ StageHookEvent) (HookOutcome, error) { calls = append(calls, "bg"); return HookOutcome{Decision: HookDecisionContinue}, nil }},
		"mut":     {Mutating: true, Fn: func(_ context.Context, _ StageHookEvent) (HookOutcome, error) { calls = append(calls, "mut"); return HookOutcome{Decision: HookDecisionContinue}, nil }},
		"rofalse": {ReadOnly: &roFalse, Fn: func(_ context.Context, _ StageHookEvent) (HookOutcome, error) { calls = append(calls, "rofalse"); return HookOutcome{Decision: HookDecisionContinue}, nil }},
		"opt_mut": {ReadOnly: &roTrue, Fn: func(_ context.Context, _ StageHookEvent) (HookOutcome, error) { calls = append(calls, "opt_mut"); return HookOutcome{Decision: HookDecisionContinue}, nil }},
		"ro":      {ReadOnly: &roTrue, Fn: func(_ context.Context, _ StageHookEvent) (HookOutcome, error) { calls = append(calls, "ro"); return HookOutcome{Decision: HookDecisionContinue}, nil }},
	}
	hooks := []HookSpec{
		{ID: "h1", Stage: "gate_evaluate", When: "after", Mode: "async", App: "ext", Action: "bg", Enabled: true},
		{ID: "h2", Stage: "gate_evaluate", When: "after", Mode: "sync", App: "ext", Action: "mut", Enabled: true},
		{ID: "h3", Stage: "gate_evaluate", When: "after", Mode: "sync", App: "ext", Action: "opt_mut", Enabled: true, Options: map[string]any{"mutating": true}},
		{ID: "h4", Stage: "gate_evaluate", When: "after", Mode: "sync", App: "ext", Action: "rofalse", Enabled: true},
		{ID: "h5", Stage: "gate_evaluate", When: "after", Mode: "sync", App: "ext", Action: "ro", Enabled: true},
	}

	ev := StageHookEvent{Stage: "gate_evaluate", When: "after", Repo: "acme/api", ReadOnly: true}
	res := DispatchHooks(context.Background(), hooks, ev, HookDispatchOptions{
		ActionResolver: func(_, act string) (HookAction, error) { return actions[act], nil },
	})
	if !res.OK {
		t.Fatalf("DispatchHooks read_only failed: %s", res.Error)
	}
	if !reflect.DeepEqual(res.Executed, []string{"h5"}) {
		t.Errorf("Executed = %v, want [h5]", res.Executed)
	}
	if !reflect.DeepEqual(res.Suppressed, []string{"h1", "h2", "h3", "h4"}) {
		t.Errorf("Suppressed = %v, want [h1 h2 h3 h4]", res.Suppressed)
	}
	if !reflect.DeepEqual(calls, []string{"ro"}) {
		t.Errorf("calls = %v, want [ro]", calls)
	}
}

func TestDispatchHooksAsyncReapingAndOptionPrecedence(t *testing.T) {
	canceled := make(chan struct{}, 1)
	hAsync := HookSpec{ID: "bg", Stage: "merge", When: "after", Mode: "async", App: "ext", Action: "bg", TimeoutSec: 1, Enabled: true}
	ev := StageHookEvent{Stage: "merge", When: "after", Repo: "acme/api", ReadOnly: false}

	start := time.Now()
	res := DispatchHooks(context.Background(), []HookSpec{hAsync}, ev, HookDispatchOptions{
		TimeoutOverride: 60 * time.Millisecond,
		ActionResolver: func(_, _ string) (HookAction, error) {
			return HookAction{Fn: func(ctx context.Context, _ StageHookEvent) (HookOutcome, error) {
				<-ctx.Done()
				canceled <- struct{}{}
				return HookOutcome{}, ctx.Err()
			}}, nil
		},
	})
	if !res.OK || len(res.AsyncHandles) != 1 {
		t.Fatalf("async dispatch = %#v, want OK with 1 handle", res)
	}
	if time.Since(start) > 250*time.Millisecond {
		t.Errorf("async dispatch blocked for %v", time.Since(start))
	}
	wait := 500 * time.Millisecond
	ReapAsyncHooks(res.AsyncHandles, &wait)
	select {
	case <-res.AsyncHandles[0].Done():
	default:
		t.Errorf("async handle not done after ReapAsyncHooks")
	}
	select {
	case <-canceled:
	case <-time.After(500 * time.Millisecond):
		t.Errorf("async hook context was not canceled on timeout")
	}

	var seenOpts map[string]any
	hook := HookSpec{
		ID:      "opt-hook",
		Stage:   "open_pr",
		When:    "before",
		Mode:    "sync",
		App:     "checker",
		Action:  "run",
		Enabled: true,
		Options: map[string]any{"max_files": 2, "extra": "hook"},
	}
	resOpts := DispatchHooks(context.Background(), []HookSpec{hook}, StageHookEvent{
		Stage:   "open_pr",
		When:    "before",
		Repo:    "acme/api",
		Options: map[string]any{"from_event": true, "max_files": 10},
	}, HookDispatchOptions{
		BindingOptions: map[string]map[string]any{
			"checker": {"require_clean": true, "max_files": 5},
		},
		ActionResolver: func(_, _ string) (HookAction, error) {
			return HookAction{Fn: func(_ context.Context, e StageHookEvent) (HookOutcome, error) {
				seenOpts = e.Options
				return HookOutcome{Decision: HookDecisionContinue}, nil
			}}, nil
		},
	})
	if !resOpts.OK {
		t.Fatalf("option precedence dispatch failed: %s", resOpts.Error)
	}
	wantOpts := map[string]any{"from_event": true, "require_clean": true, "max_files": 2, "extra": "hook"}
	if !reflect.DeepEqual(seenOpts, wantOpts) {
		t.Errorf("seen options = %#v, want %#v", seenOpts, wantOpts)
	}
}

func TestDispatchHooksTightenWithoutAndWithBaseVerdict(t *testing.T) {
	ev := StageHookEvent{Stage: "open_pr", When: "before", Repo: "acme/api"}
	h := HookSpec{ID: "tight", Stage: "open_pr", When: "before", Mode: "sync", App: "ext", Action: "check", Enabled: true}

	badRes := DispatchHooks(context.Background(), []HookSpec{h}, ev, HookDispatchOptions{
		ActionResolver: func(_, _ string) (HookAction, error) {
			return HookAction{Fn: func(_ context.Context, _ StageHookEvent) (HookOutcome, error) {
				return HookOutcome{
					Decision: HookDecisionTighten,
					Verdict:  &GateVerdict{ExitCode: 0, Status: "OK"},
				}, nil
			}}, nil
		},
	})
	if badRes.OK || !strings.Contains(badRes.Error, "lattice violation") || !reflect.DeepEqual(badRes.Rejected, []string{"tight"}) {
		t.Errorf("bad tighten without base = %#v, want lattice violation + rejected [tight]", badRes)
	}

	okRes := DispatchHooks(context.Background(), []HookSpec{h}, ev, HookDispatchOptions{
		ActionResolver: func(_, _ string) (HookAction, error) {
			return HookAction{Fn: func(_ context.Context, _ StageHookEvent) (HookOutcome, error) {
				return HookOutcome{
					Decision: HookDecisionTighten,
					Verdict: &GateVerdict{
						ExitCode: 3,
						Status:   "FIX_FINDINGS",
						Reason:   "found issue",
						Details:  map[string]any{"detail": "ok", "override_id": "strip-me"},
					},
				}, nil
			}}, nil
		},
	})
	if !okRes.OK || okRes.Outcome.Decision != HookDecisionTighten || okRes.Outcome.Verdict == nil {
		t.Fatalf("valid tighten = %#v, want OK tighten verdict", okRes)
	}
	if _, leaked := okRes.Outcome.Verdict.Details["override_id"]; leaked {
		t.Errorf("protected key override_id not stripped")
	}

	base := GateVerdict{ExitCode: 5, Status: "NEEDS_OWNER", Reason: "reviewer_owner"}
	rejRes := DispatchHooks(context.Background(), []HookSpec{h}, ev, HookDispatchOptions{
		BaseVerdict: &base,
		ActionResolver: func(_, _ string) (HookAction, error) {
			return HookAction{Fn: func(_ context.Context, _ StageHookEvent) (HookOutcome, error) {
				return HookOutcome{
					Decision: HookDecisionTighten,
					Verdict:  &GateVerdict{ExitCode: 2, Status: "WAIT", Reason: "downgrade"},
				}, nil
			}}, nil
		},
	})
	if !rejRes.OK || !reflect.DeepEqual(rejRes.Rejected, []string{"tight"}) {
		t.Errorf("downgrade with base = %#v, want OK with rejected [tight]", rejRes)
	}
}
