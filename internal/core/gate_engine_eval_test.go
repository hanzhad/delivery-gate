package core

import (
	"context"
	"testing"
	"time"
)

type stubEvalForge struct {
	stubForge
	postedComments []string
}

func (f *stubEvalForge) PostComment(_ context.Context, _ string, _ int, body string) error {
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

func TestDecidePRGateTrackersAndTaskScopedOverride(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	cfg.Apps = append(cfg.Apps, AppBinding{ID: "tr", App: "tr-app", Enabled: true, Provides: []string{"tracker"}, Options: map[string]any{"required": true}})
	st := NewStateStore(t.TempDir())
	fg := &stubEvalForge{}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	vNoTask := DecidePRGate(context.Background(), baseOpenPR(), cfg, GateEvalOptions{
		Forge: fg, State: st, Trackers: []TrackerPort{&stubTracker{id: "tr"}}, ReadOnly: true, Now: &now,
	})
	if vNoTask.Status != "FIX_CONTRACT" || vNoTask.Reason != "no task" {
		t.Errorf("no task verdict = %+v, want FIX_CONTRACT no task", vNoTask)
	}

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
}
