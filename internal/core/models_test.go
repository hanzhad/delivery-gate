package core

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestConfigVersionAndHookStages(t *testing.T) {
	if ConfigVersion != 4 {
		t.Fatalf("ConfigVersion = %d, want 4", ConfigVersion)
	}
	wantStages := [5]string{"acquire", "open_pr", "release", "gate_evaluate", "merge"}
	if HookStages != wantStages {
		t.Fatalf("HookStages = %v, want %v", HookStages, wantStages)
	}
}

func TestProjectConfigHooksMergesAppAndHookOptions(t *testing.T) {
	cfg := ProjectConfig{
		Version:       ConfigVersion,
		Kind:          ProjectKindRepo,
		ProjectRoot:   "/repo",
		DefaultBranch: "main",
		Apps: []AppBinding{
			{
				ID:      "enabled-app",
				App:     "sample-app",
				Enabled: true,
				Options: map[string]any{"shared": "from-app", "override": "app-val"},
				Hooks: []HookSpec{
					{
						ID:         "h1",
						Stage:      "open_pr",
						When:       "after",
						Mode:       "sync",
						App:        "sample-app",
						Action:     "notify",
						TimeoutSec: 30,
						Enabled:    true,
						Options:    map[string]any{"override": "hook-val", "local": true},
					},
				},
			},
			{
				ID:      "disabled-app",
				App:     "inactive-app",
				Enabled: false,
				Hooks: []HookSpec{
					{
						ID:      "h2",
						Stage:   "merge",
						When:    "after",
						Mode:    "async",
						App:     "inactive-app",
						Action:  "skip",
						Enabled: true,
					},
				},
			},
		},
	}

	got := cfg.Hooks()
	if len(got) != 1 {
		t.Fatalf("len(Hooks()) = %d, want 1", len(got))
	}
	if got[0].ID != "h1" {
		t.Errorf("Hooks()[0].ID = %q, want %q", got[0].ID, "h1")
	}
	wantOpts := map[string]any{"shared": "from-app", "override": "hook-val", "local": true}
	if !reflect.DeepEqual(got[0].Options, wantOpts) {
		t.Errorf("Hooks()[0].Options = %#v, want %#v", got[0].Options, wantOpts)
	}
	if cfg.Apps[0].Options["override"] != "app-val" {
		t.Errorf("app options mutated: got %v, want app-val", cfg.Apps[0].Options["override"])
	}
}

func TestAdapterMCPToolAppName(t *testing.T) {
	tool := AdapterMCPTool{
		Name:        "check_status",
		Mode:        ToolModeRO,
		Description: "Inspect status",
		InputSchema: map[string]any{"type": "object"},
		App:         "sample-adapter",
		Action:      "status",
	}
	if tool.AppName() != "sample-adapter" {
		t.Fatalf("AppName() = %q, want %q", tool.AppName(), "sample-adapter")
	}
}

func TestModelsJSONRoundTrip(t *testing.T) {
	enabled := false
	prevPath := "old/file.go"
	conclusion := "success"
	trackerStatus := TrackerStatusValid
	mergeOID := "abc123"
	wsPath := "/workspaces/repo"
	rewritten := "safe-cmd"

	origPR := PRSnapshot{
		Repo:        "org/repo",
		Number:      42,
		State:       "OPEN",
		IsDraft:     false,
		Mergeable:   "MERGEABLE",
		HeadRef:     "feat/slice",
		HeadSHA:     "111111",
		BaseRef:     "main",
		BaseSHA:     "000000",
		Title:       "feat: add core",
		Body:        "Fixes #1",
		Author:      "dev",
		Labels:      []string{"ready"},
		FilesStatus: FilesStatusOK,
		ChangedFiles: []ChangedFile{
			{
				Path:         "new/file.go",
				Additions:    10,
				Deletions:    2,
				AddedBytes:   256,
				Status:       "renamed",
				PreviousPath: &prevPath,
			},
		},
		Commits: []CommitInfo{{SHA: "111111", Message: "feat: init", Parents: []string{"000000"}}},
		Checks:  []CheckResult{{Name: "ci", Status: "COMPLETED", Conclusion: &conclusion}},
		Reviews: []ReviewRecord{{Author: "rev", State: "APPROVED", CommitOID: "111111"}},
		Comments: []CommentRecord{
			{ID: "c1", Author: "rev", Body: "ok", CreatedAt: "2026-01-01T00:00:00Z"},
		},
		ReviewDecision: "APPROVED",
	}

	raw, err := json.Marshal(origPR)
	if err != nil {
		t.Fatalf("marshal PRSnapshot: %v", err)
	}
	var decodedPR PRSnapshot
	if err := json.Unmarshal(raw, &decodedPR); err != nil {
		t.Fatalf("unmarshal PRSnapshot: %v", err)
	}
	if !reflect.DeepEqual(decodedPR, origPR) {
		t.Errorf("PRSnapshot round-trip mismatch:\ngot:  %#v\nwant: %#v", decodedPR, origPR)
	}

	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal PRSnapshot map: %v", err)
	}
	for _, key := range []string{"repo", "number", "is_draft", "head_ref", "head_sha", "base_ref", "base_sha", "files_status", "changed_files", "review_decision"} {
		if _, ok := payload[key]; !ok {
			t.Errorf("PRSnapshot JSON missing expected snake_case key %q", key)
		}
	}

	receipt := GateReceipt{
		Schema:         1,
		AllowRelease:   true,
		Status:         ReceiptStatusMerged,
		Repo:           "org/repo",
		PR:             42,
		HeadSHA:        "111111",
		BaseRef:        "main",
		MergeCommitOID: &mergeOID,
		RecordedAt:     "2026-01-01T00:00:00Z",
	}
	rawReceipt, err := json.Marshal(receipt)
	if err != nil {
		t.Fatalf("marshal GateReceipt: %v", err)
	}
	var decodedReceipt GateReceipt
	if err := json.Unmarshal(rawReceipt, &decodedReceipt); err != nil {
		t.Fatalf("unmarshal GateReceipt: %v", err)
	}
	if !reflect.DeepEqual(decodedReceipt, receipt) {
		t.Errorf("GateReceipt round-trip mismatch:\ngot:  %#v\nwant: %#v", decodedReceipt, receipt)
	}

	tv := TrackerValidation{Valid: true, State: "open", Status: &trackerStatus}
	lease := WorkspaceLease{WorkspaceID: "ws-1", ProjectRoot: "/repo", Holder: "sess", State: LeaseStateActive, WorkspacePath: &wsPath}
	gd := GuardDecision{Action: GuardActionRewrite, Reason: "normalized", RewrittenCommand: &rewritten}
	override := GateOverride{ID: "ovr-1", Scope: map[string]any{"pr": 42}, Apps: map[string]map[string]any{"ci": {"enabled": enabled}}}
	evalRec := GateEvalRecord{Schema: 1, Repo: "org/repo", PR: 42, HeadSHA: "111111", Status: "OK"}

	for name, val := range map[string]any{
		"TrackerValidation": tv,
		"WorkspaceLease":    lease,
		"GuardDecision":     gd,
		"GateOverride":      override,
		"GateEvalRecord":    evalRec,
	} {
		data, err := json.Marshal(val)
		if err != nil {
			t.Errorf("marshal %s: %v", name, err)
		}
		if len(data) == 0 {
			t.Errorf("marshal %s produced empty JSON", name)
		}
	}
}

func TestCommitInfoVerificationFieldsJSONRoundTrip(t *testing.T) {
	input := `{
		"repo": "org/repo",
		"number": 99,
		"state": "OPEN",
		"head_sha": "333333",
		"files_status": "ok",
		"commits": [
			{"sha": "111111", "message": "feat: signed", "parents": ["000000"], "verified": true, "verification_reason": "valid"},
			{"sha": "222222", "message": "fix: unsigned", "parents": ["111111"], "verified": false, "verification_reason": "unsigned"},
			{"sha": "333333", "message": "chore: legacy", "parents": ["222222"]}
		]
	}`

	var snap PRSnapshot
	if err := json.Unmarshal([]byte(input), &snap); err != nil {
		t.Fatalf("unmarshal PRSnapshot: %v", err)
	}
	if len(snap.Commits) != 3 {
		t.Fatalf("len(Commits) = %d, want 3", len(snap.Commits))
	}

	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal PRSnapshot: %v", err)
	}
	var payload struct {
		Commits []map[string]any `json:"commits"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal round-trip payload: %v", err)
	}
	if len(payload.Commits) != 3 {
		t.Fatalf("len(payload.Commits) = %d, want 3", len(payload.Commits))
	}

	c0 := payload.Commits[0]
	if got, ok := c0["verified"].(bool); !ok || !got {
		t.Errorf("commit[0].verified = (%v, ok=%v), want (true, ok=true)", c0["verified"], ok)
	}
	if got, ok := c0["verification_reason"].(string); !ok || got != "valid" {
		t.Errorf("commit[0].verification_reason = (%v, ok=%v), want (\"valid\", ok=true)", c0["verification_reason"], ok)
	}

	c1 := payload.Commits[1]
	if got, ok := c1["verified"].(bool); !ok || got {
		t.Errorf("commit[1].verified = (%v, ok=%v), want (false, ok=true)", c1["verified"], ok)
	}
	if got, ok := c1["verification_reason"].(string); !ok || got != "unsigned" {
		t.Errorf("commit[1].verification_reason = (%v, ok=%v), want (\"unsigned\", ok=true)", c1["verification_reason"], ok)
	}

	c2 := payload.Commits[2]
	if val, exists := c2["verified"]; exists {
		t.Errorf("commit[2].verified present with %v, want omitted", val)
	}
	if val, exists := c2["verification_reason"]; exists {
		t.Errorf("commit[2].verification_reason present with %v, want omitted", val)
	}
}

func TestCheckResultAppSlugJSONRoundTrip(t *testing.T) {
	input := `{
		"repo": "org/repo",
		"number": 100,
		"state": "OPEN",
		"head_sha": "444444",
		"files_status": "ok",
		"checks": [
			{"name": "ci", "status": "COMPLETED", "conclusion": "SUCCESS", "is_commit_status": false, "app_slug": "ci-app"},
			{"name": "legacy-status", "status": "COMPLETED", "conclusion": "SUCCESS", "is_commit_status": true}
		]
	}`

	var snap PRSnapshot
	if err := json.Unmarshal([]byte(input), &snap); err != nil {
		t.Fatalf("unmarshal PRSnapshot: %v", err)
	}
	if len(snap.Checks) != 2 {
		t.Fatalf("len(Checks) = %d, want 2", len(snap.Checks))
	}
	if snap.Checks[0].AppSlug != "ci-app" {
		t.Errorf("Checks[0].AppSlug = %q, want %q", snap.Checks[0].AppSlug, "ci-app")
	}
	if snap.Checks[1].AppSlug != "" {
		t.Errorf("Checks[1].AppSlug = %q, want empty", snap.Checks[1].AppSlug)
	}

	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal PRSnapshot: %v", err)
	}
	var payload struct {
		Checks []map[string]any `json:"checks"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal round-trip payload: %v", err)
	}
	if len(payload.Checks) != 2 {
		t.Fatalf("len(payload.Checks) = %d, want 2", len(payload.Checks))
	}
	if got, ok := payload.Checks[0]["app_slug"].(string); !ok || got != "ci-app" {
		t.Errorf("checks[0].app_slug = (%v, ok=%v), want (\"ci-app\", ok=true)", payload.Checks[0]["app_slug"], ok)
	}
	if val, exists := payload.Checks[1]["app_slug"]; exists {
		t.Errorf("checks[1].app_slug present with %v, want omitted", val)
	}
}
