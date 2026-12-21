package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"
)

type fakeBaseHarness struct {
	panicOnStatus bool
}

func (f *fakeBaseHarness) Install(context.Context, map[string]any) (any, error) {
	return map[string]any{"installed": true}, nil
}

func (f *fakeBaseHarness) Uninstall(context.Context, map[string]any) (any, error) {
	return map[string]any{"uninstalled": true}, nil
}

func (f *fakeBaseHarness) Status(context.Context, map[string]any) (any, error) {
	if f.panicOnStatus {
		panic("boom in status")
	}
	return map[string]any{"installed": true, "ok": true}, nil
}

func (f *fakeBaseHarness) SyncRules(context.Context, map[string]any) (any, error) {
	return map[string]any{"synced": true}, nil
}

type fakeFullHarness struct {
	fakeBaseHarness
}

func (f *fakeFullHarness) SyncGlobalRules(context.Context, map[string]any) (any, error) {
	return map[string]any{"scope": "global", "synced": true}, nil
}

func (f *fakeFullHarness) SessionTranscript(_ context.Context, req SessionTranscriptRequest) (SessionTranscriptResponse, error) {
	return SessionTranscriptResponse{
		SessionID:  req.SessionID,
		OutputPath: req.OutputPath,
		Markdown:   "# transcript",
	}, nil
}

func (f *fakeFullHarness) SessionSpawn(_ context.Context, req SessionSpawnRequest) (SessionSpawnResponse, error) {
	return SessionSpawnResponse{
		SessionID: "spawned-1",
		URL:       "http://127.0.0.1/session/spawned-1",
		Title:     req.Title,
		ModelTier: req.ModelTier,
	}, nil
}

type orphanGlobalRulesHarness struct{}

func (o *orphanGlobalRulesHarness) SyncGlobalRules(context.Context, map[string]any) (any, error) {
	return map[string]any{}, nil
}

type fakeGuardWithCallback struct{}

func (f *fakeGuardWithCallback) Eval(ctx context.Context, params map[string]any) (GuardResult, error) {
	files, err := CallForgeCompare(ctx, "acme/demo", "base1", "head2")
	if err != nil {
		return GuardResult{}, err
	}
	if len(files) != 1 || files[0].Path != "main.go" {
		return GuardDenyResult("unexpected compare result"), nil
	}
	return GuardAllowResult("ok"), nil
}

func encodeNDJSON(t *testing.T, frames ...map[string]any) string {
	t.Helper()
	var sb strings.Builder
	for _, fr := range frames {
		b, err := json.Marshal(fr)
		if err != nil {
			t.Fatalf("marshal frame: %v", err)
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	return sb.String()
}

func decodeNDJSON(t *testing.T, raw string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("unmarshal response line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func TestServeAutoDerivesProvidesCapabilitiesAndErrors(t *testing.T) {
	meta := AppMeta{Name: "demo-harness", Version: "1.2.3"}

	// Base harness emits sorted provides=["harness"] and explicit empty capabilities=[].
	in := strings.NewReader(encodeNDJSON(t,
		map[string]any{"api_version": 1, "id": 1, "method": "initialize", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 2, "method": "harness.status", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 3, "method": "harness.sync_rules", "params": map[string]any{"scope": "global"}},
		map[string]any{"api_version": 1, "id": 4, "method": "harness.session_transcript", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 5, "method": "harness.session_spawn", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 6, "method": "tracker.ensure_plan_tickets", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 7, "method": "reviewer.diff_check", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 8, "method": "guard.stop", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 9, "method": "workspace.project_clone", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 10, "method": "unknown.method", "params": map[string]any{}},
		map[string]any{"api_version": 2, "id": 11, "method": "harness.status", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 12, "method": "shutdown", "params": map[string]any{}},
	))
	var out bytes.Buffer
	if err := Serve(context.Background(), &fakeBaseHarness{}, meta, in, &out); err != nil {
		t.Fatalf("Serve(base harness): %v", err)
	}
	resps := decodeNDJSON(t, out.String())
	if len(resps) != 12 {
		t.Fatalf("len(resps) = %d, want 12 (raw=%s)", len(resps), out.String())
	}

	// Verify initialize emits explicit empty capabilities array and AppMeta fields.
	initRes, _ := resps[0]["result"].(map[string]any)
	if initRes["name"] != "demo-harness" || initRes["version"] != "1.2.3" {
		t.Errorf("initialize metadata = %v", initRes)
	}
	capsRaw, hasCaps := initRes["capabilities"]
	if !hasCaps {
		t.Fatalf("initialize must always emit capabilities key, got %v", initRes)
	}
	if capsSlice, ok := capsRaw.([]any); !ok || len(capsSlice) != 0 {
		t.Errorf("initialize capabilities = %#v, want empty []", capsRaw)
	}

	// harness.status succeeds.
	if okFlag, _ := resps[1]["ok"].(bool); !okFlag {
		t.Errorf("harness.status failed: %v", resps[1])
	}

	// All 5 unimplemented optional capabilities return UNSUPPORTED_CAPABILITY with details.capability.
	wantCaps := []struct {
		idx int
		cap string
	}{
		{2, "global_rules_sync"},
		{3, "session_transcript"},
		{4, "session_spawn"},
		{5, "plan_sync"},
		{6, "diff_check"},
	}
	for _, tc := range wantCaps {
		errObj, _ := resps[tc.idx]["error"].(map[string]any)
		if errObj["code"] != "UNSUPPORTED_CAPABILITY" {
			t.Errorf("resp[%d] code = %v, want UNSUPPORTED_CAPABILITY", tc.idx, errObj)
		}
		det, _ := errObj["details"].(map[string]any)
		if det["capability"] != tc.cap {
			t.Errorf("resp[%d] details.capability = %v, want %q", tc.idx, det, tc.cap)
		}
	}

	// Absent companion interfaces and unknown methods return METHOD_NOT_FOUND.
	for _, idx := range []int{7, 8, 9} {
		errObj, _ := resps[idx]["error"].(map[string]any)
		if errObj["code"] != "METHOD_NOT_FOUND" {
			t.Errorf("resp[%d] code = %v, want METHOD_NOT_FOUND", idx, errObj)
		}
	}

	// api_version != 1 returns UNSUPPORTED_API_VERSION.
	if errObj, _ := resps[10]["error"].(map[string]any); errObj["code"] != "UNSUPPORTED_API_VERSION" {
		t.Errorf("resp[10] code = %v, want UNSUPPORTED_API_VERSION", errObj)
	}

	// Full harness publishes sorted capabilities.
	inFull := strings.NewReader(encodeNDJSON(t,
		map[string]any{"api_version": 1, "id": 1, "method": "initialize", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 2, "method": "shutdown", "params": map[string]any{}},
	))
	var outFull bytes.Buffer
	if err := Serve(context.Background(), &fakeFullHarness{}, meta, inFull, &outFull); err != nil {
		t.Fatalf("Serve(full harness): %v", err)
	}
	fullInit := decodeNDJSON(t, outFull.String())[0]["result"].(map[string]any)
	rawCaps, _ := fullInit["capabilities"].([]any)
	gotCaps := make([]string, 0, len(rawCaps))
	for _, c := range rawCaps {
		gotCaps = append(gotCaps, c.(string))
	}
	wantSorted := []string{"global_rules_sync", "session_spawn", "session_transcript"}
	if !slices.Equal(gotCaps, wantSorted) {
		t.Errorf("full harness capabilities = %v, want %v", gotCaps, wantSorted)
	}
}

func TestServeFailFastOrphanCapabilityPanicRecoveryAndExtraHandler(t *testing.T) {
	// Optional capability without parent base role fails fast.
	var out bytes.Buffer
	if err := Serve(context.Background(), &orphanGlobalRulesHarness{}, AppMeta{Name: "bad"}, strings.NewReader(""), &out); err == nil {
		t.Fatalf("expected Serve to fail fast when optional capability lacks parent base role")
	}

	// Handler panic is recovered as INTERNAL_ERROR and extra handler dispatches cleanly.
	in := strings.NewReader(encodeNDJSON(t,
		map[string]any{"api_version": 1, "id": 1, "method": "initialize", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 2, "method": "harness.status", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 3, "method": "custom.ping", "params": map[string]any{"msg": "hi"}},
		map[string]any{"api_version": 1, "id": 4, "method": "shutdown", "params": map[string]any{}},
	))
	out.Reset()
	err := Serve(context.Background(), &fakeBaseHarness{panicOnStatus: true}, AppMeta{Name: "panic-app"}, in, &out,
		WithExtraHandler("custom.ping", func(_ context.Context, params map[string]any) (any, error) {
			return map[string]any{"pong": params["msg"]}, nil
		}),
	)
	if err != nil {
		t.Fatalf("Serve(panic + extra): %v", err)
	}
	resps := decodeNDJSON(t, out.String())
	if errObj, _ := resps[1]["error"].(map[string]any); errObj["code"] != "INTERNAL_ERROR" {
		t.Errorf("panic response = %v, want INTERNAL_ERROR", resps[1])
	}
	if res, _ := resps[2]["result"].(map[string]any); res["pong"] != "hi" {
		t.Errorf("extra handler response = %v, want pong=hi", resps[2])
	}
}

func TestRunCLIZeroArgsStdioAndUnknownFlag(t *testing.T) {
	meta := AppMeta{Name: "cli-app", Version: "1.0.0"}
	req := encodeNDJSON(t,
		map[string]any{"api_version": 1, "id": 1, "method": "initialize", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 2, "method": "shutdown", "params": map[string]any{}},
	)
	var out bytes.Buffer
	if rc := RunCLI(&fakeBaseHarness{}, meta, []string{}, strings.NewReader(req), &out); rc != 0 {
		t.Errorf("RunCLI(zero args) = %d, want 0", rc)
	}
	out.Reset()
	if rc := RunCLI(&fakeBaseHarness{}, meta, []string{"--stdio"}, strings.NewReader(req), &out); rc != 0 {
		t.Errorf("RunCLI(--stdio) = %d, want 0", rc)
	}
	out.Reset()
	if rc := RunCLI(&fakeBaseHarness{}, meta, []string{"--bogus-flag"}, strings.NewReader(""), &out); rc != 2 {
		t.Errorf("RunCLI(--bogus-flag) = %d, want 2", rc)
	}
}

func TestEvalStopLeasesAndCallHostHelper(t *testing.T) {
	// EvalStopLeases denies open lease up to max_retries then allows.
	stateDir := t.TempDir()
	params := map[string]any{
		"session_id":  "sess-1",
		"head_sha":    "abc123",
		"max_retries": 1,
		"events": []any{
			map[string]any{"workspace_id": "ws-1", "action": "acquire"},
		},
	}
	d1 := EvalStopLeases(params, stateDir)
	if d1.Decision == nil || d1.Decision.Action != "deny" {
		t.Fatalf("first EvalStopLeases = %+v, want deny", d1)
	}
	d2 := EvalStopLeases(params, stateDir)
	if d2.Decision == nil || d2.Decision.Action != "allow" {
		t.Fatalf("second EvalStopLeases = %+v, want allow after max_retries", d2)
	}

	// CallForgeCompare host callback round-trip via io.Pipe.
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- Serve(context.Background(), &fakeGuardWithCallback{}, AppMeta{Name: "cb-guard"}, inR, outW)
		_ = outW.Close()
	}()

	enc := json.NewEncoder(inW)
	dec := json.NewDecoder(outR)

	_ = enc.Encode(map[string]any{"api_version": 1, "id": 1, "method": "initialize", "params": map[string]any{}})
	var initResp map[string]any
	if err := dec.Decode(&initResp); err != nil {
		t.Fatalf("decode initResp: %v", err)
	}

	_ = enc.Encode(map[string]any{"api_version": 1, "id": 2, "method": "guard.eval", "params": map[string]any{}})
	var cbReq map[string]any
	if err := dec.Decode(&cbReq); err != nil {
		t.Fatalf("decode host callback request: %v", err)
	}
	if cbReq["method"] != "host.forge_compare" {
		t.Fatalf("callback method = %v, want host.forge_compare", cbReq["method"])
	}
	_ = enc.Encode(map[string]any{
		"api_version": 1,
		"id":          cbReq["id"],
		"ok":          true,
		"result":      map[string]any{"files": []any{map[string]any{"path": "main.go", "additions": 1}}},
	})
	var evalResp map[string]any
	if err := dec.Decode(&evalResp); err != nil {
		t.Fatalf("decode evalResp: %v", err)
	}
	if okFlag, _ := evalResp["ok"].(bool); !okFlag {
		t.Fatalf("guard.eval with CallForgeCompare failed: %v", evalResp)
	}
	_ = enc.Encode(map[string]any{"api_version": 1, "id": 3, "method": "shutdown", "params": map[string]any{}})
	var shutResp map[string]any
	_ = dec.Decode(&shutResp)
	_ = inW.Close()
	if err := <-done; err != nil {
		t.Fatalf("Serve callback error: %v", err)
	}
}

func TestCanonicalSessionDTOJSONTags(t *testing.T) {
	trReq := SessionTranscriptRequest{
		SessionID:             "s-1",
		InputPath:             "/tmp/in.jsonl",
		OutputPath:            "/tmp/out.md",
		OutputFilename:        "out.md",
		NoWrite:               true,
		ExcludeAssistant:      true,
		MaxAssistantTurnChars: 500,
		MaxOutputBytes:        4096,
		Options:               map[string]any{"k": "v"},
	}
	b, err := json.Marshal(trReq)
	if err != nil {
		t.Fatalf("marshal SessionTranscriptRequest: %v", err)
	}
	var trMap map[string]any
	_ = json.Unmarshal(b, &trMap)
	for _, key := range []string{"session_id", "input_path", "output_path", "output_filename", "no_write", "exclude_assistant", "max_assistant_turn_chars", "max_output_bytes", "options"} {
		if _, ok := trMap[key]; !ok {
			t.Errorf("SessionTranscriptRequest JSON missing canonical key %q (got %s)", key, string(b))
		}
	}

	spReq := SessionSpawnRequest{
		Title:           "Design",
		ModelTier:       "strong",
		Model:           "model-x",
		Prompt:          "go",
		Tags:            []string{"arch"},
		ProjectID:       "p-1",
		EnvironmentID:   "e-1",
		WorkspaceHint:   "/work",
		Attachments:     []string{"/tmp/out.md"},
		ParentSessionID: "parent-1",
		Options:         map[string]any{"a": 1},
	}
	b, err = json.Marshal(spReq)
	if err != nil {
		t.Fatalf("marshal SessionSpawnRequest: %v", err)
	}
	var spMap map[string]any
	_ = json.Unmarshal(b, &spMap)
	for _, key := range []string{"title", "model_tier", "model", "prompt", "tags", "project_id", "environment_id", "workspace_hint", "attachments", "parent_session_id", "options"} {
		if _, ok := spMap[key]; !ok {
			t.Errorf("SessionSpawnRequest JSON missing canonical key %q (got %s)", key, string(b))
		}
	}

	spResp := SessionSpawnResponse{
		SessionID: "child-1",
		URL:       "http://127.0.0.1/child-1",
		Model:     "model-x",
		ModelTier: "strong",
		ProjectID: "p-1",
		Title:     "Design",
		Tags:      []string{"arch"},
		Metadata:  map[string]any{"ok": true},
	}
	b, err = json.Marshal(spResp)
	if err != nil {
		t.Fatalf("marshal SessionSpawnResponse: %v", err)
	}
	var spRespMap map[string]any
	_ = json.Unmarshal(b, &spRespMap)
	for _, key := range []string{"session_id", "url", "model", "model_tier", "project_id", "title", "tags", "metadata"} {
		if _, ok := spRespMap[key]; !ok {
			t.Errorf("SessionSpawnResponse JSON missing canonical key %q (got %s)", key, string(b))
		}
	}
}
