package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

	// Verify initialize emits explicit empty capabilities array and AppMeta fields, omitting protected_path_globs.
	initRes, _ := resps[0]["result"].(map[string]any)
	if initRes["name"] != "demo-harness" || initRes["version"] != "1.2.3" {
		t.Errorf("initialize metadata = %v", initRes)
	}
	if _, hasProtected := initRes["protected_path_globs"]; hasProtected {
		t.Errorf("initialize must omit protected_path_globs, got %v", initRes)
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

type fakeInitializingHookApp struct {
	initCalled bool
	initParams map[string]any
	initErr    error
	callOrder  []string
	outcome    HookOutcome
}

var _ Initializer = (*fakeInitializingHookApp)(nil)

func (f *fakeInitializingHookApp) Initialize(_ context.Context, params map[string]any) error {
	f.initCalled = true
	f.initParams = params
	f.callOrder = append(f.callOrder, "initialize")
	return f.initErr
}

func (f *fakeInitializingHookApp) RunAction(_ context.Context, action string, _ map[string]any) (HookOutcome, error) {
	f.callOrder = append(f.callOrder, "action:"+action)
	return f.outcome, nil
}

func TestServeInitializerReceivesParamsAndHandlesErrors(t *testing.T) {
	t.Run("receives_params_and_config_before_init_result", func(t *testing.T) {
		app := &fakeInitializingHookApp{
			outcome: HookOutcome{
				Decision: "allow",
				Reason:   "ok",
				Extra: map[string]any{
					"reminder":      "hi",
					"matched_files": []string{"a.go"},
				},
			},
		}
		in := strings.NewReader(encodeNDJSON(t,
			map[string]any{
				"api_version": 1,
				"id":          1,
				"method":      "initialize",
				"params":      map[string]any{
					"config": map[string]any{
						"repo":           "acme/demo",
						"project_root":   "/work/demo",
						"state_dir":      "/state/demo",
						"default_branch": "main",
						"options":        map[string]any{"strict": true},
					},
					"trace_id": "t-123",
				},
			},
			map[string]any{
				"api_version": 1,
				"id":          2,
				"method":      "action.run",
				"params":      map[string]any{"action": "ping"},
			},
			map[string]any{"api_version": 1, "id": 3, "method": "shutdown", "params": map[string]any{}},
		))
		var out bytes.Buffer
		if err := Serve(context.Background(), app, AppMeta{Name: "init-hook", Version: "1.0.0"}, in, &out); err != nil {
			t.Fatalf("Serve failed: %v", err)
		}
		if !app.initCalled {
			t.Fatalf("expected Initializer.Initialize to be called")
		}
		if got := app.initParams["trace_id"]; got != "t-123" {
			t.Fatalf("initParams[trace_id] = %v, want t-123", got)
		}
		cfg, ok := app.initParams["config"].(map[string]any)
		if !ok {
			t.Fatalf("initParams[config] = %T, want map[string]any", app.initParams["config"])
		}
		if cfg["repo"] != "acme/demo" || cfg["project_root"] != "/work/demo" || cfg["state_dir"] != "/state/demo" || cfg["default_branch"] != "main" {
			t.Fatalf("unexpected config map: %#v", cfg)
		}
		opts, ok := cfg["options"].(map[string]any)
		if !ok || opts["strict"] != true {
			t.Fatalf("unexpected config.options: %#v", cfg["options"])
		}
		if !slices.Equal(app.callOrder, []string{"initialize", "action:ping"}) {
			t.Fatalf("callOrder = %v, want [initialize action:ping]", app.callOrder)
		}

		resps := decodeNDJSON(t, out.String())
		if len(resps) != 3 {
			t.Fatalf("expected 3 responses, got %d: %v", len(resps), resps)
		}
		if okFlag, _ := resps[0]["ok"].(bool); !okFlag {
			t.Fatalf("initialize response not ok: %v", resps[0])
		}
		initRes, _ := resps[0]["result"].(map[string]any)
		if initRes["name"] != "init-hook" {
			t.Fatalf("initRes[name] = %v, want init-hook", initRes["name"])
		}
		if okFlag, _ := resps[1]["ok"].(bool); !okFlag {
			t.Fatalf("action.run response not ok: %v", resps[1])
		}
		actRes, _ := resps[1]["result"].(map[string]any)
		if actRes["decision"] != "allow" || actRes["reason"] != "ok" || actRes["reminder"] != "hi" {
			t.Fatalf("unexpected action.run result: %#v", actRes)
		}
	})

	t.Run("preserves_sdk_error", func(t *testing.T) {
		app := &fakeInitializingHookApp{
			initErr: NewError(ErrCodeConfigError, "bad config option", map[string]any{"field": "strict"}),
		}
		in := strings.NewReader(encodeNDJSON(t,
			map[string]any{"api_version": 1, "id": 1, "method": "initialize", "params": map[string]any{}},
			map[string]any{"api_version": 1, "id": 2, "method": "shutdown", "params": map[string]any{}},
		))
		var out bytes.Buffer
		if err := Serve(context.Background(), app, AppMeta{Name: "init-hook"}, in, &out); err != nil {
			t.Fatalf("Serve failed: %v", err)
		}
		resps := decodeNDJSON(t, out.String())
		if len(resps) < 1 {
			t.Fatalf("expected initialize response, got none")
		}
		if okFlag, _ := resps[0]["ok"].(bool); okFlag {
			t.Fatalf("expected initialize error response, got ok: %v", resps[0])
		}
		if resps[0]["result"] != nil {
			t.Fatalf("expected nil result on initialize error, got %v", resps[0]["result"])
		}
		errObj, _ := resps[0]["error"].(map[string]any)
		if errObj["code"] != ErrCodeConfigError || errObj["message"] != "bad config option" {
			t.Fatalf("unexpected initialize error: %#v", errObj)
		}
		details, _ := errObj["details"].(map[string]any)
		if details["field"] != "strict" {
			t.Fatalf("unexpected initialize error details: %#v", details)
		}
	})

	t.Run("plain_error_defaults_to_invalid_params", func(t *testing.T) {
		app := &fakeInitializingHookApp{
			initErr: errors.New("missing required option"),
		}
		in := strings.NewReader(encodeNDJSON(t,
			map[string]any{"api_version": 1, "id": 1, "method": "initialize", "params": map[string]any{}},
			map[string]any{"api_version": 1, "id": 2, "method": "shutdown", "params": map[string]any{}},
		))
		var out bytes.Buffer
		if err := Serve(context.Background(), app, AppMeta{Name: "init-hook"}, in, &out); err != nil {
			t.Fatalf("Serve failed: %v", err)
		}
		resps := decodeNDJSON(t, out.String())
		if len(resps) < 1 {
			t.Fatalf("expected initialize response, got none")
		}
		if okFlag, _ := resps[0]["ok"].(bool); okFlag {
			t.Fatalf("expected initialize error response, got ok: %v", resps[0])
		}
		errObj, _ := resps[0]["error"].(map[string]any)
		if errObj["code"] != ErrCodeInvalidParams || errObj["message"] != "missing required option" {
			t.Fatalf("unexpected initialize error: %#v", errObj)
		}
	})
}

func TestHookOutcomeExtraFlattenedJSONMarshaling(t *testing.T) {
	t.Run("flattens_extra_without_mutating_map", func(t *testing.T) {
		extra := map[string]any{
			"reminder":      "hi",
			"matched_files": []string{"a.go"},
		}
		outcome := HookOutcome{
			Decision: "allow",
			Reason:   "ok",
			Extra:    extra,
		}
		b, err := json.Marshal(outcome)
		if err != nil {
			t.Fatalf("marshal HookOutcome: %v", err)
		}
		var got map[string]any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("unmarshal HookOutcome JSON: %v", err)
		}
		if got["decision"] != "allow" || got["reason"] != "ok" || got["reminder"] != "hi" {
			t.Fatalf("unexpected marshaled HookOutcome: %s", string(b))
		}
		if _, hasExtraKey := got["extra"]; hasExtraKey {
			t.Fatalf("expected flattened JSON without nested extra key, got %s", string(b))
		}
		if _, hasVerdict := got["verdict"]; hasVerdict {
			t.Fatalf("expected empty verdict to be omitted, got %s", string(b))
		}
		files, ok := got["matched_files"].([]any)
		if !ok || len(files) != 1 || files[0] != "a.go" {
			t.Fatalf("matched_files = %#v, want [a.go]", got["matched_files"])
		}
		if len(extra) != 2 {
			t.Fatalf("Extra map was mutated: %#v", extra)
		}
		if _, hasDecision := extra["decision"]; hasDecision {
			t.Fatalf("Extra map was mutated with decision key: %#v", extra)
		}
	})

	t.Run("does_not_clobber_non_empty_standard_fields", func(t *testing.T) {
		extra := map[string]any{
			"decision": "deny",
			"reason":   "clobbered",
			"verdict":  map[string]any{"status": "FAIL"},
			"custom":   true,
		}
		outcome := HookOutcome{
			Decision: "allow",
			Reason:   "ok",
			Verdict:  map[string]any{"status": "OK"},
			Extra:    extra,
		}
		b, err := json.Marshal(outcome)
		if err != nil {
			t.Fatalf("marshal HookOutcome: %v", err)
		}
		var got map[string]any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("unmarshal HookOutcome JSON: %v", err)
		}
		if got["decision"] != "allow" {
			t.Fatalf("decision = %v, want allow (Extra must not clobber)", got["decision"])
		}
		if got["reason"] != "ok" {
			t.Fatalf("reason = %v, want ok (Extra must not clobber)", got["reason"])
		}
		verdict, _ := got["verdict"].(map[string]any)
		if verdict["status"] != "OK" {
			t.Fatalf("verdict = %#v, want status OK (Extra must not clobber)", verdict)
		}
		if got["custom"] != true {
			t.Fatalf("custom = %v, want true", got["custom"])
		}
		if len(extra) != 4 || extra["decision"] != "deny" {
			t.Fatalf("Extra map was mutated: %#v", extra)
		}
	})

	t.Run("nil_extra_preserves_standard_fields", func(t *testing.T) {
		outcome := HookOutcome{Decision: "allow", Reason: "ok"}
		b, err := json.Marshal(outcome)
		if err != nil {
			t.Fatalf("marshal HookOutcome: %v", err)
		}
		var got map[string]any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("unmarshal HookOutcome JSON: %v", err)
		}
		if len(got) != 2 || got["decision"] != "allow" || got["reason"] != "ok" {
			t.Fatalf("unexpected marshaled HookOutcome with nil Extra: %s", string(b))
		}
	})
}

type fakeCommitGraphForge struct{}

func (f *fakeCommitGraphForge) FetchPRSnapshot(context.Context, map[string]any) (any, error) {
	return map[string]any{"pr_number": 1}, nil
}
func (f *fakeCommitGraphForge) CompareCommits(context.Context, map[string]any) ([]ChangedFile, error) {
	return nil, nil
}
func (f *fakeCommitGraphForge) CreatePR(context.Context, map[string]any) (any, error) {
	return map[string]any{"pr_number": 1}, nil
}
func (f *fakeCommitGraphForge) AssignPR(context.Context, map[string]any) error    { return nil }
func (f *fakeCommitGraphForge) PostComment(context.Context, map[string]any) error { return nil }
func (f *fakeCommitGraphForge) SquashMerge(context.Context, map[string]any) (MergeOutcome, error) {
	errMsg := "head drifted"
	return MergeOutcome{
		Merged:         false,
		MergeCommitOID: "",
		Drifted:        true,
		Error:          &errMsg,
	}, nil
}
func (f *fakeCommitGraphForge) GetCommitTree(_ context.Context, p map[string]any) (string, error) {
	sha, _ := p["sha"].(string)
	return "tree-" + sha, nil
}
func (f *fakeCommitGraphForge) GetMergeBase(_ context.Context, p map[string]any) (string, error) {
	b, _ := p["base_oid"].(string)
	h, _ := p["head_oid"].(string)
	return "mb-" + b + "-" + h, nil
}

var (
	_ Forge            = (*fakeCommitGraphForge)(nil)
	_ CommitGraphForge = (*fakeCommitGraphForge)(nil)
)

type fakeCommitGraphCallbackGuard struct{}

func (f *fakeCommitGraphCallbackGuard) Eval(ctx context.Context, _ map[string]any) (GuardResult, error) {
	treeSHA, err := CallForgeCommitTree(ctx, "acme/demo", "abc123")
	if err != nil {
		return GuardResult{}, err
	}
	mbSHA, err := CallForgeMergeBase(ctx, "acme/demo", "base1", "head2")
	if err != nil {
		return GuardResult{}, err
	}
	return GuardAllowResult(treeSHA + "|" + mbSHA), nil
}

func TestCommitGraphForgeDispatchErrorsAndMergeOutcome(t *testing.T) {
	if ErrCodeForgeError != "FORGE_ERROR" {
		t.Fatalf("ErrCodeForgeError = %q, want FORGE_ERROR", ErrCodeForgeError)
	}
	fe := ErrForgeError("api failed")
	if fe == nil || fe.Code != ErrCodeForgeError || fe.Message != "api failed" {
		t.Fatalf("ErrForgeError = %+v, want code=FORGE_ERROR message=api failed", fe)
	}

	errText := "head drifted"
	mo := MergeOutcome{
		Merged:         true,
		MergeCommitOID: "deadbeef",
		Drifted:        true,
		Error:          &errText,
	}
	rawMO, err := json.Marshal(mo)
	if err != nil {
		t.Fatalf("marshal MergeOutcome: %v", err)
	}
	var moMap map[string]any
	if err := json.Unmarshal(rawMO, &moMap); err != nil {
		t.Fatalf("unmarshal MergeOutcome: %v", err)
	}
	if moMap["merged"] != true || moMap["merge_commit_oid"] != "deadbeef" || moMap["drifted"] != true || moMap["error"] != "head drifted" {
		t.Fatalf("MergeOutcome JSON = %s, want merged/merge_commit_oid/drifted/error", string(rawMO))
	}

	in := strings.NewReader(encodeNDJSON(t,
		map[string]any{"api_version": 1, "id": 1, "method": "initialize", "params": map[string]any{}},
		map[string]any{"api_version": 1, "id": 2, "method": "forge.get_commit_tree", "params": map[string]any{"repo": "acme/demo", "sha": "aaa111"}},
		map[string]any{"api_version": 1, "id": 3, "method": "forge.get_merge_base", "params": map[string]any{"repo": "acme/demo", "base_oid": "111", "head_oid": "222"}},
		map[string]any{"api_version": 1, "id": 4, "method": "forge.squash_merge", "params": map[string]any{"repo": "acme/demo", "pr_number": 7}},
		map[string]any{"api_version": 1, "id": 5, "method": "shutdown", "params": map[string]any{}},
	))
	var out bytes.Buffer
	if err := Serve(context.Background(), &fakeCommitGraphForge{}, AppMeta{Name: "cg-forge"}, in, &out); err != nil {
		t.Fatalf("Serve(fakeCommitGraphForge): %v", err)
	}
	resps := decodeNDJSON(t, out.String())
	if len(resps) != 5 {
		t.Fatalf("len(resps) = %d, want 5", len(resps))
	}
	if initRes, _ := resps[0]["result"].(map[string]any); initRes != nil {
		if _, hasProtected := initRes["protected_path_globs"]; hasProtected {
			t.Errorf("forge initialize must omit protected_path_globs, got %v", initRes)
		}
	}
	if res, _ := resps[1]["result"].(map[string]any); res["tree_sha"] != "tree-aaa111" {
		t.Errorf("forge.get_commit_tree result = %#v, want tree_sha=tree-aaa111", resps[1])
	}
	if res, _ := resps[2]["result"].(map[string]any); res["merge_base_sha"] != "mb-111-222" {
		t.Errorf("forge.get_merge_base result = %#v, want merge_base_sha=mb-111-222", resps[2])
	}
	if res, _ := resps[3]["result"].(map[string]any); res["drifted"] != true || res["error"] != "head drifted" {
		t.Errorf("forge.squash_merge result = %#v, want drifted=true error='head drifted'", resps[3])
	}

	// Host callback round-trip for CallForgeCommitTree and CallForgeMergeBase.
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- Serve(context.Background(), &fakeCommitGraphCallbackGuard{}, AppMeta{Name: "cg-guard"}, inR, outW)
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
	var cb1 map[string]any
	if err := dec.Decode(&cb1); err != nil {
		t.Fatalf("decode cb1: %v", err)
	}
	if cb1["method"] != "host.forge_commit_tree" {
		t.Fatalf("cb1 method = %v, want host.forge_commit_tree", cb1["method"])
	}
	_ = enc.Encode(map[string]any{"api_version": 1, "id": cb1["id"], "ok": true, "result": map[string]any{"tree_sha": "tree-abc123"}})
	var cb2 map[string]any
	if err := dec.Decode(&cb2); err != nil {
		t.Fatalf("decode cb2: %v", err)
	}
	if cb2["method"] != "host.forge_merge_base" {
		t.Fatalf("cb2 method = %v, want host.forge_merge_base", cb2["method"])
	}
	_ = enc.Encode(map[string]any{"api_version": 1, "id": cb2["id"], "ok": true, "result": map[string]any{"merge_base_sha": "mb-base1-head2"}})
	var evalResp map[string]any
	if err := dec.Decode(&evalResp); err != nil {
		t.Fatalf("decode evalResp: %v", err)
	}
	resMap, _ := evalResp["result"].(map[string]any)
	decMap, _ := resMap["decision"].(map[string]any)
	if decMap["reason"] != "tree-abc123|mb-base1-head2" {
		t.Fatalf("guard.eval decision = %#v, want tree-abc123|mb-base1-head2", decMap)
	}
	_ = enc.Encode(map[string]any{"api_version": 1, "id": 3, "method": "shutdown", "params": map[string]any{}})
	var shutResp map[string]any
	_ = dec.Decode(&shutResp)
	_ = inW.Close()
	if err := <-done; err != nil {
		t.Fatalf("Serve callback error: %v", err)
	}
}
