package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdapterToolsRegistrationValidationAndRedaction(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)

	// Reject reserved tool collision.
	if _, err := NewMCPServer(MCPServerOptions{
		Mode: ToolModeRO,
		AdapterTools: []AdapterMCPTool{{
			Name: "pr_gate_status", Mode: ToolModeRO, Description: "dup",
			InputSchema: map[string]any{"type": "object"}, App: "x", Action: "y",
		}},
	}); err == nil {
		t.Fatalf("expected error on reserved tool collision")
	}

	// Reject invalid input schema.
	if _, err := NewMCPServer(MCPServerOptions{
		Mode: ToolModeRO,
		AdapterTools: []AdapterMCPTool{{
			Name: "bad_schema", Mode: ToolModeRO, Description: "bad",
			InputSchema: map[string]any{"type": "string"}, App: "x", Action: "y",
		}},
	}); err == nil {
		t.Fatalf("expected error on non-object input_schema")
	}

	roSrv, err := NewMCPServer(MCPServerOptions{
		Mode:          ToolModeRO,
		Config:        &cfg,
		SensitiveKeys: []string{"api_token"},
		AdapterTools: []AdapterMCPTool{
			{
				Name: "custom_ro", Mode: ToolModeRO, Description: "custom ro tool",
				InputSchema: map[string]any{
					"type":                 "object",
					"properties":           map[string]any{"count": map[string]any{"type": "integer"}},
					"required":             []string{"count"},
					"additionalProperties": false,
				},
				App: "ext", Action: "run",
			},
			{
				Name: "custom_rw", Mode: ToolModeRW, Description: "custom rw tool",
				InputSchema: map[string]any{"type": "object"},
				App:         "ext", Action: "write",
			},
		},
		AdapterToolRunner: func(_ context.Context, _ AdapterMCPTool, _ map[string]any, _ *string) (map[string]any, error) {
			return map[string]any{
				"api_token": "super-secret",
				"msg":       "api_token=leak123 hash=" + strings.Repeat("a", 64),
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewMCPServer(ro): %v", err)
	}

	tools := roSrv.ListTools()
	names := make(map[string]bool, len(tools))
	for _, tl := range tools {
		names[tl["name"].(string)] = true
	}
	if !names["custom_ro"] || names["custom_rw"] {
		t.Fatalf("unexpected adapter tool filtering: %v", names)
	}

	// Missing required arg rejected.
	resMiss := roSrv.CallTool(context.Background(), "custom_ro", map[string]any{})
	if resMiss["ok"] != false || resMiss["code"] != "INVALID_ARGS" {
		t.Errorf("missing required = %v, want INVALID_ARGS", resMiss)
	}

	// Unknown extra arg rejected.
	resExtra := roSrv.CallTool(context.Background(), "custom_ro", map[string]any{"count": 1, "extra": true})
	if resExtra["ok"] != false || resExtra["code"] != "INVALID_ARGS" {
		t.Errorf("unknown arg = %v, want INVALID_ARGS", resExtra)
	}

	// Bad argument type rejected.
	resBad := roSrv.CallTool(context.Background(), "custom_ro", map[string]any{"count": "not-int"})
	if resBad["ok"] != false || resBad["code"] != "INVALID_ARGS" {
		t.Errorf("bad type = %v, want INVALID_ARGS", resBad)
	}

	// Valid adapter call redacts sensitive key and 64-hex token.
	resAd := roSrv.CallTool(context.Background(), "custom_ro", map[string]any{"count": 3})
	if resAd["ok"] != true || resAd["api_token"] != "[REDACTED]" {
		t.Errorf("adapter redaction failed: %v", resAd)
	}
	if msg, _ := resAd["msg"].(string); strings.Contains(msg, "leak123") || strings.Contains(msg, strings.Repeat("a", 64)) {
		t.Errorf("adapter string redaction leaked secret: %q", msg)
	}

	// AdapterCaller fallback works when AdapterToolRunner is nil.
	callerSrv, err := NewMCPServer(MCPServerOptions{
		Mode:   ToolModeRO,
		Config: &cfg,
		AdapterTools: []AdapterMCPTool{{
			Name: "caller_tool", Mode: ToolModeRO, Description: "via caller",
			InputSchema: map[string]any{"type": "object"}, App: "my-app", Action: "my-act",
		}},
		AdapterCaller: func(_ context.Context, app, action string, _ map[string]any, _ string) (map[string]any, error) {
			return map[string]any{"called": app + ":" + action}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewMCPServer(caller): %v", err)
	}
	resCall := callerSrv.CallTool(context.Background(), "caller_tool", map[string]any{})
	if resCall["ok"] != true || resCall["called"] != "my-app:my-act" {
		t.Errorf("AdapterCaller result = %v, want my-app:my-act", resCall)
	}
}

func TestAdapterToolsProjectRootOption(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)

	var gotArgs map[string]any
	srv, err := NewMCPServer(MCPServerOptions{
		Mode:   ToolModeRO,
		Config: &cfg,
		AdapterTools: []AdapterMCPTool{{
			Name:        "custom_ro",
			Mode:        ToolModeRO,
			Description: "custom ro tool",
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{"count": map[string]any{"type": "integer"}},
				"required":             []string{"count"},
				"additionalProperties": false,
			},
			App:    "ext",
			Action: "run",
		}},
		AdapterToolRunner: func(_ context.Context, _ AdapterMCPTool, args map[string]any, _ *string) (map[string]any, error) {
			gotArgs = copyMap(args)
			return map[string]any{"forwarded": args["project_root"]}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}

	var toolSchema map[string]any
	for _, tl := range srv.ListTools() {
		if tl["name"] == "custom_ro" {
			toolSchema, _ = tl["inputSchema"].(map[string]any)
			break
		}
	}
	if toolSchema == nil {
		t.Fatalf("custom_ro tool missing from ListTools()")
	}
	props, _ := toolSchema["properties"].(map[string]any)
	projProp, ok := props["project_root"].(map[string]any)
	if !ok || projProp["type"] != "string" {
		t.Errorf("ListTools() custom_ro inputSchema.properties.project_root = %v, want {type: string}", props["project_root"])
	}
	hasCount, hasProjReq := false, false
	for _, rk := range toStrSlice(toolSchema["required"]) {
		if rk == "count" {
			hasCount = true
		}
		if rk == "project_root" {
			hasProjReq = true
		}
	}
	if !hasCount {
		t.Errorf("ListTools() custom_ro inputSchema.required = %v, want to keep count", toolSchema["required"])
	}
	if hasProjReq {
		t.Errorf("ListTools() custom_ro inputSchema.required = %v, must not include project_root", toolSchema["required"])
	}

	resOK := srv.CallTool(context.Background(), "custom_ro", map[string]any{"count": 3, "project_root": "/abs/path"})
	if resOK["ok"] != true {
		t.Errorf("CallTool with string project_root = %v, want ok:true", resOK)
	}
	if gotArgs["project_root"] != "/abs/path" || gotArgs["count"] != 3 {
		t.Errorf("AdapterToolRunner received args = %v, want project_root=/abs/path and count=3", gotArgs)
	}

	resBadType := srv.CallTool(context.Background(), "custom_ro", map[string]any{"count": 3, "project_root": 123})
	if resBadType["ok"] != false || resBadType["code"] != "INVALID_ARGS" {
		t.Errorf("CallTool with non-string project_root = %v, want INVALID_ARGS", resBadType)
	}

	resExtra := srv.CallTool(context.Background(), "custom_ro", map[string]any{"count": 3, "extra": true})
	if resExtra["ok"] != false || resExtra["code"] != "INVALID_ARGS" {
		t.Errorf("CallTool with unknown extra arg = %v, want INVALID_ARGS", resExtra)
	}
}

func TestServeStdioJSONRPCNewlineAndContentLength(t *testing.T) {
	if err := ServeStdio(context.Background(), nil, strings.NewReader(""), &bytes.Buffer{}); err == nil {
		t.Fatalf("expected error on nil server")
	}

	root := t.TempDir()
	cfg := baseGateConfig(root)
	srv, err := NewMCPServer(MCPServerOptions{Mode: ToolModeRO, Config: &cfg})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}

	inLines := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"gate_config_get","arguments":{"project_root":"` + filepath.ToSlash(root) + `"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"no/such"}`,
		`{bad json`,
	}, "\n") + "\n"
	var outBuf bytes.Buffer
	if err := ServeStdio(context.Background(), srv, strings.NewReader(inLines), &outBuf); err != nil {
		t.Fatalf("ServeStdio newline: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 JSON-RPC responses (notification ignored), got %d: %s", len(lines), outBuf.String())
	}
	var initResp map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatalf("unmarshal init: %v", err)
	}
	if res, _ := initResp["result"].(map[string]any); res["protocolVersion"] != "2024-11-05" {
		t.Errorf("unexpected initialize response: %v", initResp)
	}
	var errResp map[string]any
	if err := json.Unmarshal([]byte(lines[4]), &errResp); err != nil {
		t.Fatalf("unmarshal method-not-found: %v", err)
	}
	if e, _ := errResp["error"].(map[string]any); e["code"] != float64(-32601) {
		t.Errorf("expected -32601 error, got %v", errResp)
	}

	// Test Content-Length framing.
	payload := `{"jsonrpc":"2.0","id":9,"method":"ping"}`
	framed := fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(payload), payload)
	var framedOut bytes.Buffer
	if err := ServeStdio(context.Background(), srv, strings.NewReader(framed), &framedOut); err != nil {
		t.Fatalf("ServeStdio framed: %v", err)
	}
	if !strings.HasPrefix(framedOut.String(), "Content-Length: ") || !strings.Contains(framedOut.String(), `"id":9`) {
		t.Errorf("unexpected Content-Length response: %q", framedOut.String())
	}
}

type mcpVerdictForge struct {
	stubForge
	snap PRSnapshot
	err  error
}

func (f *mcpVerdictForge) FetchPRSnapshot(_ context.Context, _ string, _ int) (PRSnapshot, error) {
	if f.err != nil {
		return PRSnapshot{}, f.err
	}
	return f.snap, nil
}

func TestServeStdioPRGateStatusIsErrorSemantics(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)

	callStdio := func(t *testing.T, fg ForgePort, reqLine string) map[string]any {
		t.Helper()
		srv, err := NewMCPServer(MCPServerOptions{Mode: ToolModeRO, Config: &cfg, Forge: fg})
		if err != nil {
			t.Fatalf("NewMCPServer: %v", err)
		}
		var out bytes.Buffer
		if err := ServeStdio(context.Background(), srv, strings.NewReader(reqLine+"\n"), &out); err != nil {
			t.Fatalf("ServeStdio: %v", err)
		}
		var resp map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(out.String())), &resp); err != nil {
			t.Fatalf("unmarshal response: %v (raw=%q)", err, out.String())
		}
		res, ok := resp["result"].(map[string]any)
		if !ok {
			t.Fatalf("missing result in response: %v", resp)
		}
		return res
	}

	reqWithPR := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pr_gate_status","arguments":{"project_root":%q,"pr":12}}}`, filepath.ToSlash(root))

	// Valid structured non-zero verdict (draft PR) must set isError:false.
	draftRes := callStdio(t, &mcpVerdictForge{
		snap: PRSnapshot{Repo: cfg.Repo, Number: 12, State: "OPEN", IsDraft: true, HeadSHA: "abc123", BaseRef: "main", HeadRef: "feat/x"},
	}, reqWithPR)
	if isErr, _ := draftRes["isError"].(bool); isErr {
		t.Errorf("pr_gate_status valid non-zero verdict: isError = true, want false (res=%v)", draftRes)
	}
	if sc, _ := draftRes["structuredContent"].(map[string]any); sc["status"] == "" || sc["exit_code"] == float64(0) {
		t.Errorf("pr_gate_status valid non-zero verdict: unexpected structuredContent=%v", sc)
	}

	// Valid structured READY verdict (exit_code 0) must set isError:false.
	readyRes := callStdio(t, &mcpVerdictForge{
		snap: PRSnapshot{
			Repo: cfg.Repo, Number: 12, State: "OPEN", Mergeable: "MERGEABLE",
			HeadSHA: "abc123", BaseRef: "main", HeadRef: "feat/x",
			FilesStatus: FilesStatusOK, ChangedFiles: []ChangedFile{{Path: "a.go", Additions: 1}},
		},
	}, reqWithPR)
	if isErr, _ := readyRes["isError"].(bool); isErr {
		t.Errorf("pr_gate_status READY verdict: isError = true, want false (res=%v)", readyRes)
	}

	// Actual forge fetch error must set isError:true.
	fetchErrRes := callStdio(t, &mcpVerdictForge{err: errors.New("forge unreachable")}, reqWithPR)
	if isErr, _ := fetchErrRes["isError"].(bool); !isErr {
		t.Errorf("pr_gate_status fetch error: isError = false, want true (res=%v)", fetchErrRes)
	}
	if sc, _ := fetchErrRes["structuredContent"].(map[string]any); sc["error"] == "" {
		t.Errorf("pr_gate_status fetch error: missing error field in structuredContent=%v", sc)
	}

	// Missing required pr argument must set isError:true.
	reqMissingPR := fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"pr_gate_status","arguments":{"project_root":%q}}}`, filepath.ToSlash(root))
	argErrRes := callStdio(t, &mcpVerdictForge{}, reqMissingPR)
	if isErr, _ := argErrRes["isError"].(bool); !isErr {
		t.Errorf("pr_gate_status missing pr arg: isError = false, want true (res=%v)", argErrRes)
	}
}
