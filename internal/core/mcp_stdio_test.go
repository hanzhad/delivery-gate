package core

import (
	"bytes"
	"context"
	"encoding/json"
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
