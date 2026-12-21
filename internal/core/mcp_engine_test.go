package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeMinimalV3Config(t *testing.T, root string) {
	t.Helper()
	dir := filepath.Join(root, ".delivery-gate")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir .delivery-gate: %v", err)
	}
	raw := `{"version":4,"repo":"owner/repo","default_branch":"main","apps":{"fg":{"app":"fg-app","enabled":true}}}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(raw), 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
}

func stubMCPManifestLoader(appName string) (map[string]any, error) {
	return map[string]any{
		"name": appName, "api_version": 1, "provides": []any{"forge"}, "entry": []any{"fg-bin"},
	}, nil
}

func TestMCPServerModesAndSensitiveRedaction(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)

	roSrv, err := NewMCPServer(MCPServerOptions{
		Mode:          ToolModeRO,
		Config:        &cfg,
		SensitiveKeys: []string{"api_token"},
		Forge:         &stubLifecycleForge{fetchErr: errors.New("api_token=secret99 hash=" + strings.Repeat("a", 64))},
	})
	if err != nil {
		t.Fatalf("NewMCPServer(ro): %v", err)
	}

	tools := roSrv.ListTools()
	names := make(map[string]bool, len(tools))
	for _, tl := range tools {
		names[tl["name"].(string)] = true
	}
	if !names["pr_gate_status"] || !names["gate_config_get"] || names["gate_merge"] {
		t.Fatalf("unexpected ro tool list: %v", names)
	}

	// Cross-mode call rejected.
	resCross := roSrv.CallTool(context.Background(), "gate_merge", map[string]any{"project_root": root, "pr": 1})
	if resCross["ok"] != false || resCross["code"] != "UNKNOWN_TOOL" {
		t.Errorf("ro calling gate_merge = %v, want UNKNOWN_TOOL", resCross)
	}

	// Sensitive argument rejected.
	resSens := roSrv.CallTool(context.Background(), "gate_config_get", map[string]any{"project_root": root, "api_token": "x"})
	if resSens["ok"] != false || resSens["code"] != "FORBIDDEN_ARG" {
		t.Errorf("sensitive arg = %v, want FORBIDDEN_ARG", resSens)
	}

	// Error output redacts sensitive key values and 64-hex secrets.
	resErr := roSrv.CallTool(context.Background(), "pr_gate_status", map[string]any{"project_root": root, "pr": 42})
	if resErr["ok"] != false {
		t.Fatalf("expected error response, got %v", resErr)
	}
	if msg, _ := resErr["error"].(string); strings.Contains(msg, "secret99") || strings.Contains(msg, strings.Repeat("a", 64)) {
		t.Errorf("redaction leaked secret in error: %q", msg)
	}
}

func TestMCPServerGateToolsSessionBindingAndSyncWarning(t *testing.T) {
	root := t.TempDir()
	writeMinimalV3Config(t, root)
	cfg := baseGateConfig(root)
	st := NewStateStore(t.TempDir())
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	pr := baseOpenPR()
	mergeOID := strings.Repeat("c", 40)
	fg := &stubLifecycleForge{
		snapshots: []PRSnapshot{pr, pr, pr},
		mergeOut:  MergeOutcome{Merged: true, MergeCommitOID: mergeOID},
	}

	// RO tools: gate_config_get + pr_gate_status.
	roSrv, err := NewMCPServer(MCPServerOptions{
		Mode: ToolModeRO, Config: &cfg, Forge: fg, State: st, Now: &now,
	})
	if err != nil {
		t.Fatalf("NewMCPServer(ro): %v", err)
	}
	cfgRes := roSrv.CallTool(context.Background(), "gate_config_get", map[string]any{"project_root": root})
	if cfgRes["ok"] != true || cfgRes["resolved"] != true || cfgRes["repo"] != cfg.Repo {
		t.Fatalf("gate_config_get = %v", cfgRes)
	}
	stRes := roSrv.CallTool(context.Background(), "pr_gate_status", map[string]any{"project_root": root, "pr": pr.Number})
	if stRes["ok"] != true || stRes["status"] != "OK" || stRes["exit_code"] != 0 {
		t.Fatalf("pr_gate_status = %v, want ok/0/OK", stRes)
	}

	// RW server without bound session: confirm_owner fails with MISSING_SESSION.
	rwNoSess, err := NewMCPServer(MCPServerOptions{
		Mode: ToolModeRW, Config: &cfg, Forge: fg, State: st, Now: &now,
	})
	if err != nil {
		t.Fatalf("NewMCPServer(rwNoSess): %v", err)
	}
	resNoSess := rwNoSess.CallTool(context.Background(), "gate_merge", map[string]any{
		"project_root": root, "pr": pr.Number, "confirm_owner": true,
	})
	if resNoSess["ok"] != false || resNoSess["code"] != "MISSING_SESSION" {
		t.Errorf("confirm_owner without session = %v, want MISSING_SESSION", resNoSess)
	}

	// RW server with bound session enforces SESSION_MISMATCH, HEAD_DRIFTED, config_set, override_set.
	fg.fetchIdx = 0
	rwSrv, err := NewMCPServer(MCPServerOptions{
		Mode: ToolModeRW, Config: &cfg, Forge: fg, State: st, SessionID: "bound-sess", Now: &now,
		AppManifestLoader: stubMCPManifestLoader,
	})
	if err != nil {
		t.Fatalf("NewMCPServer(rw): %v", err)
	}

	// Foreign session rejected.
	resForeign := rwSrv.CallTool(context.Background(), "gate_merge", map[string]any{
		"project_root": root, "pr": pr.Number, "session": "other-sess",
	})
	if resForeign["ok"] != false || resForeign["code"] != "SESSION_MISMATCH" {
		t.Errorf("foreign session = %v, want SESSION_MISMATCH", resForeign)
	}

	// Expected head SHA mismatch -> 6/HEAD_DRIFTED.
	resDrift := rwSrv.CallTool(context.Background(), "gate_merge", map[string]any{
		"project_root": root, "pr": pr.Number, "expected_head_sha": strings.Repeat("9", 40),
	})
	if resDrift["ok"] != false || resDrift["status"] != "HEAD_DRIFTED" || resDrift["exit_code"] != 6 {
		t.Errorf("head drift = %v, want 6/HEAD_DRIFTED", resDrift)
	}

	// Valid merge succeeds.
	fg.fetchIdx = 0
	resMerge := rwSrv.CallTool(context.Background(), "gate_merge", map[string]any{
		"project_root": root, "pr": pr.Number, "expected_head_sha": pr.HeadSHA,
	})
	if resMerge["ok"] != true || resMerge["status"] != "MERGED" {
		t.Fatalf("gate_merge = %v, want ok/MERGED", resMerge)
	}

	// gate_config_set writes v3 config.
	resSet := rwSrv.CallTool(context.Background(), "gate_config_set", map[string]any{
		"project_root": root,
		"config": map[string]any{
			"version": 4, "repo": "owner/repo", "default_branch": "main",
			"apps": map[string]any{"fg": map[string]any{"app": "fg-app", "enabled": true}},
		},
	})
	if resSet["ok"] != true {
		t.Fatalf("gate_config_set = %v", resSet)
	}

	// gate_override_set rejects foreign scope session and accepts bound session.
	resBadOvr := rwSrv.CallTool(context.Background(), "gate_override_set", map[string]any{
		"project_root": root,
		"override": map[string]any{
			"id": "ovr-1", "scope": map[string]any{"session": "evil-sess"},
			"reason": "test", "expires_at": "2026-12-16T14:00:00Z", "apps": map[string]any{"fg": map[string]any{"enabled": false}},
		},
	})
	if resBadOvr["ok"] != false || resBadOvr["code"] != "SESSION_MISMATCH" {
		t.Errorf("override foreign session = %v, want SESSION_MISMATCH", resBadOvr)
	}
	resOvr := rwSrv.CallTool(context.Background(), "gate_override_set", map[string]any{
		"project_root": root,
		"override": map[string]any{
			"id": "ovr-1", "scope": map[string]any{"pr": 42},
			"reason": "test", "expires_at": "2026-12-16T14:00:00Z", "apps": map[string]any{"fg": map[string]any{"enabled": false}},
		},
	})
	if resOvr["ok"] != true {
		t.Fatalf("gate_override_set = %v", resOvr)
	}
}

func TestMCPServerSchemasOmitStagingBase(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)

	checkNoStagingBase := func(mode ToolMode, toolName string) {
		t.Helper()
		srv, err := NewMCPServer(MCPServerOptions{Mode: mode, Config: &cfg})
		if err != nil {
			t.Fatalf("NewMCPServer(%s): %v", mode, err)
		}
		for _, tl := range srv.ListTools() {
			if tl["name"] != toolName {
				continue
			}
			schema, _ := tl["inputSchema"].(map[string]any)
			props, _ := schema["properties"].(map[string]any)
			if _, has := props["staging_base"]; has {
				t.Errorf("%s inputSchema.properties must not contain staging_base: %v", toolName, props)
			}
			return
		}
		t.Fatalf("tool %q not found in %s ListTools", toolName, mode)
	}

	checkNoStagingBase(ToolModeRO, "pr_gate_status")
	checkNoStagingBase(ToolModeRW, "gate_merge")
}

func TestMCPServerConfigGetExposesAllowedBaseBranches(t *testing.T) {
	root := t.TempDir()
	raw := baseRepoRaw()
	raw["allowed_base_branches"] = []any{"epic/**", "release/v1"}
	cfg, err := ParseConfig(raw, root, baseParseOpts())
	if err != nil {
		t.Fatalf("ParseConfig(allowed_base_branches) failed: %v", err)
	}

	roSrv, err := NewMCPServer(MCPServerOptions{Mode: ToolModeRO, Config: &cfg})
	if err != nil {
		t.Fatalf("NewMCPServer(ro): %v", err)
	}
	res := roSrv.CallTool(context.Background(), "gate_config_get", map[string]any{"project_root": root})
	if res["ok"] != true {
		t.Fatalf("gate_config_get failed: %v", res)
	}
	want := []string{"epic/**", "release/v1"}
	if got := toStrSlice(res["allowed_base_branches"]); !equalStrSlice(got, want) {
		t.Errorf("gate_config_get top-level allowed_base_branches = %v, want %v", got, want)
	}
	cfgDict, _ := res["config"].(map[string]any)
	if got := toStrSlice(cfgDict["allowed_base_branches"]); !equalStrSlice(got, want) {
		t.Errorf("gate_config_get config.allowed_base_branches = %v, want %v", got, want)
	}
}

