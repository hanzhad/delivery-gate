package core

import (
	"context"
	"errors"
	"testing"
)

func TestMCPGlobalConfigGetAndSet(t *testing.T) {
	projectRoot := t.TempDir()
	projectCfg := baseGateConfig(projectRoot)
	projectCfg.Repo = "owner/project-repo"

	globalCfg := ProjectConfig{
		Version:       4,
		Kind:          ProjectKindGlobal,
		Repo:          "",
		DefaultBranch: "main",
		Apps: []AppBinding{
			{ID: "untrusted-repo-guard", App: "untrusted-repo-guard", Enabled: true, Provides: []string{"guard"}, Options: map[string]any{"trusted_owners": []any{"github.com/hanzhad"}}},
		},
	}

	var savedRaw map[string]any
	loadCalls := 0

	roSrv, err := NewMCPServer(MCPServerOptions{
		Mode:        ToolModeRO,
		ProjectRoot: projectRoot,
		Config:      &projectCfg,
		GlobalConfigLoader: func() (ProjectConfig, error) {
			loadCalls++
			return globalCfg, nil
		},
	})
	if err != nil {
		t.Fatalf("NewMCPServer(ro): %v", err)
	}

	// scope: "global" works even when server was constructed with ProjectRoot.
	resGetGlobal := roSrv.CallTool(context.Background(), "gate_config_get", map[string]any{
		"scope": "global",
	})
	if resGetGlobal["ok"] != true {
		t.Fatalf("gate_config_get scope=global = %#v, want ok=true", resGetGlobal)
	}
	if loadCalls != 1 {
		t.Errorf("GlobalConfigLoader called %d times, want 1", loadCalls)
	}

	// scope: "global" with explicit call arg project_root is rejected with INVALID_ARGS.
	resConflict := roSrv.CallTool(context.Background(), "gate_config_get", map[string]any{
		"scope":        "global",
		"project_root": projectRoot,
	})
	if resConflict["ok"] != false || resConflict["code"] != "INVALID_ARGS" {
		t.Errorf("gate_config_get scope=global with project_root = %#v, want INVALID_ARGS", resConflict)
	}

	// Default scope stays "project".
	resDefault := roSrv.CallTool(context.Background(), "gate_config_get", map[string]any{})
	if resDefault["ok"] != true || resDefault["repo"] != "owner/project-repo" {
		t.Errorf("gate_config_get default scope = %#v, want project repo", resDefault)
	}
	if loadCalls != 1 {
		t.Errorf("default scope must not call GlobalConfigLoader, got %d calls", loadCalls)
	}

	// RW server with GlobalConfigSaver.
	rwSrv, err := NewMCPServer(MCPServerOptions{
		Mode:        ToolModeRW,
		ProjectRoot: projectRoot,
		Config:      &projectCfg,
		GlobalConfigSaver: func(raw map[string]any) (ProjectConfig, error) {
			savedRaw = raw
			return globalCfg, nil
		},
	})
	if err != nil {
		t.Fatalf("NewMCPServer(rw): %v", err)
	}

	resSetConflict := rwSrv.CallTool(context.Background(), "gate_config_set", map[string]any{
		"scope":        "global",
		"project_root": projectRoot,
		"config":       map[string]any{"version": 4},
	})
	if resSetConflict["ok"] != false || resSetConflict["code"] != "INVALID_ARGS" {
		t.Errorf("gate_config_set scope=global with project_root = %#v, want INVALID_ARGS", resSetConflict)
	}

	payload := map[string]any{"version": 4, "apps": map[string]any{}}
	resSetGlobal := rwSrv.CallTool(context.Background(), "gate_config_set", map[string]any{
		"scope":  "global",
		"config": payload,
	})
	if resSetGlobal["ok"] != true {
		t.Fatalf("gate_config_set scope=global = %#v, want ok=true", resSetGlobal)
	}
	if savedRaw == nil || savedRaw["version"] != 4 {
		t.Errorf("GlobalConfigSaver received %#v, want version=4", savedRaw)
	}

	// Nil callbacks return NOT_SUPPORTED.
	roNil, err := NewMCPServer(MCPServerOptions{Mode: ToolModeRO, ProjectRoot: projectRoot, Config: &projectCfg})
	if err != nil {
		t.Fatalf("NewMCPServer(roNil): %v", err)
	}
	resNoLoader := roNil.CallTool(context.Background(), "gate_config_get", map[string]any{"scope": "global"})
	if resNoLoader["ok"] != false || resNoLoader["code"] != "NOT_SUPPORTED" {
		t.Errorf("gate_config_get global without loader = %#v, want NOT_SUPPORTED", resNoLoader)
	}

	rwNil, err := NewMCPServer(MCPServerOptions{Mode: ToolModeRW, ProjectRoot: projectRoot, Config: &projectCfg})
	if err != nil {
		t.Fatalf("NewMCPServer(rwNil): %v", err)
	}
	resNoSaver := rwNil.CallTool(context.Background(), "gate_config_set", map[string]any{
		"scope":  "global",
		"config": map[string]any{"version": 4},
	})
	if resNoSaver["ok"] != false || resNoSaver["code"] != "NOT_SUPPORTED" {
		t.Errorf("gate_config_set global without saver = %#v, want NOT_SUPPORTED", resNoSaver)
	}

	// Saver returning ConfigError propagates error code.
	rwErr, err := NewMCPServer(MCPServerOptions{
		Mode: ToolModeRW,
		GlobalConfigSaver: func(raw map[string]any) (ProjectConfig, error) {
			return ProjectConfig{}, NewConfigError("TAMPER_DETECTED", "tampered")
		},
	})
	if err != nil {
		t.Fatalf("NewMCPServer(rwErr): %v", err)
	}
	resErr := rwErr.CallTool(context.Background(), "gate_config_set", map[string]any{
		"scope":  "global",
		"config": map[string]any{"version": 4},
	})
	if resErr["ok"] != false || resErr["code"] != "TAMPER_DETECTED" {
		t.Errorf("gate_config_set tamper error = %#v, want TAMPER_DETECTED", resErr)
	}

	// Loader error propagates cleanly.
	roErr, err := NewMCPServer(MCPServerOptions{
		Mode: ToolModeRO,
		GlobalConfigLoader: func() (ProjectConfig, error) {
			return ProjectConfig{}, errors.New("disk failure")
		},
	})
	if err != nil {
		t.Fatalf("NewMCPServer(roErr): %v", err)
	}
	resLoadErr := roErr.CallTool(context.Background(), "gate_config_get", map[string]any{"scope": "global"})
	if resLoadErr["ok"] != false {
		t.Errorf("gate_config_get loader error = %#v, want ok=false", resLoadErr)
	}
}
