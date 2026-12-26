package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMCPServerRequestScopeFactoryLifecycleAndCallbacks(t *testing.T) {
	root := t.TempDir()
	writeMinimalV3Config(t, root)
	cfg := baseGateConfig(root)
	st := NewStateStore(t.TempDir())
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	pr := baseOpenPR()
	fg := &stubLifecycleForge{snapshots: []PRSnapshot{pr}}

	var (
		factoryCalls      int
		cleanupCalls      int
		cfgLoaderCalls    int
		globalLoaderCalls int
		adapterFactCalls  int
		adapterCallerHits int
		bundleCloseCalls  int
	)

	srv, err := NewMCPServer(MCPServerOptions{
		Mode:   ToolModeRO,
		State:  st,
		Now:    &now,
		Config: nil,
		AdapterTools: []AdapterMCPTool{
			{
				Name:        "stub_read",
				Description: "read via scoped caller",
				App:         "stub-app",
				Action:      "read",
				Mode:        ToolModeRO,
				InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			},
		},
		RequestScopeFactory: func(ctx context.Context) (MCPRequestScope, func(), error) {
			factoryCalls++
			scope := MCPRequestScope{
				ConfigLoader: func(projectRoot string) (ProjectConfig, error) {
					cfgLoaderCalls++
					return cfg, nil
				},
				GlobalConfigLoader: func() (ProjectConfig, error) {
					globalLoaderCalls++
					return cfg, nil
				},
				AdapterFactory: func(c ProjectConfig) (*MCPAdapterBundle, error) {
					adapterFactCalls++
					return &MCPAdapterBundle{
						Forge: fg,
						Close: func() { bundleCloseCalls++ },
					}, nil
				},
				AdapterCaller: func(ctx context.Context, app, action string, args map[string]any, sessionID string) (map[string]any, error) {
					adapterCallerHits++
					return map[string]any{"ok": true, "app": app, "action": action, "from_scope": true}, nil
				},
			}
			return scope, func() { cleanupCalls++ }, nil
		},
	})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}

	// 1. pr_gate_status uses scope.ConfigLoader and scope.AdapterFactory.
	resStatus := srv.CallTool(context.Background(), "pr_gate_status", map[string]any{"project_root": root, "pr": pr.Number})
	if resStatus["status"] == "" {
		t.Fatalf("pr_gate_status missing status: %v", resStatus)
	}
	if factoryCalls != 1 || cleanupCalls != 1 || cfgLoaderCalls != 1 || adapterFactCalls != 1 || bundleCloseCalls != 1 {
		t.Fatalf("after pr_gate_status: factory=%d cleanup=%d cfgLoader=%d adapterFact=%d bundleClose=%d",
			factoryCalls, cleanupCalls, cfgLoaderCalls, adapterFactCalls, bundleCloseCalls)
	}

	// 2. gate_config_get with scope=global uses scope.GlobalConfigLoader.
	resGlobal := srv.CallTool(context.Background(), "gate_config_get", map[string]any{"scope": "global"})
	if resGlobal["ok"] != true {
		t.Fatalf("gate_config_get(global) = %v, want ok=true", resGlobal)
	}
	if factoryCalls != 2 || cleanupCalls != 2 || globalLoaderCalls != 1 {
		t.Fatalf("after global gate_config_get: factory=%d cleanup=%d globalLoader=%d",
			factoryCalls, cleanupCalls, globalLoaderCalls)
	}

	// 3. Adapter tool call uses scope.AdapterCaller and cleans up on exit.
	resAdapter := srv.CallTool(context.Background(), "stub_read", map[string]any{})
	if resAdapter["from_scope"] != true {
		t.Fatalf("stub_read = %v, want from_scope=true", resAdapter)
	}
	if factoryCalls != 3 || cleanupCalls != 3 || adapterCallerHits != 1 {
		t.Fatalf("after stub_read: factory=%d cleanup=%d adapterCaller=%d",
			factoryCalls, cleanupCalls, adapterCallerHits)
	}
}

func TestMCPServerRequestScopeFactoryWriteToolsAndError(t *testing.T) {
	root := t.TempDir()
	writeMinimalV3Config(t, root)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	var (
		cleanupCalls    int
		manifestCalls   int
		presetLoadCalls int
	)

	rwSrv, err := NewMCPServer(MCPServerOptions{
		Mode: ToolModeRW,
		Now:  &now,
		RequestScopeFactory: func(ctx context.Context) (MCPRequestScope, func(), error) {
			return MCPRequestScope{
				PresetLoader: func(app, name string) (map[string]any, error) {
					presetLoadCalls++
					return map[string]any{"version": 4}, nil
				},
				AppManifestLoader: func(appName string) (map[string]any, error) {
					manifestCalls++
					return stubMCPManifestLoader(appName)
				},
			}, func() { cleanupCalls++ }, nil
		},
	})
	if err != nil {
		t.Fatalf("NewMCPServer(rw): %v", err)
	}

	resSet := rwSrv.CallTool(context.Background(), "gate_config_set", map[string]any{
		"project_root": root,
		"config": map[string]any{
			"version":        4,
			"repo":           "owner/repo",
			"default_branch": "main",
			"apps": map[string]any{
				"fg": map[string]any{"app": "fg-app", "enabled": true},
			},
		},
	})
	if resSet["ok"] != true {
		t.Fatalf("gate_config_set = %v, want ok=true", resSet)
	}
	if manifestCalls == 0 || cleanupCalls != 1 {
		t.Fatalf("gate_config_set: manifestCalls=%d cleanupCalls=%d (presetLoadCalls=%d)",
			manifestCalls, cleanupCalls, presetLoadCalls)
	}
	if _, statErr := os.Stat(filepath.Join(root, ".delivery-gate", "config.json")); statErr != nil {
		t.Fatalf("config.json not written: %v", statErr)
	}

	// Factory error returns structured error without panicking.
	errSrv, err := NewMCPServer(MCPServerOptions{
		Mode: ToolModeRO,
		RequestScopeFactory: func(ctx context.Context) (MCPRequestScope, func(), error) {
			return MCPRequestScope{}, nil, NewConfigError("BLOCKED_INFRA", "snapshot lock unavailable")
		},
	})
	if err != nil {
		t.Fatalf("NewMCPServer(err): %v", err)
	}
	resErr := errSrv.CallTool(context.Background(), "gate_config_get", map[string]any{"project_root": root})
	if resErr["ok"] != false || resErr["code"] != "BLOCKED_INFRA" {
		t.Fatalf("factory error response = %v, want ok=false code=BLOCKED_INFRA", resErr)
	}
	if msg, _ := resErr["error"].(string); !strings.Contains(msg, "snapshot lock unavailable") {
		t.Fatalf("factory error message = %q", msg)
	}
}

func TestMCPServerWithoutRequestScopeFactoryUnchanged(t *testing.T) {
	root := t.TempDir()
	cfg := baseGateConfig(root)
	var staticLoaderCalls, staticAdapterCalls int

	srv, err := NewMCPServer(MCPServerOptions{
		Mode: ToolModeRO,
		ConfigLoader: func(projectRoot string) (ProjectConfig, error) {
			staticLoaderCalls++
			return cfg, nil
		},
		AdapterTools: []AdapterMCPTool{
			{
				Name:        "static_read",
				Description: "read via static caller",
				App:         "static-app",
				Action:      "read",
				Mode:        ToolModeRO,
				InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			},
		},
		AdapterCaller: func(ctx context.Context, app, action string, args map[string]any, sessionID string) (map[string]any, error) {
			staticAdapterCalls++
			return map[string]any{"ok": true, "static": true}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewMCPServer: %v", err)
	}

	resCfg := srv.CallTool(context.Background(), "gate_config_get", map[string]any{"project_root": root})
	if resCfg["ok"] != true || staticLoaderCalls != 1 {
		t.Fatalf("gate_config_get without factory = %v, staticLoaderCalls=%d", resCfg, staticLoaderCalls)
	}
	resAd := srv.CallTool(context.Background(), "static_read", map[string]any{})
	if resAd["static"] != true || staticAdapterCalls != 1 {
		t.Fatalf("static_read without factory = %v, staticAdapterCalls=%d", resAd, staticAdapterCalls)
	}
}
