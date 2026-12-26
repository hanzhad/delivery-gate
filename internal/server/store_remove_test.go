package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func registerLocalServerApp(t *testing.T, homeDir, name string) {
	t.Helper()
	srcDir := filepath.Join(t.TempDir(), name+"-src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	script := []byte("#!/bin/sh\necho ok\n")
	if err := os.WriteFile(filepath.Join(srcDir, "run.sh"), script, 0o700); err != nil {
		t.Fatal(err)
	}
	mf, err := json.MarshalIndent(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        name,
		"version":     "1.0.0",
		"entrypoint":  "run.sh",
		"provides":    []string{"guard"},
		"scopes":      []string{"project", "global"},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "app.json"), append(mf, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterLocalApp(homeDir, srcDir, runtime.RegisterLocalAppOptions{
		Name:         name,
		ConfirmOwner: true,
	}); err != nil {
		t.Fatalf("RegisterLocalApp(%s): %v", name, err)
	}
}

func addAppToGlobalConfig(t *testing.T, homeDir, name string) []byte {
	t.Helper()
	cfgPath := filepath.Join(homeDir, "config.json")
	cfg := readMapJSON(t, cfgPath)
	apps, ok := cfg["apps"].(map[string]any)
	if !ok {
		apps = map[string]any{}
		cfg["apps"] = apps
	}
	apps[name] = map[string]any{"enabled": true}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestStoreRemoveLocalWithoutConfirmLeavesConfigUnchanged(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	registerLocalServerApp(t, env.HomeDir, "local-srv")
	cfgBefore := addAppToGlobalConfig(t, env.HomeDir, "local-srv")

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rec := doJSONReq(t, srv.Handler(), http.MethodPost, "/api/v1/store/remove", srv.Token(), map[string]any{
		"name":          "local-srv",
		"confirm_owner": false,
	}, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/v1/store/remove local without confirm_owner = %d %s, want 403 NEEDS_OWNER", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if code, _ := payload["code"].(string); code != "NEEDS_OWNER" {
		t.Fatalf("code = %q, want NEEDS_OWNER (body=%s)", code, rec.Body.String())
	}

	cfgAfter, err := os.ReadFile(filepath.Join(env.HomeDir, "config.json"))
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	if !bytes.Equal(cfgAfter, cfgBefore) {
		t.Fatalf("config.json modified when removing local app without confirmation!\nbefore: %s\nafter:  %s", cfgBefore, cfgAfter)
	}

	snap, err := runtime.ReadAppsLockSnapshot(env.HomeDir)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot: %v", err)
	}
	if _, ok := snap.AppEntry("local-srv"); !ok {
		t.Fatalf("local-srv removed from apps.lock.json despite confirm_owner=false")
	}
}

func TestStoreRemoveCleansConfigAndPreservesRevisionForOldSnapshot(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	registerLocalServerApp(t, env.HomeDir, "local-srv-rm")
	addAppToGlobalConfig(t, env.HomeDir, "local-srv-rm")

	snapBefore, err := runtime.ReadAppsLockSnapshot(env.HomeDir)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot before remove: %v", err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rec := doJSONReq(t, srv.Handler(), http.MethodPost, "/api/v1/store/remove", srv.Token(), map[string]any{
		"name":          "local-srv-rm",
		"confirm_owner": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/store/remove failed: %d %s", rec.Code, rec.Body.String())
	}

	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if ok, _ := payload["ok"].(bool); !ok {
		t.Fatalf("ok = %#v, want true", payload["ok"])
	}
	if got, _ := payload["removed"].(string); got != "local-srv-rm" {
		t.Fatalf("removed = %q, want local-srv-rm", got)
	}
	if cleaned, _ := payload["cleaned_global"].(bool); !cleaned {
		t.Fatalf("cleaned_global = %#v, want true", payload["cleaned_global"])
	}

	cfg := readMapJSON(t, filepath.Join(env.HomeDir, "config.json"))
	if apps, _ := cfg["apps"].(map[string]any); apps["local-srv-rm"] != nil {
		t.Fatalf("global config still contains local-srv-rm: %#v", apps)
	}

	snapAfter, err := runtime.ReadAppsLockSnapshot(env.HomeDir)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot after remove: %v", err)
	}
	if _, ok := snapAfter.AppEntry("local-srv-rm"); ok {
		t.Fatalf("local-srv-rm still in apps.lock.json after remove")
	}

	// Two-phase GC must leave the revision intact for in-flight readers.
	if _, err := snapBefore.VerifyApp("local-srv-rm"); err != nil {
		t.Fatalf("snapBefore.VerifyApp failed immediately after store/remove (expected two-phase GC): %v", err)
	}
}
