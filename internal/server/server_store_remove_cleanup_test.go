package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func TestStoreRemoveCleansGlobalAndKnownProjects(t *testing.T) {
	env, projDir, projSlug, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	rec := doJSONReq(t, h, http.MethodPost, "/api/v1/store/remove", srv.Token(), map[string]any{
		"name":          "demo-guard",
		"confirm_owner": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/store/remove failed: %d %s", rec.Code, rec.Body.String())
	}

	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal response %q: %v", rec.Body.String(), err)
	}
	if ok, _ := payload["ok"].(bool); !ok {
		t.Errorf("ok = %#v, want true", payload["ok"])
	}
	if got, _ := payload["removed"].(string); got != "demo-guard" {
		t.Errorf("removed = %q, want demo-guard", got)
	}
	if cleanedGlobal, _ := payload["cleaned_global"].(bool); !cleanedGlobal {
		t.Errorf("cleaned_global = %#v, want true (payload: %#v)", payload["cleaned_global"], payload)
	}
	rawCleaned, ok := payload["cleaned_projects"].([]any)
	if !ok {
		t.Fatalf("cleaned_projects = %#v, want array (payload: %#v)", payload["cleaned_projects"], payload)
	}
	cleaned := make([]string, 0, len(rawCleaned))
	for _, item := range rawCleaned {
		if s, ok := item.(string); ok {
			cleaned = append(cleaned, s)
		}
	}
	if !slices.Contains(cleaned, projSlug) {
		t.Errorf("cleaned_projects = %v, want %q", cleaned, projSlug)
	}
	if _, exists := payload["warnings"]; !exists {
		t.Errorf("expected warnings field in response: %#v", payload)
	}

	// Verify app directory deleted.
	if _, err := os.Stat(filepath.Join(env.HomeDir, "apps", "demo-guard")); !os.IsNotExist(err) {
		t.Errorf("expected demo-guard app dir deleted, stat err = %v", err)
	}

	// Verify global config no longer references demo-guard.
	globalBytes, err := os.ReadFile(filepath.Join(env.HomeDir, "config.json"))
	if err != nil {
		t.Fatalf("read global config: %v", err)
	}
	var globalCfg map[string]any
	if err := json.Unmarshal(globalBytes, &globalCfg); err != nil {
		t.Fatalf("unmarshal global config: %v", err)
	}
	if gApps, _ := globalCfg["apps"].(map[string]any); gApps["demo-guard"] != nil {
		t.Errorf("global config still contains demo-guard: %#v", gApps)
	}

	// Verify known project config no longer references demo-guard.
	projBytes, err := os.ReadFile(filepath.Join(projDir, ".delivery-gate", "config.json"))
	if err != nil {
		t.Fatalf("read project config: %v", err)
	}
	var projCfg map[string]any
	if err := json.Unmarshal(projBytes, &projCfg); err != nil {
		t.Fatalf("unmarshal project config: %v", err)
	}
	if pApps, _ := projCfg["apps"].(map[string]any); pApps["demo-guard"] != nil {
		t.Errorf("project config still contains demo-guard: %#v", pApps)
	}

	if _, err := runtime.LoadHomeConfig(env.HomeDir); err != nil {
		t.Fatalf("LoadHomeConfig after store/remove failed: %v", err)
	}
}
