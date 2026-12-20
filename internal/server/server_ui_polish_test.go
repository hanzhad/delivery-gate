package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func TestUpdatesLowercaseJSONFields(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	// Import a local preset so both apps and presets arrays are populated.
	presetSrc := filepath.Join(t.TempDir(), "starter.json")
	if err := os.WriteFile(presetSrc, []byte(`{"version":3,"apps":{"demo-guard":{"enabled":true}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.ImportLocalPreset(env.HomeDir, presetSrc, "starter"); err != nil {
		t.Fatalf("ImportPreset: %v", err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/v1/updates", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/updates failed: %d %s", rec.Code, rec.Body.String())
	}

	var payload struct {
		Apps    []map[string]any `json:"apps"`
		Presets []map[string]any `json:"presets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal updates: %v", err)
	}
	if len(payload.Apps) == 0 {
		t.Fatalf("expected installed apps in /api/v1/updates, got none")
	}
	app0 := payload.Apps[0]
	if name, _ := app0["name"].(string); name != "demo-guard" {
		t.Fatalf("expected lowercase name=\"demo-guard\" in apps[0], got %#v", app0)
	}
	if ver, _ := app0["version"].(string); strings.TrimSpace(ver) == "" {
		t.Fatalf("expected lowercase version in apps[0], got %#v", app0)
	}
	if src, _ := app0["source"].(string); src != "local" {
		t.Fatalf("expected lowercase source=\"local\" in apps[0], got %#v", app0)
	}

	if len(payload.Presets) == 0 {
		t.Fatalf("expected installed presets in /api/v1/updates, got none")
	}
	pre0 := payload.Presets[0]
	if ref, _ := pre0["ref"].(string); ref != "local/starter" {
		t.Fatalf("expected lowercase ref=\"local/starter\" in presets[0], got %#v", pre0)
	}
	if src, _ := pre0["source"].(string); src != "local" {
		t.Fatalf("expected lowercase source=\"local\" in presets[0], got %#v", pre0)
	}
}

func TestInspectorReturnsAgentsAndSkillMarkdown(t *testing.T) {
	env, _, slug, srcApp := setupTestEnv(t)

	if err := os.WriteFile(filepath.Join(srcApp, "AGENTS.md"), []byte("# Guard Rules\n\n- Never bypass review.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcApp, "SKILL.md"), []byte("# Guard Skill\n\nRun checks safely.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterLocalApp(env.HomeDir, srcApp, runtime.RegisterLocalAppOptions{
		Name: "demo-guard", ConfirmOwner: true, Force: true,
	}); err != nil {
		t.Fatalf("re-register demo-guard: %v", err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/v1/projects/"+slug+"/inspector", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET inspector failed: %d %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Apps []map[string]any `json:"apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal inspector: %v", err)
	}
	if len(resp.Apps) == 0 {
		t.Fatalf("expected at least one app in inspector")
	}
	app0 := resp.Apps[0]
	if ag, _ := app0["agents_md"].(string); !strings.Contains(ag, "Never bypass review.") {
		t.Fatalf("expected agents_md markdown content in inspector app, got %#v", app0["agents_md"])
	}
	if sk, _ := app0["skill_md"].(string); !strings.Contains(sk, "Run checks safely.") {
		t.Fatalf("expected skill_md markdown content in inspector app, got %#v", app0["skill_md"])
	}
	if ver, _ := app0["version"].(string); strings.TrimSpace(ver) == "" {
		t.Fatalf("expected version metadata in inspector app, got %#v", app0)
	}
}
