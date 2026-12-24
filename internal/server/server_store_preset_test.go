package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func registerDemoHarness(t *testing.T, home string) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "demo-harness")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{
		"schema":       1,
		"api_version":  1,
		"name":         "demo-harness",
		"version":      "1.0.0",
		"provides":     []string{"harness"},
		"capabilities": []string{"global_rules_sync"},
		"command":      []string{"true"},
		"scopes":       []string{"global"},
	}
	mb, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(src, "app.json"), mb, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterLocalApp(home, src, runtime.RegisterLocalAppOptions{
		Name:         "demo-harness",
		ConfirmOwner: true,
	}); err != nil {
		t.Fatalf("RegisterLocalApp demo-harness: %v", err)
	}
}

func makeServerGuardManifest(t *testing.T, name, minEngineVersion string) []byte {
	t.Helper()
	m := map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        name,
		"version":     "1.0.0",
		"kind":        "guard",
		"provides":    []any{"guard"},
		"scopes":      []any{"global"},
		"guard":       map[string]any{"barriers": []any{"engine_perimeter"}},
	}
	if minEngineVersion != "" {
		m["min_engine_version"] = minEngineVersion
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest %s: %v", name, err)
	}
	return b
}

func makeServerPresetIndex(t *testing.T, includeUpdatedGlobal bool) runtime.MarketplaceNet {
	t.Helper()
	starterMF := makeServerGuardManifest(t, "starter-guard", "")
	baseMF := makeServerGuardManifest(t, "base-guard", "")
	newMF := makeServerGuardManifest(t, "new-guard", "")
	disabledMF := makeServerGuardManifest(t, "disabled-guard", "")
	futureMF := makeServerGuardManifest(t, "future-guard", "99.0.0")

	starterBody, _ := json.Marshal(map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"starter-guard": map[string]any{"enabled": true},
			"future-guard":  map[string]any{"enabled": true},
		},
	})
	baseBody, _ := json.Marshal(map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"base-guard": map[string]any{"enabled": true},
		},
	})
	newBody, _ := json.Marshal(map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"new-guard": map[string]any{"enabled": true},
		},
	})
	disabledBody, _ := json.Marshal(map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"disabled-guard": map[string]any{"enabled": true},
		},
	})

	apps := map[string]any{
		"starter-guard": map[string]any{
			"version":         "1.0.0",
			"manifest_url":    "apps/starter-guard/app.json",
			"manifest_sha256": sha256Hex(starterMF),
		},
		"base-guard": map[string]any{
			"version":         "1.0.0",
			"manifest_url":    "apps/base-guard/app.json",
			"manifest_sha256": sha256Hex(baseMF),
		},
		"future-guard": map[string]any{
			"version":            "2.0.0",
			"min_engine_version": "99.0.0",
			"manifest_url":       "apps/future-guard/app.json",
			"manifest_sha256":    sha256Hex(futureMF),
		},
	}
	presets := map[string]any{
		"starter": map[string]any{
			"version": "1.0.0",
			"url":     "presets/starter.json",
			"sha256":  sha256Hex(starterBody),
		},
		"base-global": map[string]any{
			"version":        "1.0.0",
			"default_global": true,
			"url":            "presets/base-global.json",
			"sha256":         sha256Hex(baseBody),
		},
	}
	urls := map[string][]byte{
		"https://cdn.example.test/apps/starter-guard/app.json": starterMF,
		"https://cdn.example.test/apps/base-guard/app.json":    baseMF,
		"https://cdn.example.test/apps/future-guard/app.json":  futureMF,
		"https://cdn.example.test/presets/starter.json":        starterBody,
		"https://cdn.example.test/presets/base-global.json":    baseBody,
	}

	if includeUpdatedGlobal {
		apps["new-guard"] = map[string]any{
			"version":         "1.0.0",
			"manifest_url":    "apps/new-guard/app.json",
			"manifest_sha256": sha256Hex(newMF),
		}
		apps["disabled-guard"] = map[string]any{
			"version":         "1.0.0",
			"manifest_url":    "apps/disabled-guard/app.json",
			"manifest_sha256": sha256Hex(disabledMF),
		}
		presets["new-global"] = map[string]any{
			"version":        "1.0.0",
			"default_global": true,
			"url":            "presets/new-global.json",
			"sha256":         sha256Hex(newBody),
		}
		presets["new-disabled"] = map[string]any{
			"version":                 "1.0.0",
			"default_global_disabled": true,
			"url":                     "presets/new-disabled.json",
			"sha256":                  sha256Hex(disabledBody),
		}
		urls["https://cdn.example.test/apps/new-guard/app.json"] = newMF
		urls["https://cdn.example.test/apps/disabled-guard/app.json"] = disabledMF
		urls["https://cdn.example.test/presets/new-global.json"] = newBody
		urls["https://cdn.example.test/presets/new-disabled.json"] = disabledBody
	}

	idxBytes, _ := json.Marshal(map[string]any{
		"schema":       1,
		"default_apps": []any{},
		"apps":         apps,
		"presets":      presets,
	})
	urls["https://cdn.example.test/index.json"] = idxBytes

	return runtime.MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}
}

func fetchSessionToken(t *testing.T, srv *Server) string {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	var health struct {
		SessionToken string `json:"session_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil || health.SessionToken == "" {
		t.Fatalf("failed to get session_token: err=%v body=%s", err, rec.Body.String())
	}
	return health.SessionToken
}

func postAuthedJSON(srv *Server, token, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-DG-Token", token)
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestPostStoreInstallAndRemovePreset(t *testing.T) {
	for _, field := range []string{"kind", "entity_type"} {
		t.Run("via_"+field, func(t *testing.T) {
			env, _, _, _ := setupTestEnv(t)
			registerDemoHarness(t, env.HomeDir)
			syncCalls := 0
			srv, err := New(Options{
				Env:     env,
				Version: "1.0.0",
				Net:     makeServerPresetIndex(t, false),
				HarnessSync: func(_ context.Context, _ string, _ runtime.HarnessSyncRequest) (map[string]any, error) {
					syncCalls++
					return map[string]any{}, nil
				},
			})
			if err != nil {
				t.Fatalf("New server: %v", err)
			}
			token := fetchSessionToken(t, srv)

			// Missing confirm_owner must fail.
			noConfirm := postAuthedJSON(srv, token, "/api/v1/store/install", `{"`+field+`":"preset","name":"official/starter","source":"official"}`)
			if noConfirm.Code == http.StatusOK {
				t.Fatalf("expected unconfirmed preset install to fail, got 200: %s", noConfirm.Body.String())
			}

			// Confirmed install must succeed and return preset install keys.
			installRec := postAuthedJSON(srv, token, "/api/v1/store/install", `{"`+field+`":"preset","name":"official/starter","source":"official","confirm_owner":true}`)
			if installRec.Code != http.StatusOK {
				t.Fatalf("POST /api/v1/store/install preset status=%d body=%s", installRec.Code, installRec.Body.String())
			}
			var instRes map[string]any
			if err := json.Unmarshal(installRec.Body.Bytes(), &instRes); err != nil {
				t.Fatalf("decode install response: %v", err)
			}
			for _, key := range []string{"ok", "preset", "installed_presets", "installed_apps", "skipped_incompatible"} {
				if _, ok := instRes[key]; !ok {
					t.Errorf("POST /api/v1/store/install missing key %q in %v", key, instRes)
				}
			}
			if instRes["ok"] != true {
				t.Errorf("install ok = %#v, want true", instRes["ok"])
			}
			if syncCalls == 0 {
				t.Errorf("expected POST /api/v1/store/install preset to trigger global sync")
			}

			lock, err := runtime.ReadAppsLock(env.HomeDir)
			if err != nil {
				t.Fatalf("ReadAppsLock: %v", err)
			}
			lockedApps, _ := lock["apps"].(map[string]any)
			if _, ok := lockedApps["starter-guard"]; !ok {
				t.Errorf("expected starter-guard installed in apps.lock.json, got %v", lockedApps)
			}

			// Unconfirmed preset remove must fail.
			noConfirmRm := postAuthedJSON(srv, token, "/api/v1/store/remove", `{"`+field+`":"preset","name":"official/starter"}`)
			if noConfirmRm.Code == http.StatusOK {
				t.Fatalf("expected unconfirmed preset remove to fail, got 200: %s", noConfirmRm.Body.String())
			}

			syncBeforeRm := syncCalls
			rmRec := postAuthedJSON(srv, token, "/api/v1/store/remove", `{"`+field+`":"preset","name":"official/starter","confirm_owner":true}`)
			if rmRec.Code != http.StatusOK {
				t.Fatalf("POST /api/v1/store/remove preset status=%d body=%s", rmRec.Code, rmRec.Body.String())
			}
			var rmRes map[string]any
			if err := json.Unmarshal(rmRec.Body.Bytes(), &rmRes); err != nil {
				t.Fatalf("decode remove response: %v", err)
			}
			if rmRes["ok"] != true {
				t.Errorf("remove ok = %#v, want true", rmRes["ok"])
			}
			if rmRes["removed"] != "official/starter" {
				t.Errorf("remove removed = %#v, want %q", rmRes["removed"], "official/starter")
			}
			if syncCalls <= syncBeforeRm {
				t.Errorf("expected POST /api/v1/store/remove preset to trigger global sync")
			}

			presets, err := runtime.ListPresets(env.HomeDir)
			if err != nil {
				t.Fatalf("ListPresets: %v", err)
			}
			for _, p := range presets {
				if p.Ref == "official/starter" {
					t.Errorf("expected official/starter to be removed, still listed: %+v", presets)
				}
			}
		})
	}
}

func TestPostUpdatesAllUsesUnifiedUpdateAndDiscoversGlobalPresets(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	registerDemoHarness(t, env.HomeDir)
	initialNet := makeServerPresetIndex(t, false)
	if res, err := runtime.Setup(env.HomeDir, runtime.SetupOptions{Net: initialNet}); err != nil || !res.OK {
		t.Fatalf("initial Setup = (%#v, %v)", res, err)
	}

	syncCalls := 0
	updatedNet := makeServerPresetIndex(t, true)
	srv, err := New(Options{
		Env:     env,
		Version: "1.0.0",
		Net:     updatedNet,
		HarnessSync: func(_ context.Context, _ string, _ runtime.HarnessSyncRequest) (map[string]any, error) {
			syncCalls++
			return map[string]any{}, nil
		},
	})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	token := fetchSessionToken(t, srv)

	rec := postAuthedJSON(srv, token, "/api/v1/updates/all", `{"confirm_owner":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/updates/all status=%d body=%s", rec.Code, rec.Body.String())
	}
	if syncCalls == 0 {
		t.Errorf("expected POST /api/v1/updates/all to trigger global sync")
	}

	var res map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	for _, key := range []string{
		"ok",
		"updated_presets",
		"activated_global_presets",
		"installed_apps",
		"updated_apps",
		"unchanged_apps",
		"skipped_local",
		"skipped_incompatible",
		"advice",
	} {
		if _, ok := res[key]; !ok {
			t.Errorf("POST /api/v1/updates/all missing key %q in response %v", key, res)
		}
	}

	toStrings := func(v any) []string {
		raw, _ := v.([]any)
		out := make([]string, 0, len(raw))
		for _, item := range raw {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}

	activated := toStrings(res["activated_global_presets"])
	if !slices.Contains(activated, "official/new-global") {
		t.Errorf("activated_global_presets = %v, want official/new-global", activated)
	}
	if slices.Contains(activated, "official/new-disabled") {
		t.Errorf("activated_global_presets = %v, must not contain disabled preset official/new-disabled", activated)
	}

	installedApps := toStrings(res["installed_apps"])
	for _, wantApp := range []string{"new-guard", "disabled-guard"} {
		if !slices.Contains(installedApps, wantApp) {
			t.Errorf("installed_apps = %v, want %q", installedApps, wantApp)
		}
	}

	presets, err := runtime.ListPresets(env.HomeDir)
	if err != nil {
		t.Fatalf("ListPresets: %v", err)
	}
	presetRefs := make([]string, 0, len(presets))
	for _, p := range presets {
		presetRefs = append(presetRefs, p.Ref)
	}
	for _, want := range []string{"official/new-global", "official/new-disabled"} {
		if !slices.Contains(presetRefs, want) {
			t.Errorf("ListPresets = %v, want %q", presetRefs, want)
		}
	}
}
