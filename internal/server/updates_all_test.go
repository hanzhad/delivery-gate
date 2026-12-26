package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func sha256HexServer(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestPostUpdatesAllInstallsMissingAppAtomicallyWithPreset(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	presetV1 := []byte(`{"version":4,"roles":{}}`)
	presetV2 := []byte(`{"version":4,"roles":{},"requires_apps":["missing-app"],"tags":["v2"]}`)
	missingRun := []byte("#!/bin/sh\necho missing-v1\n")
	missingMf, _ := json.Marshal(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "missing-app",
		"version":     "1.0.0",
		"provides":    []any{"hooks"},
		"entrypoint":  "run.sh",
		"files":       map[string]any{"run.sh": sha256HexServer(missingRun)},
	})

	idxV1, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps":   map[string]any{},
		"presets": map[string]any{
			"base": map[string]any{
				"version": "1.0.0",
				"url":     "presets/base.json",
				"sha256":  sha256HexServer(presetV1),
			},
		},
	})
	idxV2, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"missing-app": map[string]any{
				"version":         "1.0.0",
				"api_version":     1,
				"manifest_url":    "https://cdn.example.test/apps/missing-app/app.json",
				"manifest_sha256": sha256HexServer(missingMf),
			},
		},
		"presets": map[string]any{
			"base": map[string]any{
				"version": "2.0.0",
				"url":     "presets/base.json",
				"sha256":  sha256HexServer(presetV2),
			},
		},
	})

	urls := map[string][]byte{
		"https://cdn.example.test/index.json":                idxV1,
		"https://cdn.example.test/presets/base.json":         presetV1,
		"https://cdn.example.test/apps/missing-app/app.json": missingMf,
		"https://cdn.example.test/apps/missing-app/run.sh":   missingRun,
	}

	lockPath := filepath.Join(env.HomeDir, "apps.lock.json")
	var (
		armed  atomic.Bool
		mu     sync.Mutex
		sawBad string
	)
	netCfg := runtime.MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, timeout time.Duration) ([]byte, error) {
			if armed.Load() && strings.Contains(rawURL, "/apps/missing-app/") {
				if raw, err := os.ReadFile(lockPath); err == nil {
					var doc map[string]any
					if json.Unmarshal(raw, &doc) == nil {
						if pm, ok := doc["presets"].(map[string]any); ok {
							if base, ok := pm["official/base"].(map[string]any); ok {
								if base["version"] == "2.0.0" {
									mu.Lock()
									if sawBad == "" {
										sawBad = "official/base committed at v2.0.0 before missing-app was installed"
									}
									mu.Unlock()
								}
							}
						}
					}
				}
			}
			data, ok := urls[rawURL]
			if !ok {
				return nil, errors.New("404: " + rawURL)
			}
			out := make([]byte, len(data))
			copy(out, data)
			return out, nil
		},
	}

	if _, err := runtime.InstallPreset(env.HomeDir, "official/base", runtime.InstallPresetOptions{Net: netCfg}); err != nil {
		t.Fatalf("InstallPreset official/base v1: %v", err)
	}
	cfgPath := filepath.Join(env.HomeDir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"version":4,"presets":[{"app":"official","name":"base"}]}`), 0o600); err != nil {
		t.Fatalf("write global config.json: %v", err)
	}

	urls["https://cdn.example.test/index.json"] = idxV2
	urls["https://cdn.example.test/presets/base.json"] = presetV2

	srv, err := New(Options{
		Env:     env,
		Version: "1.0.0",
		Net:     netCfg,
	})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}

	healthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(healthRec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	var health struct {
		SessionToken string `json:"session_token"`
	}
	if err := json.Unmarshal(healthRec.Body.Bytes(), &health); err != nil || health.SessionToken == "" {
		t.Fatalf("failed to get session_token: err=%v body=%s", err, healthRec.Body.String())
	}

	armed.Store(true)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/updates/all", bytes.NewBufferString(`{"confirm_owner":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-DG-Token", health.SessionToken)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/updates/all status=%d body=%s", rec.Code, rec.Body.String())
	}
	if sawBad != "" {
		t.Fatalf("non-atomic POST /api/v1/updates/all: %s", sawBad)
	}

	var payload struct {
		OK            bool     `json:"ok"`
		InstalledApps []string `json:"installed_apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !payload.OK {
		t.Fatalf("expected ok=true, got %s", rec.Body.String())
	}
	foundMissing := false
	for _, nm := range payload.InstalledApps {
		if nm == "missing-app" {
			foundMissing = true
		}
	}
	if !foundMissing {
		t.Fatalf("expected missing-app in installed_apps, got %v", payload.InstalledApps)
	}
}
