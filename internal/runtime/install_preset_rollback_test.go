package runtime

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestInstallPresetRollbackOnUnconnectedNestedSource(t *testing.T) {
	parentBody := makePresetJSON(t, []map[string]any{
		{"app": "unlinked", "name": "child"},
	}, nil)
	offIdxBytes, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps":   map[string]any{},
		"presets": map[string]any{
			"parent-unlinked": map[string]any{
				"version": "1.0.0",
				"url":     "presets/parent-unlinked.json",
				"sha256":  shaHex(parentBody),
			},
		},
	})
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":                   offIdxBytes,
		"https://cdn.example.test/presets/parent-unlinked.json": parentBody,
	}
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}

	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	_, err := InstallPreset(home, "official/parent-unlinked", InstallPresetOptions{
		CurrentVersion: "1.0.0",
		Net:            netCfg,
	})
	if err == nil {
		t.Fatalf("expected error for unconnected nested source, got nil")
	}
	var mErr *MarketplaceError
	if !errors.As(err, &mErr) || mErr.Code != "NOT_FOUND" {
		t.Fatalf("expected MarketplaceError NOT_FOUND, got %v", err)
	}

	listed, listErr := ListPresets(home)
	if listErr != nil {
		t.Fatalf("ListPresets: %v", listErr)
	}
	if slices.Contains(presetRefsFromInfos(listed), "official/parent-unlinked") {
		t.Errorf("expected official/parent-unlinked rolled back, still listed: %+v", listed)
	}
	if _, statErr := os.Stat(filepath.Join(home, "apps.lock.json")); !os.IsNotExist(statErr) {
		t.Errorf("expected apps.lock.json not to exist after rollback, statErr=%v", statErr)
	}
}

func TestInstallPresetRollbackOnAppInstallFailure(t *testing.T) {
	goodMF := makePresetInstallGuardManifest(t, "good-app", "")
	badMF := makePresetInstallGuardManifest(t, "z-bad-app", "")
	parentBody := makePresetJSON(t, nil, map[string]any{
		"good-app":  map[string]any{"enabled": true},
		"z-bad-app": map[string]any{"enabled": true},
	})
	offIdxBytes, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"good-app": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "apps/good-app/app.json",
				"manifest_sha256": shaHex(goodMF),
			},
			"z-bad-app": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "apps/z-bad-app/app.json",
				"manifest_sha256": shaHex(badMF),
			},
		},
		"presets": map[string]any{
			"parent-bad-app": map[string]any{
				"version": "1.0.0",
				"url":     "presets/parent-bad-app.json",
				"sha256":  shaHex(parentBody),
			},
		},
	})
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":                  offIdxBytes,
		"https://cdn.example.test/apps/good-app/app.json":      goodMF,
		"https://cdn.example.test/presets/parent-bad-app.json": parentBody,
	}
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}

	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := InstallPreset(home, "official/parent-bad-app", InstallPresetOptions{
		CurrentVersion: "1.0.0",
		Net:            netCfg,
	}); err == nil {
		t.Fatalf("expected error when z-bad-app manifest fails to fetch, got nil")
	}

	listed, listErr := ListPresets(home)
	if listErr != nil {
		t.Fatalf("ListPresets: %v", listErr)
	}
	if slices.Contains(presetRefsFromInfos(listed), "official/parent-bad-app") {
		t.Errorf("expected official/parent-bad-app rolled back, still listed: %+v", listed)
	}
	if _, statErr := os.Stat(filepath.Join(home, "apps", "good-app")); !os.IsNotExist(statErr) {
		t.Errorf("expected apps/good-app removed on rollback, statErr=%v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(home, "apps.lock.json")); !os.IsNotExist(statErr) {
		t.Errorf("expected apps.lock.json not to exist after rollback, statErr=%v", statErr)
	}
}
