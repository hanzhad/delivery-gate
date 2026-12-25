package runtime

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestSetupReconcilesGlobalHarnesses(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "dg-home")
	logPath := filepath.Join(tmp, "harness-calls.jsonl")
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })
	t.Setenv("DG_DG1_HARNESS_HELPER", "1")
	t.Setenv("DG_DG1_HARNESS_LOG", logPath)

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	entry := "run.sh"
	scriptBody := []byte("#!/bin/sh\nexec \"" + exe + "\" -test.run=^TestDG1HarnessHelperProcess$ \"$@\"\n")
	if goruntime.GOOS == "windows" {
		entry = "run.cmd"
		scriptBody = []byte("@echo off\r\n\"" + exe + "\" -test.run=^TestDG1HarnessHelperProcess$ %*\r\n")
	}

	const appName = "sample-harness"
	const presetName = "sample-global"

	mfBytes, err := json.Marshal(map[string]any{
		"schema":        1,
		"api_version":   1,
		"name":          appName,
		"version":       "1.0.0",
		"kind":          "artifact",
		"entrypoint":    entry,
		"provides":      []string{"harness"},
		"scopes":        []string{"global"},
		"capabilities":  []string{"global_rules_sync"},
		"env_allowlist": []string{"DG_DG1_HARNESS_HELPER", "DG_DG1_HARNESS_LOG"},
		"files":         map[string]any{entry: shaHex(scriptBody)},
	})
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}

	presetBody, err := json.Marshal(map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			appName: map[string]any{
				"enabled": true,
				"options": map[string]any{"mode": "strict"},
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal preset: %v", err)
	}

	idxBytes, err := json.Marshal(map[string]any{
		"schema":          1,
		"default_apps":    []any{},
		"default_presets": []any{},
		"apps": map[string]any{
			appName: map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "apps/" + appName + "/app.json",
				"manifest_sha256": shaHex(mfBytes),
			},
		},
		"presets": map[string]any{
			presetName: map[string]any{
				"version":        "1.0.0",
				"default_global": true,
				"url":            "presets/" + presetName + ".json",
				"sha256":         shaHex(presetBody),
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}

	urls := map[string][]byte{
		"https://cdn.example.test/index.json":                      idxBytes,
		"https://cdn.example.test/apps/" + appName + "/app.json":   mfBytes,
		"https://cdn.example.test/apps/" + appName + "/" + entry:   scriptBody,
		"https://cdn.example.test/presets/" + presetName + ".json": presetBody,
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

	res, err := Setup(homeDir, SetupOptions{Net: netCfg})
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	if !res.OK {
		t.Fatalf("Setup returned OK=false: %#v", res)
	}
	if !slices.Contains(res.ActivatedGlobalPresets, "official/"+presetName) {
		t.Fatalf("ActivatedGlobalPresets = %v, want official/%s", res.ActivatedGlobalPresets, presetName)
	}

	calls := readDG1HarnessCalls(t, logPath)
	if len(calls) != 1 || calls[0].Method != "harness.install" {
		t.Fatalf("Setup harness calls = %+v, want single harness.install", calls)
	}
	if got := calls[0].Params["scope"]; got != "global" {
		t.Errorf("harness.install scope = %v, want global", got)
	}
	optsMap, _ := calls[0].Params["options"].(map[string]any)
	if got := optsMap["mode"]; got != "strict" {
		t.Errorf("harness.install options = %#v, want mode=strict", calls[0].Params["options"])
	}
}
