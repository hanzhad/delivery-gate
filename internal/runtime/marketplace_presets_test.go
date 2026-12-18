package runtime

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestImportExportListAndRemoveLocalPreset(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	srcFile := filepath.Join(tmp, "my-base.json")
	if err := os.WriteFile(srcFile, []byte(`{"version":3,"pr_gate_required":true,"roles":{}}`), 0o600); err != nil {
		t.Fatalf("write preset: %v", err)
	}

	ent, err := ImportLocalPreset(home, srcFile, "")
	if err != nil || ent.Ref != "local/my-base" || ent.Source != "local" {
		t.Fatalf("ImportLocalPreset = (%#v, %v)", ent, err)
	}
	if _, err := VerifyInstalledPreset(home, "local", "my-base", nil, nil); err != nil {
		t.Fatalf("VerifyInstalledPreset local/my-base failed: %v", err)
	}

	listed, err := ListPresets(home)
	if err != nil || len(listed) != 1 || listed[0].Ref != "local/my-base" {
		t.Fatalf("ListPresets = (%#v, %v)", listed, err)
	}

	outFile := filepath.Join(tmp, "exported.json")
	if _, err := ExportPreset(home, "my-base", outFile); err != nil {
		t.Fatalf("ExportPreset: %v", err)
	}
	b, err := os.ReadFile(outFile)
	if err != nil || !strings.Contains(string(b), `"pr_gate_required"`) {
		t.Fatalf("exported content = (%q, %v)", string(b), err)
	}

	// Reject forbidden keys, unsupported version, unknown keys, https:// URLs, and invalid untrusted fields.
	for _, badBody := range []string{
		`{"version":3,"overrides":[]}`,
		`{"version":99}`,
		`{"version":3,"unknown_key":true}`,
		`{"version":3,"apps":{"a":{"url":"https://evil.example/a"}}}`,
		`{"version":3,"apps":{"a":{"provides":["harness"]}}}`,
		`{"version":3,"pr_gate_required":"yes"}`,
	} {
		bf := filepath.Join(tmp, "bad.json")
		if err := os.WriteFile(bf, []byte(badBody), 0o600); err != nil {
			t.Fatalf("write bad preset: %v", err)
		}
		_, bErr := ImportLocalPreset(home, bf, "bad")
		assertMktErr(t, bErr, "CONFIG_ERROR")
	}

	_, missErr := ImportLocalPreset(home, filepath.Join(tmp, "missing.json"), "miss")
	assertMktErr(t, missErr, "NOT_FOUND")

	// RemovePreset deletes file and lockfile entry.
	remRef, err := RemovePreset(home, "my-base")
	if err != nil || remRef != "local/my-base" {
		t.Fatalf("RemovePreset = (%q, %v)", remRef, err)
	}
	listedAfter, err := ListPresets(home)
	if err != nil || len(listedAfter) != 0 {
		t.Fatalf("ListPresets after remove = (%#v, %v)", listedAfter, err)
	}
}

func TestUpdatePresetsOfficialAndRejections(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	// Import a local preset so we verify UpdatePresets(ref="") skips local presets.
	locFile := filepath.Join(tmp, "mine.json")
	if err := os.WriteFile(locFile, []byte(`{"version":3}`), 0o600); err != nil {
		t.Fatalf("write local preset: %v", err)
	}
	if _, err := ImportLocalPreset(home, locFile, "mine"); err != nil {
		t.Fatalf("ImportLocalPreset: %v", err)
	}

	presetV1 := []byte(`{"version":3,"pr_gate_required":true}`)
	presetV2 := []byte(`{"version":3,"pr_gate_required":true,"tags":["v2"]}`)
	idxV1, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps":   map[string]any{},
		"presets": map[string]any{
			"base": map[string]any{"version": "1.0.0", "url": "presets/base.json", "sha256": shaHex(presetV1)},
			"bad":  map[string]any{"version": "1.0.0", "url": "presets/base.json", "sha256": strings.Repeat("0", 64)},
		},
	})
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":        idxV1,
		"https://cdn.example.test/presets/base.json": presetV1,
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

	// Update explicit official/base preset.
	res1, err := UpdatePresets(home, UpdatePresetsOptions{Ref: "official/base", Net: netCfg})
	if err != nil || len(res1) != 1 || res1[0].Ref != "official/base" || res1[0].Version != "1.0.0" {
		t.Fatalf("UpdatePresets official/base = (%#v, %v)", res1, err)
	}
	if _, err := VerifyInstalledPreset(home, "official", "base", nil, nil); err != nil {
		t.Fatalf("VerifyInstalledPreset official/base failed: %v", err)
	}

	// Update all presets (Ref == "") updates official/base to v2 and skips local/mine.
	idxV2, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps":   map[string]any{},
		"presets": map[string]any{
			"base": map[string]any{"version": "2.0.0", "url": "presets/base.json", "sha256": shaHex(presetV2)},
		},
	})
	urls["https://cdn.example.test/index.json"] = idxV2
	urls["https://cdn.example.test/presets/base.json"] = presetV2

	res2, err := UpdatePresets(home, UpdatePresetsOptions{Net: netCfg})
	if err != nil || len(res2) != 1 || res2[0].Ref != "official/base" || res2[0].Version != "2.0.0" {
		t.Fatalf("UpdatePresets all = (%#v, %v)", res2, err)
	}

	// Reject sha256 mismatch, local source, local ref, and unknown preset.
	urls["https://cdn.example.test/index.json"] = idxV1
	_, badSHA := UpdatePresets(home, UpdatePresetsOptions{Ref: "official/bad", Net: netCfg})
	assertMktErr(t, badSHA, "TAMPER_DETECTED")

	_, locSrc := UpdatePresets(home, UpdatePresetsOptions{SourceName: "local", Net: netCfg})
	assertMktErr(t, locSrc, "CONFIG_ERROR")

	_, locRef := UpdatePresets(home, UpdatePresetsOptions{Ref: "local/mine", Net: netCfg})
	assertMktErr(t, locRef, "CONFIG_ERROR")

	_, unkErr := UpdatePresets(home, UpdatePresetsOptions{Ref: "official/nonexistent", Net: netCfg})
	assertMktErr(t, unkErr, "NOT_FOUND")
}
