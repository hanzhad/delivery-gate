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
	if err := os.WriteFile(srcFile, []byte(`{"version":4,"roles":{}}`), 0o600); err != nil {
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
	if err != nil || !strings.Contains(string(b), `"roles"`) {
		t.Fatalf("exported content = (%q, %v)", string(b), err)
	}

	// Reject forbidden keys, unsupported version, unknown keys, https:// URLs, and invalid untrusted fields.
	for _, badBody := range []string{
		`{"version":4,"overrides":[]}`,
		`{"version":99}`,
		`{"version":4,"unknown_key":true}`,
		`{"version":4,"apps":{"a":{"url":"https://evil.example/a"}}}`,
		`{"version":4,"apps":{"a":{"provides":["harness"]}}}`,
		`{"version":4,"roles":"bad"}`,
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
	if err := os.WriteFile(locFile, []byte(`{"version":4}`), 0o600); err != nil {
		t.Fatalf("write local preset: %v", err)
	}
	if _, err := ImportLocalPreset(home, locFile, "mine"); err != nil {
		t.Fatalf("ImportLocalPreset: %v", err)
	}

	presetV1 := []byte(`{"version":4,"roles":{}}`)
	presetV2 := []byte(`{"version":4,"roles":{},"tags":["v2"]}`)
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
	if err != nil || len(res1.UpdatedPresets) != 1 || res1.UpdatedPresets[0].Ref != "official/base" || res1.UpdatedPresets[0].Version != "1.0.0" {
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
	if err != nil || len(res2.UpdatedPresets) != 1 || res2.UpdatedPresets[0].Ref != "official/base" || res2.UpdatedPresets[0].Version != "2.0.0" {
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

func TestDirectoryPresetImportExportRemoveAndLayoutSwap(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	// Create valid directory preset source with replaces_guidance and AGENTS.md.
	srcDir := filepath.Join(tmp, "team-strict")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatalf("mkdir srcDir: %v", err)
	}
	presetBody := `{"version":4,"roles":{},"replaces_guidance":true,"suppress_guidance":["official/base"]}`
	agentsBody := "# Team Strict Rules\nFollow strict checks.\n"
	if err := os.WriteFile(filepath.Join(srcDir, "preset.json"), []byte(presetBody), 0o600); err != nil {
		t.Fatalf("write preset.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "AGENTS.md"), []byte(agentsBody), 0o600); err != nil {
		t.Fatalf("write AGENTS.md: %v", err)
	}

	ent, err := ImportLocalPreset(home, srcDir, "")
	if err != nil || ent.Ref != "local/team-strict" || ent.Path != "presets/local/team-strict/preset.json" {
		t.Fatalf("ImportLocalPreset dir = (%#v, %v)", ent, err)
	}
	verifiedPath, err := VerifyInstalledPreset(home, "local", "team-strict", nil, nil)
	if err != nil || filepath.Base(verifiedPath) != "preset.json" {
		t.Fatalf("VerifyInstalledPreset dir = (%q, %v)", verifiedPath, err)
	}

	// Reject bad directory imports and keep existing locked preset intact (failure atomicity).
	badDirCases := []struct {
		name  string
		files map[string]string
		code  string
	}{
		{"missing preset.json", map[string]string{"AGENTS.md": "# Only agents\n"}, "NOT_FOUND"},
		{"unexpected extra file", map[string]string{"preset.json": `{"version":4}`, "extra.txt": "nope"}, "CONFIG_ERROR"},
		{"CRLF AGENTS.md", map[string]string{"preset.json": `{"version":4}`, "AGENTS.md": "# Line 1\r\n"}, "CONFIG_ERROR"},
		{"empty AGENTS.md", map[string]string{"preset.json": `{"version":4}`, "AGENTS.md": "   \n"}, "CONFIG_ERROR"},
	}
	for _, tc := range badDirCases {
		badDir := filepath.Join(tmp, "bad-"+strings.ReplaceAll(tc.name, " ", "-"))
		if err := os.MkdirAll(badDir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", badDir, err)
		}
		for fn, body := range tc.files {
			if err := os.WriteFile(filepath.Join(badDir, fn), []byte(body), 0o600); err != nil {
				t.Fatalf("write %s: %v", fn, err)
			}
		}
		_, bErr := ImportLocalPreset(home, badDir, "team-strict")
		assertMktErr(t, bErr, tc.code)
	}
	// Existing preset remains verified and unchanged after failed imports.
	if _, err := VerifyInstalledPreset(home, "local", "team-strict", nil, nil); err != nil {
		t.Fatalf("existing preset corrupted after failed import: %v", err)
	}

	// ExportPreset to a directory writes both preset.json and AGENTS.md.
	expDir := filepath.Join(tmp, "exported-dir")
	if err := os.MkdirAll(expDir, 0o700); err != nil {
		t.Fatalf("mkdir expDir: %v", err)
	}
	if _, err := ExportPreset(home, "local/team-strict", expDir); err != nil {
		t.Fatalf("ExportPreset dir: %v", err)
	}
	expAgents, err := os.ReadFile(filepath.Join(expDir, "AGENTS.md"))
	if err != nil || string(expAgents) != agentsBody {
		t.Fatalf("exported AGENTS.md = (%q, %v), want %q", string(expAgents), err, agentsBody)
	}
	if !pathExists(filepath.Join(expDir, "preset.json")) {
		t.Fatalf("exported preset.json missing in %s", expDir)
	}

	// Atomic dir -> flat swap removes directory layout so VerifyInstalledPreset succeeds cleanly.
	flatSrc := filepath.Join(tmp, "team-strict.json")
	if err := os.WriteFile(flatSrc, []byte(`{"version":4,"roles":{}}`), 0o600); err != nil {
		t.Fatalf("write flatSrc: %v", err)
	}
	flatEnt, err := ImportLocalPreset(home, flatSrc, "team-strict")
	if err != nil || flatEnt.Path != "presets/local/team-strict.json" {
		t.Fatalf("ImportLocalPreset dir->flat = (%#v, %v)", flatEnt, err)
	}
	if pathExists(filepath.Join(home, "presets", "local", "team-strict")) {
		t.Fatalf("old directory preset was not removed during dir->flat swap")
	}
	if _, err := VerifyInstalledPreset(home, "local", "team-strict", nil, nil); err != nil {
		t.Fatalf("VerifyInstalledPreset after dir->flat swap: %v", err)
	}

	// Atomic flat -> dir swap removes flat file so VerifyInstalledPreset succeeds cleanly.
	dirEnt2, err := ImportLocalPreset(home, srcDir, "team-strict")
	if err != nil || dirEnt2.Path != "presets/local/team-strict/preset.json" {
		t.Fatalf("ImportLocalPreset flat->dir = (%#v, %v)", dirEnt2, err)
	}
	if pathExists(filepath.Join(home, "presets", "local", "team-strict.json")) {
		t.Fatalf("old flat preset was not removed during flat->dir swap")
	}
	if _, err := VerifyInstalledPreset(home, "local", "team-strict", nil, nil); err != nil {
		t.Fatalf("VerifyInstalledPreset after flat->dir swap: %v", err)
	}

	// RemovePreset removes directory preset and lockfile entry.
	remRef, err := RemovePreset(home, "local/team-strict")
	if err != nil || remRef != "local/team-strict" {
		t.Fatalf("RemovePreset dir = (%q, %v)", remRef, err)
	}
	if pathExists(filepath.Join(home, "presets", "local", "team-strict")) {
		t.Fatalf("directory preset still exists after RemovePreset")
	}
}

func TestUpdatePresetsDirectoryFormatAndAtomicSwap(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	flatV1 := []byte(`{"version":4,"roles":{}}`)
	dirV2 := []byte(`{"version":4,"roles":{},"tags":["v2"]}`)
	agentsV2 := []byte("# Strict Guidance v2\n")
	flatV3 := []byte(`{"version":4,"roles":{},"tags":["v3"]}`)

	urls := map[string][]byte{
		"https://cdn.example.test/presets/strict.json":        flatV1,
		"https://cdn.example.test/presets/strict/preset.json": dirV2,
		"https://cdn.example.test/presets/strict/AGENTS.md":   agentsV2,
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

	// Tick 1: install flat v1.
	urls["https://cdn.example.test/index.json"], _ = json.Marshal(map[string]any{
		"schema": 1, "apps": map[string]any{},
		"presets": map[string]any{
			"strict": map[string]any{"version": "1.0.0", "url": "presets/strict.json", "sha256": shaHex(flatV1)},
		},
	})
	res1, err := UpdatePresets(home, UpdatePresetsOptions{Ref: "official/strict", Net: netCfg})
	if err != nil || len(res1.UpdatedPresets) != 1 || res1.UpdatedPresets[0].Path != "presets/official/strict.json" {
		t.Fatalf("Tick 1 UpdatePresets = (%#v, %v)", res1, err)
	}

	// Tick 2: upgrade flat -> directory with AGENTS.md.
	urls["https://cdn.example.test/index.json"], _ = json.Marshal(map[string]any{
		"schema": 1, "apps": map[string]any{},
		"presets": map[string]any{
			"strict": map[string]any{
				"version":          "2.0.0",
				"url":              "presets/strict/preset.json",
				"sha256":           shaHex(dirV2),
				"agents_md_url":    "presets/strict/AGENTS.md",
				"agents_md_sha256": shaHex(agentsV2),
			},
		},
	})
	res2, err := UpdatePresets(home, UpdatePresetsOptions{Ref: "official/strict", Net: netCfg})
	if err != nil || len(res2.UpdatedPresets) != 1 || res2.UpdatedPresets[0].Path != "presets/official/strict/preset.json" {
		t.Fatalf("Tick 2 UpdatePresets = (%#v, %v)", res2, err)
	}
	if pathExists(filepath.Join(home, "presets", "official", "strict.json")) {
		t.Fatalf("flat preset still exists after flat->dir UpdatePresets")
	}
	if _, err := VerifyInstalledPreset(home, "official", "strict", nil, nil); err != nil {
		t.Fatalf("VerifyInstalledPreset after flat->dir UpdatePresets: %v", err)
	}

	// Tampered agents_md_sha256 fails atomically without mutating installed v2.
	urls["https://cdn.example.test/index.json"], _ = json.Marshal(map[string]any{
		"schema": 1, "apps": map[string]any{},
		"presets": map[string]any{
			"strict": map[string]any{
				"version":          "2.1.0",
				"url":              "presets/strict/preset.json",
				"sha256":           shaHex(dirV2),
				"agents_md_url":    "presets/strict/AGENTS.md",
				"agents_md_sha256": strings.Repeat("0", 64),
			},
		},
	})
	_, badAgentsErr := UpdatePresets(home, UpdatePresetsOptions{Ref: "official/strict", Net: netCfg})
	assertMktErr(t, badAgentsErr, "TAMPER_DETECTED")
	if _, err := VerifyInstalledPreset(home, "official", "strict", nil, nil); err != nil {
		t.Fatalf("v2 preset corrupted after failed agents_md_sha256 check: %v", err)
	}

	// Tick 3: downgrade directory -> flat v3 removes directory layout cleanly.
	urls["https://cdn.example.test/presets/strict.json"] = flatV3
	urls["https://cdn.example.test/index.json"], _ = json.Marshal(map[string]any{
		"schema": 1, "apps": map[string]any{},
		"presets": map[string]any{
			"strict": map[string]any{"version": "3.0.0", "url": "presets/strict.json", "sha256": shaHex(flatV3)},
		},
	})
	res3, err := UpdatePresets(home, UpdatePresetsOptions{Ref: "official/strict", Net: netCfg})
	if err != nil || len(res3.UpdatedPresets) != 1 || res3.UpdatedPresets[0].Path != "presets/official/strict.json" {
		t.Fatalf("Tick 3 UpdatePresets = (%#v, %v)", res3, err)
	}
	if pathExists(filepath.Join(home, "presets", "official", "strict")) {
		t.Fatalf("directory preset still exists after dir->flat UpdatePresets")
	}
	if _, err := VerifyInstalledPreset(home, "official", "strict", nil, nil); err != nil {
		t.Fatalf("VerifyInstalledPreset after dir->flat UpdatePresets: %v", err)
	}
}

func TestInstallPresetRejectsIncompatibleDirectAndNestedPresets(t *testing.T) {
	home := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	futureMD := []byte("# Future App\nNeeds engine 9.0.0.\n")
	futureMf, err := json.Marshal(map[string]any{
		"schema":             1,
		"api_version":        1,
		"name":               "future-app",
		"version":            "1.0.0",
		"min_engine_version": "9.0.0",
		"provides":           []any{"skill"},
		"scopes":             []any{"global", "project"},
		"files":              map[string]any{"SKILL.md": shaHex(futureMD)},
	})
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	directBody := []byte(`{"version":4,"roles":{},"requires_apps":["future-app"]}`)
	parentBody := []byte(`{"version":4,"roles":{},"presets":[{"app":"official","name":"child-incompat"}]}`)
	idxBytes, err := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"future-app": map[string]any{
				"version":            "1.0.0",
				"api_version":        1,
				"min_engine_version": "9.0.0",
				"manifest_url":       "https://cdn.example.test/apps/future-app/app.json",
				"manifest_sha256":    shaHex(futureMf),
			},
		},
		"presets": map[string]any{
			"child-incompat": map[string]any{
				"version":       "1.0.0",
				"url":           "presets/child-incompat.json",
				"sha256":        shaHex(directBody),
				"requires_apps": []any{"future-app"},
			},
			"parent-nested": map[string]any{
				"version": "1.0.0",
				"url":     "presets/parent-nested.json",
				"sha256":  shaHex(parentBody),
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":                    idxBytes,
		"https://cdn.example.test/apps/future-app/app.json":     futureMf,
		"https://cdn.example.test/apps/future-app/SKILL.md":     futureMD,
		"https://cdn.example.test/presets/child-incompat.json":  directBody,
		"https://cdn.example.test/presets/parent-nested.json":   parentBody,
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

	_, directErr := InstallPreset(home, "official/child-incompat", InstallPresetOptions{CurrentVersion: "3.0.0", Net: netCfg})
	assertMktErr(t, directErr, "INCOMPATIBLE")
	if !strings.Contains(directErr.Error(), "future-app") || !strings.Contains(directErr.Error(), "9.0.0") {
		t.Fatalf("direct InstallPreset error = %q, want future-app and 9.0.0", directErr.Error())
	}

	_, nestedErr := InstallPreset(home, "official/parent-nested", InstallPresetOptions{CurrentVersion: "3.0.0", Net: netCfg})
	assertMktErr(t, nestedErr, "INCOMPATIBLE")
	if !strings.Contains(nestedErr.Error(), "official/child-incompat") || !strings.Contains(nestedErr.Error(), "future-app") {
		t.Fatalf("nested InstallPreset error = %q, want official/child-incompat and future-app", nestedErr.Error())
	}
	lock, lErr := ReadAppsLock(home)
	if lErr != nil {
		t.Fatalf("ReadAppsLock: %v", lErr)
	}
	if presets, _ := lock["presets"].(map[string]any); len(presets) != 0 {
		t.Fatalf("expected rollback to remove installed presets, got %v", presets)
	}
}
