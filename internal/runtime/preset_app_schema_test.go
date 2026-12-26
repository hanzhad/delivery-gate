package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestValidateAppManifestMetadata(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{
			"schema":      1,
			"api_version": 1,
			"name":        "demo-app",
			"provides":    []any{"reviewer"},
		}
	}

	valid := base()
	valid["tags"] = []any{"go", "code-review", "ci-cd"}
	valid["min_engine_version"] = "3.0.0"
	if _, err := ValidateAppManifest(valid, "demo-app"); err != nil {
		t.Fatalf("ValidateAppManifest(valid metadata) unexpected error: %v", err)
	}

	validPrefixed := base()
	validPrefixed["tags"] = []any{}
	validPrefixed["min_engine_version"] = "v3.1.0-alpha.1+build.2"
	if _, err := ValidateAppManifest(validPrefixed, "demo-app"); err != nil {
		t.Fatalf("ValidateAppManifest(valid prefixed version) unexpected error: %v", err)
	}

	for _, tc := range []struct {
		name string
		key  string
		val  any
	}{
		{name: "uppercase tag", key: "tags", val: []any{"Go"}},
		{name: "underscore tag", key: "tags", val: []any{"code_review"}},
		{name: "empty tag", key: "tags", val: []any{""}},
		{name: "non-slice tags", key: "tags", val: "go"},
		{name: "two-part version", key: "min_engine_version", val: "3.0"},
		{name: "leading zero version", key: "min_engine_version", val: "01.0.0"},
		{name: "latest version", key: "min_engine_version", val: "latest"},
		{name: "numeric version", key: "min_engine_version", val: 3},
	} {
		mf := base()
		mf[tc.key] = tc.val
		if _, err := ValidateAppManifest(mf, "demo-app"); err == nil {
			t.Errorf("ValidateAppManifest(%s) expected error, got nil", tc.name)
		}
	}
}

func testCatalogNet(indexURL string, payload map[string]any) MarketplaceNet {
	raw, _ := json.Marshal(payload)
	return MarketplaceNet{
		OfficialIndexURL: indexURL,
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if rawURL == indexURL {
				return raw, nil
			}
			return nil, mktErr("NOT_FOUND", "missing "+rawURL, nil)
		},
	}
}

func TestLoadCatalogIndexValidatesMetadataAndCollectsTags(t *testing.T) {
	home := t.TempDir()
	const officialURL = "https://catalog.example/index.json"

	goodOfficial := map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"alpha": map[string]any{
				"name":               "alpha",
				"version":            "1.0.0",
				"tags":               []any{"security", "go", "ci-cd"},
				"min_engine_version": "3.0.0",
			},
			"beta": map[string]any{
				"name":    "beta",
				"version": "1.2.0",
				"tags":    []any{"go", "code-review"},
			},
		},
		"presets": map[string]any{
			"strict": map[string]any{
				"version":     "1.0.0",
				"preset_type": "general",
				"folder":      "recommended",
			},
		},
	}

	idx, err := LoadCatalogIndex(home, "official", testCatalogNet(officialURL, goodOfficial))
	if err != nil {
		t.Fatalf("LoadCatalogIndex(official) unexpected error: %v", err)
	}

	wantTags := []string{"ci-cd", "code-review", "go", "security"}
	if got := CollectCatalogTags(idx); !reflect.DeepEqual(got, wantTags) {
		t.Errorf("CollectCatalogTags() = %v, want %v", got, wantTags)
	}
	if got := asStrSliceRT(idx["tags"]); !reflect.DeepEqual(got, wantTags) {
		t.Errorf("LoadCatalogIndex()[tags] = %v, want %v", got, wantTags)
	}

	// Official catalog must reject preset_type=project.
	badOfficialProject := map[string]any{
		"schema": 1,
		"apps":   map[string]any{},
		"presets": map[string]any{
			"team-proj": map[string]any{
				"version":     "1.0.0",
				"preset_type": "project",
			},
		},
	}
	if _, err := LoadCatalogIndex(home, "official", testCatalogNet(officialURL, badOfficialProject)); err == nil {
		t.Errorf("LoadCatalogIndex(official) accepted preset_type=project")
	}

	// Invalid tags, min_engine_version, preset_type, and folder must fail.
	invalidIndexes := []struct {
		name    string
		payload map[string]any
	}{
		{
			name: "bad app tags",
			payload: map[string]any{
				"schema": 1,
				"apps": map[string]any{
					"alpha": map[string]any{"tags": []any{"Upper"}},
				},
			},
		},
		{
			name: "bad min_engine_version",
			payload: map[string]any{
				"schema": 1,
				"apps": map[string]any{
					"alpha": map[string]any{"min_engine_version": "1.0"},
				},
			},
		},
		{
			name: "bad preset_type",
			payload: map[string]any{
				"schema": 1,
				"apps":   map[string]any{},
				"presets": map[string]any{
					"p": map[string]any{"preset_type": "invalid"},
				},
			},
		},
		{
			name: "bad preset folder",
			payload: map[string]any{
				"schema": 1,
				"apps":   map[string]any{},
				"presets": map[string]any{
					"p": map[string]any{"folder": "../escape"},
				},
			},
		},
	}
	for _, tc := range invalidIndexes {
		if _, err := LoadCatalogIndex(home, "official", testCatalogNet(officialURL, tc.payload)); err == nil {
			t.Errorf("LoadCatalogIndex(%s) expected error, got nil", tc.name)
		}
	}

	// Non-official source must allow preset_type=project and folder.
	orgPayload := map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"org-app": map[string]any{
				"name":               "org-app",
				"tags":               []any{"internal", "go"},
				"min_engine_version": "3.0.0",
			},
		},
		"presets": map[string]any{
			"acme-proj": map[string]any{
				"version":     "1.0.0",
				"preset_type": "project",
				"folder":      "acme/app",
			},
		},
	}
	orgRaw, _ := json.Marshal(orgPayload)
	orgSrc := map[string]any{
		"name": "my-org",
		"url":  "https://org.example/index.json",
		"ref":  "main",
	}
	orgNet := MarketplaceNet{
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if rawURL == "https://org.example/index.json" {
				return orgRaw, nil
			}
			return nil, mktErr("NOT_FOUND", "missing "+rawURL, nil)
		},
	}
	orgIdx, err := loadSourceIndex(orgSrc, orgNet)
	if err != nil {
		t.Fatalf("loadSourceIndex(my-org) rejected project preset: %v", err)
	}
	if got := asStrSliceRT(orgIdx["tags"]); !reflect.DeepEqual(got, []string{"go", "internal"}) {
		t.Errorf("loadSourceIndex(my-org)[tags] = %v, want [go internal]", got)
	}
}

func TestImportListPresetsAndCLIAllFilter(t *testing.T) {
	home := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	srcDir := t.TempDir()

	genPath := filepath.Join(srcDir, "gen.json")
	if err := os.WriteFile(genPath, []byte(`{"version":4,"preset_type":"general","folder":"team"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	projPath := filepath.Join(srcDir, "proj.json")
	if err := os.WriteFile(projPath, []byte(`{"version":4,"preset_type":"project","folder":"acme/web"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	genInfo, err := ImportLocalPreset(home, genPath, "gen-preset")
	if err != nil {
		t.Fatalf("ImportLocalPreset(gen) failed: %v", err)
	}
	if genInfo.PresetType != "general" || genInfo.Folder != "team" {
		t.Errorf("genInfo metadata = (%q, %q), want (general, team)", genInfo.PresetType, genInfo.Folder)
	}

	projInfo, err := ImportLocalPreset(home, projPath, "proj-preset")
	if err != nil {
		t.Fatalf("ImportLocalPreset(proj) failed: %v", err)
	}
	if projInfo.PresetType != "project" || projInfo.Folder != "acme/web" {
		t.Errorf("projInfo metadata = (%q, %q), want (project, acme/web)", projInfo.PresetType, projInfo.Folder)
	}

	listed, err := ListPresets(home)
	if err != nil {
		t.Fatalf("ListPresets failed: %v", err)
	}
	byRef := map[string]InstalledPresetInfo{}
	for _, p := range listed {
		byRef[p.Ref] = p
	}
	if byRef["local/gen-preset"].PresetType != "general" || byRef["local/gen-preset"].Folder != "team" {
		t.Errorf("ListPresets lost general metadata: %+v", byRef["local/gen-preset"])
	}
	if byRef["local/proj-preset"].PresetType != "project" || byRef["local/proj-preset"].Folder != "acme/web" {
		t.Errorf("ListPresets lost project metadata: %+v", byRef["local/proj-preset"])
	}

	runList := func(args []string) []map[string]any {
		t.Helper()
		var out, errBuf bytes.Buffer
		cli := &CLIContext{
			Stdout: &out,
			Stderr: &errBuf,
			Env:    RuntimeEnv{HomeDir: home, StateDir: filepath.Join(home, "state")},
		}
		if rc := RunAdminSubcommand(context.Background(), cli, "preset", args, ""); rc != 0 {
			t.Fatalf("RunAdminSubcommand(%v) rc=%d stderr=%s", args, rc, errBuf.String())
		}
		var resp map[string]any
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal preset list JSON: %v", err)
		}
		rawItems, _ := resp["presets"].([]any)
		items := make([]map[string]any, 0, len(rawItems))
		for _, it := range rawItems {
			if m, ok := it.(map[string]any); ok {
				items = append(items, m)
			}
		}
		return items
	}

	defaultItems := runList([]string{"list", "--json"})
	if len(defaultItems) != 1 || strVal(defaultItems[0]["Ref"]) != "local/gen-preset" {
		t.Errorf("preset list --json expected only local/gen-preset, got %+v", defaultItems)
	}

	allItems := runList([]string{"list", "--all", "--json"})
	if len(allItems) != 2 {
		t.Errorf("preset list --all --json expected 2 presets, got %+v", allItems)
	}
}
