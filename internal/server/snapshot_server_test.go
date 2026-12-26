package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func setupVersionedServerFixture(t *testing.T, version, description string) (*Server, runtime.RuntimeEnv, string, string, M) {
	t.Helper()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	state := filepath.Join(base, "state")
	proj := filepath.Join(base, "repo")
	for _, d := range []string{home, state, filepath.Join(proj, ".delivery-gate")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = runtime.ClearReadonlyTree(home) })

	appRev := stageVersionedAppForServer(t, home, "rev-app", version, description)
	presetJSON := []byte(`{"version":4,"apps":{"rev-app":{"enabled":true}}}`)
	presetAgents := []byte("# Rev Preset Rules\n")
	presetRev, err := runtime.StagePresetRevision(home, "official", "rev-preset", presetJSON, presetAgents, true)
	if err != nil {
		t.Fatalf("StagePresetRevision: %v", err)
	}

	lock, err := runtime.UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["rev-app"] = map[string]any{
			"api_version": 1,
			"kind":        "skill",
			"source":      "official",
			"revision":    appRev.Revision,
			"dir":         appRev.RelDir,
			"files":       appRev.Files,
		}
		d["presets"].(map[string]any)["official/rev-preset"] = map[string]any{
			"source":   "official",
			"revision": presetRev.Revision,
			"path":     presetRev.RelPath,
			"sha256":   presetRev.SHA256,
			"files":    presetRev.Files,
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}

	// Ensure legacy unversioned directory does NOT exist.
	legacyDir := filepath.Join(home, "apps", "rev-app")
	if _, err := os.Lstat(legacyDir); !os.IsNotExist(err) {
		t.Fatalf("expected legacy path %s to be absent, err=%v", legacyDir, err)
	}

	globalCfg := map[string]any{
		"version": 4,
		"presets": []any{map[string]any{"app": "official", "name": "rev-preset"}},
		"apps": map[string]any{
			"rev-app": map[string]any{"enabled": true},
		},
	}
	gcb, _ := json.MarshalIndent(globalCfg, "", "  ")
	if err := os.WriteFile(filepath.Join(home, "config.json"), gcb, 0o600); err != nil {
		t.Fatal(err)
	}
	projCfg := map[string]any{
		"version": 4,
		"repo":    "acme/rev-proj",
		"roles":   map[string]any{"forge": map[string]any{"app": "rev-app"}},
		"presets": []any{map[string]any{"app": "official", "name": "rev-preset"}},
		"apps": map[string]any{
			"rev-app": map[string]any{"enabled": true},
		},
	}
	pcb, _ := json.MarshalIndent(projCfg, "", "  ")
	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", "config.json"), pcb, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := runtime.RecordKnownProject(state, proj, "acme/rev-proj"); err != nil {
		t.Fatalf("RecordKnownProject: %v", err)
	}
	kp := runtime.ProjectSlug(proj, "acme/rev-proj")

	env := runtime.RuntimeEnv{HomeDir: home, StateDir: state}
	srv, err := New(Options{Env: env, Token: "test-token"})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return srv, env, home, kp, lock
}

func stageVersionedAppForServer(t *testing.T, home, name, version, description string) *runtime.StagedAppRevision {
	t.Helper()
	stageDir, err := runtime.NewAppStageDir(home, name)
	if err != nil {
		t.Fatalf("NewAppStageDir: %v", err)
	}
	manifest := map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        name,
		"version":     version,
		"description": description,
		"provides":    []string{"skill", "forge"},
		"command":     []string{"true"},
		"scopes":      []string{"project", "global"},
	}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	files := map[string]string{
		"app.json":  string(mb),
		"README.md": "# Rev App " + version + "\n",
		"AGENTS.md": "# Rev App Rules " + version + "\n",
		"SKILL.md":  "# Rev App Skill " + version + "\n",
	}
	for rel, content := range files {
		if err := os.WriteFile(filepath.Join(stageDir, rel), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	rev, err := runtime.StageAppRevision(home, name, stageDir)
	if err != nil {
		t.Fatalf("StageAppRevision: %v", err)
	}
	return rev
}

func decodeRecJSON(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode JSON %q: %v", string(body), err)
	}
	return out
}

func TestServerAppDocsAndFilesFromVersionedRevision(t *testing.T) {
	srv, _, _, _, _ := setupVersionedServerFixture(t, "1.0.0", "first rev")
	h := srv.Handler()

	recDocs := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/rev-app/docs", srv.Token(), nil, nil)
	if recDocs.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/apps/rev-app/docs status=%d body=%s", recDocs.Code, recDocs.Body.String())
	}
	docs := decodeRecJSON(t, recDocs.Body.Bytes())
	if docs["ok"] != true || docs["has_readme"] != true || docs["has_agents_md"] != true || docs["has_skill_md"] != true {
		t.Fatalf("unexpected docs payload: %#v", docs)
	}
	if docs["readme"] != "# Rev App 1.0.0\n" {
		t.Fatalf("readme = %q, want %q", docs["readme"], "# Rev App 1.0.0\n")
	}

	recFiles := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/rev-app/files", srv.Token(), nil, nil)
	if recFiles.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/apps/rev-app/files status=%d body=%s", recFiles.Code, recFiles.Body.String())
	}
	filesResp := decodeRecJSON(t, recFiles.Body.Bytes())
	rawList, _ := filesResp["files"].([]any)
	var names []string
	for _, it := range rawList {
		if m, ok := it.(map[string]any); ok {
			if p, ok := m["path"].(string); ok {
				names = append(names, p)
			}
		}
	}
	for _, want := range []string{"app.json", "README.md", "AGENTS.md", "SKILL.md"} {
		if !slices.Contains(names, want) {
			t.Fatalf("files list %v missing %q", names, want)
		}
	}

	recFile := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/rev-app/files?path=README.md", srv.Token(), nil, nil)
	if recFile.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/apps/rev-app/files?path=README.md status=%d body=%s", recFile.Code, recFile.Body.String())
	}
	fileResp := decodeRecJSON(t, recFile.Body.Bytes())
	if fileResp["content"] != "# Rev App 1.0.0\n" {
		t.Fatalf("file content = %q, want %q", fileResp["content"], "# Rev App 1.0.0\n")
	}
}

func TestServerLoadVerifiedManifestCacheKeyedByRevision(t *testing.T) {
	srv, _, home, _, lock1 := setupVersionedServerFixture(t, "1.0.0", "rev one")

	mf1, err := srv.loadVerifiedManifest("rev-app", lock1)
	if err != nil {
		t.Fatalf("loadVerifiedManifest(rev1): %v", err)
	}
	if mf1["version"] != "1.0.0" || mf1["description"] != "rev one" {
		t.Fatalf("mf1 = %#v, want version=1.0.0 description='rev one'", mf1)
	}

	rev2 := stageVersionedAppForServer(t, home, "rev-app", "2.0.0", "rev two")
	lock2, err := runtime.UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["rev-app"] = map[string]any{
			"api_version": 1,
			"kind":        "skill",
			"source":      "official",
			"revision":    rev2.Revision,
			"dir":         rev2.RelDir,
			"files":       rev2.Files,
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateAppsLock(rev2): %v", err)
	}

	// Pin identical mtime on apps.lock.json so an mtime-only cache key cannot invalidate accidentally.
	fixed := time.Unix(1700000000, 0)
	lockPath := filepath.Join(home, "apps.lock.json")
	if err := os.Chtimes(lockPath, fixed, fixed); err != nil {
		t.Fatalf("Chtimes(lockPath): %v", err)
	}
	// Prime cache with rev1 at the exact fixed mtime.
	srv.cache = newServerCache()
	mf1Again, err := srv.loadVerifiedManifest("rev-app", lock1)
	if err != nil {
		t.Fatalf("loadVerifiedManifest(rev1 again): %v", err)
	}
	if mf1Again["version"] != "1.0.0" {
		t.Fatalf("mf1Again version = %v, want 1.0.0", mf1Again["version"])
	}

	// Now query with lock2 (different revision, identical lock mtime and identical absent legacy dir).
	mf2, err := srv.loadVerifiedManifest("rev-app", lock2)
	if err != nil {
		t.Fatalf("loadVerifiedManifest(rev2): %v", err)
	}
	if mf2["version"] != "2.0.0" || mf2["description"] != "rev two" {
		t.Fatalf("mf2 = %#v, want version=2.0.0 description='rev two' (cache must key by revision/digest)", mf2)
	}
}

func TestServerGlobalProjectUsageAndPresetInspectFromVersionedRevisions(t *testing.T) {
	srv, _, _, kp, _ := setupVersionedServerFixture(t, "1.0.0", "rev meta")
	h := srv.Handler()

	// GET /api/v1/global
	recGlobal := doJSONReq(t, h, http.MethodGet, "/api/v1/global", srv.Token(), nil, nil)
	if recGlobal.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/global status=%d body=%s", recGlobal.Code, recGlobal.Body.String())
	}
	glob := decodeRecJSON(t, recGlobal.Body.Bytes())
	globApp := findMapByName(glob["apps"], "name", "rev-app")
	if globApp == nil {
		t.Fatalf("GET /api/v1/global missing app rev-app: %#v", glob["apps"])
	}
	if globApp["version"] != "1.0.0" || globApp["has_readme"] != true || globApp["has_agents_md"] != true || globApp["has_skill_md"] != true {
		t.Fatalf("global rev-app metadata incomplete: %#v", globApp)
	}

	// GET /api/v1/projects/<slug>/inspector
	recProj := doJSONReq(t, h, http.MethodGet, "/api/v1/projects/"+kp+"/inspector", srv.Token(), nil, nil)
	if recProj.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/projects/%s/inspector status=%d body=%s", kp, recProj.Code, recProj.Body.String())
	}
	proj := decodeRecJSON(t, recProj.Body.Bytes())
	projApp := findMapByName(proj["apps"], "name", "rev-app")
	if projApp == nil {
		t.Fatalf("project inspector missing app rev-app: %#v", proj)
	}
	if projApp["version"] != "1.0.0" || projApp["readme"] != "# Rev App 1.0.0\n" || projApp["agents_md"] != "# Rev App Rules 1.0.0\n" || projApp["skill_md"] != "# Rev App Skill 1.0.0\n" {
		t.Fatalf("project inspector rev-app metadata incomplete: %#v", projApp)
	}
	if !containsJSONString(proj["rules"], "rev-app") || !containsJSONString(proj["skills"], "rev-app") {
		t.Fatalf("project inspector expected rev-app in rules=%v skills=%v", proj["rules"], proj["skills"])
	}

	// GET /api/v1/apps/rev-app/usage
	recUsage := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/rev-app/usage", srv.Token(), nil, nil)
	if recUsage.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/apps/rev-app/usage status=%d body=%s", recUsage.Code, recUsage.Body.String())
	}
	usage := decodeRecJSON(t, recUsage.Body.Bytes())
	if usage["installed"] != true || usage["global"] != true {
		t.Fatalf("usage = %#v, want installed=true global=true", usage)
	}
	if findMapByName(usage["projects"], "project_slug", kp) == nil {
		t.Fatalf("usage projects = %#v, missing slug %q", usage["projects"], kp)
	}

	// GET /api/v1/presets/inspect?ref=official/rev-preset
	recPreset := doJSONReq(t, h, http.MethodGet, "/api/v1/presets/inspect?ref=official/rev-preset", srv.Token(), nil, nil)
	if recPreset.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/presets/inspect status=%d body=%s", recPreset.Code, recPreset.Body.String())
	}
	preset := decodeRecJSON(t, recPreset.Body.Bytes())
	if preset["installed"] != true || preset["agents_md"] != "# Rev Preset Rules\n" {
		t.Fatalf("preset inspect payload incomplete: %#v", preset)
	}
	presetApp := findMapByName(preset["apps"], "name", "rev-app")
	if presetApp == nil || presetApp["installed"] != true || presetApp["version"] != "1.0.0" || presetApp["readme"] != "# Rev App 1.0.0\n" || presetApp["agents_md"] != "# Rev App Rules 1.0.0\n" || presetApp["skill_md"] != "# Rev App Skill 1.0.0\n" {
		t.Fatalf("preset inspect rev-app metadata incomplete: %#v", presetApp)
	}
}

func findMapByName(raw any, key, want string) map[string]any {
	list, _ := raw.([]any)
	for _, it := range list {
		if m, ok := it.(map[string]any); ok && m[key] == want {
			return m
		}
	}
	return nil
}

func containsJSONString(raw any, want string) bool {
	list, _ := raw.([]any)
	for _, it := range list {
		if s, ok := it.(string); ok && s == want {
			return true
		}
	}
	return false
}