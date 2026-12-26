package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"
)

func expectedRev16(kindTag string, entries []string) string {
	h := sha256.New()
	_, _ = h.Write([]byte("dg-rev-v1\n"))
	_, _ = h.Write([]byte(kindTag))
	for _, e := range entries {
		_, _ = h.Write([]byte(e))
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func TestValidateLockRevisionFields(t *testing.T) {
	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)
	rev16 := "0123456789abcdef"

	// Valid versioned app, legacy app, virtual presets-only app, versioned flat/dir presets with metadata.
	valid := map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"ver-app": map[string]any{
				"api_version": 1,
				"kind":        "script",
				"source":      "official",
				"entrypoint":  "run.sh",
				"revision":    rev16,
				"dir":         "revs/apps/ver-app/" + rev16,
				"files":       map[string]any{"run.sh": shaA},
			},
			"legacy-app": map[string]any{
				"api_version": 1,
				"kind":        "script",
				"source":      "official",
				"entrypoint":  "run.sh",
				"files":       map[string]any{"run.sh": shaA},
			},
			"virtual-presets": map[string]any{
				"api_version": 1,
				"kind":        "presets",
				"source":      "official",
				"files":       map[string]any{},
			},
		},
		"presets": map[string]any{
			"official/flat": map[string]any{
				"source":      "official",
				"revision":    rev16,
				"path":        "revs/presets/official/flat/" + rev16 + ".json",
				"sha256":      shaA,
				"preset_type": "global",
				"folder":      "core",
			},
			"official/dirp": map[string]any{
				"source":      "official",
				"revision":    rev16,
				"path":        "revs/presets/official/dirp/" + rev16 + "/preset.json",
				"sha256":      shaA,
				"preset_type": "project",
				"folder":      "team",
				"files":       map[string]any{"preset.json": shaA, "AGENTS.md": shaB},
			},
			"official/legacy": map[string]any{
				"source": "official",
				"path":   "presets/official/legacy.json",
				"sha256": shaA,
			},
		},
	}

	got, err := validateLock(valid)
	if err != nil {
		t.Fatalf("validateLock valid schema:1 with revisions failed: %v", err)
	}
	apps := got["apps"].(map[string]any)
	verApp := apps["ver-app"].(map[string]any)
	if verApp["revision"] != rev16 || verApp["dir"] != "revs/apps/ver-app/"+rev16 {
		t.Fatalf("ver-app revision/dir not preserved: %#v", verApp)
	}
	legApp := apps["legacy-app"].(map[string]any)
	if _, hasRev := legApp["revision"]; hasRev {
		t.Fatalf("legacy-app should omit revision: %#v", legApp)
	}
	if _, hasDir := legApp["dir"]; hasDir {
		t.Fatalf("legacy-app should omit dir: %#v", legApp)
	}
	presets := got["presets"].(map[string]any)
	flat := presets["official/flat"].(map[string]any)
	if flat["revision"] != rev16 || flat["preset_type"] != "global" || flat["folder"] != "core" {
		t.Fatalf("flat preset metadata not preserved: %#v", flat)
	}
	dirp := presets["official/dirp"].(map[string]any)
	if dirp["revision"] != rev16 || dirp["preset_type"] != "project" || dirp["folder"] != "team" {
		t.Fatalf("dir preset metadata not preserved: %#v", dirp)
	}

	invalidCases := []struct {
		name string
		lock map[string]any
	}{
		{
			name: "app revision without dir",
			lock: map[string]any{
				"schema":  1,
				"presets": map[string]any{},
				"apps": map[string]any{
					"a": map[string]any{
						"api_version": 1, "kind": "script", "source": "official",
						"revision": rev16, "files": map[string]any{"run.sh": shaA},
					},
				},
			},
		},
		{
			name: "app dir without revision",
			lock: map[string]any{
				"schema":  1,
				"presets": map[string]any{},
				"apps": map[string]any{
					"a": map[string]any{
						"api_version": 1, "kind": "script", "source": "official",
						"dir": "revs/apps/a/" + rev16, "files": map[string]any{"run.sh": shaA},
					},
				},
			},
		},
		{
			name: "app malformed revision uppercase",
			lock: map[string]any{
				"schema":  1,
				"presets": map[string]any{},
				"apps": map[string]any{
					"a": map[string]any{
						"api_version": 1, "kind": "script", "source": "official",
						"revision": "0123456789ABCDEF",
						"dir":      "revs/apps/a/0123456789ABCDEF",
						"files":    map[string]any{"run.sh": shaA},
					},
				},
			},
		},
		{
			name: "app malformed revision short",
			lock: map[string]any{
				"schema":  1,
				"presets": map[string]any{},
				"apps": map[string]any{
					"a": map[string]any{
						"api_version": 1, "kind": "script", "source": "official",
						"revision": "01234567",
						"dir":      "revs/apps/a/01234567",
						"files":    map[string]any{"run.sh": shaA},
					},
				},
			},
		},
		{
			name: "app mismatched dir name",
			lock: map[string]any{
				"schema":  1,
				"presets": map[string]any{},
				"apps": map[string]any{
					"a": map[string]any{
						"api_version": 1, "kind": "script", "source": "official",
						"revision": rev16,
						"dir":      "revs/apps/other/" + rev16,
						"files":    map[string]any{"run.sh": shaA},
					},
				},
			},
		},
		{
			name: "app mismatched dir rev",
			lock: map[string]any{
				"schema":  1,
				"presets": map[string]any{},
				"apps": map[string]any{
					"a": map[string]any{
						"api_version": 1, "kind": "script", "source": "official",
						"revision": rev16,
						"dir":      "revs/apps/a/fedcba9876543210",
						"files":    map[string]any{"run.sh": shaA},
					},
				},
			},
		},
		{
			name: "virtual presets app with revision and dir",
			lock: map[string]any{
				"schema":  1,
				"presets": map[string]any{},
				"apps": map[string]any{
					"vp": map[string]any{
						"api_version": 1, "kind": "presets", "source": "official",
						"revision": rev16,
						"dir":      "revs/apps/vp/" + rev16,
						"files":    map[string]any{},
					},
				},
			},
		},
		{
			name: "preset revision with wrong flat path",
			lock: map[string]any{
				"schema": 1,
				"apps":   map[string]any{},
				"presets": map[string]any{
					"official/p": map[string]any{
						"source":   "official",
						"revision": rev16,
						"path":     "revs/presets/official/p/fedcba9876543210.json",
						"sha256":   shaA,
					},
				},
			},
		},
		{
			name: "preset revision flat with files map",
			lock: map[string]any{
				"schema": 1,
				"apps":   map[string]any{},
				"presets": map[string]any{
					"official/p": map[string]any{
						"source":   "official",
						"revision": rev16,
						"path":     "revs/presets/official/p/" + rev16 + ".json",
						"sha256":   shaA,
						"files":    map[string]any{"preset.json": shaA},
					},
				},
			},
		},
		{
			name: "preset revision dir without files map",
			lock: map[string]any{
				"schema": 1,
				"apps":   map[string]any{},
				"presets": map[string]any{
					"official/p": map[string]any{
						"source":   "official",
						"revision": rev16,
						"path":     "revs/presets/official/p/" + rev16 + "/preset.json",
						"sha256":   shaA,
					},
				},
			},
		},
		{
			name: "preset without revision pointing under revs",
			lock: map[string]any{
				"schema": 1,
				"apps":   map[string]any{},
				"presets": map[string]any{
					"official/p": map[string]any{
						"source": "official",
						"path":   "revs/presets/official/p/" + rev16 + ".json",
						"sha256": shaA,
					},
				},
			},
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := validateLock(tc.lock); err == nil {
				t.Fatalf("validateLock(%s) succeeded, want TAMPER_DETECTED", tc.name)
			} else {
				assertTrustErr(t, err, "TAMPER_DETECTED")
			}
		})
	}
}

func TestComputeRevisionIDsDeterministic(t *testing.T) {
	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)

	gotApp, err := ComputeAppRevisionID(map[string]any{
		"run.sh":   strings.ToUpper(shaB),
		"app.json": shaA,
	})
	if err != nil {
		t.Fatalf("ComputeAppRevisionID: %v", err)
	}
	wantApp := expectedRev16("app\n", []string{
		"app.json\x00" + shaA + "\n",
		"run.sh\x00" + shaB + "\n",
	})
	if gotApp != wantApp || len(gotApp) != 16 {
		t.Fatalf("ComputeAppRevisionID = %q, want %q", gotApp, wantApp)
	}

	flatID, err := ComputePresetRevisionID(shaA, nil, false)
	if err != nil {
		t.Fatalf("ComputePresetRevisionID flat: %v", err)
	}
	wantFlat := expectedRev16("preset-flat\n", []string{"preset.json\x00" + shaA + "\n"})
	if flatID != wantFlat {
		t.Fatalf("ComputePresetRevisionID flat = %q, want %q", flatID, wantFlat)
	}

	dirID, err := ComputePresetRevisionID(shaA, map[string]any{"preset.json": shaA}, true)
	if err != nil {
		t.Fatalf("ComputePresetRevisionID dir: %v", err)
	}
	wantDir := expectedRev16("preset-dir\n", []string{"preset.json\x00" + shaA + "\n"})
	if dirID != wantDir {
		t.Fatalf("ComputePresetRevisionID dir = %q, want %q", dirID, wantDir)
	}
	if flatID == dirID {
		t.Fatalf("flat and dir revision IDs must differ for identical preset.json: %q", flatID)
	}
}

func TestStageAppAndPresetRevisionsIdempotentReuse(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	// Stage app revision 1.
	stageDir, err := NewAppStageDir(home, "demo-app")
	if err != nil {
		t.Fatalf("NewAppStageDir: %v", err)
	}
	wantParent := filepath.Join(home, "revs", "apps", "demo-app")
	if filepath.Dir(stageDir) != wantParent || !strings.HasPrefix(filepath.Base(stageDir), ".stage-") {
		t.Fatalf("NewAppStageDir = %q, want .stage-* under %q", stageDir, wantParent)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "run.sh"), []byte("#!/bin/sh\necho hi\n"), 0o700); err != nil {
		t.Fatalf("write run.sh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "app.json"), []byte(`{"name":"demo-app","api_version":1}`), 0o600); err != nil {
		t.Fatalf("write app.json: %v", err)
	}

	res1, err := StageAppRevision(home, "demo-app", stageDir)
	if err != nil {
		t.Fatalf("StageAppRevision 1: %v", err)
	}
	if res1.Reused {
		t.Fatalf("first StageAppRevision should have Reused=false")
	}
	if res1.RelDir != "revs/apps/demo-app/"+res1.Revision {
		t.Fatalf("unexpected RelDir: %q", res1.RelDir)
	}
	if res1.AbsDir != filepath.Join(home, filepath.FromSlash(res1.RelDir)) {
		t.Fatalf("unexpected AbsDir: %q", res1.AbsDir)
	}

	// Simulate an older revision with a .retire-<rev16> marker.
	retireMarker := filepath.Join(wantParent, ".retire-"+res1.Revision)
	if err := os.WriteFile(retireMarker, nil, 0o600); err != nil {
		t.Fatalf("write retire marker: %v", err)
	}
	oldTime := time.Now().Add(-30 * time.Minute)
	if err := os.Chtimes(res1.AbsDir, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes app rev: %v", err)
	}

	// Re-stage identical content: clears .retire-<rev>, refreshes mtime, returns Reused=true.
	stageDir2, err := NewAppStageDir(home, "demo-app")
	if err != nil {
		t.Fatalf("NewAppStageDir 2: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir2, "run.sh"), []byte("#!/bin/sh\necho hi\n"), 0o700); err != nil {
		t.Fatalf("write run.sh 2: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir2, "app.json"), []byte(`{"name":"demo-app","api_version":1}`), 0o600); err != nil {
		t.Fatalf("write app.json 2: %v", err)
	}
	res2, err := StageAppRevision(home, "demo-app", stageDir2)
	if err != nil {
		t.Fatalf("StageAppRevision 2: %v", err)
	}
	if !res2.Reused || res2.Revision != res1.Revision {
		t.Fatalf("StageAppRevision 2 = %+v, want Reused=true and Revision=%q", res2, res1.Revision)
	}
	if pathExists(retireMarker) {
		t.Fatalf("StageAppRevision reuse did not remove .retire-%s", res1.Revision)
	}
	if st, err := os.Stat(res1.AbsDir); err != nil || !st.ModTime().After(oldTime.Add(time.Minute)) {
		t.Fatalf("StageAppRevision reuse did not refresh mtime: err=%v mod=%v", err, st.ModTime())
	}

	// Stage flat preset revision and verify idempotent reuse.
	presetRaw := []byte(`{"version":4,"roles":{}}`)
	p1, err := StagePresetRevision(home, "official", "base", presetRaw, nil, false)
	if err != nil {
		t.Fatalf("StagePresetRevision flat 1: %v", err)
	}
	if p1.Reused || p1.RelPath != "revs/presets/official/base/"+p1.Revision+".json" {
		t.Fatalf("unexpected flat preset stage result: %+v", p1)
	}
	pRetire := filepath.Join(home, "revs", "presets", "official", "base", ".retire-"+p1.Revision)
	if err := os.WriteFile(pRetire, nil, 0o600); err != nil {
		t.Fatalf("write preset retire marker: %v", err)
	}
	if err := os.Chtimes(p1.AbsPath, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes flat preset: %v", err)
	}
	p2, err := StagePresetRevision(home, "official", "base", presetRaw, nil, false)
	if err != nil {
		t.Fatalf("StagePresetRevision flat 2: %v", err)
	}
	if !p2.Reused || p2.Revision != p1.Revision {
		t.Fatalf("StagePresetRevision flat 2 = %+v, want Reused=true rev=%q", p2, p1.Revision)
	}
	if pathExists(pRetire) {
		t.Fatalf("StagePresetRevision reuse did not clear .retire-%s", p1.Revision)
	}

	// Stage dir preset revision with AGENTS.md.
	agentsRaw := []byte("# Guidance\n")
	d1, err := StagePresetRevision(home, "official", "strict", presetRaw, agentsRaw, true)
	if err != nil {
		t.Fatalf("StagePresetRevision dir 1: %v", err)
	}
	if d1.Reused || d1.RelPath != "revs/presets/official/strict/"+d1.Revision+"/preset.json" {
		t.Fatalf("unexpected dir preset stage result: %+v", d1)
	}
	if d1.Files["preset.json"] == nil || d1.Files["AGENTS.md"] == nil {
		t.Fatalf("dir preset missing files map entries: %#v", d1.Files)
	}
}

func TestUpdateAppsLockRejectsDanglingVersionedPointers(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	rev16 := "0123456789abcdef"
	shaA := strings.Repeat("a", 64)

	if _, err := WriteAppsLock(home, map[string]any{"schema": 1, "apps": map[string]any{}, "presets": map[string]any{}}); err != nil {
		t.Fatalf("seed lock: %v", err)
	}

	_, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["ghost-app"] = map[string]any{
			"api_version": 1,
			"kind":        "script",
			"source":      "official",
			"revision":    rev16,
			"dir":         "revs/apps/ghost-app/" + rev16,
			"files":       map[string]any{"run.sh": shaA},
		}
		return nil
	})
	if err == nil {
		t.Fatalf("UpdateAppsLock accepted dangling app revision dir")
	}

	_, err = UpdateAppsLock(home, func(d map[string]any) error {
		d["presets"].(map[string]any)["official/ghost"] = map[string]any{
			"source":   "official",
			"revision": rev16,
			"path":     "revs/presets/official/ghost/" + rev16 + ".json",
			"sha256":   shaA,
		}
		return nil
	})
	if err == nil {
		t.Fatalf("UpdateAppsLock accepted dangling preset revision path")
	}

	got, rErr := ReadAppsLock(home)
	if rErr != nil || len(got["apps"].(map[string]any)) != 0 || len(got["presets"].(map[string]any)) != 0 {
		t.Fatalf("dangling UpdateAppsLock mutated lockfile: (%#v, %v)", got, rErr)
	}
}

func TestDefaultIsTrustLockPIDAliveUnix(t *testing.T) {
	if goruntime.GOOS == "windows" {
		return
	}
	if !defaultIsTrustLockPIDAlive(os.Getpid()) {
		t.Fatalf("current PID should be reported alive")
	}
	if defaultIsTrustLockPIDAlive(0) {
		t.Fatalf("PID 0 should be reported dead")
	}
	if defaultIsTrustLockPIDAlive(-42) {
		t.Fatalf("negative PID should be reported dead")
	}
	if defaultIsTrustLockPIDAlive(999999999) {
		t.Fatalf("non-existent PID should be reported dead")
	}
}
