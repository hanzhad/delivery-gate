package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestInstallAppPureSkillAllFileHashingAndAtomicity(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	skillMD := []byte("# Fast Skill\n")
	agentsMD := []byte("# Fast Agents\n")
	refGuide := []byte("guide text\n")
	tplFile := []byte("template text\n")
	assetSVG := []byte("<svg></svg>\n")

	mfBytes, _ := json.Marshal(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "fast-skill",
		"version":     "1.0.0",
		"kind":        "skill",
		"provides":    []any{"skill"},
		"scopes":      []any{"global", "project"},
		"files": map[string]any{
			"SKILL.md":            shaHex(skillMD),
			"AGENTS.md":           shaHex(agentsMD),
			"references/guide.md": shaHex(refGuide),
			"templates/tpl.md":    shaHex(tplFile),
			"assets/icon.svg":     shaHex(assetSVG),
		},
	})

	// Hostile remote skill with shebang inside references/.
	badRef := []byte("#!/bin/sh\necho pwn\n")
	badMfBytes, _ := json.Marshal(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "hostile-skill",
		"version":     "1.0.0",
		"kind":        "skill",
		"provides":    []any{"skill"},
		"files": map[string]any{
			"SKILL.md":          shaHex(skillMD),
			"references/runner": shaHex(badRef),
		},
	})

	// Oversized AGENTS.md (24577 bytes = L+1).
	bigAgents := bytes.Repeat([]byte("a"), 24577)
	bigMfBytes, _ := json.Marshal(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "big-skill",
		"version":     "1.0.0",
		"kind":        "skill",
		"provides":    []any{"skill"},
		"files": map[string]any{
			"AGENTS.md": shaHex(bigAgents),
		},
	})

	idxBytes, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"fast-skill": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "https://catalog.example.test/apps/fast-skill/app.json",
				"manifest_sha256": shaHex(mfBytes),
			},
			"hostile-skill": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "https://catalog.example.test/apps/hostile-skill/app.json",
				"manifest_sha256": shaHex(badMfBytes),
			},
			"big-skill": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "https://catalog.example.test/apps/big-skill/app.json",
				"manifest_sha256": shaHex(bigMfBytes),
			},
		},
	})

	routes := map[string][]byte{
		"https://catalog.example.test/index.json":                             idxBytes,
		"https://catalog.example.test/apps/fast-skill/app.json":               mfBytes,
		"https://catalog.example.test/apps/fast-skill/SKILL.md":               skillMD,
		"https://catalog.example.test/apps/fast-skill/AGENTS.md":              agentsMD,
		"https://catalog.example.test/apps/fast-skill/references/guide.md":    refGuide,
		"https://catalog.example.test/apps/fast-skill/templates/tpl.md":       tplFile,
		"https://catalog.example.test/apps/fast-skill/assets/icon.svg":        assetSVG,
		"https://catalog.example.test/apps/hostile-skill/app.json":            badMfBytes,
		"https://catalog.example.test/apps/hostile-skill/SKILL.md":            skillMD,
		"https://catalog.example.test/apps/hostile-skill/references/runner":   badRef,
		"https://catalog.example.test/apps/big-skill/app.json":                bigMfBytes,
		"https://catalog.example.test/apps/big-skill/AGENTS.md":               bigAgents,
	}
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://catalog.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			b, ok := routes[rawURL]
			if !ok {
				return nil, fmt.Errorf("404 %s", rawURL)
			}
			return b, nil
		},
	}

	res, err := InstallApp(home, "fast-skill", InstallAppOptions{Net: netCfg})
	if err != nil {
		t.Fatalf("InstallApp(fast-skill) unexpected err: %v", err)
	}
	if strVal(res["kind"]) != "skill" || strVal(res["entrypoint"]) != "" {
		t.Fatalf("installed entry = %#v, want kind=skill entrypoint=''", res)
	}
	filesMap, _ := res["files"].(map[string]any)
	wantFiles := map[string]string{
		"app.json":            shaHex(mfBytes),
		"SKILL.md":            shaHex(skillMD),
		"AGENTS.md":           shaHex(agentsMD),
		"references/guide.md": shaHex(refGuide),
		"templates/tpl.md":    shaHex(tplFile),
		"assets/icon.svg":     shaHex(assetSVG),
	}
	if len(filesMap) != len(wantFiles) {
		t.Fatalf("locked files len = %d, want %d (%v)", len(filesMap), len(wantFiles), filesMap)
	}
	for k, wantSHA := range wantFiles {
		if strVal(filesMap[k]) != wantSHA {
			t.Errorf("files[%q] = %q, want %q", k, strVal(filesMap[k]), wantSHA)
		}
	}

	// resolveVerifiedApp must refuse to spawn kind == "skill".
	_, err = resolveVerifiedApp(home, "fast-skill")
	assertTrustErrCode(t, err, "TRUST_ERROR")

	// Failure atomicity: hostile-skill and big-skill must leave no app dir or lock entry.
	for _, bad := range []string{"hostile-skill", "big-skill"} {
		_, err := InstallApp(home, bad, InstallAppOptions{Net: netCfg})
		assertMktErr(t, err, "TRUST_ERROR")
		if pathExists(filepath.Join(home, "apps", bad)) {
			t.Errorf("atomicity violated: %s directory exists after failed install", bad)
		}
		lock, lerr := ReadAppsLock(home)
		if lerr != nil {
			t.Fatalf("ReadAppsLock failed: %v", lerr)
		}
		if _, exists := lock["apps"].(map[string]any)[bad]; exists {
			t.Errorf("atomicity violated: %s entry written to apps.lock.json", bad)
		}
	}
}

func TestRegisterLocalSkillAppAndAtomicity(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	src := filepath.Join(t.TempDir(), "local-skill")
	_ = os.MkdirAll(filepath.Join(src, "references"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "app.json"), []byte(`{"schema":1,"api_version":1,"name":"local-skill","kind":"skill","provides":["skill"],"scopes":["global","project"]}`), 0o644)
	_ = os.WriteFile(filepath.Join(src, "SKILL.md"), []byte("# Local Skill\n"), 0o644)
	_ = os.WriteFile(filepath.Join(src, "references", "notes.md"), []byte("hello\n"), 0o644)

	res, err := RegisterLocalApp(home, src, RegisterLocalAppOptions{ConfirmOwner: true})
	if err != nil {
		t.Fatalf("RegisterLocalApp(local-skill) unexpected err: %v", err)
	}
	if strVal(res["kind"]) != "skill" || strVal(res["entrypoint"]) != "" {
		t.Fatalf("registered entry = %#v, want kind=skill entrypoint=''", res)
	}
	filesMap, _ := res["files"].(map[string]any)
	if len(filesMap) != 3 || strVal(filesMap["references/notes.md"]) == "" {
		t.Fatalf("registered files = %v, want 3 hashed files including references/notes.md", filesMap)
	}

	// Hostile local skill with executable file fails atomically.
	badSrc := filepath.Join(t.TempDir(), "bad-local-skill")
	_ = os.MkdirAll(filepath.Join(badSrc, "references"), 0o755)
	_ = os.WriteFile(filepath.Join(badSrc, "app.json"), []byte(`{"schema":1,"api_version":1,"name":"bad-local-skill","kind":"skill","provides":["skill"]}`), 0o644)
	_ = os.WriteFile(filepath.Join(badSrc, "SKILL.md"), []byte("# Bad\n"), 0o644)
	_ = os.WriteFile(filepath.Join(badSrc, "references", "exec.md"), []byte("x\n"), 0o755)
	_ = os.Chmod(filepath.Join(badSrc, "references", "exec.md"), 0o755)

	_, err = RegisterLocalApp(home, badSrc, RegisterLocalAppOptions{ConfirmOwner: true})
	assertMktErr(t, err, "TRUST_ERROR")
	if pathExists(filepath.Join(home, "apps", "bad-local-skill")) {
		t.Errorf("atomicity violated: bad-local-skill dir created on failure")
	}
}

func TestDeclarativeOnlyGuardInstallRegisterAndNonSpawn(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	agentsMD := []byte("# No Host Node\n")
	guardMF := map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "decl-guard",
		"version":     "1.0.0",
		"provides":    []any{"guard"},
		"scopes":      []any{"global", "project"},
		"guard": map[string]any{
			"ask_rules": []any{
				map[string]any{"pattern": `\bnpm\b`, "action": "deny", "reason": "use container"},
			},
		},
		"files": map[string]any{
			"AGENTS.md": shaHex(agentsMD),
		},
	}
	mfBytes, _ := json.Marshal(guardMF)
	idxBytes, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"decl-guard": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "https://catalog.example.test/apps/decl-guard/app.json",
				"manifest_sha256": shaHex(mfBytes),
			},
		},
	})
	routes := map[string][]byte{
		"https://catalog.example.test/index.json":                idxBytes,
		"https://catalog.example.test/apps/decl-guard/app.json":  mfBytes,
		"https://catalog.example.test/apps/decl-guard/AGENTS.md": agentsMD,
	}
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://catalog.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			b, ok := routes[rawURL]
			if !ok {
				return nil, fmt.Errorf("404 %s", rawURL)
			}
			return b, nil
		},
	}

	res, err := InstallApp(home, "decl-guard", InstallAppOptions{Net: netCfg})
	if err != nil {
		t.Fatalf("InstallApp(decl-guard) unexpected err: %v", err)
	}
	if strVal(res["kind"]) != "script" || strVal(res["entrypoint"]) != "" {
		t.Fatalf("decl-guard lock = %#v, want kind=script entrypoint='' (must not fall back to AGENTS.md)", res)
	}

	// RegisterLocalApp also allows declarative-only guard without entrypoint/command.
	localSrc := filepath.Join(t.TempDir(), "local-decl-guard")
	_ = os.MkdirAll(localSrc, 0o755)
	localMF := map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "local-decl-guard",
		"provides":    []any{"guard"},
		"guard": map[string]any{
			"ask_rules": []any{
				map[string]any{"pattern": `\byarn\b`, "action": "ask", "reason": "confirm"},
			},
		},
	}
	localMFBytes, _ := json.Marshal(localMF)
	_ = os.WriteFile(filepath.Join(localSrc, "app.json"), localMFBytes, 0o644)
	_ = os.WriteFile(filepath.Join(localSrc, "AGENTS.md"), agentsMD, 0o644)

	regRes, err := RegisterLocalApp(home, localSrc, RegisterLocalAppOptions{ConfirmOwner: true})
	if err != nil {
		t.Fatalf("RegisterLocalApp(local-decl-guard) unexpected err: %v", err)
	}
	if strVal(regRes["kind"]) != "script" || strVal(regRes["entrypoint"]) != "" {
		t.Fatalf("local-decl-guard lock = %#v, want kind=script entrypoint=''", regRes)
	}

	// CollectGuardRules must deterministically skip spawning subprocesses for declarative-only guards.
	spawned := false
	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir: home,
		Apps: []core.AppBinding{
			{ID: "decl-guard", App: "decl-guard", Enabled: true, Provides: []string{"guard"}},
			{ID: "local-decl-guard", App: "local-decl-guard", Enabled: true, Provides: []string{"guard"}},
		},
		Resolver: func(homeDir, appName string) (ResolvedApp, error) {
			spawned = true
			return ResolvedApp{}, fmt.Errorf("unexpected spawn of %s", appName)
		},
	})
	defer reg.Close()

	rules, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{
		ToolName:        "Bash",
		CommandSegments: [][]string{{"npm", "install"}},
		Tokens:          []string{"npm", "install"},
	})
	if err != nil {
		t.Fatalf("CollectGuardRules unexpected err: %v", err)
	}
	if spawned {
		t.Fatalf("CollectGuardRules spawned subprocess for declarative-only guard")
	}
	if len(rules) != 0 {
		t.Fatalf("CollectGuardRules returned %d rules, want 0", len(rules))
	}
}
