package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestGlobalGuardHelperProcess(t *testing.T) {
	if os.Getenv("DG_GLOBAL_GUARD_HELPER") != "1" {
		return
	}
	reader := bufio.NewReader(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			os.Exit(0)
		}
		var req map[string]any
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			os.Exit(2)
		}
		id := req["id"]
		method, _ := req["method"].(string)
		params, _ := req["params"].(map[string]any)
		switch method {
		case "initialize":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"provides": []string{"guard"}}})
		case "guard.eval":
			opts, _ := params["options"].(map[string]any)
			if cntFile := firstNonEmptyRT(strVal(opts["count_file"]), os.Getenv("DG_GLOBAL_GUARD_COUNT_FILE")); cntFile != "" {
				n := 0
				if b, rErr := os.ReadFile(cntFile); rErr == nil {
					n, _ = strconv.Atoi(strings.TrimSpace(string(b)))
				}
				_ = os.WriteFile(cntFile, []byte(strconv.Itoa(n+1)), 0o600)
			}
			act := firstNonEmptyRT(strVal(opts["action"]), "allow")
			reason := strVal(opts["reason"])
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": id, "ok": true,
				"result": map[string]any{"decision": map[string]any{"action": act, "reason": reason}},
			})
		default:
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": false, "error": map[string]any{"code": "UNSUPPORTED", "message": method}})
		}
	}
}

func installDeclarativeGuardApp(t *testing.T, homeDir, name string, scopes []string, askRules []any) {
	t.Helper()
	appDir := filepath.Join(homeDir, "apps", name)
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", appDir, err)
	}
	files := map[string]any{}
	writeHash := func(rel, content string) {
		fp := filepath.Join(appDir, rel)
		if err := os.WriteFile(fp, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", fp, err)
		}
		h, err := SHA256File(fp)
		if err != nil {
			t.Fatalf("hash %s: %v", fp, err)
		}
		files[rel] = h
	}
	writeHash("AGENTS.md", "# "+name+"\n")
	mf := map[string]any{
		"schema": 1, "name": name, "api_version": 1, "version": "1.0.0",
		"provides": []string{"guard"}, "scopes": scopes,
		"guard": map[string]any{"ask_rules": askRules},
	}
	b, _ := json.Marshal(mf)
	writeHash("app.json", string(b))
	if _, err := UpdateAppsLock(homeDir, func(lock map[string]any) error {
		apps, _ := lock["apps"].(map[string]any)
		if apps == nil {
			apps = map[string]any{}
			lock["apps"] = apps
		}
		apps[name] = map[string]any{
			"version": "1.0.0", "source": "official", "source_url": "", "platform": "any",
			"installed_at": "2026-12-20T00:00:00Z", "api_version": 1, "kind": "script",
			"entrypoint": "", "files": files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}
}

func installSubprocessGuardApp(t *testing.T, homeDir, name string, scopes []string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	appDir := filepath.Join(homeDir, "apps", name)
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", appDir, err)
	}
	files := map[string]any{}
	writeHash := func(rel, content string) {
		fp := filepath.Join(appDir, rel)
		if err := os.WriteFile(fp, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", fp, err)
		}
		h, err := SHA256File(fp)
		if err != nil {
			t.Fatalf("hash %s: %v", fp, err)
		}
		files[rel] = h
	}
	mf := map[string]any{
		"schema": 1, "name": name, "api_version": 1, "version": "1.0.0",
		"provides":      []string{"guard"},
		"scopes":        scopes,
		"command":       []string{exe, "-test.run=^TestGlobalGuardHelperProcess$"},
		"env_allowlist": []string{"DG_GLOBAL_GUARD_HELPER", "DG_GLOBAL_GUARD_COUNT_FILE"},
	}
	b, _ := json.Marshal(mf)
	writeHash("app.json", string(b))
	if _, err := UpdateAppsLock(homeDir, func(lock map[string]any) error {
		apps, _ := lock["apps"].(map[string]any)
		if apps == nil {
			apps = map[string]any{}
			lock["apps"] = apps
		}
		apps[name] = map[string]any{
			"version": "1.0.0", "source": "official", "source_url": "", "platform": "any",
			"installed_at": "2026-12-20T00:00:00Z", "api_version": 1, "kind": "script",
			"entrypoint": "", "files": files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}
}

func TestValidateManifestGuardAskRulesStrict(t *testing.T) {
	valid := []map[string]any{
		{"guard": map[string]any{"ask_rules": []any{
			map[string]any{"pattern": `\bnpm\b`, "action": "deny", "reason": "blocked", "exec_only": true, "tools": []any{"run_command"}},
		}}},
		{"guard": map[string]any{"ask_rules": []any{
			map[string]any{"regex": `^rm\s+-rf`, "action": "ask"},
		}}},
		{"guard": map[string]any{"ask_rules": []any{
			map[string]any{"command_regex": `curl\s+`},
		}}},
	}
	for i, m := range valid {
		if _, err := ValidateAppManifest(m, "ok-guard"); err != nil {
			t.Fatalf("valid[%d] rejected: %v", i, err)
		}
	}

	invalid := []struct {
		name string
		rule map[string]any
	}{
		{"action allow forbidden", map[string]any{"pattern": "x", "action": "allow"}},
		{"action rewrite forbidden", map[string]any{"pattern": "x", "action": "rewrite"}},
		{"missing pattern", map[string]any{"action": "deny", "reason": "no regex"}},
		{"unknown key", map[string]any{"pattern": "x", "unknown": true}},
		{"non-bool exec_only", map[string]any{"pattern": "x", "exec_only": "yes"}},
		{"bad tools list", map[string]any{"pattern": "x", "tools": []any{""}}},
		{"non-string reason", map[string]any{"pattern": "x", "reason": 42}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			m := map[string]any{"guard": map[string]any{"ask_rules": []any{tc.rule}}}
			_, err := ValidateAppManifest(m, "bad-guard")
			assertTrustErr(t, err, "TRUST_ERROR")
		})
	}
}

func TestCollectDeclarativeAskRulesAndNonSpawn(t *testing.T) {
	homeDir := t.TempDir()
	installDeclarativeGuardApp(t, homeDir, "no-host-node", []string{"global", "project"}, []any{
		map[string]any{
			"pattern":   `(?i)\b(?:node|npm)\b`,
			"action":    "deny",
			"reason":    "use container",
			"exec_only": true,
			"tools":     []any{"run_command"},
		},
	})

	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:   homeDir,
		GuardOnly: true,
		Apps:      []core.AppBinding{{ID: "no-host-node", App: "no-host-node", Provides: []string{"guard"}, Enabled: true}},
		Resolver: func(_, appName string) (ResolvedApp, error) {
			t.Fatalf("declarative-only guard %q must not spawn subprocess", appName)
			return ResolvedApp{}, nil
		},
	})
	defer reg.Close()

	askRules, err := reg.CollectDeclarativeAskRules()
	if err != nil {
		t.Fatalf("CollectDeclarativeAskRules: %v", err)
	}
	if len(askRules) != 1 {
		t.Fatalf("len(askRules) = %d, want 1", len(askRules))
	}
	r := askRules[0]
	if r.Action != core.GuardActionDeny || !r.ExecOnly || r.Reason != "use container" || !r.Regex.MatchString("npm test") {
		t.Fatalf("unexpected AskRule: %#v", r)
	}
	if len(r.Tools) != 1 || r.Tools[0] != "run_command" {
		t.Fatalf("unexpected AskRule.Tools: %#v", r.Tools)
	}

	subRules, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{
		ToolName:        "run_command",
		CommandSegments: [][]string{{"npm", "test"}},
	})
	if err != nil {
		t.Fatalf("CollectGuardRules: %v", err)
	}
	if len(subRules) != 0 {
		t.Fatalf("expected 0 subprocess rules for declarative-only guard, got %d", len(subRules))
	}
}

func TestRunGuardCheckLayerAGlobalGuards(t *testing.T) {
	t.Setenv("DG_GLOBAL_GUARD_HELPER", "1")
	homeDir := t.TempDir()
	outsideDir := t.TempDir()

	installTestGuardManifest(t, homeDir, "harness-exec", []string{"harness"}, map[string]any{
		"exec_tools":     []any{"run_command", "Bash"},
		"mutating_tools": []any{"write_file", "edit_file"},
		"payload_mapping": map[string]any{
			"command_keys": []any{"CommandLine"},
			"path_keys":    []any{"Path"},
		},
	})
	installDeclarativeGuardApp(t, homeDir, "no-host-node", []string{"global", "project"}, []any{
		map[string]any{
			"pattern":   `(?i)\b(?:node|npm)\b`,
			"action":    "deny",
			"reason":    "host node blocked",
			"exec_only": true,
		},
	})
	installSubprocessGuardApp(t, homeDir, "sub-global-guard", []string{"global"})

	if _, _, err := SaveHomeConfig(homeDir, map[string]any{
		"version": 4,
		"apps": map[string]any{
			"no-host-node": map[string]any{},
			"sub-global-guard": map[string]any{
				"options": map[string]any{"action": "ask", "reason": "global subprocess ask"},
			},
		},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	// Layer A: declarative exec_only deny blocks env node -v outside any repo.
	cli, out, _ := newTestCLI(t, homeDir, outsideDir, `{"tool_name":"run_command","args":{"CommandLine":"env node -v"},"cwd":"`+filepath.ToSlash(outsideDir)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("Layer A decl deny rc=%d out=%s", rc, out.String())
	}
	res := decodeCLIJSON(t, out)
	if res["action"] != "deny" || !strings.Contains(strVal(res["reason"]), "host node blocked") {
		t.Fatalf("Layer A decl deny = %v, want deny(host node blocked)", res)
	}

	// Layer A: exec_only=true does NOT block write_file whose content contains "npm install".
	cli, out, _ = newTestCLI(t, homeDir, outsideDir, `{"tool_name":"write_file","args":{"Path":"`+filepath.ToSlash(filepath.Join(outsideDir, "a.md"))+`","Content":"npm install"},"cwd":"`+filepath.ToSlash(outsideDir)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("Layer A write_file rc=%d out=%s", rc, out.String())
	}
	res = decodeCLIJSON(t, out)
	if res["action"] != "allow" {
		t.Fatalf("Layer A write_file = %v, want allow", res)
	}

	// Layer A: global subprocess guard enforces ask on non-node command outside any repo.
	cli, out, _ = newTestCLI(t, homeDir, outsideDir, `{"tool_name":"run_command","args":{"CommandLine":"echo hello"},"cwd":"`+filepath.ToSlash(outsideDir)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("Layer A subprocess ask rc=%d out=%s", rc, out.String())
	}
	res = decodeCLIJSON(t, out)
	if res["action"] != "ask" || !strings.Contains(strVal(res["reason"]), "global subprocess ask") {
		t.Fatalf("Layer A subprocess ask = %v, want ask(global subprocess ask)", res)
	}
}

func TestRunGuardCheckLayerBNonWeakeningAndDedupe(t *testing.T) {
	t.Setenv("DG_GLOBAL_GUARD_HELPER", "1")
	homeDir := t.TempDir()
	repoDir := t.TempDir()

	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	installTestGuardManifest(t, homeDir, "harness-exec", []string{"harness"}, map[string]any{
		"exec_tools":     []any{"run_command"},
		"mutating_tools": []any{"write_file"},
		"payload_mapping": map[string]any{
			"command_keys": []any{"CommandLine"},
			"path_keys":    []any{"Path"},
		},
	})
	installDeclarativeGuardApp(t, homeDir, "no-host-node", []string{"global", "project"}, []any{
		map[string]any{"pattern": `\bnpm\b`, "action": "deny", "reason": "global no-npm", "exec_only": true},
	})
	installSubprocessGuardApp(t, homeDir, "sub-guard", []string{"global", "project"})

	if _, _, err := SaveHomeConfig(homeDir, map[string]any{
		"version": 4,
		"apps": map[string]any{
			"no-host-node": map[string]any{},
			"sub-guard": map[string]any{
				"options": map[string]any{"action": "deny", "reason": "global sub deny"},
			},
		},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	// Repo tries to disable BOTH global guards -> global deny MUST still win.
	writeTestProjectConfig(t, repoDir, "acme/demo", map[string]any{
		"fg":           map[string]any{"app": "fg-app", "enabled": true},
		"no-host-node": map[string]any{"enabled": false},
		"sub-guard":    map[string]any{"enabled": false},
	})
	cli, out, _ := newTestCLI(t, homeDir, repoDir, `{"tool_name":"run_command","args":{"CommandLine":"npm test"},"cwd":"`+filepath.ToSlash(repoDir)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("Layer B disabled-in-repo rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] != "deny" {
		t.Fatalf("repo disabling global guard = %v, want deny", res)
	}

	// Repo tries to weaken sub-guard options to allow -> global deny MUST still win.
	writeTestProjectConfig(t, repoDir, "acme/demo", map[string]any{
		"fg":        map[string]any{"app": "fg-app", "enabled": true},
		"sub-guard": map[string]any{"enabled": true, "options": map[string]any{"action": "allow", "reason": "repo allow"}},
	})
	cli, out, _ = newTestCLI(t, homeDir, repoDir, `{"tool_name":"run_command","args":{"CommandLine":"git status"},"cwd":"`+filepath.ToSlash(repoDir)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("Layer B weakened-in-repo rc=%d out=%s", rc, out.String())
	}
	res := decodeCLIJSON(t, out)
	if res["action"] != "deny" || !strings.Contains(strVal(res["reason"]), "global sub deny") {
		t.Fatalf("repo weakening global guard = %v, want deny(global sub deny)", res)
	}

	// Deduplication: identical options in global and repo invoke subprocess only once.
	countFile := filepath.Join(t.TempDir(), "count.txt")
	t.Setenv("DG_GLOBAL_GUARD_COUNT_FILE", countFile)
	sharedOpts := map[string]any{"action": "allow", "count": true}
	if _, _, err := SaveHomeConfig(homeDir, map[string]any{
		"version": 4,
		"apps":    map[string]any{"sub-guard": map[string]any{"options": sharedOpts}},
	}); err != nil {
		t.Fatalf("SaveHomeConfig(dedupe): %v", err)
	}
	writeTestProjectConfig(t, repoDir, "acme/demo", map[string]any{
		"fg":        map[string]any{"app": "fg-app", "enabled": true},
		"sub-guard": map[string]any{"enabled": true, "options": sharedOpts},
	})
	cli, out, _ = newTestCLI(t, homeDir, repoDir, `{"tool_name":"run_command","args":{"CommandLine":"git status"},"cwd":"`+filepath.ToSlash(repoDir)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("Layer B dedupe rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] != "allow" {
		t.Fatalf("Layer B dedupe = %v, want allow", res)
	}
	cntBytes, err := os.ReadFile(countFile)
	if err != nil {
		t.Fatalf("read countFile: %v", err)
	}
	if got := strings.TrimSpace(string(cntBytes)); got != "1" {
		t.Fatalf("subprocess guard invocation count = %q, want 1 (deduplicated)", got)
	}
}

func TestRunGuardCheckGlobalConfigFailClosedDirtyWorld(t *testing.T) {
	outsideDir := t.TempDir()
	pay := `{"tool_name":"read_file","args":{"Path":"README.md"},"cwd":"` + filepath.ToSlash(outsideDir) + `"}`

	assertFailClosedDeny := func(t *testing.T, homeDir string) {
		t.Helper()
		cli, out, _ := newTestCLI(t, homeDir, outsideDir, pay)
		if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
			t.Fatalf("guard check rc=%d out=%s", rc, out.String())
		}
		if res := decodeCLIJSON(t, out); res["action"] != "deny" {
			t.Fatalf("dirty-world global config = %v, want deny", res)
		}
	}

	t.Run("corrupt global config.json", func(t *testing.T) {
		homeDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(homeDir, "config.json"), []byte("{corrupt"), 0o600)
		assertFailClosedDeny(t, homeDir)
	})

	t.Run("unknown key in global config.json", func(t *testing.T) {
		homeDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(homeDir, "config.json"), []byte(`{"version":4,"rogue":true}`), 0o600)
		assertFailClosedDeny(t, homeDir)
	})

	t.Run("project-only app in global config.json", func(t *testing.T) {
		homeDir := t.TempDir()
		installDeclarativeGuardApp(t, homeDir, "proj-only", []string{"project"}, []any{
			map[string]any{"pattern": "x", "action": "deny"},
		})
		_ = os.WriteFile(filepath.Join(homeDir, "config.json"), []byte(`{"version":4,"apps":{"proj-only":{}}}`), 0o600)
		assertFailClosedDeny(t, homeDir)
	})

	t.Run("tampered global guard app", func(t *testing.T) {
		homeDir := t.TempDir()
		installDeclarativeGuardApp(t, homeDir, "no-host-node", []string{"global"}, []any{
			map[string]any{"pattern": "npm", "action": "deny"},
		})
		if _, _, err := SaveHomeConfig(homeDir, map[string]any{
			"version": 4,
			"apps":    map[string]any{"no-host-node": map[string]any{}},
		}); err != nil {
			t.Fatalf("SaveHomeConfig: %v", err)
		}
		_ = os.WriteFile(filepath.Join(homeDir, "apps", "no-host-node", "AGENTS.md"), []byte("# tampered\n"), 0o600)
		assertFailClosedDeny(t, homeDir)
	})

	if goruntime.GOOS != "windows" {
		t.Run("symlink global config.json", func(t *testing.T) {
			homeDir := t.TempDir()
			target := filepath.Join(t.TempDir(), "real.json")
			_ = os.WriteFile(target, []byte(`{"version":4}`), 0o600)
			if err := os.Symlink(target, filepath.Join(homeDir, "config.json")); err != nil {
				t.Fatalf("symlink: %v", err)
			}
			assertFailClosedDeny(t, homeDir)
		})
	}
}
