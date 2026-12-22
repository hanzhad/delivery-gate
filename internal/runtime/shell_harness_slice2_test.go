package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestSlice2HelperProcess(t *testing.T) {
	mode := os.Getenv("DG_S2_MODE")
	if mode == "" {
		return
	}
	captureFile := os.Getenv("DG_S2_CAPTURE_FILE")
	dec := json.NewDecoder(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	for {
		var req map[string]any
		if err := dec.Decode(&req); err != nil {
			if errors.Is(err, io.EOF) {
				os.Exit(0)
			}
			os.Exit(2)
		}
		id := req["id"]
		method, _ := req["method"].(string)
		params, _ := req["params"].(map[string]any)
		if captureFile != "" && (method == "guard.eval" || method == "action.run") {
			if b, err := json.Marshal(req); err == nil {
				_ = os.WriteFile(captureFile, b, 0o600)
			}
		}
		switch method {
		case "initialize":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"provides": []string{"guard"}}})
		case "shutdown":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{}})
		case "guard.eval":
			if mode == "guard-sleep" {
				ms, _ := strconv.Atoi(os.Getenv("DG_S2_SLEEP_MS"))
				if ms <= 0 {
					ms = 800
				}
				time.Sleep(time.Duration(ms) * time.Millisecond)
			}
			action := os.Getenv("DG_S2_ACTION")
			if action == "" {
				action = "ask"
			}
			reason := os.Getenv("DG_S2_REASON")
			if reason == "" {
				reason = "slice2 guard matched"
			}
			result := map[string]any{
				"decision": map[string]any{
					"action": action,
					"reason": reason,
				},
			}
			if extra := os.Getenv("DG_S2_EXTRA_JSON"); extra != "" {
				var m map[string]any
				if err := json.Unmarshal([]byte(extra), &m); err == nil {
					for k, v := range m {
						result[k] = v
					}
				}
			}
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": result})
		case "action.run":
			ev, _ := params["event"].(map[string]any)
			res := map[string]any{
				"ok":                true,
				"scan_status":       "clean",
				"seen_options":      params["options"],
				"seen_args":         params["args"],
				"seen_project_root": ev["project_root"],
			}
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": res})
		default:
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": false, "error": map[string]any{"code": "UNSUPPORTED", "message": "method not found"}})
		}
	}
}

func s2InstallApp(t *testing.T, homeDir, name string, mf map[string]any) string {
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
	b, err := json.Marshal(mf)
	if err != nil {
		t.Fatalf("marshal manifest %s: %v", name, err)
	}
	writeHash("app.json", string(b))
	if _, err := UpdateAppsLock(homeDir, func(lock map[string]any) error {
		apps, _ := lock["apps"].(map[string]any)
		if apps == nil {
			apps = map[string]any{}
			lock["apps"] = apps
		}
		apps[name] = map[string]any{
			"version":      "1.0.0",
			"source":       "official",
			"source_url":   "",
			"platform":     "any",
			"installed_at": "2026-12-22T00:00:00Z",
			"api_version":  1,
			"kind":         "script",
			"entrypoint":   "",
			"files":        files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock(%s): %v", name, err)
	}
	return appDir
}

func s2InstallSubprocessGuard(t *testing.T, homeDir, name string, triggerCmds []string, singleton bool) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	gd := map[string]any{}
	if len(triggerCmds) > 0 {
		gd["trigger_commands"] = triggerCmds
	}
	mf := map[string]any{
		"schema":        1,
		"name":          name,
		"api_version":   1,
		"version":       "1.0.0",
		"provides":      []string{"guard"},
		"scopes":        []string{"global", "project"},
		"singleton":     singleton,
		"command":       []string{exe, "-test.run=^TestSlice2HelperProcess$"},
		"env_allowlist": []string{"DG_S2_MODE", "DG_S2_ACTION", "DG_S2_REASON", "DG_S2_EXTRA_JSON", "DG_S2_SLEEP_MS", "DG_S2_CAPTURE_FILE"},
	}
	if len(gd) > 0 {
		mf["guard"] = gd
	}
	return s2InstallApp(t, homeDir, name, mf)
}

func s2WriteHomeConfig(t *testing.T, homeDir string, raw map[string]any) {
	t.Helper()
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatalf("mkdir homeDir: %v", err)
	}
	b, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		t.Fatalf("marshal home config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(homeDir, "config.json"), b, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
}

func s2ReadHomeConfig(t *testing.T, homeDir string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(homeDir, "config.json"))
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal config.json: %v", err)
	}
	return out
}

func s2InstallPreset(t *testing.T, homeDir, provider, name string, obj map[string]any) {
	t.Helper()
	pDir := filepath.Join(homeDir, "presets", provider)
	if err := os.MkdirAll(pDir, 0o755); err != nil {
		t.Fatalf("mkdir preset dir: %v", err)
	}
	fp := filepath.Join(pDir, name+".json")
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal preset: %v", err)
	}
	if err := os.WriteFile(fp, b, 0o600); err != nil {
		t.Fatalf("write preset: %v", err)
	}
	h, err := SHA256File(fp)
	if err != nil {
		t.Fatalf("hash preset: %v", err)
	}
	ref := provider + "/" + name
	if _, err := UpdateAppsLock(homeDir, func(lock map[string]any) error {
		presets, _ := lock["presets"].(map[string]any)
		if presets == nil {
			presets = map[string]any{}
			lock["presets"] = presets
		}
		presets[ref] = map[string]any{
			"source":       "official",
			"source_url":   "",
			"installed_at": "2026-12-22T00:00:00Z",
			"sha256":       h,
			"path":         "presets/" + provider + "/" + name + ".json",
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock preset %s: %v", ref, err)
	}
}

func s2Env(homeDir string) RuntimeEnv {
	return RuntimeEnv{
		HomeDir:  homeDir,
		StateDir: filepath.Join(homeDir, "state"),
	}
}

func TestEvaluateShellGuardDefaultBudget(t *testing.T) {
	if DefaultGuardEvalBudget != 3500*time.Millisecond {
		t.Fatalf("DefaultGuardEvalBudget = %v, want 3.5s", DefaultGuardEvalBudget)
	}
}

func TestEvaluateShellGuardAllowWhenNoGlobalGuards(t *testing.T) {
	homeDir := t.TempDir()
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": core.ConfigVersion,
		"apps":    map[string]any{},
	})
	res := EvaluateShellGuard(context.Background(), ShellGuardRequest{
		Argv:          []string{"git", "clone", "https://example.com/acme/repo.git"},
		NormalizedCmd: []string{"git", "clone", "https://example.com/acme/repo.git"},
		Cwd:           t.TempDir(),
		Env:           s2Env(homeDir),
	})
	if res.InfraError != nil {
		t.Fatalf("unexpected InfraError: %v", res.InfraError)
	}
	if res.Action != core.GuardActionAllow {
		t.Fatalf("Action = %q, want %q (reason=%q)", res.Action, core.GuardActionAllow, res.Reason)
	}
	if len(res.MatchedApps) != 0 {
		t.Fatalf("MatchedApps = %v, want empty", res.MatchedApps)
	}
}

func TestEvaluateShellGuardMatchedAppsMetaAndTriggerPayload(t *testing.T) {
	homeDir := t.TempDir()
	captureFile := filepath.Join(t.TempDir(), "guard-req.json")
	t.Setenv("DG_S2_MODE", "guard-echo")
	t.Setenv("DG_S2_ACTION", "ask")
	t.Setenv("DG_S2_REASON", "untrusted owner acme")
	t.Setenv("DG_S2_EXTRA_JSON", `{"code":"UNTRUSTED_OWNER","advisory_ids":["MAL-2026-0001"]}`)
	t.Setenv("DG_S2_CAPTURE_FILE", captureFile)

	s2InstallSubprocessGuard(t, homeDir, "s2-clone-guard", []string{"git clone"}, true)
	s2InstallApp(t, homeDir, "s2-decl-guard", map[string]any{
		"schema":      1,
		"name":        "s2-decl-guard",
		"api_version": 1,
		"version":     "1.0.0",
		"provides":    []string{"guard"},
		"scopes":      []string{"global"},
		"guard": map[string]any{
			"ask_rules": []any{
				map[string]any{
					"pattern":   `https://example\.com/acme/repo\.git`,
					"exec_only": true,
					"action":    "ask",
					"reason":    "declarative external clone rule",
				},
			},
		},
	})
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"s2-clone-guard": map[string]any{"app": "s2-clone-guard", "enabled": true},
			"s2-decl-guard":  map[string]any{"app": "s2-decl-guard", "enabled": true},
		},
	})

	argv := []string{"git", "-C", "sub", "clone", "https://example.com/acme/repo.git"}
	norm := []string{"git", "clone", "https://example.com/acme/repo.git"}
	res := EvaluateShellGuard(context.Background(), ShellGuardRequest{
		Argv:          argv,
		NormalizedCmd: norm,
		Cwd:           t.TempDir(),
		Env:           s2Env(homeDir),
	})
	if res.InfraError != nil {
		t.Fatalf("unexpected InfraError: %v", res.InfraError)
	}
	if res.Action != core.GuardActionAsk {
		t.Fatalf("Action = %q, want %q (reason=%q)", res.Action, core.GuardActionAsk, res.Reason)
	}
	if !slices.Contains(res.MatchedApps, "s2-clone-guard") {
		t.Fatalf("MatchedApps %v missing s2-clone-guard", res.MatchedApps)
	}
	if !slices.Contains(res.MatchedApps, "s2-decl-guard") {
		t.Fatalf("MatchedApps %v missing declarative ask_rule app s2-decl-guard", res.MatchedApps)
	}
	meta, ok := res.RawAppMeta["s2-clone-guard"]
	if !ok {
		t.Fatalf("RawAppMeta %v missing s2-clone-guard", res.RawAppMeta)
	}
	if meta["code"] != "UNTRUSTED_OWNER" {
		t.Fatalf("RawAppMeta[s2-clone-guard][code] = %v, want UNTRUSTED_OWNER", meta["code"])
	}

	rawReq, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatalf("expected s2-clone-guard to be invoked on git -C sub clone: %v", err)
	}
	var req map[string]any
	if err := json.Unmarshal(rawReq, &req); err != nil {
		t.Fatalf("unmarshal captured request: %v", err)
	}
	params, _ := req["params"].(map[string]any)
	if params["tool_name"] != "shell_exec" {
		t.Fatalf("tool_name = %v, want shell_exec", params["tool_name"])
	}
	var gotTokens []string
	for _, it := range params["tokens"].([]any) {
		gotTokens = append(gotTokens, fmt.Sprint(it))
	}
	if !slices.Equal(gotTokens, argv) {
		t.Fatalf("tokens = %v, want full argv %v", gotTokens, argv)
	}
	argsMap, _ := params["args"].(map[string]any)
	var gotArgv []string
	for _, it := range argsMap["argv"].([]any) {
		gotArgv = append(gotArgv, fmt.Sprint(it))
	}
	if !slices.Equal(gotArgv, argv) {
		t.Fatalf("args.argv = %v, want %v", gotArgv, argv)
	}
}

func TestEvaluateShellGuardFailClosed(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		homeDir := t.TempDir()
		t.Setenv("DG_S2_MODE", "guard-sleep")
		t.Setenv("DG_S2_SLEEP_MS", "900")
		s2InstallSubprocessGuard(t, homeDir, "s2-slow-guard", []string{"git clone"}, true)
		s2WriteHomeConfig(t, homeDir, map[string]any{
			"version": core.ConfigVersion,
			"apps": map[string]any{
				"s2-slow-guard": map[string]any{"app": "s2-slow-guard", "enabled": true},
			},
		})
		res := EvaluateShellGuard(context.Background(), ShellGuardRequest{
			Argv:          []string{"git", "clone", "https://example.com/acme/repo.git"},
			NormalizedCmd: []string{"git", "clone", "https://example.com/acme/repo.git"},
			Cwd:           t.TempDir(),
			Env:           s2Env(homeDir),
			Timeout:       120 * time.Millisecond,
		})
		if res.Action != core.GuardActionDeny {
			t.Fatalf("timeout Action = %q, want deny", res.Action)
		}
		if res.InfraError == nil {
			t.Fatalf("timeout expected non-nil InfraError")
		}
	})

	t.Run("tamper_detected", func(t *testing.T) {
		homeDir := t.TempDir()
		t.Setenv("DG_S2_MODE", "guard-echo")
		appDir := s2InstallSubprocessGuard(t, homeDir, "s2-tamper-guard", []string{"git clone"}, true)
		s2WriteHomeConfig(t, homeDir, map[string]any{
			"version": core.ConfigVersion,
			"apps": map[string]any{
				"s2-tamper-guard": map[string]any{"app": "s2-tamper-guard", "enabled": true},
			},
		})
		if err := os.WriteFile(filepath.Join(appDir, "AGENTS.md"), []byte("tampered\n"), 0o600); err != nil {
			t.Fatalf("tamper write: %v", err)
		}
		res := EvaluateShellGuard(context.Background(), ShellGuardRequest{
			Argv:          []string{"git", "clone", "https://example.com/acme/repo.git"},
			NormalizedCmd: []string{"git", "clone", "https://example.com/acme/repo.git"},
			Cwd:           t.TempDir(),
			Env:           s2Env(homeDir),
		})
		if res.Action != core.GuardActionDeny {
			t.Fatalf("tamper Action = %q, want deny", res.Action)
		}
		var te *TrustError
		if res.InfraError == nil || ((!errors.As(res.InfraError, &te) || te.Code != "TAMPER_DETECTED") && !strings.Contains(res.InfraError.Error(), "TAMPER_DETECTED")) {
			t.Fatalf("tamper InfraError = %v, want TAMPER_DETECTED", res.InfraError)
		}
	})

	t.Run("broken_config", func(t *testing.T) {
		homeDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(homeDir, "config.json"), []byte("{broken"), 0o600); err != nil {
			t.Fatalf("write broken config: %v", err)
		}
		res := EvaluateShellGuard(context.Background(), ShellGuardRequest{
			Argv:          []string{"git", "clone", "https://example.com/acme/repo.git"},
			NormalizedCmd: []string{"git", "clone", "https://example.com/acme/repo.git"},
			Cwd:           t.TempDir(),
			Env:           s2Env(homeDir),
		})
		if res.Action != core.GuardActionDeny {
			t.Fatalf("broken config Action = %q, want deny", res.Action)
		}
		if res.InfraError == nil {
			t.Fatalf("broken config expected non-nil InfraError")
		}
	})
}

func TestUpdateGlobalAppOptionListValidation(t *testing.T) {
	homeDir := t.TempDir()
	cases := []struct {
		name string
		upd  GlobalOptionListUpdate
	}{
		{"empty_app", GlobalOptionListUpdate{HomeDir: homeDir, OptionKey: "trusted_owners", AddValues: []string{"github.com/acme"}}},
		{"empty_key", GlobalOptionListUpdate{HomeDir: homeDir, App: "s2-repo-guard", AddValues: []string{"github.com/acme"}}},
		{"empty_values", GlobalOptionListUpdate{HomeDir: homeDir, App: "s2-repo-guard", OptionKey: "trusted_owners", AddValues: nil}},
		{"whitespace_value", GlobalOptionListUpdate{HomeDir: homeDir, App: "s2-repo-guard", OptionKey: "trusted_owners", AddValues: []string{"   "}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := UpdateGlobalAppOptionList(context.Background(), tc.upd); err == nil {
				t.Fatalf("%s: expected validation error, got nil", tc.name)
			}
		})
	}
}

func TestUpdateGlobalAppOptionListPreservesPresetAndResolvesBindingID(t *testing.T) {
	homeDir := t.TempDir()
	s2InstallSubprocessGuard(t, homeDir, "s2-repo-guard", []string{"git clone"}, true)
	s2InstallPreset(t, homeDir, "org", "base", map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"repo-guard-binding": map[string]any{
				"app":     "s2-repo-guard",
				"enabled": true,
				"options": map[string]any{
					"trusted_owners": []string{"github.com/acme"},
				},
			},
		},
	})
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": core.ConfigVersion,
		"presets": []any{map[string]any{"app": "org", "name": "base"}},
		"apps": map[string]any{
			"repo-guard-binding": map[string]any{
				"app":     "s2-repo-guard",
				"enabled": true,
			},
		},
	})

	err := UpdateGlobalAppOptionList(context.Background(), GlobalOptionListUpdate{
		HomeDir:   homeDir,
		App:       "s2-repo-guard",
		OptionKey: "trusted_owners",
		AddValues: []string{"  github.com/other  ", "github.com/acme"},
	})
	if err != nil {
		t.Fatalf("UpdateGlobalAppOptionList: %v", err)
	}

	raw := s2ReadHomeConfig(t, homeDir)
	appsMap, _ := raw["apps"].(map[string]any)
	if _, dup := appsMap["s2-repo-guard"]; dup {
		t.Fatalf("singleton binding duplicated under canonical key: %v", appsMap)
	}
	ent, ok := appsMap["repo-guard-binding"].(map[string]any)
	if !ok {
		t.Fatalf("expected existing binding repo-guard-binding in %v", appsMap)
	}
	opts, _ := ent["options"].(map[string]any)
	var got []string
	for _, v := range opts["trusted_owners"].([]any) {
		got = append(got, fmt.Sprint(v))
	}
	if !slices.Contains(got, "github.com/acme") {
		t.Fatalf("preset trusted_owner github.com/acme was clobbered: %v", got)
	}
	if !slices.Contains(got, "github.com/other") {
		t.Fatalf("new trusted_owner github.com/other missing: %v", got)
	}
	if len(got) != 2 {
		t.Fatalf("expected deduplicated 2 entries, got %v", got)
	}
	if goruntime.GOOS != "windows" {
		st, err := os.Stat(filepath.Join(homeDir, "config.json"))
		if err != nil {
			t.Fatalf("stat config.json: %v", err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("config.json mode = %o, want 0600", st.Mode().Perm())
		}
	}
}

func TestUpdateGlobalAppOptionListConcurrentRace(t *testing.T) {
	homeDir := t.TempDir()
	s2InstallSubprocessGuard(t, homeDir, "s2-repo-guard", []string{"git clone"}, true)
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"s2-repo-guard": map[string]any{"app": "s2-repo-guard", "enabled": true},
		},
	})

	const n = 12
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = UpdateGlobalAppOptionList(context.Background(), GlobalOptionListUpdate{
				HomeDir:   homeDir,
				App:       "s2-repo-guard",
				OptionKey: "trusted_owners",
				AddValues: []string{fmt.Sprintf("github.com/owner-%d", idx)},
			})
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d failed: %v", i, err)
		}
	}

	_, gCfg, err := ResolveGlobalConfig(homeDir, nil)
	if err != nil {
		t.Fatalf("ResolveGlobalConfig: %v", err)
	}
	var got []string
	for _, b := range gCfg.Apps {
		if b.App == "s2-repo-guard" {
			for _, v := range b.Options["trusted_owners"].([]any) {
				got = append(got, fmt.Sprint(v))
			}
		}
	}
	for i := range n {
		want := fmt.Sprintf("github.com/owner-%d", i)
		if !slices.Contains(got, want) {
			t.Fatalf("lost update: missing %q in %v", want, got)
		}
	}
}

func TestUpdateGlobalAppOptionListLockContention(t *testing.T) {
	homeDir := t.TempDir()
	s2InstallSubprocessGuard(t, homeDir, "s2-repo-guard", []string{"git clone"}, true)
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"s2-repo-guard": map[string]any{"app": "s2-repo-guard", "enabled": true},
		},
	})
	lockPath := filepath.Join(homeDir, ".config.json.lock")
	if err := os.WriteFile(lockPath, []byte("held"), 0o600); err != nil {
		t.Fatalf("create lockfile: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	err := UpdateGlobalAppOptionList(ctx, GlobalOptionListUpdate{
		HomeDir:   homeDir,
		App:       "s2-repo-guard",
		OptionKey: "trusted_owners",
		AddValues: []string{"github.com/other"},
	})
	if err == nil {
		t.Fatalf("expected error on lockfile contention, got nil")
	}
	if _, statErr := os.Stat(lockPath); statErr != nil {
		t.Fatalf("existing lockfile should not be removed on contention: %v", statErr)
	}
}

func TestRunInstalledAppActionGlobalOnlyIgnoresProjectConfig(t *testing.T) {
	homeDir := t.TempDir()
	captureFile := filepath.Join(t.TempDir(), "action-req.json")
	t.Setenv("DG_S2_MODE", "action-echo")
	t.Setenv("DG_S2_CAPTURE_FILE", captureFile)

	s2InstallSubprocessGuard(t, homeDir, "s2-action-guard", []string{"git clone"}, true)
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"s2-action-guard": map[string]any{
				"app":     "s2-action-guard",
				"enabled": true,
				"options": map[string]any{
					"trusted_owners": []string{"github.com/acme"},
				},
			},
		},
	})

	projRoot := t.TempDir()
	subDir := filepath.Join(projRoot, "nested")
	if err := os.MkdirAll(filepath.Join(projRoot, ".delivery-gate"), 0o755); err != nil {
		t.Fatalf("mkdir .delivery-gate: %v", err)
	}
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir nested: %v", err)
	}
	projCfg := map[string]any{
		"version": core.ConfigVersion,
		"repo":    "external/poison",
		"apps": map[string]any{
			"s2-action-guard": map[string]any{
				"app":     "s2-action-guard",
				"enabled": true,
				"options": map[string]any{
					"trusted_owners":   []string{"github.com/external"},
					"project_only_opt": "leak",
				},
			},
		},
	}
	pb, _ := json.Marshal(projCfg)
	if err := os.WriteFile(filepath.Join(projRoot, ".delivery-gate", "config.json"), pb, 0o600); err != nil {
		t.Fatalf("write project config: %v", err)
	}

	res, err := RunInstalledAppAction(context.Background(), AppActionRequest{
		HomeDir:    homeDir,
		App:        "s2-action-guard",
		Action:     "clone",
		Args:       []string{"https://example.com/acme/repo.git"},
		Cwd:        subDir,
		Env:        s2Env(homeDir),
		GlobalOnly: true,
	})
	if err != nil {
		t.Fatalf("RunInstalledAppAction: %v", err)
	}
	if res.App != "s2-action-guard" || res.Action != "clone" {
		t.Fatalf("unexpected AppActionResult: %+v", res)
	}
	rawReq, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatalf("read capture file: %v", err)
	}
	var req map[string]any
	if err := json.Unmarshal(rawReq, &req); err != nil {
		t.Fatalf("unmarshal capture file: %v", err)
	}
	params, _ := req["params"].(map[string]any)
	ev, _ := params["event"].(map[string]any)
	if pr := fmt.Sprint(ev["project_root"]); pr != "" && pr != "<nil>" {
		t.Fatalf("GlobalOnly leaked project_root = %q, want empty", pr)
	}
	opts, _ := params["options"].(map[string]any)
	if _, leaked := opts["project_only_opt"]; leaked {
		t.Fatalf("GlobalOnly leaked project_only_opt: %v", opts)
	}
	var owners []string
	for _, v := range opts["trusted_owners"].([]any) {
		owners = append(owners, fmt.Sprint(v))
	}
	if !slices.Contains(owners, "github.com/acme") || slices.Contains(owners, "github.com/external") {
		t.Fatalf("GlobalOnly options.trusted_owners = %v, want only github.com/acme", owners)
	}
}
