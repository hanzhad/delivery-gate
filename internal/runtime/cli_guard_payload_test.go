package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

type blockingWritableRootsStub struct {
	core.WorkspacePort
	ctxErr error
}

func (s *blockingWritableRootsStub) WritableRootsContext(ctx context.Context, _ string) []string {
	<-ctx.Done()
	s.ctxErr = ctx.Err()
	return nil
}

type gate0GuardTrace struct {
	Repo        string `json:"repo"`
	WorkspaceID string `json:"workspace_id"`
	ProjectRoot string `json:"project_root"`
}

func TestGate0GuardHelperProcess(t *testing.T) {
	if os.Getenv("DG_GATE0_GUARD_HELPER") != "1" {
		return
	}
	reader := bufio.NewReader(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	var initOpts map[string]any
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
			cfg, _ := params["config"].(map[string]any)
			initOpts, _ = cfg["options"].(map[string]any)
			provides := toStringSlice(initOpts["provides"])
			if len(provides) == 0 {
				provides = []string{"guard", "workspace"}
			}
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": id, "ok": true,
				"result": map[string]any{"provides": provides},
			})
		case "guard.eval":
			opts, _ := params["options"].(map[string]any)
			gctx, _ := params["context"].(map[string]any)
			if tp := firstNonEmptyRT(strVal(opts["trace_path"]), strVal(initOpts["trace_path"])); tp != "" {
				tr := gate0GuardTrace{
					Repo:        strVal(gctx["repo"]),
					WorkspaceID: strVal(gctx["workspace_id"]),
					ProjectRoot: strVal(gctx["project_root"]),
				}
				if b, err := json.Marshal(tr); err == nil {
					_ = os.WriteFile(tp, b, 0o600)
				}
			}
			act := firstNonEmptyRT(strVal(opts["eval_action"]), "allow")
			reason := strVal(opts["eval_reason"])
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": id, "ok": true,
				"result": map[string]any{"decision": map[string]any{"action": act, "reason": reason}},
			})
		case "guard.stop":
			opts, _ := params["options"].(map[string]any)
			if code := strVal(opts["stop_err_code"]); code != "" {
				_ = enc.Encode(map[string]any{
					"api_version": 1, "id": id, "ok": false,
					"error": map[string]any{"code": code, "message": strVal(opts["stop_err_msg"])},
				})
				continue
			}
			act := firstNonEmptyRT(strVal(opts["stop_action"]), "allow")
			reason := firstNonEmptyRT(strVal(opts["stop_reason"]), "clean")
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": id, "ok": true,
				"result": map[string]any{"decision": map[string]any{"action": act, "reason": reason}},
			})
		case "workspace.status":
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": id, "ok": true,
				"result": map[string]any{"leases": []any{}},
			})
		case "workspace.writable_roots":
			if ms, ok := initOpts["sleep_ms"].(float64); ok && ms > 0 {
				time.Sleep(time.Duration(ms) * time.Millisecond)
			}
			roots := toStringSlice(initOpts["dynamic_writable_roots"])
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": id, "ok": true,
				"result": map[string]any{"writable_roots": roots},
			})
		default:
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": id, "ok": false,
				"error": map[string]any{"code": "METHOD_NOT_FOUND", "message": "unknown method: " + method},
			})
		}
	}
}

func installGate0HelperApp(t *testing.T, homeDir, name string, provides []string) {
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
		"schema":        1,
		"name":          name,
		"api_version":   1,
		"version":       "1.0.0",
		"provides":      provides,
		"scopes":        []string{"global", "project"},
		"command":       []string{exe, "-test.run=^TestGate0GuardHelperProcess$"},
		"env_allowlist": []string{"DG_GATE0_GUARD_HELPER"},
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
			"installed_at": "2026-12-21T00:00:00Z", "api_version": 1, "kind": "script",
			"entrypoint": "", "files": files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}
}

func TestGuardPayloadNormalizationManifestKeys(t *testing.T) {
	pm := map[string]any{
		"path_keys":               []any{"TargetFile", "custom_path"},
		"command_keys":            []any{"CommandLine", "custom_cmd"},
		"local_path_or_slug_keys": []any{"project", "workspace_target"},
	}
	wrappers := []core.MCPWrapperSpec{
		{Tool: "invoke_mcp", NameKeys: []string{"fn"}, ArgsKeys: []string{"payload"}},
	}

	// CommandLine declared in command_keys must normalize into canonical "command".
	_, _, _, tn, ta := extractGuardPayload(map[string]any{
		"tool_name": "run_command",
		"args":      map[string]any{"CommandLine": "git status"},
	}, pm, wrappers)
	if tn != "run_command" {
		t.Fatalf("toolName = %q, want run_command", tn)
	}
	if ta["command"] != "git status" {
		t.Errorf("normalized args[command] = %#v, want %q", ta["command"], "git status")
	}

	// Wrapped MCP call normalizes JSON-string payload path_keys and command_keys into canonical keys.
	_, _, _, wtn, wta := extractGuardPayload(map[string]any{
		"tool_name": "invoke_mcp",
		"args": map[string]any{
			"fn":      "slot_exec",
			"payload": `{"TargetFile":"/tmp/a.go","custom_cmd":"echo hi"}`,
		},
	}, pm, wrappers)
	if wtn != "invoke_mcp" {
		t.Fatalf("wrapped toolName = %q, want invoke_mcp", wtn)
	}
	inner, ok := wta["payload"].(map[string]any)
	if !ok {
		t.Fatalf("wrapped payload = %#v, want normalized map", wta["payload"])
	}
	if inner["command"] != "echo hi" {
		t.Errorf("wrapped inner[command] = %#v, want %q", inner["command"], "echo hi")
	}
	if !slices.Contains(toStringSlice(inner["paths"]), "/tmp/a.go") {
		t.Errorf("wrapped inner[paths] = %#v, want /tmp/a.go", inner["paths"])
	}

	// local_path_or_slug_keys: slug is ignored as explicit path, local path resolves target root.
	homeDir := t.TempDir()
	repoA := t.TempDir()
	repoB := t.TempDir()
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	writeTestProjectConfig(t, repoB, "owner/repo-b", map[string]any{
		"fg": map[string]any{"app": "fg-app", "enabled": true},
	})
	installTestGuardManifest(t, homeDir, "harness-norm", []string{"harness"}, map[string]any{
		"payload_mapping": map[string]any{
			"local_path_or_slug_keys": []any{"workspace_target"},
		},
	})

	slugPay := `{"tool_name":"ws_acquire","args":{"workspace_target":"acme/remote-repo"},"cwd":"` + filepath.ToSlash(repoA) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repoA, slugPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"resolve-root", "--stdin-json"}); rc != 0 {
		t.Fatalf("resolve-root slug rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["has_explicit_paths"] != false {
		t.Errorf("local_path_or_slug_keys slug treated as explicit path: %v", res)
	}

	localPay := `{"tool_name":"ws_acquire","args":{"workspace_target":"` + filepath.ToSlash(repoB) + `"},"cwd":"` + filepath.ToSlash(repoA) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repoA, localPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"resolve-root", "--stdin-json"}); rc != 0 {
		t.Fatalf("resolve-root local path rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["mode"] != "layer_b" || res["has_explicit_paths"] != true {
		t.Errorf("local_path_or_slug_keys local path = %v, want mode=layer_b has_explicit_paths=true", res)
	}
}

func TestGuardPayloadRepoKeysAndWorkspaceIDKeysFromManifest(t *testing.T) {
	t.Setenv("DG_GATE0_GUARD_HELPER", "1")
	homeDir := t.TempDir()
	repo := t.TempDir()
	traceFile := filepath.Join(t.TempDir(), "trace.json")

	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	installGate0HelperApp(t, homeDir, "gate0-guard", []string{"guard"})
	installTestGuardManifest(t, homeDir, "harness-keys", []string{"harness"}, map[string]any{
		"mcp_wrappers": []any{
			map[string]any{
				"tool":      "invoke_mcp",
				"name_keys": []any{"fn"},
				"args_keys": []any{"payload"},
			},
		},
		"payload_mapping": map[string]any{
			"repo_keys":         []any{"target_repo_slug"},
			"workspace_id_keys": []any{"custom_slot_ref"},
		},
	})
	writeTestProjectConfig(t, repo, "acme/host-repo", map[string]any{
		"fg": map[string]any{"app": "fg-app", "enabled": true},
		"g0": map[string]any{
			"app":     "gate0-guard",
			"enabled": true,
			"options": map[string]any{"trace_path": traceFile, "eval_action": "allow"},
		},
	})

	// Manifest repo_keys and workspace_id_keys extract from custom MCP wrapper payload.
	pay := `{"tool_name":"invoke_mcp","args":{"fn":"ws_exec","payload":{"target_repo_slug":"acme/other-repo","custom_slot_ref":"ws-42"}},"cwd":"` + filepath.ToSlash(repo) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repo, pay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check manifest keys rc=%d out=%s", rc, out.String())
	}
	raw, err := os.ReadFile(traceFile)
	if err != nil {
		t.Fatalf("read trace: %v", err)
	}
	var tr gate0GuardTrace
	if err := json.Unmarshal(raw, &tr); err != nil {
		t.Fatalf("unmarshal trace: %v", err)
	}
	if tr.Repo != "acme/other-repo" {
		t.Errorf("context.repo = %q, want %q", tr.Repo, "acme/other-repo")
	}
	if tr.WorkspaceID != "ws-42" {
		t.Errorf("context.workspace_id = %q, want %q", tr.WorkspaceID, "ws-42")
	}

	// Undeclared "slot_id" must NOT be hardcoded as a workspace_id key.
	_ = os.Remove(traceFile)
	hardcodedPay := `{"tool_name":"read_file","args":{"slot_id":"unmapped-slot"},"cwd":"` + filepath.ToSlash(repo) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repo, hardcodedPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check unmapped slot_id rc=%d out=%s", rc, out.String())
	}
	raw, err = os.ReadFile(traceFile)
	if err != nil {
		t.Fatalf("read trace (unmapped slot_id): %v", err)
	}
	tr = gate0GuardTrace{}
	if err := json.Unmarshal(raw, &tr); err != nil {
		t.Fatalf("unmarshal trace (unmapped slot_id): %v", err)
	}
	if tr.WorkspaceID != "" {
		t.Errorf("undeclared slot_id leaked into context.workspace_id = %q, want empty", tr.WorkspaceID)
	}
}

func TestGuardStopBranchesOnStructuredMethodNotFoundOnly(t *testing.T) {
	t.Setenv("DG_GATE0_GUARD_HELPER", "1")
	homeDir := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })
	installGate0HelperApp(t, homeDir, "gate0-stop", []string{"guard"})

	// Structured METHOD_NOT_FOUND is treated cleanly as absent guard.stop (no warning).
	repoMNF := t.TempDir()
	writeTestProjectConfig(t, repoMNF, "acme/mnf", map[string]any{
		"g0": map[string]any{
			"app":     "gate0-stop",
			"enabled": true,
			"options": map[string]any{"stop_err_code": "METHOD_NOT_FOUND", "stop_err_msg": "guard.stop not implemented"},
		},
	})
	cli, out, _ := newTestCLI(t, homeDir, repoMNF, `{"session_id":"s-mnf","cwd":"`+filepath.ToSlash(repoMNF)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard stop METHOD_NOT_FOUND rc=%d out=%s", rc, out.String())
	}
	res := decodeCLIJSON(t, out)
	if res["action"] != "allow" || strings.Contains(strVal(res["reason"]), "warning:") {
		t.Errorf("guard stop METHOD_NOT_FOUND = %v, want clean allow without warning", res)
	}

	// Raw APP_ERROR with "unknown:guard.stop" must NOT be silently swallowed via string matching.
	repoRaw := t.TempDir()
	writeTestProjectConfig(t, repoRaw, "acme/raw-err", map[string]any{
		"g0": map[string]any{
			"app":     "gate0-stop",
			"enabled": true,
			"options": map[string]any{"stop_err_code": "APP_ERROR", "stop_err_msg": "unknown:guard.stop"},
		},
	})
	cli, out, _ = newTestCLI(t, homeDir, repoRaw, `{"session_id":"s-raw","cwd":"`+filepath.ToSlash(repoRaw)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard stop raw APP_ERROR rc=%d out=%s", rc, out.String())
	}
	res = decodeCLIJSON(t, out)
	if res["action"] != "allow" || !strings.Contains(strVal(res["reason"]), "warning:") {
		t.Errorf("guard stop raw APP_ERROR(unknown:guard.stop) = %v, want allow with warning reason", res)
	}
}

func TestGuardDynamicWritableRootsFallbackAndBoundedTimeout(t *testing.T) {
	t.Setenv("DG_GATE0_GUARD_HELPER", "1")

	t.Run("static_ignores_worktrees_dir", func(t *testing.T) {
		cfg := &core.ProjectConfig{
			Apps: []core.AppBinding{
				{
					ID:       "ws",
					App:      "ws-app",
					Enabled:  true,
					Provides: []string{"workspace"},
					Options:  map[string]any{"worktrees_dir": "/tmp/legacy-wt"},
				},
			},
		}
		if roots := staticWritableRoots(cfg, RuntimeEnv{}); len(roots) != 0 {
			t.Errorf("staticWritableRoots returned legacy worktrees_dir: %v, want empty", roots)
		}
	})

	t.Run("queries_ws_writable_roots_when_static_empty_and_ungated", func(t *testing.T) {
		homeDir := t.TempDir()
		repo := t.TempDir()
		dynamicDir := t.TempDir()
		installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
		installGate0HelperApp(t, homeDir, "gate0-ws", []string{"workspace"})
		installGate0HelperApp(t, homeDir, "gate0-guard", []string{"guard"})
		installTestGuardManifest(t, homeDir, "harness-edit", []string{"harness"}, map[string]any{
			"mcp_tool_suffixes": []any{"edit_file"},
		})
		writeTestProjectConfig(t, repo, "acme/dyn-wr", map[string]any{
			"fg": map[string]any{"app": "fg-app", "enabled": true},
			"ws": map[string]any{
				"app":     "gate0-ws",
				"enabled": true,
				"options": map[string]any{
					"dynamic_writable_roots": []any{dynamicDir},
				},
			},
			"g0": map[string]any{
				"app":     "gate0-guard",
				"enabled": true,
				"options": map[string]any{
					"eval_action": "deny",
					"eval_reason": "dynamic-root-enforced",
				},
			},
		})

		pay := `{"tool_name":"edit_file","args":{"path":"` + filepath.ToSlash(filepath.Join(dynamicDir, "main.go")) + `"},"cwd":"` + filepath.ToSlash(repo) + `"}`
		cli, out, _ := newTestCLI(t, homeDir, repo, pay)
		if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
			t.Fatalf("guard check dynamic writable root rc=%d out=%s", rc, out.String())
		}
		res := decodeCLIJSON(t, out)
		if res["action"] != "deny" || !strings.Contains(strVal(res["reason"]), "dynamic-root-enforced") {
			t.Errorf("dynamic writable root check = %v, want deny(dynamic-root-enforced)", res)
		}
	})

	t.Run("bounded_timeout_on_slow_writable_roots", func(t *testing.T) {
		stub := &blockingWritableRootsStub{}
		roots := queryWorkspaceWritableRoots(context.Background(), stub, t.TempDir(), 20*time.Millisecond)
		if len(roots) != 0 {
			t.Errorf("queryWorkspaceWritableRoots on timeout = %v, want nil/empty", roots)
		}
		if !errors.Is(stub.ctxErr, context.DeadlineExceeded) {
			t.Errorf("stub ctx.Err() = %v, want context.DeadlineExceeded", stub.ctxErr)
		}

		origTimeout := guardWritableRootsTimeout
		guardWritableRootsTimeout = 50 * time.Millisecond
		t.Cleanup(func() { guardWritableRootsTimeout = origTimeout })

		homeDir := t.TempDir()
		repo := t.TempDir()
		outsideDir := t.TempDir()
		installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
		installGate0HelperApp(t, homeDir, "gate0-ws-slow", []string{"workspace"})
		writeTestProjectConfig(t, repo, "acme/slow-wr", map[string]any{
			"fg": map[string]any{"app": "fg-app", "enabled": true},
			"ws": map[string]any{
				"app":     "gate0-ws-slow",
				"enabled": true,
				"options": map[string]any{
					"sleep_ms": 5000,
				},
			},
		})

		pay := `{"tool_name":"edit_file","args":{"path":"` + filepath.ToSlash(filepath.Join(outsideDir, "main.go")) + `"},"cwd":"` + filepath.ToSlash(repo) + `"}`
		cli, out, _ := newTestCLI(t, homeDir, repo, pay)
		if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
			t.Fatalf("guard check slow writable root rc=%d out=%s", rc, out.String())
		}
		if res := decodeCLIJSON(t, out); res["action"] != "allow" {
			t.Errorf("guard check slow writable root = %v, want allow after timeout", res)
		}
	})
}
func TestGuardPayloadCommandKeysNotShadowedByCanonicalCommand(t *testing.T) {
	pm := map[string]any{
		"command_keys": []any{"CommandLine", "custom_cmd"},
	}

	// Canonical "command" must NOT suppress manifest-declared "CommandLine".
	_, _, _, tn, ta := extractGuardPayload(map[string]any{
		"tool_name": "run_command",
		"args": map[string]any{
			"CommandLine": "rm -rf x",
			"command":     "ls",
		},
	}, pm, nil)
	if tn != "run_command" {
		t.Fatalf("toolName = %q, want run_command", tn)
	}
	plan := core.ExtractGuardTargets(tn, ta, core.GuardTargetOptions{Cwd: t.TempDir()})
	var views []string
	for _, seg := range plan.Segments {
		parts := make([]string, len(seg.UnwrappedTokens))
		for i, tok := range seg.UnwrappedTokens {
			parts[i] = tok.Value
		}
		views = append(views, strings.Join(parts, " "))
	}
	if !slices.Contains(views, "ls") || !slices.Contains(views, "rm -rf x") {
		t.Errorf("evaluated command views = %v, want both %q and %q", views, "ls", "rm -rf x")
	}

	// Multiple manifest command_keys entries must ALL be preserved and evaluated.
	_, _, _, _, taMulti := extractGuardPayload(map[string]any{
		"tool_name": "run_command",
		"args": map[string]any{
			"CommandLine": "echo ok",
			"custom_cmd":  "rm -rf y",
		},
	}, pm, nil)
	planMulti := core.ExtractGuardTargets("run_command", taMulti, core.GuardTargetOptions{Cwd: t.TempDir()})
	var multiViews []string
	for _, seg := range planMulti.Segments {
		parts := make([]string, len(seg.UnwrappedTokens))
		for i, tok := range seg.UnwrappedTokens {
			parts[i] = tok.Value
		}
		multiViews = append(multiViews, strings.Join(parts, " "))
	}
	if !slices.Contains(multiViews, "echo ok") || !slices.Contains(multiViews, "rm -rf y") {
		t.Errorf("multi command_keys views = %v, want both %q and %q", multiViews, "echo ok", "rm -rf y")
	}

	// End-to-end guard check: canonical benign "command":"ls" cannot bypass a deny rule on "CommandLine":"rm -rf x".
	homeDir := t.TempDir()
	outsideDir := t.TempDir()
	installTestGuardManifest(t, homeDir, "harness-cmd", []string{"harness"}, map[string]any{
		"exec_tools": []any{"run_command"},
		"payload_mapping": map[string]any{
			"command_keys": []any{"CommandLine", "custom_cmd"},
		},
	})
	installDeclarativeGuardApp(t, homeDir, "block-rm", []string{"global"}, []any{
		map[string]any{
			"pattern":   `\brm\s+-rf\b`,
			"action":    "deny",
			"reason":    "rm -rf blocked",
			"exec_only": true,
		},
	})
	if _, _, err := SaveHomeConfig(homeDir, map[string]any{
		"version": 4,
		"apps":    map[string]any{"block-rm": map[string]any{}},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	pay := `{"tool_name":"run_command","args":{"CommandLine":"rm -rf x","command":"ls"},"cwd":"` + filepath.ToSlash(outsideDir) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, outsideDir, pay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check shadowed command rc=%d out=%s", rc, out.String())
	}
	res := decodeCLIJSON(t, out)
	if res["action"] != "deny" || !strings.Contains(strVal(res["reason"]), "rm -rf blocked") {
		t.Errorf("guard check shadowed CommandLine = %v, want deny(rm -rf blocked)", res)
	}
}
