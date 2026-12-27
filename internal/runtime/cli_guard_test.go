package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func installTestGuardApp(t *testing.T, homeDir, name string, sensKeys []string) {
	t.Helper()
	appDir := filepath.Join(homeDir, "apps", name)
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir guard app: %v", err)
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
	writeHash("run.sh", "#!/bin/sh\necho ok\n")
	mf := map[string]any{
		"schema": 1, "name": name, "api_version": 1, "version": "1.0.0",
		"provides": []string{"harness"}, "entrypoint": "run.sh",
		"guard": map[string]any{
			"sensitive_keys": sensKeys,
			"mutating_tools": []string{"edit_file", "write_file"},
			"payload_mapping": map[string]any{
				"command_keys": []any{"CommandLine"},
				"path_keys":    []any{"Path"},
			},
			"mcp_wrappers": []any{
				map[string]any{
					"tool":      "call_mcp_tool",
					"name_keys": []any{"ToolName", "tool_name", "name"},
					"args_keys": []any{"Arguments", "arguments"},
				},
			},
		},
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
			"installed_at": "2026-12-16T00:00:00Z", "api_version": 1, "kind": "script",
			"entrypoint": "run.sh", "files": files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}
}

func TestRunGuardCheckLayersRewriteAndCrossRepo(t *testing.T) {
	homeDir := t.TempDir()
	repoA := t.TempDir()
	repoB := t.TempDir()
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	installTestGuardApp(t, homeDir, "harness-app", []string{"secret_tok"})
	installDeclarativeBarrierApp(t, homeDir, "host-barrier", []string{"global", "project"}, []string{"host_checkout_write"})
	writeTestProjectConfig(t, repoB, "owner/repo-b", map[string]any{
		"fg":           map[string]any{"app": "fg-app", "enabled": true},
		"host-barrier": map[string]any{"enabled": true},
	})

	// Missing tool_name returns deny.
	cli, out, _ := newTestCLI(t, homeDir, repoA, `{}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check empty rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "deny" {
		t.Errorf("missing tool_name = %v, want deny", m)
	}

	// Global sensitive_keys from installed app blocks sensitive argument even in unconfigured repoA.
	sensPay := `{"tool_name":"read_file","args":{"secret_tok":"leaked"},"cwd":"` + filepath.ToSlash(repoA) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repoA, sensPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check sensitive rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "deny" {
		t.Errorf("sensitive key = %v, want deny", m)
	}

	// Read-only tool on fast path is allowed without workspace status.
	roPay := `{"tool_name":"read_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repoB, "README.md")) + `"},"cwd":"` + filepath.ToSlash(repoB) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repoB, roPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check ro rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "allow" {
		t.Errorf("read_file = %v, want allow", m)
	}

	// A-07 cross-repo: cwd is unconfigured repoA, target file is inside configured repoB -> denied by Layer B host barrier.
	crossPay := `{"tool_name":"edit_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repoB, "main.go")) + `"},"cwd":"` + filepath.ToSlash(repoA) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repoA, crossPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check cross-repo rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "deny" {
		t.Errorf("cross-repo host edit = %v, want deny", m)
	}

	// Rewrite forwarding: MCP gate_merge without session rewrites to inject root_session_id.
	rwPay := `{"session_id":"child-1","root_session_id":"root-42","tool_name":"call_mcp_tool","args":{"ToolName":"gate_merge","Arguments":{"pr":5,"project_root":"` + filepath.ToSlash(repoB) + `"}},"cwd":"` + filepath.ToSlash(repoB) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repoB, rwPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check rewrite rc=%d out=%s", rc, out.String())
	}
	rwRes := decodeCLIJSON(t, out)
	if rwRes["action"] != "rewrite" {
		t.Fatalf("expected rewrite action, got %v", rwRes)
	}
	if rwa, ok := rwRes["rewritten_args"].(map[string]any); !ok || rwa["session"] != "root-42" {
		t.Errorf("expected rewritten_args.session=root-42, got %v", rwRes)
	}

	// resolve-root reports layer_b for repoB and layer_a_only for repoA.
	cli, out, _ = newTestCLI(t, homeDir, repoB, `{"tool_name":"read_file","args":{},"cwd":"`+filepath.ToSlash(repoB)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"resolve-root", "--stdin-json"}); rc != 0 {
		t.Fatalf("resolve-root rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["mode"] != "layer_b" {
		t.Errorf("resolve-root(repoB) = %v, want layer_b", m)
	}
}

func TestRunGuardStopFastPathAndRetries(t *testing.T) {
	homeDir := t.TempDir()
	unconfDir := t.TempDir()

	// A-04 fast path: unconfigured dir returns allow immediately.
	cli, out, _ := newTestCLI(t, homeDir, unconfDir, `{"session_id":"s1","cwd":"`+filepath.ToSlash(unconfDir)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard stop fast rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "allow" {
		t.Errorf("guard stop fast = %v, want allow", m)
	}


}

func TestRunMCPCLIModeSeparationAndJSONRPC(t *testing.T) {
	homeDir := t.TempDir()
	projRoot := t.TempDir()
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	writeTestProjectConfig(t, projRoot, "owner/repo", map[string]any{
		"fg": map[string]any{"app": "fg-app", "enabled": true},
	})

	// Invalid mode returns exit code 1.
	cli, _, _ := newTestCLI(t, homeDir, projRoot, "")
	if rc := RunMCPCLI(context.Background(), cli, []string{"--mode", "bad"}); rc != 1 {
		t.Errorf("invalid --mode rc=%d, want 1", rc)
	}

	// RO mode serves initialize + tools/list + gate_config_get over JSON-RPC stdio.
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gate_config_get","arguments":{"project_root":"` + filepath.ToSlash(projRoot) + `"}}}`,
	}, "\n") + "\n"
	cli, out, _ := newTestCLI(t, homeDir, projRoot, in)
	if rc := RunMCPCLI(context.Background(), cli, []string{"--mode", "ro", "--project-root", projRoot}); rc != 0 {
		t.Fatalf("RunMCPCLI(ro) rc=%d out=%s", rc, out.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC lines, got %d: %s", len(lines), out.String())
	}
	if !strings.Contains(lines[1], `"pr_gate_status"`) || strings.Contains(lines[1], `"gate_merge"`) {
		t.Errorf("ro tools/list unexpected: %s", lines[1])
	}
	if !strings.Contains(lines[2], `"owner/repo"`) {
		t.Errorf("gate_config_get unexpected: %s", lines[2])
	}
}

func TestRunGuardWorktreeWritableRootFromWorkspaceApp(t *testing.T) {
	homeDir := t.TempDir()
	projRoot := t.TempDir()
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	installTestApp(t, homeDir, "ws-app", []string{"workspace"}, "", "")
	installTestGuardApp(t, homeDir, "harness-app", []string{"secret_tok"})
	writeTestProjectConfig(t, projRoot, "owner/repo", map[string]any{
		"fg": map[string]any{"app": "fg-app", "enabled": true},
		"ws": map[string]any{"app": "ws-app", "enabled": true, "options": map[string]any{"writable_roots": []any{".worktrees"}}},
	})

	wtPath := filepath.Join(projRoot, ".worktrees", "ws-1", "main.go")
	wtPay := `{"tool_name":"edit_file","args":{"Path":"` + filepath.ToSlash(wtPath) + `"},"cwd":"` + filepath.ToSlash(projRoot) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, projRoot, wtPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check worktree rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "allow" {
		t.Errorf("worktree edit = %v, want allow inside writable root", m)
	}
}

func TestRunGuardStopWarnsOnAppFailureAndEvaluatesDistinctBindings(t *testing.T) {
	homeDir := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	// Case 1: Broken/crashing stop guard emits warning in allow reason instead of "clean".
	badRepo := t.TempDir()
	installTestApp(t, homeDir, "broken-stop-guard", []string{"guard"}, "", "")
	writeTestProjectConfig(t, badRepo, "owner/bad-stop", map[string]any{
		"broken": map[string]any{"app": "broken-stop-guard", "enabled": true},
	})
	cli, out, _ := newTestCLI(t, homeDir, badRepo, `{"session_id":"s-bad","cwd":"`+filepath.ToSlash(badRepo)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard stop broken app rc=%d out=%s", rc, out.String())
	}
	badRes := decodeCLIJSON(t, out)
	if badRes["action"] != "allow" || !strings.Contains(strVal(badRes["reason"]), "warning:") {
		t.Errorf("guard stop broken app = %v, want allow with warning reason", badRes)
	}

	// Case 2: Global binding with stop_action=allow and project binding of the same app with stop_action=deny must return deny.
	sameAppRepo := t.TempDir()
	installS10HelperApp(t, homeDir, "shared-stop-app", []string{"guard"})
	if _, _, err := SaveHomeConfig(homeDir, map[string]any{
		"version": 4,
		"apps": map[string]any{
			"global-stop": map[string]any{
				"app":     "shared-stop-app",
				"enabled": true,
				"options": map[string]any{"stop_action": "allow", "stop_reason": "global-ok"},
			},
		},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}
	writeTestProjectConfig(t, sameAppRepo, "owner/shared-stop", map[string]any{
		"proj-stop": map[string]any{
			"app":     "shared-stop-app",
			"enabled": true,
			"options": map[string]any{"stop_action": "deny", "stop_reason": "project-denied"},
		},
	})
	cli, out, _ = newTestCLI(t, homeDir, sameAppRepo, `{"session_id":"s-both","cwd":"`+filepath.ToSlash(sameAppRepo)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard stop global+project rc=%d out=%s", rc, out.String())
	}
	bothRes := decodeCLIJSON(t, out)
	if bothRes["action"] != "deny" || !strings.Contains(strVal(bothRes["reason"]), "project-denied") {
		t.Errorf("guard stop global allow + project deny = %v, want deny with project-denied", bothRes)
	}
}

func installTestGuardManifest(t *testing.T, homeDir, name string, provides []string, guardSpec map[string]any) {
	t.Helper()
	appDir := filepath.Join(homeDir, "apps", name)
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir guard manifest app: %v", err)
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
	writeHash("run.sh", "#!/bin/sh\necho ok\n")
	mf := map[string]any{
		"schema": 1, "name": name, "api_version": 1, "version": "1.0.0",
		"provides": provides, "entrypoint": "run.sh",
		"guard": guardSpec,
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
			"installed_at": "2026-12-18T00:00:00Z", "api_version": 1, "kind": "script",
			"entrypoint": "run.sh", "files": files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}
}

func TestRunGuardPayloadMappingNestedToolCallAndArgs(t *testing.T) {
	homeDir := t.TempDir()
	repoA := t.TempDir()
	repoB := t.TempDir()
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	installDeclarativeBarrierApp(t, homeDir, "host-barrier", []string{"global", "project"}, []string{"host_checkout_write"})
	writeTestProjectConfig(t, repoB, "owner/repo-b", map[string]any{
		"fg":           map[string]any{"app": "fg-app", "enabled": true},
		"host-barrier": map[string]any{"enabled": true},
	})
	installTestGuardManifest(t, homeDir, "harness-nested", []string{"harness"}, map[string]any{
		"mutating_tools": []string{"edit_file", "write_file"},
		"payload_mapping": map[string]any{
			"tool_call":           "toolCall",
			"tool_call_name_key":  "name",
			"tool_call_args_key":  "args",
			"session_id_key":      "conversation_id",
			"root_session_id_key": "root_conversation_id",
			"command_key":         "cmd_str",
			"path_key":            "target_file",
			"workspace_id_key":    "slot_ref",
		},
	})

	// Nested toolCall payload with read-only git status returns allow, not missing tool_name.
	allowPay := `{"toolCall":{"name":"run_command","args":{"CommandLine":"git status"}},"session_id":"s1","root_session_id":"r1","is_coordinator":false,"project_root":"` + filepath.ToSlash(repoB) + `","home_dir":"` + filepath.ToSlash(homeDir) + `","state_dir":"` + filepath.ToSlash(filepath.Join(homeDir, "state")) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repoB, allowPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check nested allow rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "allow" {
		t.Fatalf("nested git status = %v, want allow", m)
	}

	// Nested toolCall with custom command_key normalizes command and denies protected push.
	denyCmdPay := `{"toolCall":{"name":"run_command","args":{"cmd_str":"git push origin main"}},"cwd":"` + filepath.ToSlash(repoB) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repoB, denyCmdPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check nested cmd rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "deny" {
		t.Errorf("nested custom command_key push = %v, want deny", m)
	}

	// Nested toolCall with custom path_key resolves target root in resolve-root and denies cross-repo edit.
	targetPath := filepath.ToSlash(filepath.Join(repoB, "pkg.go"))
	pathPay := `{"toolCall":{"name":"edit_file","args":{"target_file":"` + targetPath + `"}},"cwd":"` + filepath.ToSlash(repoA) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repoA, pathPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"resolve-root", "--stdin-json"}); rc != 0 {
		t.Fatalf("resolve-root nested rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["mode"] != "layer_b" {
		t.Errorf("resolve-root nested custom path_key = %v, want layer_b", m)
	}
	cli, out, _ = newTestCLI(t, homeDir, repoA, pathPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check nested path rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "deny" {
		t.Errorf("nested cross-repo edit = %v, want deny", m)
	}

	// guard stop --stdin-json extracts aliased session_id/root_session_id keys and dispatches guard.stop RPC.
	stopRepo := t.TempDir()
	installS10HelperApp(t, homeDir, "s10-alias-stop", []string{"guard"})
	writeTestProjectConfig(t, stopRepo, "owner/stop-alias", map[string]any{
		"sg": map[string]any{"app": "s10-alias-stop", "enabled": true, "options": map[string]any{"stop_action": "deny", "stop_reason": "alias-stop"}},
	})
	stopPay := `{"conversation_id":"child-s","root_conversation_id":"root-s","cwd":"` + filepath.ToSlash(stopRepo) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, stopRepo, stopPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard stop alias rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "deny" {
		t.Errorf("guard stop alias = %v, want deny", m)
	}
}

func TestRunGuardPayloadMappingObjectFormMCPWrapperAndResponseMapping(t *testing.T) {
	homeDir := t.TempDir()
	repo := t.TempDir()
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	writeTestProjectConfig(t, repo, "owner/repo", map[string]any{
		"fg": map[string]any{"app": "fg-app", "enabled": true},
	})

	// Two manifests verify recursive deep-merge of payload_mapping and flat response_mapping.
	installTestGuardManifest(t, homeDir, "harness-a", []string{"harness"}, map[string]any{
		"payload_mapping": map[string]any{
			"tool_call": map[string]any{
				"keys":      []string{"toolCall"},
				"name_keys": []string{"tool"},
				"args_keys": []string{"input"},
			},
			"mcp_wrapper": map[string]any{
				"tool":     "invoke_mcp",
				"name_key": "fn",
				"args_key": "payload",
			},
		},
		"response_mapping": map[string]any{
			"allow":      "approve",
			"deny":       "block",
			"rewrite":    "modify",
			"stop_allow": "pass",
			"stop_deny":  "halt",
		},
	})
	installTestGuardManifest(t, homeDir, "harness-b", []string{"harness"}, map[string]any{
		"payload_mapping": map[string]any{
			"tool_call": map[string]any{
				"keys": []string{"call"},
			},
			"workspace_id_keys": []string{"ws_ref"},
		},
	})

	// App-1 object-form toolCall + mcp_wrapper with JSON-string payload unwraps gate_merge and rewrites session.
	innerJSON := `{\"pr\":7,\"project_root\":\"` + filepath.ToSlash(repo) + `\"}`
	mcpPay := `{"session_id":"child-7","root_session_id":"root-7","toolCall":{"tool":"invoke_mcp","input":{"fn":"gate_merge","payload":"` + innerJSON + `"}},"cwd":"` + filepath.ToSlash(repo) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repo, mcpPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check mcp_wrapper rc=%d out=%s", rc, out.String())
	}
	res := decodeCLIJSON(t, out)
	if res["action"] != "rewrite" || res["decision"] != "modify" {
		t.Fatalf("mcp_wrapper decision = %v, want action=rewrite decision=modify", res)
	}
	if rwa, ok := res["rewritten_args"].(map[string]any); !ok || rwa["session"] != "root-7" {
		t.Errorf("mcp_wrapper rewritten_args = %v, want session=root-7", res)
	}

	// Merged App-2 tool_call key ("call") also works with flat response_mapping allow->approve.
	callPay := `{"call":{"tool":"read_file","input":{"Path":"` + filepath.ToSlash(filepath.Join(repo, "README.md")) + `"}},"cwd":"` + filepath.ToSlash(repo) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repo, callPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check merged call rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "allow" || m["decision"] != "approve" {
		t.Errorf("merged call decision = %v, want action=allow decision=approve", m)
	}

	// Missing tool_name maps deny -> block via flat response_mapping.
	cli, out, _ = newTestCLI(t, homeDir, repo, `{}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check empty rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "deny" || m["decision"] != "block" {
		t.Errorf("empty payload decision = %v, want action=deny decision=block", m)
	}

	// Flat stop_* response_mapping maps stop allow->pass and deny->halt.
	cli, out, _ = newTestCLI(t, homeDir, t.TempDir(), `{"session_id":"s-flat"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard stop flat allow rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "allow" || m["decision"] != "pass" {
		t.Errorf("stop flat allow = %v, want action=allow decision=pass", m)
	}
	flatStopRepo := t.TempDir()
	installS10HelperApp(t, homeDir, "s10-flat-stop", []string{"guard"})
	writeTestProjectConfig(t, flatStopRepo, "owner/flat-stop", map[string]any{
		"sg": map[string]any{"app": "s10-flat-stop", "enabled": true, "options": map[string]any{"stop_action": "deny", "stop_reason": "flat-stop"}},
	})
	evPay := `{"session_id":"s-flat-2","cwd":"` + filepath.ToSlash(flatStopRepo) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, flatStopRepo, evPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard stop flat deny rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "deny" || m["decision"] != "halt" {
		t.Errorf("stop flat deny = %v, want action=deny decision=halt", m)
	}
}

func TestRunGuardCLIStripsUTF8BOMFromStdin(t *testing.T) {
	const bom = "\xef\xbb\xbf"
	homeDir := t.TempDir()
	repo := t.TempDir()
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	writeTestProjectConfig(t, repo, "owner/repo", map[string]any{
		"fg": map[string]any{"app": "fg-app", "enabled": true},
	})

	// guard check with leading UTF-8 BOM parses JSON and allows read_file.
	checkPay := bom + `{"tool_name":"read_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repo, "README.md")) + `"},"cwd":"` + filepath.ToSlash(repo) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repo, checkPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check with BOM rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "allow" {
		t.Errorf("guard check with BOM = %v, want allow", m)
	}

	// guard resolve-root with leading UTF-8 BOM resolves layer_b.
	rrPay := bom + `{"tool_name":"read_file","args":{},"cwd":"` + filepath.ToSlash(repo) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repo, rrPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"resolve-root", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard resolve-root with BOM rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["mode"] != "layer_b" {
		t.Errorf("guard resolve-root with BOM = %v, want layer_b", m)
	}

	// guard stop with leading UTF-8 BOM parses JSON and allows unconfigured dir.
	unconfDir := t.TempDir()
	stopPay := bom + `{"session_id":"s-bom","cwd":"` + filepath.ToSlash(unconfDir) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, unconfDir, stopPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard stop with BOM rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "allow" {
		t.Errorf("guard stop with BOM = %v, want allow", m)
	}

	// BOM followed only by whitespace behaves as empty payload (deny: missing tool_name, not parse error).
	cli, out, _ = newTestCLI(t, homeDir, repo, bom+"  \n")
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check BOM+whitespace rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "deny" {
		t.Errorf("guard check BOM+whitespace = %v, want deny", m)
	}
}

func TestRunGuardAntigravityGoldenNestedResponseMappingAndBOM(t *testing.T) {
	const bom = "\xef\xbb\xbf"
	rawManifest, err := os.ReadFile(filepath.Join("testdata", "antigravity_app.json"))
	if err != nil {
		t.Fatalf("read golden antigravity manifest: %v", err)
	}
	var mf map[string]any
	if err := json.Unmarshal(rawManifest, &mf); err != nil {
		t.Fatalf("unmarshal golden antigravity manifest: %v", err)
	}
	guardSpec, ok := mf["guard"].(map[string]any)
	if !ok {
		t.Fatalf("golden antigravity manifest missing guard object")
	}

	homeDir := t.TempDir()
	repo := t.TempDir()
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	installDeclarativeBarrierApp(t, homeDir, "engine-self-protection", []string{"global"}, []string{"engine_perimeter"})
	installDeclarativeBarrierApp(t, homeDir, "host-barrier", []string{"global", "project"}, []string{"host_checkout_write"})
	if _, _, err := SaveHomeConfig(homeDir, map[string]any{
		"version": 4,
		"apps":    map[string]any{"engine-self-protection": map[string]any{"enabled": true}},
	}); err != nil {
		t.Fatalf("SaveHomeConfig(esp): %v", err)
	}
	writeTestProjectConfig(t, repo, "owner/repo", map[string]any{
		"fg":           map[string]any{"app": "fg-app", "enabled": true},
		"host-barrier": map[string]any{"enabled": true},
	})
	installTestGuardManifest(t, homeDir, "antigravity", []string{"harness", "guard"}, guardSpec)

	// Nested check.ask maps ask -> force_ask for both plain JSON and UTF-8 BOM stdin.
	askPay := `{"conversationId":"conv-1","toolCall":{"name":"run_command","args":{"CommandLine":"delivery-gate app install demo-app"}},"cwd":"` + filepath.ToSlash(repo) + `"}`
	for _, tc := range []struct {
		name   string
		prefix string
	}{
		{name: "plain", prefix: ""},
		{name: "utf8-bom", prefix: bom},
	} {
		cli, out, _ := newTestCLI(t, homeDir, repo, tc.prefix+askPay)
		if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
			t.Fatalf("guard check ask (%s) rc=%d out=%s", tc.name, rc, out.String())
		}
		res := decodeCLIJSON(t, out)
		if res["action"] != "ask" || res["decision"] != "force_ask" {
			t.Errorf("guard check ask (%s) = %v, want action=ask decision=force_ask", tc.name, res)
		}
	}

	// Unmapped nested check actions (allow, deny, rewrite) pass through unchanged.
	allowPay := `{"conversationId":"conv-1","toolCall":{"name":"read_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repo, "README.md")) + `"}},"cwd":"` + filepath.ToSlash(repo) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repo, allowPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check allow rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] != "allow" || res["decision"] != "allow" {
		t.Errorf("guard check allow = %v, want action=allow decision=allow", res)
	}

	denyPay := `{"conversationId":"conv-1","toolCall":{"name":"write_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repo, ".agents", "rules", "dg-test.md")) + `"}},"cwd":"` + filepath.ToSlash(repo) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repo, denyPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check deny rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] != "deny" || res["decision"] != "deny" {
		t.Errorf("guard check deny = %v, want action=deny decision=deny", res)
	}

	rewritePay := `{"conversationId":"child-9","root_session_id":"root-9","toolCall":{"name":"call_mcp_tool","args":{"ToolName":"gate_merge","Arguments":{"pr":7,"project_root":"` + filepath.ToSlash(repo) + `"}}},"cwd":"` + filepath.ToSlash(repo) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repo, rewritePay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check rewrite rc=%d out=%s", rc, out.String())
	}
	rwRes := decodeCLIJSON(t, out)
	if rwRes["action"] != "rewrite" || rwRes["decision"] != "rewrite" {
		t.Errorf("guard check rewrite = %v, want action=rewrite decision=rewrite", rwRes)
	}
	if rwa, ok := rwRes["rewritten_args"].(map[string]any); !ok || rwa["session"] != "root-9" {
		t.Errorf("guard check rewrite rewritten_args = %v, want session=root-9", rwRes)
	}

	// Nested stop.deny maps deny -> continue and stop.allow maps allow -> allow, including with UTF-8 BOM.
	agStopRepo := t.TempDir()
	installS10HelperApp(t, homeDir, "s10-ag-stop", []string{"guard"})
	writeTestProjectConfig(t, agStopRepo, "owner/ag-stop", map[string]any{
		"sg": map[string]any{"app": "s10-ag-stop", "enabled": true, "options": map[string]any{"stop_action": "deny", "stop_reason": "ag-stop"}},
	})
	for _, tc := range []struct {
		name   string
		prefix string
	}{
		{name: "plain", prefix: ""},
		{name: "utf8-bom", prefix: bom},
	} {
		stopDenyPay := `{"conversationId":"s-ag-deny-` + tc.name + `","cwd":"` + filepath.ToSlash(agStopRepo) + `"}`
		cli, out, _ = newTestCLI(t, homeDir, agStopRepo, tc.prefix+stopDenyPay)
		if rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"}); rc != 0 {
			t.Fatalf("guard stop deny (%s) rc=%d out=%s", tc.name, rc, out.String())
		}
		if res := decodeCLIJSON(t, out); res["action"] != "deny" || res["decision"] != "continue" {
			t.Errorf("guard stop deny (%s) = %v, want action=deny decision=continue", tc.name, res)
		}
	}

	cli, out, _ = newTestCLI(t, homeDir, t.TempDir(), bom+`{"conversationId":"s-ag-allow"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard stop allow rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] != "allow" || res["decision"] != "allow" {
		t.Errorf("guard stop allow = %v, want action=allow decision=allow", res)
	}
}

func TestRunGuardCoordinatorExternalPathAllowedAndRepoPathDenied(t *testing.T) {
	homeDir := t.TempDir()
	repo := t.TempDir()
	outside := filepath.Join(t.TempDir(), "brain")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatalf("mkdir outside: %v", err)
	}
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	installTestGuardApp(t, homeDir, "harness-app", []string{"secret_tok"})
	installDeclarativeBarrierApp(t, homeDir, "coordinator-barrier", []string{"global", "project"}, []string{"coordinator_mutating_tools"})
	writeTestProjectConfig(t, repo, "owner/repo", map[string]any{
		"fg":                  map[string]any{"app": "fg-app", "enabled": true},
		"coordinator-barrier": map[string]any{"enabled": true},
	})

	outsidePay := `{"session_id":"coord-1","is_coordinator":true,"tool_name":"write_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(outside, "plan.md")) + `"},"cwd":"` + filepath.ToSlash(repo) + `","project_root":"` + filepath.ToSlash(repo) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repo, outsidePay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check coordinator external path rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "allow" {
		t.Errorf("coordinator write_file external path = %v, want action=allow", m)
	}

	insidePay := `{"session_id":"coord-1","is_coordinator":true,"tool_name":"write_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repo, "app.go")) + `"},"cwd":"` + filepath.ToSlash(repo) + `","project_root":"` + filepath.ToSlash(repo) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repo, insidePay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check coordinator repo path rc=%d out=%s", rc, out.String())
	}
	res := decodeCLIJSON(t, out)
	if res["action"] != "deny" || !strings.Contains(strVal(res["reason"]), "coordinator barrier") {
		t.Errorf("coordinator write_file repo path = %v, want action=deny with coordinator barrier", res)
	}
}

func TestRunGuardDeclarativeROToolsAndMCPWrappers(t *testing.T) {
	homeDir := t.TempDir()
	repo := t.TempDir()
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	writeTestProjectConfig(t, repo, "owner/repo", map[string]any{
		"fg": map[string]any{"app": "fg-app", "enabled": true},
	})
	installTestGuardManifest(t, homeDir, "harness-custom", []string{"harness"}, map[string]any{
		"ro_tools":        []any{"custom_read"},
		"read_only_tools": []any{"legacy_read"},
		"mcp_wrappers": []any{
			map[string]any{
				"tool":      "invoke_mcp",
				"name_keys": []any{"mcp_name"},
				"args_keys": []any{"mcp_args"},
			},
		},
	})

	gm, err := loadGlobalGuardMeta(homeDir, false)
	if err != nil {
		t.Fatalf("loadGlobalGuardMeta: %v", err)
	}
	foundCustom, foundLegacy := false, false
	for _, rt := range gm.readOnlyTools {
		if rt == "custom_read" {
			foundCustom = true
		}
		if rt == "legacy_read" {
			foundLegacy = true
		}
	}
	if !foundCustom || !foundLegacy {
		t.Errorf("gm.readOnlyTools = %v, want both custom_read and legacy_read", gm.readOnlyTools)
	}

	rwPay := `{"session_id":"child-1","root_session_id":"root-42","tool_name":"invoke_mcp","args":{"mcp_name":"gate_merge","mcp_args":{"pr":5,"project_root":"` + filepath.ToSlash(repo) + `"}},"cwd":"` + filepath.ToSlash(repo) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repo, rwPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check custom wrapper rc=%d out=%s", rc, out.String())
	}
	rwRes := decodeCLIJSON(t, out)
	if rwRes["action"] != "rewrite" {
		t.Fatalf("custom wrapper gate_merge = %v, want rewrite", rwRes)
	}
	if rwa, ok := rwRes["rewritten_args"].(map[string]any); !ok || rwa["session"] != "root-42" {
		t.Errorf("custom wrapper rewritten_args = %v, want session=root-42", rwRes)
	}
}

func installDeclarativeBarrierApp(t *testing.T, homeDir, name string, scopes, barriers []string) {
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
	mf := map[string]any{
		"schema": 1, "name": name, "api_version": 1, "version": "1.0.0",
		"provides": []string{"guard"}, "scopes": scopes,
		"guard": map[string]any{"barriers": barriers},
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

func TestRunGuardGlobalPriorityDedupAndBarriers(t *testing.T) {
	t.Run("global_priority_dedup_by_canonical_app", func(t *testing.T) {
		homeDir := t.TempDir()
		repoDir := t.TempDir()
		countFile := filepath.Join(t.TempDir(), "count.txt")
		t.Setenv("DG_GLOBAL_GUARD_HELPER", "1")
		t.Setenv("DG_GLOBAL_GUARD_COUNT_FILE", countFile)

		installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
		installSubprocessGuardApp(t, homeDir, "sub-guard", []string{"global", "project"})
		installSubprocessGuardApp(t, homeDir, "proj-extra-guard", []string{"project"})

		if _, _, err := SaveHomeConfig(homeDir, map[string]any{
			"version": 4,
			"apps": map[string]any{
				"sub-guard": map[string]any{
					"enabled": true,
					"options": map[string]any{"action": "deny", "reason": "global-wins"},
				},
			},
		}); err != nil {
			t.Fatalf("SaveHomeConfig: %v", err)
		}

		// Project defines the same canonical app under a different binding ID with different (weaker) options.
		writeTestProjectConfig(t, repoDir, "acme/demo", map[string]any{
			"fg": map[string]any{"app": "fg-app", "enabled": true},
			"proj-sub-alias": map[string]any{
				"app":     "sub-guard",
				"enabled": true,
				"options": map[string]any{"action": "allow", "reason": "project-weaken"},
			},
		})

		pay := `{"tool_name":"run_command","args":{"CommandLine":"git status"},"cwd":"` + filepath.ToSlash(repoDir) + `"}`
		cli, out, _ := newTestCLI(t, homeDir, repoDir, pay)
		if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
			t.Fatalf("guard check rc=%d out=%s", rc, out.String())
		}
		res := decodeCLIJSON(t, out)
		if res["action"] != "deny" || !strings.Contains(strVal(res["reason"]), "global-wins") {
			t.Fatalf("global priority dedup result = %v, want deny(global-wins)", res)
		}
		cntBytes, err := os.ReadFile(countFile)
		if err != nil {
			t.Fatalf("read countFile: %v", err)
		}
		if got := strings.TrimSpace(string(cntBytes)); got != "1" {
			t.Fatalf("sub-guard invocation count = %q, want 1 (deduplicated by canonical b.App)", got)
		}

		// Separate project-only guard still runs when global guard allows.
		_ = os.Remove(countFile)
		if _, _, err := SaveHomeConfig(homeDir, map[string]any{
			"version": 4,
			"apps": map[string]any{
				"sub-guard": map[string]any{
					"enabled": true,
					"options": map[string]any{"action": "allow", "reason": "global-allow"},
				},
			},
		}); err != nil {
			t.Fatalf("SaveHomeConfig(allow): %v", err)
		}
		writeTestProjectConfig(t, repoDir, "acme/demo", map[string]any{
			"fg":               map[string]any{"app": "fg-app", "enabled": true},
			"sub-guard":        map[string]any{"enabled": true, "options": map[string]any{"action": "deny", "reason": "project-dup"}},
			"proj-extra-guard": map[string]any{"enabled": true, "options": map[string]any{"action": "ask", "reason": "proj-extra-ask"}},
		})
		cli, out, _ = newTestCLI(t, homeDir, repoDir, pay)
		if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
			t.Fatalf("guard check extra rc=%d out=%s", rc, out.String())
		}
		res = decodeCLIJSON(t, out)
		if res["action"] != "ask" || !strings.Contains(strVal(res["reason"]), "proj-extra-ask") {
			t.Fatalf("project-only guard with global dedup = %v, want ask(proj-extra-ask)", res)
		}
	})

	t.Run("engine_perimeter_declarative_and_fallback", func(t *testing.T) {
		// Without engine-self-protection installed, EnginePerimeter is inactive in v4 (no transitional fallback).
		homeNoESP := t.TempDir()
		repoNoESP := t.TempDir()
		installTestApp(t, homeNoESP, "fg-app", []string{"forge"}, "", "")
		writeTestProjectConfig(t, repoNoESP, "acme/demo", map[string]any{
			"fg": map[string]any{"app": "fg-app", "enabled": true},
		})
		cliPay := `{"tool_name":"run_command","args":{"CommandLine":"delivery-gate config set x 1"},"cwd":"` + filepath.ToSlash(repoNoESP) + `"}`
		cli, out, _ := newTestCLI(t, homeNoESP, repoNoESP, cliPay)
		if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
			t.Fatalf("guard check no-esp rc=%d out=%s", rc, out.String())
		}
		if res := decodeCLIJSON(t, out); res["action"] != "allow" {
			t.Fatalf("without engine-self-protection = %v, want allow", res)
		}

		// With engine-self-protection installed and explicitly disabled globally, EnginePerimeter is bypassed.
		homeWithESP := t.TempDir()
		repoWithESP := t.TempDir()
		installTestApp(t, homeWithESP, "fg-app", []string{"forge"}, "", "")
		installTestGuardApp(t, homeWithESP, "harness-esp", []string{"secret_tok"})
		installDeclarativeBarrierApp(t, homeWithESP, "engine-self-protection", []string{"global"}, []string{"engine_perimeter"})
		writeTestProjectConfig(t, repoWithESP, "acme/demo", map[string]any{
			"fg": map[string]any{"app": "fg-app", "enabled": true},
		})
		if _, _, err := SaveHomeConfig(homeWithESP, map[string]any{
			"version": 4,
			"apps": map[string]any{
				"engine-self-protection": map[string]any{"enabled": false},
			},
		}); err != nil {
			t.Fatalf("SaveHomeConfig(disable esp): %v", err)
		}

		cliPayESP := `{"tool_name":"run_command","args":{"CommandLine":"delivery-gate config set x 1"},"cwd":"` + filepath.ToSlash(repoWithESP) + `"}`
		cli, out, _ = newTestCLI(t, homeWithESP, repoWithESP, cliPayESP)
		if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
			t.Fatalf("guard check esp-disabled rc=%d out=%s", rc, out.String())
		}
		if res := decodeCLIJSON(t, out); res["action"] != "allow" {
			t.Fatalf("engine-self-protection disabled config set = %v, want allow", res)
		}

		envPay := `{"tool_name":"read_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repoWithESP, ".delivery-gate", ".env")) + `"},"cwd":"` + filepath.ToSlash(repoWithESP) + `"}`
		cli, out, _ = newTestCLI(t, homeWithESP, repoWithESP, envPay)
		if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
			t.Fatalf("guard check esp-disabled env rc=%d out=%s", rc, out.String())
		}
		if res := decodeCLIJSON(t, out); res["action"] != "allow" {
			t.Fatalf("engine-self-protection disabled .env read = %v, want allow", res)
		}

		// Re-enabling engine-self-protection restores EnginePerimeter enforcement.
		if _, _, err := SaveHomeConfig(homeWithESP, map[string]any{
			"version": 4,
			"apps": map[string]any{
				"engine-self-protection": map[string]any{"enabled": true},
			},
		}); err != nil {
			t.Fatalf("SaveHomeConfig(enable esp): %v", err)
		}
		cli, out, _ = newTestCLI(t, homeWithESP, repoWithESP, cliPayESP)
		if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
			t.Fatalf("guard check esp-enabled rc=%d out=%s", rc, out.String())
		}
		if res := decodeCLIJSON(t, out); res["action"] != "ask" {
			t.Fatalf("engine-self-protection enabled config set = %v, want ask", res)
		}
	})
}

func TestRunGuardCheckFailsClosedOnInvalidOrV3ProjectConfig(t *testing.T) {
	homeDir := t.TempDir()
	repoDir := t.TempDir()

	installTestApp(t, homeDir, "github", []string{"forge"}, "", "")
	installDeclarativeBarrierApp(t, homeDir, "host-barrier", []string{"global", "project"}, []string{"host_checkout_write"})
	installTestGuardManifest(t, homeDir, "harness-exec", []string{"harness"}, map[string]any{
		"exec_tools":     []any{"run_command"},
		"mutating_tools": []any{"write_file", "edit_file"},
	})
	if _, _, err := SaveHomeConfig(homeDir, map[string]any{
		"version": 4,
		"apps":    map[string]any{"host-barrier": map[string]any{"enabled": true}},
	}); err != nil {
		t.Fatalf("SaveHomeConfig v4: %v", err)
	}

	dgDir := filepath.Join(repoDir, ".delivery-gate")
	if err := os.MkdirAll(dgDir, 0o755); err != nil {
		t.Fatalf("mkdir .delivery-gate: %v", err)
	}
	v3Cfg := `{"version":3,"kind":"repo","repo":"acme/demo","default_branch":"main","apps":{"github":{}}}`
	if err := os.WriteFile(filepath.Join(dgDir, "config.json"), []byte(v3Cfg), 0o600); err != nil {
		t.Fatalf("write v3 config.json: %v", err)
	}

	writePay := `{"session_id":"s-v3","tool_name":"write_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repoDir, "main.go")) + `","Content":"package main\n"},"cwd":"` + filepath.ToSlash(repoDir) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repoDir, writePay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check v3 project config rc=%d out=%s", rc, out.String())
	}
	res := decodeCLIJSON(t, out)
	if res["action"] != "deny" {
		t.Fatalf("v3 project config write_file = %v, want deny", res)
	}
	if !strings.Contains(strings.ToLower(strVal(res["reason"])), "unsupported config version 3") {
		t.Fatalf("v3 project config reason = %q, want unsupported config version 3", strVal(res["reason"]))
	}
}

func TestEvaluateShellGuardPopulatesGitHeadBranch(t *testing.T) {
	homeDir := t.TempDir()
	repoDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Test User")
	runGit("config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatalf("write README.md: %v", err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "init")

	captureFile := filepath.Join(t.TempDir(), "shell-branch-params.json")
	t.Setenv("DG_S2_MODE", "guard-echo")
	t.Setenv("DG_S2_ACTION", "allow")
	t.Setenv("DG_S2_CAPTURE_FILE", captureFile)

	s2InstallSubprocessGuard(t, homeDir, "s2-branch-guard", nil, true)
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"s2-branch-guard": map[string]any{"app": "s2-branch-guard", "enabled": true},
		},
	})

	_ = EvaluateShellGuard(context.Background(), ShellGuardRequest{
		Argv: []string{"git", "push", "origin", "main"},
		Cwd:  repoDir,
		Env:  s2Env(homeDir),
	})
	paramsMain := readCapturedGuardParams(t, captureFile)
	ctxMain, _ := paramsMain["context"].(map[string]any)
	if got := strVal(ctxMain["branch"]); got != "main" {
		t.Errorf("EvaluateShellGuard on main: context.branch = %q, want %q", got, "main")
	}

	runGit("checkout", "-b", "feat/x")
	_ = EvaluateShellGuard(context.Background(), ShellGuardRequest{
		Argv: []string{"git", "push", "origin", "feat/x"},
		Cwd:  repoDir,
		Env:  s2Env(homeDir),
	})
	paramsFeat := readCapturedGuardParams(t, captureFile)
	ctxFeat, _ := paramsFeat["context"].(map[string]any)
	if got := strVal(ctxFeat["branch"]); got != "feat/x" {
		t.Errorf("EvaluateShellGuard on feat/x: context.branch = %q, want %q", got, "feat/x")
	}
}

func TestSlice6bCallbackHelperProcess(t *testing.T) {
	if !slices.Contains(os.Args, "slice6b-helper") {
		return
	}
	reader := bufio.NewReader(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	ok := func(id, res any) {
		_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": res})
	}
	fail := func(id any, code, msg string) {
		_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": false, "error": map[string]any{"code": code, "message": msg}})
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			os.Exit(0)
		}
		var req map[string]any
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			os.Exit(2)
		}
		id, method := req["id"], strVal(req["method"])
		params, _ := req["params"].(map[string]any)
		switch method {
		case "initialize":
			ok(id, map[string]any{
				"actions": map[string]any{
					"staging_start":  map[string]any{"read_only": false, "mutating": true},
					"staging_status": map[string]any{"read_only": true, "mutating": false},
					"default_ro":     map[string]any{},
				},
			})
		case "forge.compare_refs":
			ok(id, map[string]any{
				"status":          "ahead",
				"ahead_by":        1,
				"behind_by":       0,
				"total_commits":   1,
				"base_commit_sha": "base111",
				"merge_base_sha":  "mb111",
				"truncated":       false,
				"commits":         []any{},
			})
		case "forge.ensure_remote_branch":
			branch := strVal(params["branch"])
			sha := firstNonEmptyRT(strVal(params["base_oid"]), "sha-"+strVal(params["from_ref"]))
			ok(id, map[string]any{"branch": branch, "sha": sha, "created": true})
		case "action.run":
			act := strVal(params["action"])
			evObj, _ := params["event"].(map[string]any)
			callParams, _ := params["params"].(map[string]any)
			cbMethod := strVal(callParams["cb_method"])
			cbParams, _ := callParams["cb_params"].(map[string]any)
			if cbMethod == "" {
				switch act {
				case "staging_start":
					cbMethod = "host.forge_ensure_remote_branch"
					cbParams = map[string]any{"branch": firstNonEmptyRT(strVal(callParams["branch"]), "stage/1"), "from_ref": "main"}
				case "staging_status":
					cbMethod = "host.forge_compare_refs"
					cbParams = map[string]any{"base_ref": "main", "head_ref": "stage/1"}
				default:
					cbMethod = "host.forge_ensure_remote_branch"
					cbParams = map[string]any{"branch": "stage/ro", "from_ref": "main"}
				}
			}
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": 901, "parent_id": id,
				"method": cbMethod,
				"params": cbParams,
			})
			cbLine, _ := reader.ReadString('\n')
			var cbResp map[string]any
			_ = json.Unmarshal([]byte(cbLine), &cbResp)
			ok(id, map[string]any{
				"ok":       true,
				"action":   act,
				"event":    evObj,
				"params":   callParams,
				"callback": cbResp,
			})
		case "shutdown":
			ok(id, map[string]any{})
			os.Exit(0)
		default:
			fail(id, "METHOD_NOT_FOUND", "unknown:"+method)
		}
	}
}

func installSlice6bHelperApp(t *testing.T, homeDir, appName string, provides []string, mcpTools []map[string]any) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	lockApps := map[string]any{}
	if existing, err := ReadAppsLock(homeDir); err == nil {
		if m, ok := existing["apps"].(map[string]any); ok {
			for k, v := range m {
				lockApps[k] = v
			}
		}
	}
	mf := map[string]any{
		"schema":      1,
		"name":        appName,
		"version":     "1.0.0",
		"api_version": 1,
		"kind":        "script",
		"provides":    provides,
		"scopes":      []string{"project", "global"},
		"command":     []string{exe, "-test.run=^TestSlice6bCallbackHelperProcess$", "--", "slice6b-helper"},
	}
	if len(mcpTools) > 0 {
		mf["mcp_tools"] = mcpTools
	}
	installLockedTestApp(t, homeDir, appName, mf, lockApps)
	writeTestLockfile(t, homeDir, lockApps)
}

func decodeMCPToolCallPayload(t *testing.T, rawLine string) map[string]any {
	t.Helper()
	var env map[string]any
	if err := json.Unmarshal([]byte(rawLine), &env); err != nil {
		t.Fatalf("unmarshal jsonrpc line %q: %v", rawLine, err)
	}
	res, _ := env["result"].(map[string]any)
	content, _ := res["content"].([]any)
	if len(content) == 0 {
		t.Fatalf("missing result.content in %s", rawLine)
	}
	first, _ := content[0].(map[string]any)
	text := strVal(first["text"])
	var payload map[string]any
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("unmarshal tool payload %q: %v", text, err)
	}
	return payload
}

func TestRunMCPCLIAdapterToolCallbackWiring(t *testing.T) {
	homeDir := t.TempDir()
	projRoot := t.TempDir()
	otherCwd := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	installSlice6bHelperApp(t, homeDir, "fg-slice6b", []string{"forge"}, nil)
	installSlice6bHelperApp(t, homeDir, "staging-slice6b", []string{"hooks"}, []map[string]any{
		{
			"name":        "staging_start",
			"mode":        "rw",
			"action":      "staging_start",
			"description": "Start staging branch",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project_root": map[string]any{"type": "string"},
					"branch":       map[string]any{"type": "string"},
					"cb_method":    map[string]any{"type": "string"},
					"cb_params":    map[string]any{"type": "object"},
				},
				"additionalProperties": true,
			},
		},
		{
			"name":        "staging_status",
			"mode":        "ro",
			"action":      "staging_status",
			"description": "Inspect staging status",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project_root": map[string]any{"type": "string"},
					"cb_method":    map[string]any{"type": "string"},
					"cb_params":    map[string]any{"type": "object"},
				},
				"additionalProperties": true,
			},
		},
	})
	writeTestProjectConfig(t, projRoot, "acme/demo", map[string]any{
		"fg":      map[string]any{"app": "fg-slice6b", "enabled": true},
		"staging": map[string]any{"app": "staging-slice6b", "enabled": true, "options": map[string]any{"tag": "v1"}},
	})

	t.Run("rw_staging_start_full_envelope_and_mutating_callback", func(t *testing.T) {
		in := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"staging_start","arguments":{"branch":"stage/1"}}}` + "\n"
		cli, out, errBuf := newTestCLI(t, homeDir, projRoot, in)
		if rc := RunMCPCLI(context.Background(), cli, []string{"--mode", "rw", "--session", "sess-rw"}); rc != 0 {
			t.Fatalf("RunMCPCLI(rw) rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
		}
		pay := decodeMCPToolCallPayload(t, strings.TrimSpace(out.String()))
		if pay["ok"] != true {
			t.Fatalf("staging_start payload = %#v, want ok=true", pay)
		}
		if pay["action"] != "staging_start" {
			t.Errorf("action = %v, want staging_start", pay["action"])
		}
		ev, _ := pay["event"].(map[string]any)
		if strVal(ev["project_root"]) != projRoot {
			t.Errorf("event.project_root = %q, want %q (cwd fallback)", strVal(ev["project_root"]), projRoot)
		}
		if strVal(ev["repo"]) != "acme/demo" || strVal(ev["default_branch"]) != "main" {
			t.Errorf("event repo/default_branch = (%q, %q), want (acme/demo, main)", strVal(ev["repo"]), strVal(ev["default_branch"]))
		}
		if strVal(ev["state_dir"]) != cli.Env.StateDir || strVal(ev["session_id"]) != "sess-rw" {
			t.Errorf("event state_dir/session_id = (%q, %q), want (%q, sess-rw)", strVal(ev["state_dir"]), strVal(ev["session_id"]), cli.Env.StateDir)
		}
		if ro, hasRO := ev["read_only"].(bool); !hasRO || ro {
			t.Errorf("event.read_only = %#v (has=%v), want false", ev["read_only"], hasRO)
		}
		if opts, _ := ev["options"].(map[string]any); strVal(opts["tag"]) != "v1" {
			t.Errorf("event.options = %#v, want tag=v1", ev["options"])
		}
		cb, _ := pay["callback"].(map[string]any)
		if cb["ok"] != true {
			t.Fatalf("host.forge_ensure_remote_branch callback = %#v, want ok=true", cb)
		}
		cbRes, _ := cb["result"].(map[string]any)
		if strVal(cbRes["branch"]) != "stage/1" || cbRes["created"] != true {
			t.Errorf("callback result = %#v, want branch=stage/1 created=true", cbRes)
		}
	})

	t.Run("ro_staging_status_allows_compare_refs", func(t *testing.T) {
		in := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"staging_status","arguments":{}}}` + "\n"
		cli, out, errBuf := newTestCLI(t, homeDir, otherCwd, in)
		if rc := RunMCPCLI(context.Background(), cli, []string{"--mode", "ro", "--project-root", projRoot, "--session", "sess-ro"}); rc != 0 {
			t.Fatalf("RunMCPCLI(ro) rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
		}
		pay := decodeMCPToolCallPayload(t, strings.TrimSpace(out.String()))
		if pay["ok"] != true {
			t.Fatalf("staging_status payload = %#v, want ok=true", pay)
		}
		ev, _ := pay["event"].(map[string]any)
		if strVal(ev["project_root"]) != projRoot {
			t.Errorf("event.project_root = %q, want %q (flag fallback)", strVal(ev["project_root"]), projRoot)
		}
		if ro, hasRO := ev["read_only"].(bool); !hasRO || !ro {
			t.Errorf("event.read_only = %#v (has=%v), want true", ev["read_only"], hasRO)
		}
		cb, _ := pay["callback"].(map[string]any)
		if cb["ok"] != true {
			t.Fatalf("host.forge_compare_refs callback = %#v, want ok=true", cb)
		}
		cbRes, _ := cb["result"].(map[string]any)
		if strVal(cbRes["status"]) != "ahead" {
			t.Errorf("callback result = %#v, want status=ahead", cbRes)
		}
	})

	t.Run("ro_mutating_callback_returns_forbidden_callback", func(t *testing.T) {
		in := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"staging_status","arguments":{"cb_method":"host.forge_ensure_remote_branch","cb_params":{"branch":"stage/ro","from_ref":"main"}}}}` + "\n"
		cli, out, errBuf := newTestCLI(t, homeDir, projRoot, in)
		if rc := RunMCPCLI(context.Background(), cli, []string{"--mode", "ro", "--project-root", projRoot}); rc != 0 {
			t.Fatalf("RunMCPCLI(ro mutating cb) rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
		}
		pay := decodeMCPToolCallPayload(t, strings.TrimSpace(out.String()))
		cb, _ := pay["callback"].(map[string]any)
		if cb["ok"] != false {
			t.Fatalf("mutating callback under ToolModeRO = %#v, want ok=false", cb)
		}
		errObj, _ := cb["error"].(map[string]any)
		if strVal(errObj["code"]) != "FORBIDDEN_CALLBACK" {
			t.Errorf("callback error.code = %q, want FORBIDDEN_CALLBACK (cb=%#v)", strVal(errObj["code"]), cb)
		}
	})
}
