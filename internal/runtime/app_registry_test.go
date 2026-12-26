package runtime

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestGuardHelperProcess(t *testing.T) {
	if os.Getenv("DG_GUARD_HELPER") != "1" {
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
			if captureFile := strVal(opts["capture_file"]); captureFile != "" {
				if b, mErr := json.Marshal(params); mErr == nil {
					_ = os.WriteFile(captureFile, b, 0o600)
				}
			}
			if hang, _ := opts["hang"].(bool); hang {
				_, _ = reader.ReadByte()
				os.Exit(0)
			}
			if barrierAddr := strVal(opts["barrier_addr"]); barrierAddr != "" {
				if conn, dialErr := net.Dial("tcp", barrierAddr); dialErr == nil {
					_, _ = io.ReadAll(conn)
					_ = conn.Close()
				}
			}
			if cbMethod := strVal(opts["callback_method"]); cbMethod != "" {
				cbParams, _ := opts["callback_params"].(map[string]any)
				if cbParams == nil {
					cbParams = map[string]any{}
				}
				_ = enc.Encode(map[string]any{
					"api_version": 1,
					"id":          "cb-1",
					"parent_id":   id,
					"method":      cbMethod,
					"params":      cbParams,
				})
				cbLine, cbErr := reader.ReadString('\n')
				if cbErr != nil {
					os.Exit(3)
				}
				var cbResp map[string]any
				if err := json.Unmarshal([]byte(cbLine), &cbResp); err != nil {
					os.Exit(4)
				}
				if okVal, _ := cbResp["ok"].(bool); !okVal {
					errMap, _ := cbResp["error"].(map[string]any)
					_ = enc.Encode(map[string]any{
						"api_version": 1,
						"id":          id,
						"ok":          false,
						"error": map[string]any{
							"code":    strVal(errMap["code"]),
							"message": strVal(errMap["message"]),
						},
					})
					continue
				}
				resMap, _ := cbResp["result"].(map[string]any)
				commits, _ := resMap["commits"].([]any)
				reason := "commits=0"
				if len(commits) > 0 {
					if cm, ok := commits[0].(map[string]any); ok {
						reason = "commit:" + strVal(cm["message"])
					}
				}
				_ = enc.Encode(map[string]any{
					"api_version": 1,
					"id":          id,
					"ok":          true,
					"result":      map[string]any{"decision": map[string]any{"action": "allow", "reason": reason}},
				})
				continue
			}
			dec := map[string]any{"action": strVal(opts["action"]), "reason": strVal(opts["reason"])}
			if rc := strVal(opts["rewritten_command"]); rc != "" {
				dec["rewritten_command"] = rc
			}
			if ra, ok := opts["rewritten_args"].(map[string]any); ok {
				dec["rewritten_args"] = ra
			}
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"decision": dec}})
		case "workspace.commit_log":
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result": map[string]any{
					"commits": []map[string]any{
						{"sha": "1111111111111111111111111111111111111111", "message": "[test-writer] add regression tests"},
					},
				},
			})
		case "shutdown":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{}})
			os.Exit(0)
		default:
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": false, "error": map[string]any{"code": "APP_ERROR", "message": "unknown:" + method}})
		}
	}
}

func sha256Bytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func installLockedTestApp(t *testing.T, homeDir, appName string, manifest map[string]any, lockApps map[string]any) {
	t.Helper()
	appDir := filepath.Join(homeDir, "apps", appName)
	if err := os.MkdirAll(appDir, 0o700); err != nil {
		t.Fatalf("mkdir appDir: %v", err)
	}
	mfBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	mfPath := filepath.Join(appDir, "app.json")
	if err := os.WriteFile(mfPath, mfBytes, 0o444); err != nil {
		t.Fatalf("write app.json: %v", err)
	}
	lockApps[appName] = map[string]any{
		"version":      "1.0.0",
		"source":       "official",
		"source_url":   "",
		"platform":     "any",
		"installed_at": "2026-01-01T00:00:00Z",
		"api_version":  1,
		"kind":         "script",
		"entrypoint":   "app.json",
		"files":        map[string]any{"app.json": sha256Bytes(mfBytes)},
	}
}

func writeTestLockfile(t *testing.T, homeDir string, lockApps map[string]any) {
	t.Helper()
	if _, err := WriteAppsLock(homeDir, map[string]any{"schema": 1, "apps": lockApps, "presets": map[string]any{}}); err != nil {
		t.Fatalf("WriteAppsLock: %v", err)
	}
}

func TestGuardMatchesTriggersDeclarative(t *testing.T) {
	noTrig := map[string]any{"guard": map[string]any{}}
	if !GuardMatchesTriggers(noTrig, "anything", nil) {
		t.Errorf("manifest without triggers must match all calls")
	}

	toolOnly := map[string]any{"guard": map[string]any{"trigger_tools": []any{"edit_file", "write_file"}}}
	if !GuardMatchesTriggers(toolOnly, "edit_file", nil) {
		t.Errorf("expected trigger_tools to match edit_file")
	}
	if GuardMatchesTriggers(toolOnly, "read_file", nil) {
		t.Errorf("expected trigger_tools not to match read_file")
	}

	cmdOnly := map[string]any{"guard": map[string]any{"trigger_commands": []any{"git push", "gh"}}}
	if !GuardMatchesTriggers(cmdOnly, "run_command", [][]string{{"C:\\Program Files\\Git\\bin\\git.exe", "PUSH", "origin"}}) {
		t.Errorf("expected trigger_commands to match normalized git.exe PUSH")
	}
	if !GuardMatchesTriggers(cmdOnly, "run_command", [][]string{{"/usr/bin/GH", "pr", "merge"}}) {
		t.Errorf("expected trigger_commands to match normalized GH")
	}
	if GuardMatchesTriggers(cmdOnly, "run_command", [][]string{{"git", "status"}}) {
		t.Errorf("expected trigger_commands not to match git status")
	}
}

func TestAppRegistryCollectSensitiveKeysGlobalInvariant(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	lockApps := map[string]any{}
	installLockedTestApp(t, home, "configured-app", map[string]any{
		"name": "configured-app", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{"sensitive_keys": []any{"KEY_A"}},
	}, lockApps)
	installLockedTestApp(t, home, "unconfigured-app", map[string]any{
		"name": "unconfigured-app", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{"sensitive_keys": []any{"KEY_B", "KEY_A"}},
	}, lockApps)
	writeTestLockfile(t, home, lockApps)

	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir: home,
		Apps:    []core.AppBinding{{ID: "configured-app", App: "configured-app", Enabled: true, Provides: []string{"guard"}}},
	})
	defer reg.Close()

	keys, err := reg.CollectSensitiveKeys()
	if err != nil {
		t.Fatalf("CollectSensitiveKeys failed: %v", err)
	}
	want := []string{"KEY_A", "KEY_B"}
	if !slices.Equal(keys, want) {
		t.Fatalf("CollectSensitiveKeys = %v, want %v", keys, want)
	}
}

func TestAppRegistryNeedsTicketsAndGuardOnly(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	lockApps := map[string]any{}
	installLockedTestApp(t, home, "ticket-guard", map[string]any{
		"name": "ticket-guard", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{"needs_tickets": true, "trigger_tools": []any{"write_file"}},
	}, lockApps)
	installLockedTestApp(t, home, "plain-guard", map[string]any{
		"name": "plain-guard", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{"trigger_tools": []any{"read_file"}},
	}, lockApps)
	writeTestLockfile(t, home, lockApps)

	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:   home,
		GuardOnly: true,
		Apps: []core.AppBinding{
			{ID: "plain-guard", App: "plain-guard", Enabled: true, Provides: []string{"guard"}},
			{ID: "ticket-guard", App: "ticket-guard", Enabled: true, Provides: []string{"guard"}},
		},
	})
	defer reg.Close()

	if !reg.GuardOnly() {
		t.Errorf("expected GuardOnly() == true")
	}
	if reg.NeedsTickets("read_file", nil) {
		t.Errorf("expected NeedsTickets(read_file) == false")
	}
	if !reg.NeedsTickets("write_file", nil) {
		t.Errorf("expected NeedsTickets(write_file) == true")
	}
}

func TestAppRegistryConcurrentCollectGuardRulesRewriteAndOrder(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	lockApps := map[string]any{}
	installLockedTestApp(t, home, "guard-a", map[string]any{
		"name": "guard-a", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{"trigger_commands": []any{"git push"}},
	}, lockApps)
	installLockedTestApp(t, home, "guard-b", map[string]any{
		"name": "guard-b", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{"trigger_commands": []any{"git"}},
	}, lockApps)
	installLockedTestApp(t, home, "guard-skipped", map[string]any{
		"name": "guard-skipped", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{"trigger_tools": []any{"never_called"}},
	}, lockApps)
	writeTestLockfile(t, home, lockApps)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen parallel barrier: %v", err)
	}
	defer func() { _ = ln.Close() }()
	barrierDone := make(chan error, 1)
	go func() {
		c1, err := ln.Accept()
		if err != nil {
			barrierDone <- err
			return
		}
		c2, err := ln.Accept()
		if err != nil {
			_ = c1.Close()
			barrierDone <- err
			return
		}
		_ = c1.Close()
		_ = c2.Close()
		barrierDone <- nil
	}()
	barrierAddr := ln.Addr().String()

	var skippedResolved atomic.Int32
	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:     home,
		GuardOnly:   true,
		GuardBudget: 3500 * time.Millisecond,
		Environ:     map[string]string{"PATH": os.Getenv("PATH"), "DG_GUARD_HELPER": "1"},
		Resolver: func(hd, appName string) (ResolvedApp, error) {
			if appName == "guard-skipped" {
				skippedResolved.Add(1)
			}
			return ResolvedApp{
				AppName:      appName,
				AppDir:       filepath.Join(hd, "apps", appName),
				Command:      []string{os.Args[0], "-test.run=^TestGuardHelperProcess$"},
				EnvAllowlist: []string{"DG_GUARD_HELPER"},
			}, nil
		},
		Apps: []core.AppBinding{
			{
				ID: "guard-a", App: "guard-a", Enabled: true, Provides: []string{"guard"},
				Options: map[string]any{
					"barrier_addr": barrierAddr, "action": "rewrite", "reason": "normalize push",
					"rewritten_command": "git push origin feat/x",
					"rewritten_args":    map[string]any{"safe": true},
				},
			},
			{
				ID: "guard-skipped", App: "guard-skipped", Enabled: true, Provides: []string{"guard"},
				Options: map[string]any{"action": "deny", "reason": "must not run"},
			},
			{
				ID: "guard-b", App: "guard-b", Enabled: true, Provides: []string{"guard"},
				Options: map[string]any{"barrier_addr": barrierAddr, "action": "ask", "reason": "confirm git"},
			},
		},
	})
	defer reg.Close()

	rules, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{
		ToolName:        "run_command",
		CommandSegments: [][]string{{"git", "push"}},
		Tokens:          []string{"git", "push"},
	})
	if err != nil {
		t.Fatalf("CollectGuardRules failed: %v", err)
	}
	if bErr := <-barrierDone; bErr != nil {
		t.Fatalf("parallel barrier failed: %v", bErr)
	}
	if skippedResolved.Load() != 0 {
		t.Errorf("non-matching guard-skipped was resolved %d times, want 0", skippedResolved.Load())
	}
	if len(rules) != 2 {
		t.Fatalf("len(rules) = %d, want 2", len(rules))
	}
	if rules[0].Name != "guard-a:guard" || rules[1].Name != "guard-b:guard" {
		t.Fatalf("rule order = [%q, %q], want [guard-a:guard, guard-b:guard]", rules[0].Name, rules[1].Name)
	}
	if rules[0].Matcher == nil || rules[0].MCPMatcher != nil {
		t.Fatalf("guard-a expected command matcher only")
	}
	d0 := rules[0].Matcher("git push", nil)
	if d0 == nil || d0.Action != core.GuardActionRewrite || d0.RewrittenCommand == nil || *d0.RewrittenCommand != "git push origin feat/x" || d0.RewrittenArgs["safe"] != true {
		t.Fatalf("unexpected guard-a decision: %+v", d0)
	}
	d1 := rules[1].Matcher("git push", nil)
	if d1 == nil || d1.Action != core.GuardActionAsk || d1.Reason != "confirm git" {
		t.Fatalf("unexpected guard-b decision: %+v", d1)
	}
}

func TestAppRegistryCollectGuardRulesBudgetTimeoutAndTamper(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	lockApps := map[string]any{}
	installLockedTestApp(t, home, "slow-guard", map[string]any{
		"name": "slow-guard", "api_version": 1, "kind": "script", "provides": []any{"guard"},
	}, lockApps)
	writeTestLockfile(t, home, lockApps)

	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:     home,
		GuardBudget: 50 * time.Millisecond,
		Environ:     map[string]string{"PATH": os.Getenv("PATH"), "DG_GUARD_HELPER": "1"},
		Resolver: func(hd, appName string) (ResolvedApp, error) {
			return ResolvedApp{
				AppName:      appName,
				AppDir:       filepath.Join(hd, "apps", appName),
				Command:      []string{os.Args[0], "-test.run=^TestGuardHelperProcess$"},
				EnvAllowlist: []string{"DG_GUARD_HELPER"},
			}, nil
		},
		Apps: []core.AppBinding{
			{ID: "slow-guard", App: "slow-guard", Enabled: true, Provides: []string{"guard"}, Options: map[string]any{"hang": true, "action": "allow"}},
		},
	})
	defer reg.Close()

	_, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{ToolName: "run_command"})
	if !IsInfraError(err) {
		t.Fatalf("expected BLOCKED_INFRA timeout error, got %v", err)
	}

	// Tampering with installed app.json is caught by default VerifyInstalledApp resolver.
	appJSON := filepath.Join(home, "apps", "slow-guard", "app.json")
	_ = ClearReadonly(appJSON)
	if err := os.WriteFile(appJSON, []byte(`{"tampered":true}`), 0o600); err != nil {
		t.Fatalf("tamper app.json: %v", err)
	}
	regVerified := NewAppRegistry(AppRegistryOptions{
		HomeDir: home,
		Apps:    []core.AppBinding{{ID: "slow-guard", App: "slow-guard", Enabled: true, Provides: []string{"guard"}}},
	})
	defer regVerified.Close()
	_, err = regVerified.CollectGuardRules(context.Background(), GuardEvalPayload{ToolName: "run_command"})
	var te *TrustError
	var he *AppHostError
	if !((errors.As(err, &te) && te.Code == "TAMPER_DETECTED") || (errors.As(err, &he) && he.Code == "TAMPER_DETECTED")) {
		t.Fatalf("expected TAMPER_DETECTED on modified app.json, got %v", err)
	}
}

func TestAppRegistryCollectGuardRulesWorkspaceCommitLogCallback(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	lockApps := map[string]any{}
	installLockedTestApp(t, home, "ws-app", map[string]any{
		"name": "ws-app", "api_version": 1, "kind": "script", "provides": []any{"workspace"},
	}, lockApps)
	installLockedTestApp(t, home, "tw-guard", map[string]any{
		"name": "tw-guard", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{"trigger_tools": []any{"edit_file"}},
	}, lockApps)
	writeTestLockfile(t, home, lockApps)

	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:       home,
		ProjectRoot:   t.TempDir(),
		DefaultBranch: "main",
		GuardOnly:     true,
		GuardBudget:   3500 * time.Millisecond,
		Environ:       map[string]string{"PATH": os.Getenv("PATH"), "DG_GUARD_HELPER": "1"},
		Resolver: func(hd, appName string) (ResolvedApp, error) {
			return ResolvedApp{
				AppName:      appName,
				AppDir:       filepath.Join(hd, "apps", appName),
				Command:      []string{os.Args[0], "-test.run=^TestGuardHelperProcess$"},
				EnvAllowlist: []string{"DG_GUARD_HELPER"},
			}, nil
		},
		Apps: []core.AppBinding{
			{ID: "ws-app", App: "ws-app", Enabled: true, Provides: []string{"workspace"}},
			{
				ID: "tw-guard", App: "tw-guard", Enabled: true, Provides: []string{"guard"},
				Options: map[string]any{
					"callback_method": "host.workspace_commit_log",
					"callback_params": map[string]any{"workspace_id": "ws-1"},
				},
			},
		},
	})
	defer reg.Close()

	rules, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{
		ToolName: "edit_file",
		Context: map[string]any{
			"workspace_id": "ws-1",
			"project_root": t.TempDir(),
		},
	})
	if err != nil {
		t.Fatalf("CollectGuardRules with host.workspace_commit_log callback failed: %v", err)
	}
	if len(rules) != 1 || rules[0].MCPMatcher == nil {
		t.Fatalf("unexpected rules: %#v", rules)
	}
	dec := rules[0].MCPMatcher("edit_file", nil)
	if dec == nil || dec.Action != core.GuardActionAllow || dec.Reason != "commit:[test-writer] add regression tests" {
		t.Fatalf("guard decision = %+v, want allow with commit subject", dec)
	}
}

func TestAppRegistryCollectDeclarativeAskRulesTarget(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	lockApps := map[string]any{}
	installLockedTestApp(t, home, "target-guard", map[string]any{
		"name": "target-guard", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{
			"ask_rules": []any{
				map[string]any{"pattern": `\.env`, "action": "deny", "reason": "no dotenv", "target": "paths_and_exec"},
				map[string]any{"pattern": `\bssh\b`, "action": "ask", "reason": "confirm ssh", "target": "exec"},
				map[string]any{"pattern": `secret`, "action": "deny", "reason": "no secret", "target": "all_args"},
				map[string]any{"pattern": `\bnpm\b`, "action": "deny", "reason": "no npm", "exec_only": true},
			},
		},
	}, lockApps)
	installLockedTestApp(t, home, "bad-target-guard", map[string]any{
		"name": "bad-target-guard", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{
			"ask_rules": []any{
				map[string]any{"pattern": `\.env`, "action": "deny", "target": "bogus"},
			},
		},
	}, lockApps)
	writeTestLockfile(t, home, lockApps)

	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir: home,
		Apps: []core.AppBinding{
			{ID: "target-guard", App: "target-guard", Enabled: true, Provides: []string{"guard"}},
		},
	})
	defer reg.Close()

	rules, err := reg.CollectDeclarativeAskRules()
	if err != nil {
		t.Fatalf("CollectDeclarativeAskRules failed: %v", err)
	}
	if len(rules) != 4 {
		t.Fatalf("len(rules) = %d, want 4", len(rules))
	}
	wantTargets := []core.AskRuleTarget{
		core.AskRuleTargetPathsAndExec,
		core.AskRuleTargetExec,
		core.AskRuleTargetAllArgs,
		"",
	}
	for i, want := range wantTargets {
		if rules[i].Target != want {
			t.Fatalf("rules[%d].Target = %q, want %q", i, rules[i].Target, want)
		}
	}
	if !rules[3].ExecOnly {
		t.Fatalf("rules[3].ExecOnly = false, want true")
	}

	badReg := NewAppRegistry(AppRegistryOptions{
		HomeDir: home,
		Apps: []core.AppBinding{
			{ID: "bad-target-guard", App: "bad-target-guard", Enabled: true, Provides: []string{"guard"}},
		},
	})
	defer badReg.Close()
	_, badErr := badReg.CollectDeclarativeAskRules()
	var te *TrustError
	if !errors.As(badErr, &te) || te.Code != "TRUST_ERROR" {
		t.Fatalf("expected TRUST_ERROR for invalid target, got %v", badErr)
	}
}

func TestAppRegistryCollectDeclarativeBarriers(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	lockApps := map[string]any{}
	installLockedTestApp(t, home, "host-barrier", map[string]any{
		"name": "host-barrier", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{"barriers": []any{"host_checkout_write"}},
	}, lockApps)
	installLockedTestApp(t, home, "coordinator-barrier", map[string]any{
		"name": "coordinator-barrier", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{"barriers": []any{"coordinator_mutating_tools"}},
	}, lockApps)
	installLockedTestApp(t, home, "engine-self-protection", map[string]any{
		"name": "engine-self-protection", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{"barriers": []any{"engine_perimeter"}},
	}, lockApps)
	installLockedTestApp(t, home, "bad-barrier-app", map[string]any{
		"name": "bad-barrier-app", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"guard": map[string]any{"barriers": []any{"nonexistent_barrier"}},
	}, lockApps)
	writeTestLockfile(t, home, lockApps)

	noSubprocess := func(_, appName string) (ResolvedApp, error) {
		t.Fatalf("CollectDeclarativeBarriers unexpectedly launched subprocess for %s", appName)
		return ResolvedApp{}, errors.New("unexpected subprocess")
	}

	// Unions enabled guard apps and ignores disabled or non-guard bindings with zero subprocess launches.
	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:   home,
		GuardOnly: true,
		Resolver:  noSubprocess,
		Apps: []core.AppBinding{
			{ID: "host-barrier", App: "host-barrier", Enabled: true, Provides: []string{"guard"}},
			{ID: "coordinator-barrier", App: "coordinator-barrier", Enabled: false, Provides: []string{"guard"}},
			{ID: "engine-self-protection", App: "engine-self-protection", Enabled: true, Provides: []string{"guard"}},
			{ID: "non-guard", App: "coordinator-barrier", Enabled: true, Provides: []string{"forge"}},
		},
	})
	defer reg.Close()

	got, err := reg.CollectDeclarativeBarriers()
	if err != nil {
		t.Fatalf("CollectDeclarativeBarriers failed: %v", err)
	}
	want := core.GuardBarriers{
		HostCheckoutWrite:   true,
		CoordinatorMutating: false,
		EnginePerimeter:     true,
	}
	if got != want {
		t.Fatalf("CollectDeclarativeBarriers = %+v, want %+v", got, want)
	}

	// Rejects unknown barrier name with TRUST_ERROR.
	badReg := NewAppRegistry(AppRegistryOptions{
		HomeDir:   home,
		GuardOnly: true,
		Resolver:  noSubprocess,
		Apps: []core.AppBinding{
			{ID: "bad-barrier-app", App: "bad-barrier-app", Enabled: true, Provides: []string{"guard"}},
		},
	})
	defer badReg.Close()
	_, badErr := badReg.CollectDeclarativeBarriers()
	var te *TrustError
	if !errors.As(badErr, &te) || te.Code != "TRUST_ERROR" {
		t.Fatalf("expected TRUST_ERROR for unknown barrier, got %v", badErr)
	}
}

func TestTriggerIfStateFileOnlyDoesNotMatchWhenAbsent(t *testing.T) {
	t.Setenv("DG_DG1_HELPER", "1")
	home := filepath.Join(t.TempDir(), "dg-home")
	stateDir := filepath.Join(home, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	mf := map[string]any{
		"guard": map[string]any{
			"trigger_if_state_file": "x",
		},
	}

	// Absent state file: GuardMatchesTriggersWithState returns false.
	if GuardMatchesTriggersWithState(mf, "run_command", [][]string{{"echo", "hi"}}, stateDir) {
		t.Fatalf("GuardMatchesTriggersWithState matched when state-file-only trigger file is absent")
	}

	installDG1SubprocessApp(t, home, "dg1-state-only", mf)
	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:   home,
		StateDir:  stateDir,
		GuardOnly: true,
		Apps: []core.AppBinding{
			{
				ID: "dg1-state-only", App: "dg1-state-only", Provides: []string{"guard"}, Enabled: true,
				Options: map[string]any{"action": "deny", "reason": "state-only"},
			},
		},
	})
	defer reg.Close()

	// Absent state file: CollectGuardRules returns 0 rules for both filtered and unfiltered payloads.
	rulesAbsent, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{
		ToolName:        "run_command",
		CommandSegments: [][]string{{"echo", "hi"}},
	})
	if err != nil {
		t.Fatalf("CollectGuardRules (absent): %v", err)
	}
	if len(rulesAbsent) != 0 {
		t.Fatalf("expected 0 rules when state file absent, got %d", len(rulesAbsent))
	}
	rulesUnfiltered, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{})
	if err != nil {
		t.Fatalf("CollectGuardRules (absent, unfiltered): %v", err)
	}
	if len(rulesUnfiltered) != 0 {
		t.Fatalf("expected 0 rules for unfiltered payload when state file absent, got %d", len(rulesUnfiltered))
	}

	// Present state file: both GuardMatchesTriggersWithState and CollectGuardRules match.
	if err := os.WriteFile(filepath.Join(stateDir, "x"), []byte("1"), 0o600); err != nil {
		t.Fatalf("write state file: %v", err)
	}
	if !GuardMatchesTriggersWithState(mf, "run_command", [][]string{{"echo", "hi"}}, stateDir) {
		t.Fatalf("GuardMatchesTriggersWithState did not match when state file exists")
	}
	rulesPresent, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{
		ToolName:        "run_command",
		CommandSegments: [][]string{{"echo", "hi"}},
	})
	if err != nil {
		t.Fatalf("CollectGuardRules (present): %v", err)
	}
	if len(rulesPresent) != 1 {
		t.Fatalf("expected 1 rule when state file present, got %d", len(rulesPresent))
	}
}

func TestAppRegistryGuardEvalReceivesCommandSegments(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	captureFile := filepath.Join(t.TempDir(), "guard-eval-params.json")
	lockApps := map[string]any{}
	installLockedTestApp(t, home, "seg-guard", map[string]any{
		"name": "seg-guard", "api_version": 1, "kind": "script", "provides": []any{"guard"},
		"entrypoint": "run.sh",
		"guard":      map[string]any{"trigger_on_exec": true},
	}, lockApps)
	writeTestLockfile(t, home, lockApps)

	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:     home,
		ProjectRoot: t.TempDir(),
		GuardOnly:   true,
		GuardBudget: 3500 * time.Millisecond,
		Environ:     map[string]string{"PATH": os.Getenv("PATH"), "DG_GUARD_HELPER": "1"},
		Resolver: func(hd, appName string) (ResolvedApp, error) {
			return ResolvedApp{
				AppName:      appName,
				AppDir:       filepath.Join(hd, "apps", appName),
				Command:      []string{os.Args[0], "-test.run=^TestGuardHelperProcess$"},
				EnvAllowlist: []string{"DG_GUARD_HELPER"},
			}, nil
		},
		Apps: []core.AppBinding{
			{
				ID: "seg-guard", App: "seg-guard", Enabled: true, Provides: []string{"guard"},
				Options: map[string]any{
					"action":       "allow",
					"reason":       "ok",
					"capture_file": captureFile,
				},
			},
		},
	})
	defer reg.Close()

	wantSegs := [][]string{
		{"cd", "repo"},
		{"git", "push", "origin", "main"},
	}
	wantTokens := []string{"cd", "repo", "&&", "git", "push", "origin", "main"}
	rules, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{
		ToolName:        "run_command",
		CommandSegments: wantSegs,
		Tokens:          wantTokens,
		IsExec:          true,
	})
	if err != nil {
		t.Fatalf("CollectGuardRules failed: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("len(rules) = %d, want 1", len(rules))
	}

	raw, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatalf("read captureFile: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal captured guard.eval params: %v", err)
	}

	gotTokens := toStringSlice(got["tokens"])
	if !slices.Equal(gotTokens, wantTokens) {
		t.Errorf("guard.eval tokens = %v, want %v", gotTokens, wantTokens)
	}

	rawSegs, ok := got["command_segments"].([]any)
	if !ok || len(rawSegs) != len(wantSegs) {
		t.Fatalf("guard.eval command_segments = %#v, want %v", got["command_segments"], wantSegs)
	}
	for i, wantSeg := range wantSegs {
		gotSeg := toStringSlice(rawSegs[i])
		if !slices.Equal(gotSeg, wantSeg) {
			t.Errorf("guard.eval command_segments[%d] = %v, want %v", i, gotSeg, wantSeg)
		}
	}
}
