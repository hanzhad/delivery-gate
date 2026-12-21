package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestDG1HelperProcess(t *testing.T) {
	if os.Getenv("DG_DG1_HELPER") != "1" {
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
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": id, "ok": true,
				"result": map[string]any{"provides": []string{"guard"}},
			})
		case "guard.eval":
			opts, _ := params["options"].(map[string]any)
			if hang, _ := opts["hang"].(bool); hang {
				_, _ = reader.ReadByte()
				os.Exit(0)
			}
			act := firstNonEmptyRT(strVal(opts["action"]), "allow")
			reason := strVal(opts["reason"])
			if echo := strVal(opts["echo_env"]); echo != "" {
				var parts []string
				for _, k := range strings.Split(echo, ",") {
					k = strings.TrimSpace(k)
					if k != "" {
						parts = append(parts, k+"="+os.Getenv(k))
					}
				}
				reason = strings.Join(parts, "|")
			}
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": id, "ok": true,
				"result": map[string]any{"decision": map[string]any{"action": act, "reason": reason}},
			})
		case "guard.stop":
			opts, _ := params["options"].(map[string]any)
			if outFile := strVal(opts["out_file"]); outFile != "" {
				payload, _ := json.Marshal(map[string]any{
					"GUARD_KEY":    os.Getenv("GUARD_KEY"),
					"GLOB_PFX_VAL": os.Getenv("GLOB_PFX_VAL"),
					"UNDECLARED":   os.Getenv("UNDECLARED"),
				})
				_ = os.WriteFile(outFile, payload, 0o600)
			}
			act := firstNonEmptyRT(strVal(opts["action"]), "allow")
			reason := strVal(opts["reason"])
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": id, "ok": true,
				"result": map[string]any{"decision": map[string]any{"action": act, "reason": reason}},
			})
		case "action.run":
			opts, _ := params["options"].(map[string]any)
			action := strVal(params["action"])
			if action == "slow" {
				sleepMS := 1500
				if v, ok := asIntStrict(opts["sleep_ms"]); ok && v > 0 {
					sleepMS = v
				}
				time.Sleep(time.Duration(sleepMS) * time.Millisecond)
			}
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": id, "ok": true,
				"result": map[string]any{
					"ok":      true,
					"action":  action,
					"options": opts,
					"env": map[string]any{
						"GUARD_KEY":    os.Getenv("GUARD_KEY"),
						"GLOB_PFX_VAL": os.Getenv("GLOB_PFX_VAL"),
						"UNDECLARED":   os.Getenv("UNDECLARED"),
						"PATH":         os.Getenv("PATH"),
					},
				},
			})
		case "shutdown":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{}})
			os.Exit(0)
		default:
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": id, "ok": false,
				"error": map[string]any{"code": "APP_ERROR", "message": "unknown:" + method},
			})
		}
	}
}

func installDG1SubprocessApp(t *testing.T, homeDir, name string, extra map[string]any) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	appDir := filepath.Join(homeDir, "apps", name)
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", appDir, err)
	}
	mf := map[string]any{
		"schema":        1,
		"name":          name,
		"api_version":   1,
		"version":       "1.0.0",
		"provides":      []string{"guard"},
		"scopes":        []string{"global", "project"},
		"command":       []string{exe, "-test.run=^TestDG1HelperProcess$"},
		"env_allowlist": []string{"DG_DG1_HELPER", "GUARD_KEY"},
		"env_prefixes":  []string{"GLOB_PFX_"},
	}
	maps.Copy(mf, extra)
	b, err := json.Marshal(mf)
	if err != nil {
		t.Fatalf("marshal app.json: %v", err)
	}
	mfPath := filepath.Join(appDir, "app.json")
	if err := os.WriteFile(mfPath, b, 0o600); err != nil {
		t.Fatalf("write app.json: %v", err)
	}
	h, err := SHA256File(mfPath)
	if err != nil {
		t.Fatalf("hash app.json: %v", err)
	}
	if _, err := UpdateAppsLock(homeDir, func(lock map[string]any) error {
		apps, _ := lock["apps"].(map[string]any)
		if apps == nil {
			apps = map[string]any{}
			lock["apps"] = apps
		}
		apps[name] = map[string]any{
			"version": "1.0.0", "source": "official", "source_url": "", "platform": "any",
			"installed_at": "2026-12-21T00:00:00Z", "api_version": 1, "kind": "script",
			"entrypoint": "", "files": map[string]any{"app.json": h},
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}
}

func TestDG1GlobalDotEnvValidationAndDoctor(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if _, err := UpdateAppsLock(home, func(map[string]any) error { return nil }); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}
	envMap := map[string]string{"DELIVERY_GATE_HOME": home}
	envPath := filepath.Join(home, ".env")

	// Regular 0600 global .env is accepted by EnsureCleanRuntimeEnv and Doctor.
	if err := os.WriteFile(envPath, []byte("GUARD_KEY=ok\n"), 0o600); err != nil {
		t.Fatalf("write global .env: %v", err)
	}
	if _, err := EnsureCleanRuntimeEnv(envMap); err != nil {
		t.Fatalf("EnsureCleanRuntimeEnv with 0600 global .env failed: %v", err)
	}
	docOK := Doctor(home)
	if !docOK.OK {
		t.Fatalf("Doctor with 0600 global .env = %#v, want OK=true", docOK)
	}
	foundHomeEnvOK := false
	for _, chk := range docOK.Checks {
		if chk.ID == "home_env" && chk.OK {
			foundHomeEnvOK = true
		}
	}
	if !foundHomeEnvOK {
		t.Errorf("Doctor checks missing OK home_env check: %#v", docOK.Checks)
	}

	// On POSIX, non-0600 global .env fails with CONFIG_ERROR and Doctor reports chmod 600 remediation.
	if goruntime.GOOS != "windows" {
		if err := os.Chmod(envPath, 0o644); err != nil {
			t.Fatalf("chmod 0644: %v", err)
		}
		_, err := EnsureCleanRuntimeEnv(envMap)
		assertCliEnvTrustCode(t, err, "CONFIG_ERROR")
		docBadMode := Doctor(home)
		if docBadMode.OK {
			t.Fatalf("Doctor with 0644 global .env = %#v, want OK=false", docBadMode)
		}
		foundChmodHint := false
		for _, act := range docBadMode.Actions {
			if act.ID == "home_env" && (strings.Contains(act.Command, "chmod 600") || strings.Contains(act.Message, "0600")) {
				foundChmodHint = true
			}
		}
		if !foundChmodHint {
			t.Errorf("Doctor actions for 0644 global .env missing chmod 600 remediation: %#v", docBadMode.Actions)
		}
	}
	_ = os.Remove(envPath)

	// Directory .env fails with CONFIG_ERROR.
	if err := os.Mkdir(envPath, 0o700); err != nil {
		t.Fatalf("mkdir .env: %v", err)
	}
	_, err := EnsureCleanRuntimeEnv(envMap)
	assertCliEnvTrustCode(t, err, "CONFIG_ERROR")
	_ = os.RemoveAll(envPath)

	// Symlinked .env fails closed with TAMPER_DETECTED and Doctor fails home_env.
	target := filepath.Join(t.TempDir(), "outside.env")
	if err := os.WriteFile(target, []byte("GUARD_KEY=evil\n"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, envPath); err == nil {
		_, err := EnsureCleanRuntimeEnv(envMap)
		assertCliEnvTrustCode(t, err, "TAMPER_DETECTED")
		docSym := Doctor(home)
		if docSym.OK {
			t.Fatalf("Doctor with symlink global .env = %#v, want OK=false", docSym)
		}
		_ = os.Remove(envPath)
	}
}

func TestDG1GlobalEnvStrictIsolationAndPrecedence(t *testing.T) {
	t.Setenv("DG_DG1_HELPER", "1")
	t.Setenv("GUARD_KEY", "from-os")

	home := filepath.Join(t.TempDir(), "dg-home")
	proj := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(proj, ".delivery-gate"), 0o755); err != nil {
		t.Fatalf("mkdir proj .delivery-gate: %v", err)
	}

	globalEnv := strings.Join([]string{
		"GUARD_KEY=from-global",
		"GLOB_PFX_VAL=pfx-global",
		"UNDECLARED=never-leak",
		"PATH=/evil/global/bin",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(home, ".env"), []byte(globalEnv), 0o600); err != nil {
		t.Fatalf("write global .env: %v", err)
	}

	installDG1SubprocessApp(t, home, "dg1-global-on", nil)
	installDG1SubprocessApp(t, home, "dg1-global-off", nil)
	installDG1SubprocessApp(t, home, "dg1-proj-only", nil)

	// Global config enables dg1-global-on and explicitly disables dg1-global-off.
	homeCfg := map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"dg1-global-on": map[string]any{
				"enabled": true,
				"options": map[string]any{"action": "ask", "echo_env": "GUARD_KEY,GLOB_PFX_VAL,UNDECLARED,PATH"},
			},
			"dg1-global-off": map[string]any{
				"enabled": false,
			},
		},
	}
	if _, _, err := SaveHomeConfig(home, homeCfg); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	// Project config enables dg1-global-off and dg1-proj-only, with no repo .env yet.
	projCfgBytes, _ := json.Marshal(map[string]any{
		"version":        core.ConfigVersion,
		"repo":           "owner/repo",
		"default_branch": "main",
		"apps": map[string]any{
			"dg1-global-off": map[string]any{
				"enabled": true,
				"options": map[string]any{"action": "ask", "echo_env": "GUARD_KEY,GLOB_PFX_VAL"},
			},
			"dg1-proj-only": map[string]any{
				"enabled": true,
				"options": map[string]any{"action": "ask", "echo_env": "GUARD_KEY,GLOB_PFX_VAL"},
			},
		},
	})
	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", "config.json"), projCfgBytes, 0o600); err != nil {
		t.Fatalf("write project config: %v", err)
	}

	// 1. Global guard check receives filtered global .env (not UNDECLARED, not PATH override).
	outside := t.TempDir()
	cli, out, _ := newTestCLI(t, home, outside, `{"tool_name":"run_command","tool_input":{"CommandLine":"echo hi"},"session_id":"s1"}`)
	rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"})
	if rc != 0 {
		t.Fatalf("guard check outside rc=%d out=%s", rc, out.String())
	}
	res := decodeCLIJSON(t, out)
	reason := strVal(res["reason"])
	if !strings.Contains(reason, "GUARD_KEY=from-global") || !strings.Contains(reason, "GLOB_PFX_VAL=pfx-global") {
		t.Errorf("global guard reason = %q, want GUARD_KEY=from-global and GLOB_PFX_VAL=pfx-global", reason)
	}
	if strings.Contains(reason, "never-leak") {
		t.Errorf("undeclared global .env key leaked into global guard: %q", reason)
	}
	if strings.Contains(reason, "PATH=/evil/global/bin") {
		t.Errorf("protected PATH overridden from global .env: %q", reason)
	}

	// 2. Dual-context app run inside project with repo .env:
	//    - dg1-global-on (globally enabled): OS < repo < global -> from-global
	//    - dg1-proj-only (project-only): never reads global .env -> from-repo
	//    - dg1-global-off (globally disabled): never reads global .env -> from-repo
	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", ".env"), []byte("GUARD_KEY=from-repo\n"), 0o600); err != nil {
		t.Fatalf("write repo .env: %v", err)
	}

	runInspect := func(app string) map[string]any {
		t.Helper()
		c, buf, _ := newTestCLI(t, home, proj, "")
		code := RunAdminSubcommand(context.Background(), c, "app", []string{"run", app, "inspect", "--project-root", proj, "--json"}, "")
		if code != 0 {
			t.Fatalf("app run %s rc=%d out=%s", app, code, buf.String())
		}
		m := decodeCLIJSON(t, buf)
		r, _ := m["result"].(map[string]any)
		envObj, _ := r["env"].(map[string]any)
		return envObj
	}

	gotGlobalOn := runInspect("dg1-global-on")
	if gotGlobalOn["GUARD_KEY"] != "from-global" {
		t.Errorf("dg1-global-on GUARD_KEY = %v, want from-global (OS < repo < global)", gotGlobalOn["GUARD_KEY"])
	}
	if gotGlobalOn["GLOB_PFX_VAL"] != "pfx-global" {
		t.Errorf("dg1-global-on GLOB_PFX_VAL = %v, want pfx-global", gotGlobalOn["GLOB_PFX_VAL"])
	}

	gotProjOnly := runInspect("dg1-proj-only")
	if gotProjOnly["GUARD_KEY"] != "from-repo" {
		t.Errorf("dg1-proj-only GUARD_KEY = %v, want from-repo (must not read global .env)", gotProjOnly["GUARD_KEY"])
	}
	if gotProjOnly["GLOB_PFX_VAL"] != "" {
		t.Errorf("dg1-proj-only GLOB_PFX_VAL = %v, want empty (must not leak global .env)", gotProjOnly["GLOB_PFX_VAL"])
	}

	gotGlobalOff := runInspect("dg1-global-off")
	if gotGlobalOff["GUARD_KEY"] != "from-repo" {
		t.Errorf("dg1-global-off GUARD_KEY = %v, want from-repo (disabled global app must not read global .env)", gotGlobalOff["GUARD_KEY"])
	}
	if gotGlobalOff["GLOB_PFX_VAL"] != "" {
		t.Errorf("dg1-global-off GLOB_PFX_VAL = %v, want empty (disabled global app must not leak global .env)", gotGlobalOff["GLOB_PFX_VAL"])
	}
}

func TestDG1RunGuardStopIsolatesGlobalAndProjectEnv(t *testing.T) {
	t.Setenv("DG_DG1_HELPER", "1")
	t.Setenv("GUARD_KEY", "")

	home := filepath.Join(t.TempDir(), "dg-home")
	proj := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(proj, ".delivery-gate"), 0o755); err != nil {
		t.Fatalf("mkdir proj .delivery-gate: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, ".env"), []byte("GUARD_KEY=stop-global-secret\n"), 0o600); err != nil {
		t.Fatalf("write global .env: %v", err)
	}

	installDG1SubprocessApp(t, home, "dg1-stop-global", nil)
	installDG1SubprocessApp(t, home, "dg1-stop-proj", nil)

	globalOut := filepath.Join(t.TempDir(), "global-stop.json")
	projOut := filepath.Join(t.TempDir(), "proj-stop.json")

	if _, _, err := SaveHomeConfig(home, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"dg1-stop-global": map[string]any{
				"enabled": true,
				"options": map[string]any{"out_file": globalOut},
			},
		},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}
	projCfgBytes, _ := json.Marshal(map[string]any{
		"version":        core.ConfigVersion,
		"repo":           "owner/repo",
		"default_branch": "main",
		"apps": map[string]any{
			"dg1-stop-proj": map[string]any{
				"enabled": true,
				"options": map[string]any{"out_file": projOut},
			},
		},
	})
	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", "config.json"), projCfgBytes, 0o600); err != nil {
		t.Fatalf("write project config: %v", err)
	}

	payBytes, _ := json.Marshal(map[string]any{"cwd": proj, "project_root": proj, "session_id": "s-stop"})
	cli, out, _ := newTestCLI(t, home, proj, string(payBytes))
	rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"})
	if rc != 0 {
		t.Fatalf("guard stop rc=%d out=%s", rc, out.String())
	}

	readEnvFile := func(p string) map[string]any {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("unmarshal %s: %v", p, err)
		}
		return m
	}

	gEnv := readEnvFile(globalOut)
	if gEnv["GUARD_KEY"] != "stop-global-secret" {
		t.Errorf("global stop app GUARD_KEY = %v, want stop-global-secret", gEnv["GUARD_KEY"])
	}
	pEnv := readEnvFile(projOut)
	if pEnv["GUARD_KEY"] != "" {
		t.Errorf("project stop app GUARD_KEY = %v, want empty (GlobalEnvApps must be nil for project stop host)", pEnv["GUARD_KEY"])
	}
}

func TestDG1AppRunCanonicalizeGlobalOptionsAndTimeout(t *testing.T) {
	t.Setenv("DG_DG1_HELPER", "1")
	home := filepath.Join(t.TempDir(), "dg-home")
	proj := filepath.Join(t.TempDir(), "proj")
	outside := t.TempDir()
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(proj, ".delivery-gate"), 0o755); err != nil {
		t.Fatalf("mkdir proj .delivery-gate: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, ".env"), []byte("GUARD_KEY=run-global-secret\n"), 0o600); err != nil {
		t.Fatalf("write global .env: %v", err)
	}
	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", ".env"), []byte("GUARD_KEY=run-repo-secret\n"), 0o600); err != nil {
		t.Fatalf("write repo .env: %v", err)
	}

	installDG1SubprocessApp(t, home, "dg1-run-guard", map[string]any{
		"aliases": []string{"dg1-alias"},
	})
	installDG1SubprocessApp(t, home, "dg1-slow-manifest", map[string]any{
		"action_timeout_sec": 1,
	})
	installDG1SubprocessApp(t, home, "dg1-slow-default", nil)

	if _, _, err := SaveHomeConfig(home, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"dg1-run-guard": map[string]any{
				"enabled": true,
				"options": map[string]any{"mode": "global-deny", "global_flag": true},
			},
		},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}
	projCfgBytes, _ := json.Marshal(map[string]any{
		"version":        core.ConfigVersion,
		"repo":           "owner/repo",
		"default_branch": "main",
		"apps": map[string]any{
			"dg1-run-guard": map[string]any{
				"enabled": true,
				"options": map[string]any{"mode": "repo-allow", "repo_flag": true},
			},
		},
	})
	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", "config.json"), projCfgBytes, 0o600); err != nil {
		t.Fatalf("write project config: %v", err)
	}

	t.Run("outside project canonicalizes alias and injects global options and env", func(t *testing.T) {
		cli, out, _ := newTestCLI(t, home, outside, "")
		rc := RunAdminSubcommand(context.Background(), cli, "app", []string{"run", "dg1-alias", "inspect", "--json"}, "")
		if rc != 0 {
			t.Fatalf("app run outside rc=%d out=%s", rc, out.String())
		}
		m := decodeCLIJSON(t, out)
		if m["app"] != "dg1-run-guard" {
			t.Errorf("app = %v, want dg1-run-guard", m["app"])
		}
		res, _ := m["result"].(map[string]any)
		opts, _ := res["options"].(map[string]any)
		envObj, _ := res["env"].(map[string]any)
		if opts["mode"] != "global-deny" || opts["global_flag"] != true {
			t.Errorf("options = %#v, want global-deny + global_flag=true", opts)
		}
		if envObj["GUARD_KEY"] != "run-global-secret" {
			t.Errorf("GUARD_KEY = %v, want run-global-secret", envObj["GUARD_KEY"])
		}
	})

	t.Run("inside project global options win for active global guard", func(t *testing.T) {
		cli, out, _ := newTestCLI(t, home, proj, "")
		rc := RunAdminSubcommand(context.Background(), cli, "app", []string{"run", "dg1-alias", "inspect", "--project-root", proj, "--json"}, "")
		if rc != 0 {
			t.Fatalf("app run inside project rc=%d out=%s", rc, out.String())
		}
		m := decodeCLIJSON(t, out)
		res, _ := m["result"].(map[string]any)
		opts, _ := res["options"].(map[string]any)
		envObj, _ := res["env"].(map[string]any)
		if opts["mode"] != "global-deny" {
			t.Errorf("options.mode = %v, want global-deny (global must win for active global guard)", opts["mode"])
		}
		if opts["repo_flag"] != true {
			t.Errorf("options.repo_flag = %v, want true (non-conflicting repo option preserved)", opts["repo_flag"])
		}
		if envObj["GUARD_KEY"] != "run-global-secret" {
			t.Errorf("GUARD_KEY = %v, want run-global-secret", envObj["GUARD_KEY"])
		}
	})

	t.Run("honors manifest action_timeout_sec and --timeout override", func(t *testing.T) {
		// Manifest action_timeout_sec=1 times out a 1500ms action well before 30s.
		start := time.Now()
		cli, out, _ := newTestCLI(t, home, outside, "")
		rc := RunAdminSubcommand(context.Background(), cli, "app", []string{"run", "dg1-slow-manifest", "slow", "--json"}, "")
		elapsed := time.Since(start)
		if rc == 0 {
			t.Fatalf("expected action_timeout_sec=1 to time out 1500ms action, got rc=0 out=%s", out.String())
		}
		if elapsed > 10*time.Second {
			t.Errorf("manifest action_timeout_sec=1 took %v, expected prompt timeout", elapsed)
		}

		// --timeout 3 overrides manifest action_timeout_sec=1 so 1500ms action succeeds.
		cli2, out2, _ := newTestCLI(t, home, outside, "")
		rc2 := RunAdminSubcommand(context.Background(), cli2, "app", []string{"run", "dg1-slow-manifest", "slow", "--timeout", "3", "--json"}, "")
		if rc2 != 0 {
			t.Fatalf("expected --timeout 3 to allow 1500ms action, got rc=%d out=%s", rc2, out2.String())
		}

		// --timeout 1 overrides default 30s timeout and times out 1500ms action.
		start3 := time.Now()
		cli3, out3, _ := newTestCLI(t, home, outside, "")
		rc3 := RunAdminSubcommand(context.Background(), cli3, "app", []string{"run", "dg1-slow-default", "slow", "--timeout", "1", "--json"}, "")
		if rc3 == 0 {
			t.Fatalf("expected --timeout 1 to time out 1500ms action, got rc=0 out=%s", out3.String())
		}
		if time.Since(start3) > 10*time.Second {
			t.Errorf("--timeout 1 took %v, expected prompt timeout", time.Since(start3))
		}
	})
}

func TestDG1CollectGuardRulesCancelsSiblingOnFirstDeny(t *testing.T) {
	t.Setenv("DG_DG1_HELPER", "1")
	home := filepath.Join(t.TempDir(), "dg-home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	installDG1SubprocessApp(t, home, "dg1-fast-deny", nil)
	installDG1SubprocessApp(t, home, "dg1-slow-hang", nil)

	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:     home,
		GuardOnly:   true,
		GuardBudget: 5 * time.Second,
		Apps: []core.AppBinding{
			{
				ID: "dg1-fast-deny", App: "dg1-fast-deny", Provides: []string{"guard"}, Enabled: true,
				Options: map[string]any{"action": "deny", "reason": "fast deny reason"},
			},
			{
				ID: "dg1-slow-hang", App: "dg1-slow-hang", Provides: []string{"guard"}, Enabled: true,
				Options: map[string]any{"hang": true},
			},
		},
	})
	defer reg.Close()

	start := time.Now()
	rules, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{
		ToolName:        "run_command",
		CommandSegments: [][]string{{"echo", "hi"}},
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("CollectGuardRules returned error %v (cancelled sibling should not fail evaluation)", err)
	}
	if elapsed >= 3*time.Second {
		t.Errorf("CollectGuardRules took %v, expected prompt cancellation on first deny (<3s vs 5s budget)", elapsed)
	}
	dec := core.EvaluatePreTool("run_command", map[string]any{"CommandLine": "echo hi"}, core.GuardContext{ExecTools: []string{"run_command"}}, core.PreToolOptions{
		AdapterRules: rules,
	})
	if dec.Action != core.GuardActionDeny || !strings.Contains(dec.Reason, "fast deny reason") {
		t.Errorf("decision = %#v, want deny containing %q", dec, "fast deny reason")
	}
}

func TestDG1TriggerIfStateFileManifestAndGating(t *testing.T) {
	t.Setenv("DG_DG1_HELPER", "1")

	// 1. ValidateAppManifest accepts valid relative POSIX path for guard.trigger_if_state_file.
	validManifest := map[string]any{
		"guard": map[string]any{
			"trigger_tools":         []any{"project_clone"},
			"trigger_commands":      []any{"git", "gh", "delivery-gate"},
			"trigger_if_state_file": "my-guard/quarantine.json",
		},
	}
	if _, err := ValidateAppManifest(validManifest, "state-guard"); err != nil {
		t.Fatalf("valid guard.trigger_if_state_file rejected: %v", err)
	}

	// 2. ValidateAppManifest rejects absolute, traversal, backslash, drive, empty, and non-string paths.
	badPaths := []any{
		"/etc/passwd",
		"../escape.json",
		"sub/../escape.json",
		`dir\file.json`,
		"C:quarantine.json",
		"",
		123,
	}
	for _, bad := range badPaths {
		m := map[string]any{"guard": map[string]any{"trigger_if_state_file": bad}}
		_, err := ValidateAppManifest(m, "bad-state-guard")
		var te *TrustError
		if err == nil || !errors.As(err, &te) || (te.Code != "TRUST_ERROR" && te.Code != "TAMPER_DETECTED") {
			t.Errorf("ValidateAppManifest(trigger_if_state_file=%#v) err = %v, want TrustError(TRUST_ERROR|TAMPER_DETECTED)", bad, err)
		}
	}

	// 3. CollectGuardRules skips non-matching shell commands when state file is absent,
	//    and activates shell gating once the state file exists under state_dir.
	home := filepath.Join(t.TempDir(), "dg-home")
	stateDir := filepath.Join(home, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	installDG1SubprocessApp(t, home, "dg1-state-gated", map[string]any{
		"guard": map[string]any{
			"trigger_tools":         []any{"project_clone"},
			"trigger_commands":      []any{"git", "gh", "delivery-gate"},
			"trigger_if_state_file": "dg1-state-gated/quarantine.json",
		},
	})

	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:   home,
		StateDir:  stateDir,
		GuardOnly: true,
		Apps: []core.AppBinding{
			{
				ID: "dg1-state-gated", App: "dg1-state-gated", Provides: []string{"guard"}, Enabled: true,
				Options: map[string]any{"action": "deny", "reason": "quarantined"},
			},
		},
	})
	defer reg.Close()

	// State file absent: benign npm install must NOT trigger dg1-state-gated.
	rulesAbsent, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{
		ToolName:        "run_command",
		CommandSegments: [][]string{{"npm", "install"}},
	})
	if err != nil {
		t.Fatalf("CollectGuardRules (state absent, npm install): %v", err)
	}
	if len(rulesAbsent) != 0 {
		t.Errorf("expected 0 rules when state file is absent for npm install, got %d", len(rulesAbsent))
	}

	// State file absent: declared trigger_commands ("git") and trigger_tools ("project_clone") still trigger.
	rulesGit, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{
		ToolName:        "run_command",
		CommandSegments: [][]string{{"git", "clone", "https://example.com/repo"}},
	})
	if err != nil || len(rulesGit) != 1 {
		t.Errorf("CollectGuardRules (state absent, git clone) = (%d rules, %v), want 1 rule", len(rulesGit), err)
	}
	rulesClone, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{
		ToolName: "project_clone",
	})
	if err != nil || len(rulesClone) != 1 {
		t.Errorf("CollectGuardRules (state absent, project_clone) = (%d rules, %v), want 1 rule", len(rulesClone), err)
	}

	// State file present: npm install MUST now trigger dg1-state-gated!
	qPath := filepath.Join(stateDir, "dg1-state-gated", "quarantine.json")
	if err := os.MkdirAll(filepath.Dir(qPath), 0o700); err != nil {
		t.Fatalf("mkdir quarantine dir: %v", err)
	}
	if err := os.WriteFile(qPath, []byte(`{"active":true}`), 0o600); err != nil {
		t.Fatalf("write quarantine.json: %v", err)
	}
	rulesPresent, err := reg.CollectGuardRules(context.Background(), GuardEvalPayload{
		ToolName:        "run_command",
		CommandSegments: [][]string{{"npm", "install"}},
	})
	if err != nil {
		t.Fatalf("CollectGuardRules (state present, npm install): %v", err)
	}
	if len(rulesPresent) != 1 {
		t.Errorf("expected 1 rule when state file is present for npm install, got %d", len(rulesPresent))
	}
}