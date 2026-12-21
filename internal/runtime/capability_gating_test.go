package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestCapabilityHelperProcess(t *testing.T) {
	if os.Getenv("DG_CAP_HELPER") != "1" {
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
		id, method := req["id"], strVal(req["method"])
		params, _ := req["params"].(map[string]any)
		switch method {
		case "initialize":
			cfg, _ := params["config"].(map[string]any)
			initOpts, _ = cfg["options"].(map[string]any)
			appName := strVal(params["app"])
			res := map[string]any{
				"name":     appName,
				"version":  "1.0.0",
				"provides": toStringSlice(initOpts["helper_provides"]),
			}
			if len(toStringSlice(initOpts["helper_provides"])) == 0 {
				res["provides"] = []string{"harness"}
			}
			if omit, _ := initOpts["omit_capabilities"].(bool); !omit {
				if rawCaps, has := initOpts["init_capabilities"]; has {
					res["capabilities"] = toStringSlice(rawCaps)
				} else if envCaps := os.Getenv("DG_CAP_INIT_CAPS_MAP"); envCaps != "" {
					var m map[string][]string
					if json.Unmarshal([]byte(envCaps), &m) == nil {
						if caps, ok := m[appName]; ok {
							res["capabilities"] = caps
						} else {
							res["capabilities"] = []string{}
						}
					}
				} else {
					res["capabilities"] = []string{}
				}
			}
			ok(id, res)
		case "harness.status":
			ok(id, map[string]any{"installed": true, "ok": true, "method_called": "harness.status"})
		case "harness.check":
			fail(id, "METHOD_NOT_FOUND", "harness.check was renamed to harness.status")
		case "harness.sync_rules":
			if lp := strVal(initOpts["sync_log"]); lp != "" {
				b, _ := json.Marshal(params)
				_ = os.WriteFile(lp, b, 0o600)
			}
			ok(id, map[string]any{"synced": true})
		case "harness.session_transcript":
			outPath := strVal(params["output_path"])
			if outPath == "" {
				fn := firstNonEmptyRT(strVal(params["output_filename"]), "transcript.md")
				outPath = filepath.Join(os.TempDir(), fn)
			}
			ok(id, map[string]any{
				"session_id":           strVal(params["session_id"]),
				"output_path":          outPath,
				"markdown":             "# transcript",
				"owner_turns":          2,
				"total_dialogue_turns": 4,
			})
		case "harness.session_spawn":
			ok(id, map[string]any{
				"session_id": "spawned-42",
				"url":        "http://127.0.0.1/session/spawned-42",
				"model":      firstNonEmptyRT(strVal(params["model"]), "tier-model"),
				"model_tier": strVal(params["model_tier"]),
				"title":      strVal(params["title"]),
				"metadata": map[string]any{
					"attachments":       params["attachments"],
					"parent_session_id": params["parent_session_id"],
					"options":           params["options"],
				},
			})
		case "tracker.extract_refs", "tracker.validate_open", "tracker.get_tickets":
			if lp := strVal(initOpts["tracker_log"]); lp != "" {
				f, err := os.OpenFile(lp, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
				if err == nil {
					b, _ := json.Marshal(map[string]any{
						"method":      method,
						"target_repo": params["target_repo"],
					})
					_, _ = f.Write(append(b, '\n'))
					_ = f.Close()
				}
			}
			switch method {
			case "tracker.extract_refs":
				ok(id, map[string]any{"refs": []any{map[string]any{"key": "#292"}}})
			case "tracker.validate_open":
				ok(id, map[string]any{"valid": true, "status": "VALID", "state": "open"})
			case "tracker.get_tickets":
				ok(id, map[string]any{"valid": true, "status": "VALID", "tickets": []any{map[string]any{"key": "#292"}}})
			}
		case "shutdown":
			ok(id, map[string]any{})
			os.Exit(0)
		default:
			fail(id, "METHOD_NOT_FOUND", "unknown method: "+method)
		}
	}
}

func installArtifactCapApp(t *testing.T, homeDir, name string, provides, manifestCaps []string, kind string) {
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
	entry := ""
	if kind == "artifact" {
		entry = "run.sh"
		script := "#!/bin/sh\nexec \"" + exe + "\" -test.run=^TestCapabilityHelperProcess$ \"$@\"\n"
		if goruntime.GOOS == "windows" {
			entry = "run.cmd"
			script = "@echo off\r\n\"" + exe + "\" -test.run=^TestCapabilityHelperProcess$ %*\r\n"
		}
		fp := filepath.Join(appDir, entry)
		if err := os.WriteFile(fp, []byte(script), 0o755); err != nil {
			t.Fatalf("write %s: %v", fp, err)
		}
		h, err := SHA256File(fp)
		if err != nil {
			t.Fatalf("hash %s: %v", fp, err)
		}
		files[entry] = h
	}
	mf := map[string]any{
		"schema":        1,
		"name":          name,
		"api_version":   1,
		"version":       "1.0.0",
		"provides":      provides,
		"scopes":        []string{"global", "project"},
		"env_allowlist": []string{"DG_CAP_HELPER", "DG_CAP_INIT_CAPS_MAP"},
	}
	if kind == "artifact" {
		mf["entrypoint"] = entry
	} else {
		mf["command"] = []string{exe, "-test.run=^TestCapabilityHelperProcess$"}
	}
	if manifestCaps != nil {
		mf["capabilities"] = manifestCaps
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
			"installed_at": "2026-12-21T00:00:00Z", "api_version": 1, "kind": kind,
			"entrypoint": entry, "files": files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}
}

func installSkillWithRequiresCaps(t *testing.T, homeDir, name string, reqCaps []string) {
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
	writeHash("SKILL.md", "---\nname: "+name+"\ndescription: test skill\n---\n# "+name+"\n")
	mf := map[string]any{
		"schema":                1,
		"name":                  name,
		"api_version":           1,
		"version":               "1.0.0",
		"kind":                  "skill",
		"provides":              []string{"skill"},
		"scopes":                []string{"global", "project"},
		"requires_capabilities": reqCaps,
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
			"installed_at": "2026-12-21T00:00:00Z", "api_version": 1, "kind": "skill",
			"entrypoint": "", "files": files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}
}

func TestValidateAppManifestRequiresCapabilities(t *testing.T) {
	validSkill := func() map[string]any {
		return map[string]any{
			"schema":      1,
			"api_version": 1,
			"name":        "cap-skill",
			"kind":        "skill",
			"provides":    []any{"skill"},
			"scopes":      []any{"global", "project"},
		}
	}

	cases := []struct {
		name   string
		mf     map[string]any
		wantOK bool
	}{
		{
			name: "valid_skill_requires_capabilities",
			mf: func() map[string]any {
				m := validSkill()
				m["requires_capabilities"] = []any{"session_transcript", "session_spawn"}
				return m
			}(),
			wantOK: true,
		},
		{
			name: "skill_forbids_capabilities",
			mf: func() map[string]any {
				m := validSkill()
				m["capabilities"] = []any{"global_rules_sync"}
				return m
			}(),
			wantOK: false,
		},
		{
			name: "skill_rejects_uppercase_capability",
			mf: func() map[string]any {
				m := validSkill()
				m["requires_capabilities"] = []any{"SessionSpawn"}
				return m
			}(),
			wantOK: false,
		},
		{
			name: "skill_rejects_hyphen_capability",
			mf: func() map[string]any {
				m := validSkill()
				m["requires_capabilities"] = []any{"session-spawn"}
				return m
			}(),
			wantOK: false,
		},
		{
			name: "skill_rejects_duplicate_capability",
			mf: func() map[string]any {
				m := validSkill()
				m["requires_capabilities"] = []any{"session_spawn", "session_spawn"}
				return m
			}(),
			wantOK: false,
		},
		{
			name: "executable_forbids_requires_capabilities",
			mf: map[string]any{
				"schema":                1,
				"api_version":           1,
				"name":                  "exec-harness",
				"provides":              []any{"harness"},
				"command":               []any{"sh", "-c", "true"},
				"requires_capabilities": []any{"session_spawn"},
			},
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateAppManifest(tc.mf, strVal(tc.mf["name"]))
			if tc.wantOK {
				if err != nil {
					t.Fatalf("ValidateAppManifest unexpected err: %v", err)
				}
				return
			}
			assertTrustErrCode(t, err, "TRUST_ERROR")
		})
	}
}

func TestAppProcessCapabilityCrossCheckOnArtifactKind(t *testing.T) {
	t.Setenv("DG_CAP_HELPER", "1")
	homeDir := t.TempDir()
	projDir := t.TempDir()

	// Over-claiming artifact app fails closed with CAPABILITY_MISMATCH.
	installArtifactCapApp(t, homeDir, "overclaim-harness", []string{"harness"}, []string{"session_spawn"}, "artifact")
	reg := NewAppRegistry(AppRegistryOptions{HomeDir: homeDir, ProjectRoot: projDir})
	defer reg.Close()
	host := reg.Host()
	_, err := host.Call(context.Background(), "overclaim-harness", map[string]any{
		"helper_provides":   []any{"harness"},
		"init_capabilities": []any{},
	}, "harness.status", map[string]any{}, CallOptions{})
	var he *AppHostError
	if !errors.As(err, &he) || he.Code != "CAPABILITY_MISMATCH" {
		t.Fatalf("over-claiming artifact app err = %v, want AppHostError(CAPABILITY_MISMATCH)", err)
	}

	// v0.9.0 compat: empty manifest capabilities + omitted initialize.capabilities succeeds.
	installArtifactCapApp(t, homeDir, "legacy-harness", []string{"harness"}, nil, "artifact")
	if _, err := host.Call(context.Background(), "legacy-harness", map[string]any{
		"helper_provides":   []any{"harness"},
		"omit_capabilities": true,
	}, "harness.status", map[string]any{}, CallOptions{}); err != nil {
		t.Fatalf("v0.9.0 omitted-capabilities artifact app failed: %v", err)
	}

	// Under-claiming artifact app succeeds (effective capabilities = manifest ∩ init).
	installArtifactCapApp(t, homeDir, "underclaim-harness", []string{"harness"}, []string{"global_rules_sync"}, "artifact")
	if _, err := host.Call(context.Background(), "underclaim-harness", map[string]any{
		"helper_provides":   []any{"harness"},
		"init_capabilities": []any{"global_rules_sync", "session_spawn"},
	}, "harness.status", map[string]any{}, CallOptions{}); err != nil {
		t.Fatalf("under-claiming artifact app failed: %v", err)
	}
}

func TestLayer1ConfigSetAndLayer2RulesSyncAndDoctorCapabilityGating(t *testing.T) {
	t.Setenv("DG_CAP_HELPER", "1")
	homeDir := t.TempDir()
	projDir := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	installArtifactCapApp(t, homeDir, "harness-full", []string{"harness"}, []string{"global_rules_sync", "session_transcript", "session_spawn"}, "artifact")
	installArtifactCapApp(t, homeDir, "harness-basic", []string{"harness"}, []string{"global_rules_sync"}, "artifact")
	installSkillWithRequiresCaps(t, homeDir, "skill-sess", []string{"session_transcript", "session_spawn"})

	t.Setenv("DG_CAP_INIT_CAPS_MAP", `{"harness-full":["global_rules_sync","session_transcript","session_spawn"],"harness-basic":["global_rules_sync"]}`)
	writeTestProjectConfig(t, projDir, "acme/cap-demo", map[string]any{
		"fg":         map[string]any{"app": "fg-app", "enabled": true},
		"skill-sess": map[string]any{"enabled": true},
	})

	// Layer 1: config set on a skill with unsatisfied harness warns on stderr and returns JSON warnings + exit 0.
	cfgPayload := `{"version":4,"kind":"repo","repo":"acme/cap-demo","apps":{"fg":{"app":"fg-app","enabled":true},"skill-sess":{"enabled":true}}}`
	cli, out, errBuf := newTestCLI(t, homeDir, projDir, cfgPayload)
	if rc := RunCLI(cli, []string{"config", "set", "--project-root", projDir, "--stdin-json", "--json"}); rc != 0 {
		t.Fatalf("config set skill rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	cfgRes := decodeCLIJSON(t, out)
	if _, hasWarn := cfgRes["warnings"]; !hasWarn {
		t.Errorf("Layer 1 config set JSON missing warnings field: %v", cfgRes)
	}
	if _, hasCompat := cfgRes["capability_compatibility"]; !hasCompat {
		t.Errorf("Layer 1 config set JSON missing capability_compatibility field: %v", cfgRes)
	}

	// Layer 2: rules sync filters skill-sess for harness-basic and reports skip reason.
	cli, out, errBuf = newTestCLI(t, homeDir, projDir, "")
	if rc := RunCLI(cli, []string{"rules", "sync", "--json"}); rc != 0 {
		t.Fatalf("rules sync rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	wantSkip := "skipped skill-sess for harness-basic: missing capability"
	if !strings.Contains(out.String(), wantSkip) {
		t.Errorf("rules sync output missing %q:\n%s", wantSkip, out.String())
	}

	// Layer 2: doctor also reports skipped skill for unsupported harness.
	cli, out, errBuf = newTestCLI(t, homeDir, projDir, "")
	_ = RunCLI(cli, []string{"doctor", "--json"})
	if !strings.Contains(out.String(), wantSkip) {
		t.Errorf("doctor output missing %q:\n%s", wantSkip, out.String())
	}
}

func TestSubprocessTrackerAdapterPassesTargetRepoParam(t *testing.T) {
	t.Setenv("DG_CAP_HELPER", "1")
	homeDir := t.TempDir()
	projDir := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "tracker.jsonl")

	installArtifactCapApp(t, homeDir, "cap-tracker", []string{"tracker"}, nil, "script")
	reg := NewAppRegistry(AppRegistryOptions{HomeDir: homeDir, ProjectRoot: projDir})
	defer reg.Close()
	host := reg.Host()
	proc, err := host.Process("cap-tracker", map[string]any{
		"helper_provides": []any{"tracker"},
		"tracker_log":     logPath,
	})
	if err != nil {
		t.Fatalf("host.Process(cap-tracker): %v", err)
	}
	adapter := NewSubprocessTrackerAdapter(proc, "cap-tracker", "tr", map[string]any{})
	opts := map[string]any{"target_repo": "acme/target-repo"}

	if _, err := adapter.ExtractRefs(context.Background(), "fix #292", opts); err != nil {
		t.Fatalf("ExtractRefs: %v", err)
	}
	if _, err := adapter.ValidateOpen(context.Background(), core.TaskRef{Key: "#292"}, opts); err != nil {
		t.Fatalf("ValidateOpen: %v", err)
	}
	if _, err := adapter.GetTickets(context.Background(), []core.TaskRef{{Key: "#292"}}, opts); err != nil {
		t.Fatalf("GetTickets: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read tracker log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("tracker log lines = %d, want 3 (%s)", len(lines), string(raw))
	}
	for _, line := range lines {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal tracker log line %q: %v", line, err)
		}
		if rec["target_repo"] != "acme/target-repo" {
			t.Errorf("tracker RPC %v target_repo = %#v, want %q", rec["method"], rec["target_repo"], "acme/target-repo")
		}
	}
}
