package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

type crossRepoGuardTrace struct {
	InitRepo         string   `json:"init_repo"`
	ContextRepo      string   `json:"context_repo"`
	OptionsRepos     []string `json:"options_repos"`
	ExtractRefsRepos []string `json:"extract_refs_repos"`
	GetTicketsRepos  []string `json:"get_tickets_repos"`
	TicketKeys       []string `json:"ticket_keys"`
}

var crossRepoBranchNumRe = regexp.MustCompile(`(?:^|/)(\d+)-`)

// TestCrossRepoGuardHelperProcess serves api_version: 1 workspace, tracker, and guard RPCs for cross-repo tests.
func TestCrossRepoGuardHelperProcess(t *testing.T) {
	if os.Getenv("DG_CROSS_REPO_GUARD_HELPER") != "1" {
		return
	}
	reader := bufio.NewReader(os.Stdin)
	enc := json.NewEncoder(os.Stdout)

	var (
		initRepo   string
		initOpts   map[string]any
		tracePath  string
		trace      crossRepoGuardTrace
		openIssues = map[string]bool{
			"acme/host-repo#200":      true,
			"acme/target-repo#104": true,
		}
	)

	writeTrace := func() {
		if tracePath == "" {
			return
		}
		if b, err := json.Marshal(trace); err == nil {
			_ = os.WriteFile(tracePath, b, 0o600)
		}
	}

	rawOptRepos := func(opts map[string]any) []string {
		if opts != nil {
			if rs := toStringSlice(opts["repos"]); len(rs) > 0 {
				return rs
			}
		}
		if initOpts != nil {
			if rs := toStringSlice(initOpts["repos"]); len(rs) > 0 {
				return rs
			}
		}
		return nil
	}
	effectiveRepos := func(opts map[string]any) []string {
		rs := rawOptRepos(opts)
		if initRepo != "" && !slices.Contains(rs, initRepo) {
			return []string{initRepo}
		}
		if len(rs) > 0 {
			return rs
		}
		if initRepo != "" {
			return []string{initRepo}
		}
		return nil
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
		id := req["id"]
		method, _ := req["method"].(string)
		params, _ := req["params"].(map[string]any)
		switch method {
		case "initialize":
			cfg, _ := params["config"].(map[string]any)
			initRepo = strVal(cfg["repo"])
			initOpts, _ = cfg["options"].(map[string]any)
			if strVal(initOpts["role"]) != "workspace" {
				tracePath = firstNonEmptyRT(strVal(initOpts["trace_path"]), os.Getenv("DG_CROSS_REPO_TRACE_PATH"))
				trace.InitRepo = initRepo
				writeTrace()
			}
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"provides": []string{"workspace", "tracker", "guard"}}})
		case "workspace.status":
			var leases []any
			if lp := firstNonEmptyRT(strVal(initOpts["leases_path"]), os.Getenv("DG_CROSS_REPO_LEASES_PATH")); lp != "" {
				if raw, err := os.ReadFile(lp); err == nil {
					_ = json.Unmarshal(raw, &leases)
				}
			} else {
				leases, _ = initOpts["leases"].([]any)
			}
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"leases": leases}})
		case "workspace.writable_roots":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"writable_roots": []string{}}})
		case "tracker.extract_refs":
			opts, _ := params["options"].(map[string]any)
			repos := effectiveRepos(opts)
			trace.ExtractRefsRepos = repos
			writeTrace()
			text := strVal(params["text"])
			refs := []map[string]any{}
			if m := crossRepoBranchNumRe.FindStringSubmatch(text); len(m) == 2 && len(repos) > 0 {
				refs = append(refs, map[string]any{"tracker_kind": "tracker-guard", "key": repos[0] + "#" + m[1], "raw": m[1]})
			}
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"refs": refs}})
		case "tracker.get_tickets":
			opts, _ := params["options"].(map[string]any)
			repos := effectiveRepos(opts)
			trace.GetTicketsRepos = repos
			writeTrace()
			rawRefs, _ := params["refs"].([]any)
			tickets := []map[string]any{}
			anyOpen := false
			for _, rr := range rawRefs {
				rm, _ := rr.(map[string]any)
				key := strVal(rm["key"])
				state := "closed"
				if openIssues[key] {
					state = "open"
					anyOpen = true
				}
				tickets = append(tickets, map[string]any{"key": key, "state": state})
			}
			status := "INVALID"
			if anyOpen {
				status = "VALID"
			}
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"valid": anyOpen, "status": status, "tickets": tickets}})
		case "guard.eval":
			ctxMap, _ := params["context"].(map[string]any)
			opts, _ := params["options"].(map[string]any)
			if strVal(initOpts["role"]) == "workspace" {
				_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"decision": map[string]any{"action": "allow", "reason": ""}}})
				continue
			}
			repos := effectiveRepos(opts)
			trace.ContextRepo = strVal(ctxMap["repo"])
			trace.OptionsRepos = rawOptRepos(opts)
			if rawTkts, ok := ctxMap["tickets"].([]any); ok {
				for _, rt := range rawTkts {
					if tm, ok := rt.(map[string]any); ok {
						trace.TicketKeys = append(trace.TicketKeys, strVal(tm["key"]))
					}
				}
			}
			writeTrace()

			if rawTkts, ok := ctxMap["tickets"].([]any); ok && len(rawTkts) > 0 {
				allowed := false
				for _, rt := range rawTkts {
					if tm, ok := rt.(map[string]any); ok && strings.EqualFold(strVal(tm["state"]), "open") {
						allowed = true
						break
					}
				}
				if allowed {
					_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"decision": map[string]any{"action": "allow", "reason": "open ticket in context"}}})
				} else {
					_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"decision": map[string]any{"action": "deny", "reason": "no open issue in context"}}})
				}
				continue
			}

			br := strVal(ctxMap["branch"])
			m := crossRepoBranchNumRe.FindStringSubmatch(br)
			if len(m) != 2 || len(repos) == 0 {
				_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"decision": map[string]any{"action": "deny", "reason": "no issue ref in branch"}}})
				continue
			}
			key := repos[0] + "#" + m[1]
			if openIssues[key] {
				_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"decision": map[string]any{"action": "allow", "reason": "open issue verified: " + key}}})
			} else {
				_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"decision": map[string]any{"action": "deny", "reason": key + " is closed (closed/pr)"}}})
			}
		case "shutdown":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"ok": true}})
			os.Exit(0)
		default:
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": false, "error": map[string]any{"code": "METHOD_NOT_FOUND", "message": method}})
		}
	}
}

func installCrossRepoHelperApp(t *testing.T, homeDir, name string, provides []string, guardSpec map[string]any) {
	t.Helper()
	appDir := filepath.Join(homeDir, "apps", name)
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", name, err)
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
		"schema":        1,
		"name":          name,
		"api_version":   1,
		"version":       "1.0.0",
		"provides":      provides,
		"entrypoint":    "run.sh",
		"command":       []string{os.Args[0], "-test.run=^TestCrossRepoGuardHelperProcess$"},
		"env_allowlist": []string{"DG_CROSS_REPO_GUARD_HELPER", "DG_CROSS_REPO_TRACE_PATH", "DG_CROSS_REPO_LEASES_PATH"},
		"guard":         guardSpec,
	}
	b, err := json.Marshal(mf)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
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
			"entrypoint": "run.sh", "files": files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}
}

func TestRunGuardCrossRepoSlotPropagatesTargetRepo(t *testing.T) {
	t.Setenv("DG_CROSS_REPO_GUARD_HELPER", "1")

	cases := []struct {
		name             string
		hostReposOpt     []string
		needsTickets     bool
		lease            map[string]any
		toolArgs         map[string]any
		wantAction       string
		wantReasonSubstr string
		wantInitRepo     string
		wantContextRepo  string
		wantOptionsRepos []string
		wantTicketKeys   []string
	}{
		{
			name:         "cross-repo slot via workspace status repo allows open target issue",
			hostReposOpt: []string{"acme/host-repo"},
			lease: map[string]any{
				"workspace_id": "slot-cross-104",
				"project_root": "/projects/delivery-gate-apps",
				"holder":       "sess-1",
				"branch":       "feat/104-decouple-auto-review-cli",
				"state":        "active",
				"repo":         "acme/target-repo",
			},
			toolArgs: map[string]any{
				"slot_id": "slot-cross-104",
				"path":    "apps/auto-review/main.go",
				"content": "package main\n",
			},
			wantAction:       "allow",
			wantInitRepo:     "acme/target-repo",
			wantContextRepo:  "acme/target-repo",
			wantOptionsRepos: []string{"acme/target-repo"},
		},
		{
			name:         "cross-repo slot fails closed when target issue is closed",
			hostReposOpt: []string{"acme/host-repo"},
			lease: map[string]any{
				"workspace_id": "slot-cross-999",
				"project_root": "/projects/delivery-gate-apps",
				"holder":       "sess-1",
				"branch":       "feat/999-closed-issue",
				"state":        "active",
				"repo":         "acme/target-repo",
			},
			toolArgs: map[string]any{
				"slot_id": "slot-cross-999",
				"path":    "apps/auto-review/main.go",
				"content": "package main\n",
			},
			wantAction:       "deny",
			wantReasonSubstr: "acme/target-repo#999 is closed",
			wantInitRepo:     "acme/target-repo",
			wantContextRepo:  "acme/target-repo",
			wantOptionsRepos: []string{"acme/target-repo"},
		},
		{
			name:         "cross-repo via explicit project arg when lease repo is empty",
			hostReposOpt: []string{"acme/host-repo"},
			lease: map[string]any{
				"workspace_id": "slot-arg-104",
				"project_root": "/projects/delivery-gate-apps",
				"holder":       "sess-1",
				"branch":       "feat/104-decouple-auto-review-cli",
				"state":        "active",
			},
			toolArgs: map[string]any{
				"slot_id": "slot-arg-104",
				"project": "acme/target-repo",
				"path":    "apps/auto-review/main.go",
				"content": "package main\n",
			},
			wantAction:       "allow",
			wantInitRepo:     "acme/target-repo",
			wantContextRepo:  "acme/target-repo",
			wantOptionsRepos: []string{"acme/target-repo"},
		},
		{
			name:         "cross-repo via git remote URL in lease repo normalizes to owner/repo",
			hostReposOpt: []string{"acme/host-repo"},
			lease: map[string]any{
				"workspace_id": "slot-url-104",
				"project_root": "/projects/delivery-gate-apps",
				"holder":       "sess-1",
				"branch":       "feat/104-decouple-auto-review-cli",
				"state":        "active",
				"repo":         "https://github.com/acme/target-repo.git",
			},
			toolArgs: map[string]any{
				"slot_id": "slot-url-104",
				"path":    "apps/auto-review/main.go",
				"content": "package main\n",
			},
			wantAction:       "allow",
			wantInitRepo:     "acme/target-repo",
			wantContextRepo:  "acme/target-repo",
			wantOptionsRepos: []string{"acme/target-repo"},
		},
		{
			name:         "same-repo slot preserves host repo and multi-repo allowlist",
			hostReposOpt: []string{"acme/host-repo", "acme/extra-repo"},
			lease: map[string]any{
				"workspace_id": "slot-same-200",
				"project_root": "/projects/delivery-gate",
				"holder":       "sess-1",
				"branch":       "feat/200-same-repo",
				"state":        "active",
				"repo":         "acme/host-repo",
			},
			toolArgs: map[string]any{
				"slot_id": "slot-same-200",
				"path":    "internal/runtime/cli_guard.go",
				"content": "package runtime\n",
			},
			wantAction:       "allow",
			wantInitRepo:     "acme/host-repo",
			wantContextRepo:  "acme/host-repo",
			wantOptionsRepos: []string{"acme/host-repo", "acme/extra-repo"},
		},
		{
			name:         "hostile filesystem path in project arg fails closed to host repo",
			hostReposOpt: []string{"acme/host-repo"},
			lease: map[string]any{
				"workspace_id": "slot-hostile-104",
				"project_root": "/projects/delivery-gate",
				"holder":       "sess-1",
				"branch":       "feat/104-closed-in-host",
				"state":        "active",
			},
			toolArgs: map[string]any{
				"slot_id": "slot-hostile-104",
				"project": "/workspaces/delivery-gate-apps",
				"path":    "README.md",
				"content": "x\n",
			},
			wantAction:       "deny",
			wantReasonSubstr: "acme/host-repo#104 is closed",
			wantInitRepo:     "acme/host-repo",
			wantContextRepo:  "acme/host-repo",
			wantOptionsRepos: []string{"acme/host-repo"},
		},
		{
			name:         "cross-repo with needs_tickets passes target repo to tracker extract and get_tickets",
			hostReposOpt: []string{"acme/host-repo"},
			needsTickets: true,
			lease: map[string]any{
				"workspace_id": "slot-tickets-104",
				"project_root": "/projects/delivery-gate-apps",
				"holder":       "sess-1",
				"branch":       "feat/104-decouple-auto-review-cli",
				"state":        "active",
				"repo":         "acme/target-repo",
			},
			toolArgs: map[string]any{
				"slot_id": "slot-tickets-104",
				"path":    "apps/auto-review/main.go",
				"content": "package main\n",
			},
			wantAction:       "allow",
			wantInitRepo:     "acme/target-repo",
			wantContextRepo:  "acme/target-repo",
			wantOptionsRepos: []string{"acme/target-repo"},
			wantTicketKeys:   []string{"acme/target-repo#104"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			homeDir := t.TempDir()
			projRoot := t.TempDir()
			traceFile := filepath.Join(t.TempDir(), "trace.json")

			installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
			installCrossRepoHelperApp(t, homeDir, "ws-app", []string{"workspace", "guard"}, map[string]any{
				"mcp_tool_suffixes": []string{"write", "edit", "acquire", "read"},
				"mutating_tools":    []string{"write", "edit"},
				"mcp_wrappers": []any{
					map[string]any{
						"tool":      "call_mcp_tool",
						"name_keys": []any{"ToolName", "tool_name", "name"},
						"args_keys": []any{"Arguments", "arguments"},
					},
				},
				"payload_mapping": map[string]any{
					"workspace_id_keys": []string{"slot_id"},
					"repo_keys":         []string{"project"},
				},
				"trigger_tools": []string{"write", "edit"},
			})
			installCrossRepoHelperApp(t, homeDir, "tracker-guard", []string{"tracker", "guard"}, map[string]any{
				"trigger_tools": []string{"write", "edit"},
				"needs_tickets": tc.needsTickets,
			})

			leasesFile := filepath.Join(t.TempDir(), "leases.json")
			leasesBytes, err := json.Marshal([]any{tc.lease})
			if err != nil {
				t.Fatalf("marshal leases: %v", err)
			}
			if err := os.WriteFile(leasesFile, leasesBytes, 0o600); err != nil {
				t.Fatalf("write leases: %v", err)
			}
			t.Setenv("DG_CROSS_REPO_TRACE_PATH", traceFile)
			t.Setenv("DG_CROSS_REPO_LEASES_PATH", leasesFile)

			writeTestProjectConfig(t, projRoot, "acme/host-repo", map[string]any{
				"fg": map[string]any{
					"app":     "fg-app",
					"enabled": true,
				},
				"ws-app": map[string]any{
					"app":     "ws-app",
					"enabled": true,
					"options": map[string]any{
						"role": "workspace",
					},
				},
				"tracker-guard": map[string]any{
					"app":     "tracker-guard",
					"enabled": true,
					"options": map[string]any{
						"repos": tc.hostReposOpt,
					},
				},
			})

			payObj := map[string]any{
				"session_id": "sess-1",
				"tool_name":  "call_mcp_tool",
				"args": map[string]any{
					"ToolName":  "write",
					"Arguments": tc.toolArgs,
				},
				"cwd": filepath.ToSlash(projRoot),
			}
			payBytes, err := json.Marshal(payObj)
			if err != nil {
				t.Fatalf("marshal payload: %v", err)
			}

			cli, out, _ := newTestCLI(t, homeDir, projRoot, string(payBytes))
			if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
				t.Fatalf("RunGuardCLI rc=%d out=%s", rc, out.String())
			}
			res := decodeCLIJSON(t, out)
			if got := strVal(res["action"]); got != tc.wantAction {
				t.Errorf("action = %q, want %q (full=%v)", got, tc.wantAction, res)
			}
			if tc.wantReasonSubstr != "" && !strings.Contains(strVal(res["reason"]), tc.wantReasonSubstr) {
				t.Errorf("reason = %q, want substring %q", strVal(res["reason"]), tc.wantReasonSubstr)
			}

			rawTrace, err := os.ReadFile(traceFile)
			if err != nil {
				t.Fatalf("read trace file: %v", err)
			}
			var gotTrace crossRepoGuardTrace
			dec := json.NewDecoder(strings.NewReader(string(rawTrace)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&gotTrace); err != nil {
				t.Fatalf("decode trace: %v (raw=%s)", err, string(rawTrace))
			}

			if gotTrace.InitRepo != tc.wantInitRepo {
				t.Errorf("init_repo = %q, want %q", gotTrace.InitRepo, tc.wantInitRepo)
			}
			if gotTrace.ContextRepo != tc.wantContextRepo {
				t.Errorf("context_repo = %q, want %q", gotTrace.ContextRepo, tc.wantContextRepo)
			}
			if !slices.Equal(gotTrace.OptionsRepos, tc.hostReposOpt) {
				t.Errorf("options_repos = %v, want unmutated %v", gotTrace.OptionsRepos, tc.hostReposOpt)
			}
			if tc.needsTickets {
				if !slices.Equal(gotTrace.ExtractRefsRepos, tc.wantOptionsRepos) {
					t.Errorf("extract_refs_repos = %v, want %v", gotTrace.ExtractRefsRepos, tc.wantOptionsRepos)
				}
				if !slices.Equal(gotTrace.GetTicketsRepos, tc.wantOptionsRepos) {
					t.Errorf("get_tickets_repos = %v, want %v", gotTrace.GetTicketsRepos, tc.wantOptionsRepos)
				}
				if !slices.Equal(gotTrace.TicketKeys, tc.wantTicketKeys) {
					t.Errorf("ticket_keys = %v, want %v", gotTrace.TicketKeys, tc.wantTicketKeys)
				}
			}
		})
	}
}

func TestCrossRepoTargetConfigFromKnownProjects(t *testing.T) {
	t.Setenv("DG_CROSS_REPO_GUARD_HELPER", "1")

	cases := []struct {
		name             string
		setupTargetCfg   func(t *testing.T, targetRoot string)
		setupState       func(t *testing.T, stateDir string)
		branch           string
		wantAction       string
		wantReasonSubstr string
	}{
		{
			name: "target repo config disables tracker guard",
			setupTargetCfg: func(t *testing.T, targetRoot string) {
				t.Helper()
				writeTestProjectConfig(t, targetRoot, "acme/target-repo", map[string]any{
					"fg": map[string]any{
						"app":     "fg-app",
						"enabled": true,
					},
					"ws-app": map[string]any{
						"app":     "ws-app",
						"enabled": true,
						"options": map[string]any{
							"role": "workspace",
						},
					},
					"tracker-guard": map[string]any{
						"app":     "tracker-guard",
						"enabled": false,
					},
				})
			},
			branch:     "chore/no-issue-ref",
			wantAction: "allow",
		},
		{
			name: "target repo corrupt config fails closed",
			setupTargetCfg: func(t *testing.T, targetRoot string) {
				t.Helper()
				dgDir := filepath.Join(targetRoot, ".delivery-gate")
				if err := os.MkdirAll(dgDir, 0o755); err != nil {
					t.Fatalf("mkdir .delivery-gate: %v", err)
				}
				if err := os.WriteFile(filepath.Join(dgDir, "config.json"), []byte("{invalid json"), 0o600); err != nil {
					t.Fatalf("write corrupt config.json: %v", err)
				}
			},
			branch:           "feat/104-valid-ref",
			wantAction:       "deny",
			wantReasonSubstr: "config",
		},
		{
			name: "invalid known-projects.json fails closed",
			setupTargetCfg: func(t *testing.T, targetRoot string) {
				t.Helper()
			},
			setupState: func(t *testing.T, stateDir string) {
				t.Helper()
				if err := os.WriteFile(KnownProjectsPath(stateDir), []byte("{invalid json"), 0o600); err != nil {
					t.Fatalf("write corrupt known-projects.json: %v", err)
				}
			},
			branch:           "feat/104-valid-ref",
			wantAction:       "deny",
			wantReasonSubstr: "config",
		},
		{
			name: "target repo config.json directory fails closed",
			setupTargetCfg: func(t *testing.T, targetRoot string) {
				t.Helper()
				cfgDir := filepath.Join(targetRoot, ".delivery-gate", "config.json")
				if err := os.MkdirAll(cfgDir, 0o755); err != nil {
					t.Fatalf("mkdir config.json dir: %v", err)
				}
			},
			branch:           "feat/104-valid-ref",
			wantAction:       "deny",
			wantReasonSubstr: "config",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			homeDir := t.TempDir()
			hostProjRoot := t.TempDir()
			targetProjRoot := t.TempDir()
			stateDir := filepath.Join(homeDir, "state")
			traceFile := filepath.Join(t.TempDir(), "trace.json")

			installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
			installCrossRepoHelperApp(t, homeDir, "ws-app", []string{"workspace", "guard"}, map[string]any{
				"mcp_tool_suffixes": []string{"write", "edit", "acquire", "read"},
				"mutating_tools":    []string{"write", "edit"},
				"mcp_wrappers": []any{
					map[string]any{
						"tool":      "call_mcp_tool",
						"name_keys": []any{"ToolName", "tool_name", "name"},
						"args_keys": []any{"Arguments", "arguments"},
					},
				},
				"payload_mapping": map[string]any{
					"workspace_id_keys": []string{"slot_id"},
					"repo_keys":         []string{"project"},
				},
				"trigger_tools": []string{"write", "edit"},
			})
			installCrossRepoHelperApp(t, homeDir, "tracker-guard", []string{"tracker", "guard"}, map[string]any{
				"trigger_tools": []string{"write", "edit"},
			})

			writeTestProjectConfig(t, hostProjRoot, "acme/host-repo", map[string]any{
				"fg": map[string]any{
					"app":     "fg-app",
					"enabled": true,
				},
				"ws-app": map[string]any{
					"app":     "ws-app",
					"enabled": true,
					"options": map[string]any{
						"role": "workspace",
					},
				},
				"tracker-guard": map[string]any{
					"app":     "tracker-guard",
					"enabled": true,
					"options": map[string]any{
						"repos": []string{"acme/host-repo"},
					},
				},
			})
			tc.setupTargetCfg(t, targetProjRoot)

			if _, err := RecordKnownProject(stateDir, targetProjRoot, "acme/target-repo"); err != nil {
				t.Fatalf("RecordKnownProject: %v", err)
			}
			if tc.setupState != nil {
				tc.setupState(t, stateDir)
			}

			lease := map[string]any{
				"workspace_id": "slot-cross-cfg",
				"project_root": targetProjRoot,
				"holder":       "sess-1",
				"branch":       tc.branch,
				"state":        "active",
				"repo":         "acme/target-repo",
			}
			leasesFile := filepath.Join(t.TempDir(), "leases.json")
			leasesBytes, err := json.Marshal([]any{lease})
			if err != nil {
				t.Fatalf("marshal leases: %v", err)
			}
			if err := os.WriteFile(leasesFile, leasesBytes, 0o600); err != nil {
				t.Fatalf("write leases: %v", err)
			}
			t.Setenv("DG_CROSS_REPO_TRACE_PATH", traceFile)
			t.Setenv("DG_CROSS_REPO_LEASES_PATH", leasesFile)

			payObj := map[string]any{
				"session_id": "sess-1",
				"tool_name":  "call_mcp_tool",
				"args": map[string]any{
					"ToolName": "write",
					"Arguments": map[string]any{
						"slot_id": "slot-cross-cfg",
						"path":    "README.md",
						"content": "hello\n",
					},
				},
				"cwd": filepath.ToSlash(hostProjRoot),
			}
			payBytes, err := json.Marshal(payObj)
			if err != nil {
				t.Fatalf("marshal payload: %v", err)
			}

			cli, out, _ := newTestCLI(t, homeDir, hostProjRoot, string(payBytes))
			if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
				t.Fatalf("RunGuardCLI rc=%d out=%s", rc, out.String())
			}
			res := decodeCLIJSON(t, out)
			if got := strVal(res["action"]); got != tc.wantAction {
				t.Errorf("action = %q, want %q (full=%v)", got, tc.wantAction, res)
			}
			if tc.wantReasonSubstr != "" && !strings.Contains(strings.ToLower(strVal(res["reason"])), tc.wantReasonSubstr) {
				t.Errorf("reason = %q, want substring %q", strVal(res["reason"]), tc.wantReasonSubstr)
			}
			if _, err := os.Stat(traceFile); err == nil {
				raw, _ := os.ReadFile(traceFile)
				t.Errorf("host tracker-guard must not run for cross-repo target config case, trace=%s", string(raw))
			} else if !os.IsNotExist(err) {
				t.Fatalf("stat trace file: %v", err)
			}
		})
	}
}
