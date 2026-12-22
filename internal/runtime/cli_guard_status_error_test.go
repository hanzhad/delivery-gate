package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGuardStatusErrorHelperProcess serves api_version: 1 workspace and tracker guard RPCs
// where workspace.status returns an error.
func TestGuardStatusErrorHelperProcess(t *testing.T) {
	if os.Getenv("DG_STATUS_ERROR_GUARD_HELPER") != "1" {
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
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result":      map[string]any{"provides": []string{"workspace", "tracker", "guard"}},
			})
		case "workspace.status":
			code := firstNonEmptyRT(strVal(initOpts["status_err_code"]), "BLOCKED_INFRA")
			msg := firstNonEmptyRT(strVal(initOpts["status_err_msg"]), "status RPC timed out")
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          false,
				"error": map[string]any{
					"code":    code,
					"message": msg,
				},
			})
		case "workspace.writable_roots":
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result":      map[string]any{"writable_roots": []string{}},
			})
		case "guard.eval":
			if strVal(initOpts["role"]) == "workspace" {
				_ = enc.Encode(map[string]any{
					"api_version": 1,
					"id":          id,
					"ok":          true,
					"result":      map[string]any{"decision": map[string]any{"action": "allow", "reason": ""}},
				})
				continue
			}
			ctxMap, _ := params["context"].(map[string]any)
			if strings.TrimSpace(strVal(ctxMap["branch"])) == "" && strings.TrimSpace(strVal(ctxMap["task_id"])) == "" {
				_ = enc.Encode(map[string]any{
					"api_version": 1,
					"id":          id,
					"ok":          true,
					"result": map[string]any{
						"decision": map[string]any{
							"action": "deny",
							"reason": "no issue ref in task_id or branch",
						},
					},
				})
				continue
			}
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result":      map[string]any{"decision": map[string]any{"action": "allow", "reason": "ok"}},
			})
		case "shutdown":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"ok": true}})
			os.Exit(0)
		default:
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          false,
				"error":       map[string]any{"code": "METHOD_NOT_FOUND", "message": method},
			})
		}
	}
}

func installStatusErrorHelperApp(t *testing.T, homeDir, name string, provides []string, guardSpec map[string]any) {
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
		"command":       []string{os.Args[0], "-test.run=^TestGuardStatusErrorHelperProcess$"},
		"env_allowlist": []string{"DG_STATUS_ERROR_GUARD_HELPER"},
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
			"installed_at": "2026-12-22T00:00:00Z", "api_version": 1, "kind": "script",
			"entrypoint": "run.sh", "files": files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}
}

func TestGuardWorkspaceStatusError(t *testing.T) {
	t.Setenv("DG_STATUS_ERROR_GUARD_HELPER", "1")

	cases := []struct {
		name     string
		errCode  string
		errMsg   string
		toolArgs map[string]any
	}{
		{
			name:    "with workspace_id set",
			errCode: "BLOCKED_INFRA",
			errMsg:  "workspace status RPC timed out after 5s",
			toolArgs: map[string]any{
				"slot_id": "slot-timeout-346",
				"path":    "internal/runtime/cli_guard.go",
				"content": "package runtime\n",
			},
		},
		{
			name:    "mutating call requiring lease lookup without workspace_id",
			errCode: "BLOCKED_INFRA",
			errMsg:  "daemon socket dial timeout",
			toolArgs: map[string]any{
				"path":    "internal/runtime/cli_guard.go",
				"content": "package runtime\n",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			homeDir := t.TempDir()
			projRoot := t.TempDir()

			installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
			installStatusErrorHelperApp(t, homeDir, "ws-app", []string{"workspace", "guard"}, map[string]any{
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
				},
				"trigger_tools": []string{"write", "edit"},
			})
			installStatusErrorHelperApp(t, homeDir, "tracker-guard", []string{"tracker", "guard"}, map[string]any{
				"trigger_tools": []string{"write", "edit"},
			})

			writeTestProjectConfig(t, projRoot, "acme/host-repo", map[string]any{
				"fg": map[string]any{
					"app":     "fg-app",
					"enabled": true,
				},
				"ws-app": map[string]any{
					"app":     "ws-app",
					"enabled": true,
					"options": map[string]any{
						"role":            "workspace",
						"status_err_code": tc.errCode,
						"status_err_msg":  tc.errMsg,
					},
				},
				"tracker-guard": map[string]any{
					"app":     "tracker-guard",
					"enabled": true,
				},
			})

			payObj := map[string]any{
				"session_id": "sess-346",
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
			if got := strVal(res["action"]); got != "deny" {
				t.Errorf("action = %q, want %q (full=%v)", got, "deny", res)
			}
			reason := strVal(res["reason"])
			if !strings.Contains(reason, "workspace status failed") {
				t.Errorf("reason = %q, want substring %q", reason, "workspace status failed")
			}
			if !strings.Contains(reason, tc.errMsg) {
				t.Errorf("reason = %q, want underlying error %q", reason, tc.errMsg)
			}
			if strings.Contains(reason, "no issue ref in task_id or branch") {
				t.Errorf("reason = %q, must not emit misleading tracker denial", reason)
			}
		})
	}
}
