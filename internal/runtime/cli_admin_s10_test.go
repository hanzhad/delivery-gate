package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestS10AppHelperProcess acts as a deterministic api_version: 1 subprocess app
// for S10 tests (`action.run` and `guard.stop`).
func TestS10AppHelperProcess(t *testing.T) {
	if !slices.Contains(os.Args, "s10-helper") {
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
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result":      map[string]any{"provides": []string{"hooks", "guard", "workspace"}},
			})
		case "action.run":
			actionName := strVal(params["action"])
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result": map[string]any{
					"ok":     true,
					"action": actionName,
					"echo":   params,
				},
			})
		case "guard.stop":
			opts, _ := params["options"].(map[string]any)
			act := firstNonEmptyRT(strVal(opts["stop_action"]), "allow")
			reason := firstNonEmptyRT(strVal(opts["stop_reason"]), "clean")
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result": map[string]any{
					"decision": map[string]any{
						"action": act,
						"reason": reason,
					},
				},
			})
		case "shutdown":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{}})
			os.Exit(0)
		default:
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          false,
				"error":       map[string]any{"code": "APP_ERROR", "message": "unknown:" + method},
			})
		}
	}
}

func installS10HelperApp(t *testing.T, homeDir, appName string, provides []string) {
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
		"command":     []string{exe, "-test.run=^TestS10AppHelperProcess$", "--", "s10-helper"},
	}
	installLockedTestApp(t, homeDir, appName, mf, lockApps)
	writeTestLockfile(t, homeDir, lockApps)
}

func TestCLIAppRunDispatchesActionRun(t *testing.T) {
	homeDir := t.TempDir()
	projRoot := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	installS10HelperApp(t, homeDir, "s10-action-app", []string{"hooks"})

	// Missing <app> or <action> fails with non-zero exit code.
	cli, out, _ := newTestCLI(t, homeDir, projRoot, "")
	if rc := RunCLI(cli, []string{"app", "run", "--json"}); rc == 0 {
		t.Errorf("app run with missing args unexpectedly succeeded: %s", out.String())
	}

	// `delivery-gate app run <app> <action> --json` dispatches `action.run` to the installed app.
	cli, out, errBuf := newTestCLI(t, homeDir, projRoot, "")
	rc := RunCLI(cli, []string{"app", "run", "s10-action-app", "check-diff", "--json"})
	if rc != 0 {
		t.Fatalf("app run rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	res := decodeCLIJSON(t, out)
	if res["ok"] != true {
		t.Fatalf("app run expected ok=true, got %v", res)
	}
	if !strings.Contains(out.String(), "check-diff") {
		t.Errorf("app run output missing dispatched action result: %s", out.String())
	}

	// Also works via RunAdminSubcommand directly.
	cli, out, errBuf = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "app", []string{"run", "s10-action-app", "custom-act", "--json"}, "")
	if rc != 0 {
		t.Fatalf("RunAdminSubcommand app run rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "custom-act") {
		t.Errorf("RunAdminSubcommand app run missing dispatched action: %s", out.String())
	}
}