package runtime

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/runtime/contracttest"
)

// TestPRCLIHelperProcess acts as a cross-platform JSON-RPC subprocess for CLI PR and workspace tests.
func TestPRCLIHelperProcess(t *testing.T) {
	if os.Getenv("DG_PR_CLI_HELPER") != "1" {
		return
	}
	mode := os.Getenv("DG_PR_CLI_MODE")
	stateFile := os.Getenv("DG_PR_CLI_STATE")
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var req struct {
			ID     any            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			continue
		}
		if mode == "contract" && handlePRCLIContractCallback(sc, req.ID, req.Method) {
			continue
		}
		resp := handlePRCLIHelperRPC(mode, stateFile, req.ID, req.Method, req.Params)
		b, _ := json.Marshal(resp)
		_, _ = fmt.Fprintln(os.Stdout, string(b))
		if req.Method == "shutdown" {
			os.Exit(0)
		}
	}
	os.Exit(0)
}

func handlePRCLIContractCallback(sc *bufio.Scanner, id any, method string) bool {
	emit := func(v map[string]any) {
		b, _ := json.Marshal(v)
		_, _ = fmt.Fprintln(os.Stdout, string(b))
	}
	readCB := func() map[string]any {
		if !sc.Scan() {
			os.Exit(0)
		}
		var cbResp map[string]any
		_ = json.Unmarshal(sc.Bytes(), &cbResp)
		return cbResp
	}
	switch method {
	case "callback_allowed":
		emit(map[string]any{"api_version": 1, "id": 801, "parent_id": id, "method": "host.forge_compare", "params": map[string]any{"repo": "acme/demo"}})
		emit(rpcOK(id, map[string]any{"cb_resp": readCB()}))
		return true
	case "callback_no_parent_id":
		emit(map[string]any{"api_version": 1, "id": 802, "method": "host.forge_compare", "params": map[string]any{"repo": "acme/demo"}})
		emit(rpcOK(id, map[string]any{"cb_resp": readCB()}))
		return true
	case "callback_forbidden":
		emit(map[string]any{"api_version": 1, "id": 803, "method": "host.evil_op", "params": map[string]any{}})
		emit(rpcOK(id, map[string]any{"cb_resp": readCB()}))
		return true
	case "callback_budget":
		for i := 1; i <= 3; i++ {
			emit(map[string]any{"api_version": 1, "id": 810 + i, "method": "host.forge_compare", "params": map[string]any{"step": i}})
			if !sc.Scan() {
				os.Exit(0)
			}
		}
		emit(rpcOK(id, map[string]any{}))
		return true
	}
	return false
}

func rpcOK(id, result any) map[string]any {
	return map[string]any{"api_version": 1, "id": id, "ok": true, "result": result}
}

func rpcErr(id any, code, msg string) map[string]any {
	return map[string]any{"api_version": 1, "id": id, "ok": false, "error": map[string]any{"code": code, "message": msg}}
}

func handlePRCLIHelperRPC(mode, stateFile string, id any, method string, params map[string]any) map[string]any {
	if method == "initialize" {
		return rpcOK(id, map[string]any{"api_version": 1, "name": mode})
	}
	if method == "shutdown" {
		return rpcOK(id, map[string]any{})
	}
	if mode == "forge" {
		return handleForgeHelperRPC(stateFile, id, method, params)
	}
	if mode == "forge-infra-err" {
		return rpcErr(id, "BLOCKED_INFRA", "forge offline")
	}
	if mode == "workspace" {
		return handleWorkspaceHelperRPC(id, method, params)
	}
	if mode == "contract" {
		switch method {
		case "echo":
			return rpcOK(id, map[string]any{"params": params})
		case "return_blocked":
			return rpcErr(id, "BLOCKED_INFRA", "forge offline")
		case "return_invalid":
			return rpcErr(id, "INVALID", "missing ticket ref")
		case "return_findings":
			return rpcErr(id, "FINDINGS", "review findings")
		}
	}
	return rpcErr(id, "INVALID", "unknown mode")
}

func bumpCounter(path string) int {
	if path == "" {
		return 1
	}
	b, _ := os.ReadFile(path)
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	n++
	_ = os.WriteFile(path, []byte(strconv.Itoa(n)), 0o600)
	return n
}

func handleForgeHelperRPC(stateFile string, id any, method string, params map[string]any) map[string]any {
	switch method {
	case "forge.fetch_pr_snapshot":
		prNum := int(toFloat(params["pr_number"]))
		if prNum == 0 {
			prNum = 42
		}
		mergeable := "MERGEABLE"
		if strings.HasSuffix(stateFile, ".watch") {
			if bumpCounter(stateFile) == 1 {
				mergeable = "UNKNOWN"
			}
		}
		return rpcOK(id, map[string]any{
			"repo":                "owner/repo",
			"number":              prNum,
			"title":               "feat: slice",
			"body":                "Fixes #1",
			"state":               "OPEN",
			"is_draft":            false,
			"base_ref":            "main",
			"head_ref":            "feat/x",
			"head_sha":            "abc123",
			"base_sha":            "000111",
			"files_status":        "ok",
			"mergeable":           mergeable,
			"merge_state_status":  "CLEAN",
			"labels":              []string{},
			"changed_files":       []map[string]any{{"path": "a.go", "additions": 2, "deletions": 0}},
			"comments":            []any{},
			"reviews":             []any{},
			"check_runs":          []any{},
			"commits":             []any{},
			"author":              "dev",
			"is_cross_repository": false,
		})
	case "forge.squash_merge":
		exp, _ := params["expected_head_sha"].(string)
		if exp != "" && exp != "abc123" {
			return rpcOK(id, map[string]any{"merged": false, "message": "head sha mismatch"})
		}
		return rpcOK(id, map[string]any{"merged": true, "sha": "merged999", "message": "merged"})
	case "forge.create_pr":
		return rpcOK(id, map[string]any{"pr_number": 77})
	case "forge.post_comment", "forge.approve_pr", "forge.assign_pr":
		return rpcOK(id, map[string]any{"ok": true})
	case "forge.current_actor":
		return rpcOK(id, map[string]any{"actor": "dev"})
	}
	return rpcOK(id, map[string]any{})
}

func handleWorkspaceHelperRPC(id any, method string, params map[string]any) map[string]any {
	lease := map[string]any{
		"workspace_id":   "ws-1",
		"project_root":   params["project_root"],
		"holder":         firstNonEmptyRT(strVal(params["holder"]), "agent-1"),
		"session_sha256": "deadbeef",
		"branch":         "feat/from-lease",
		"state":          "active",
	}
	switch method {
	case "workspace.acquire", "workspace.resume":
		return rpcOK(id, lease)
	case "workspace.park":
		lease["state"] = "parked"
		return rpcOK(id, lease)
	case "workspace.release":
		return rpcOK(id, map[string]any{"ok": true})
	case "workspace.status":
		return rpcOK(id, map[string]any{"leases": []any{lease}})
	case "workspace.exec":
		return rpcOK(id, map[string]any{"exit_code": 0, "stdout": "hi\n", "stderr": "warn\n"})
	case "workspace.verify_session_lease":
		return rpcOK(id, map[string]any{"ok": true})
	}
	return rpcOK(id, map[string]any{})
}

func toFloat(v any) float64 {
	if f, ok := v.(float64); ok {
		return f
	}
	return 0
}

type prCLITestHarness struct {
	root      string
	homeDir   string
	stateDir  string
	stateFile string
}

func setupPRCLITest(t *testing.T, apps map[string]map[string]any, configApps map[string]any, stateSuffix string) (*prCLITestHarness, func()) {
	t.Helper()
	tmp := t.TempDir()
	root := filepath.Join(tmp, "repo")
	homeDir := filepath.Join(tmp, "home")
	stateDir := filepath.Join(tmp, "state")
	for _, d := range []string{filepath.Join(root, ".delivery-gate"), homeDir, stateDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	lockApps := map[string]any{}
	for name, manifest := range apps {
		installLockedTestApp(t, homeDir, name, manifest, lockApps)
	}
	writeTestLockfile(t, homeDir, lockApps)
	cfgMap := map[string]any{
		"version":        4,
		"repo":           "owner/repo",
		"default_branch": "main",
		"apps":           configApps,
	}
	cb, _ := json.Marshal(cfgMap)
	if err := os.WriteFile(filepath.Join(root, ".delivery-gate", "config.json"), cb, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	stateFile := ""
	if stateSuffix != "" {
		stateFile = filepath.Join(tmp, "counter"+stateSuffix)
	}
	origFactory := prRegistryFactory
	origSleep := watchSleepFn
	origGit := gitBranchFn
	watchSleepFn = func(time.Duration) {}
	prRegistryFactory = func(cfg core.ProjectConfig, env RuntimeEnv) *AppRegistry {
		return NewAppRegistry(AppRegistryOptions{
			HomeDir:       env.HomeDir,
			ProjectRoot:   cfg.ProjectRoot,
			Repo:          cfg.Repo,
			DefaultBranch: cfg.DefaultBranch,
			StateDir:      env.StateDir,
			Apps:          cfg.Apps,
			Environ: map[string]string{
				"DG_PR_CLI_HELPER": "1",
				"DG_PR_CLI_MODE":   os.Getenv("DG_PR_CLI_MODE"),
				"DG_PR_CLI_STATE":  stateFile,
			},
			Resolver: func(_, appName string) (ResolvedApp, error) {
				mf, ok := apps[appName]
				if !ok {
					return ResolvedApp{}, fmt.Errorf("missing test app %s", appName)
				}
				_ = mf
				return ResolvedApp{
					AppName:      appName,
					Source:       "official",
					Kind:         "script",
					Entrypoint:   "app.json",
					AppDir:       filepath.Join(homeDir, "apps", appName),
					Command:      []string{exe, "-test.run=TestPRCLIHelperProcess"},
					EnvAllowlist: []string{"DG_PR_CLI_HELPER", "DG_PR_CLI_MODE", "DG_PR_CLI_STATE"},
				}, nil
			},
		})
	}
	cleanup := func() {
		prRegistryFactory = origFactory
		watchSleepFn = origSleep
		gitBranchFn = origGit
	}
	return &prCLITestHarness{root: root, homeDir: homeDir, stateDir: stateDir, stateFile: stateFile}, cleanup
}

func (h *prCLITestHarness) ctx() (*CLIContext, *bytes.Buffer, *bytes.Buffer) {
	var out, errBuf bytes.Buffer
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	return &CLIContext{
		Stdin:  strings.NewReader(""),
		Stdout: &out,
		Stderr: &errBuf,
		Cwd:    h.root,
		Env:    RuntimeEnv{HomeDir: h.homeDir, StateDir: h.stateDir},
		Now:    &now,
	}, &out, &errBuf
}

func fakeForgeManifest(mode string) map[string]any {
	return map[string]any{
		"api_version":   1,
		"name":          mode,
		"version":       "1.0.0",
		"kind":          "script",
		"provides":      []string{"forge"},
		"entrypoint":    "app.json",
		"env_allowlist": []string{"DG_PR_CLI_HELPER", "DG_PR_CLI_MODE", "DG_PR_CLI_STATE"},
	}
}

func fakeWorkspaceManifest() map[string]any {
	return map[string]any{
		"api_version":   1,
		"name":          "workspace",
		"version":       "1.0.0",
		"kind":          "script",
		"provides":      []string{"workspace"},
		"entrypoint":    "app.json",
		"env_allowlist": []string{"DG_PR_CLI_HELPER", "DG_PR_CLI_MODE", "DG_PR_CLI_STATE"},
	}
}

func TestRunPRGateCLI_ValidationAndMissingForge(t *testing.T) {
	apps := map[string]map[string]any{"forge": fakeForgeManifest("forge")}
	h, cleanup := setupPRCLITest(t, apps, map[string]any{"forge": map[string]any{"enabled": true}}, "")
	defer cleanup()
	origFactory := prRegistryFactory
	prRegistryFactory = func(cfg core.ProjectConfig, env RuntimeEnv) *AppRegistry {
		return NewAppRegistry(AppRegistryOptions{HomeDir: env.HomeDir, StateDir: env.StateDir})
	}
	defer func() { prRegistryFactory = origFactory }()

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"missing PR", []string{}, "PR required"},
		{"mismatched PR", []string{"42", "--pr", "99"}, "PR required"},
		{"non-positive PR", []string{"--pr", "0"}, "PR required"},
		{"invalid format", []string{"42", "--format=xml"}, "invalid --format"},
		{"no forge", []string{"42"}, "no forge"},
		{"repo mismatch", []string{"42", "--repo", "other/repo"}, "project_root required for repo"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli, out, errBuf := h.ctx()
			rc := RunPRGateCLI(cli, tc.args)
			if rc != 1 {
				t.Fatalf("rc=%d want 1 (out=%q err=%q)", rc, out.String(), errBuf.String())
			}
			combined := out.String() + errBuf.String()
			if !strings.Contains(combined, tc.want) {
				t.Fatalf("output %q missing %q", combined, tc.want)
			}
		})
	}
}

func TestRunPRGateCLI_EvaluateTextJSONAndInfraError(t *testing.T) {
	t.Setenv("DG_PR_CLI_MODE", "forge")
	apps := map[string]map[string]any{"forge": fakeForgeManifest("forge")}
	h, cleanup := setupPRCLITest(t, apps, map[string]any{"forge": map[string]any{"enabled": true}}, "")
	defer cleanup()

	cli, out, _ := h.ctx()
	if rc := RunPRGateCLI(cli, []string{"42"}); rc != 0 {
		t.Fatalf("text eval rc=%d out=%q", rc, out.String())
	}
	if !strings.HasPrefix(out.String(), "0|OK|0|") {
		t.Fatalf("unexpected text verdict: %q", out.String())
	}

	cli2, out2, _ := h.ctx()
	if rc := RunPRGateCLI(cli2, []string{"--pr", "42", "--json"}); rc != 0 {
		t.Fatalf("json eval rc=%d out=%q", rc, out2.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(out2.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, out2.String())
	}
	if payload["ok"] != true || payload["status"] != "OK" {
		t.Fatalf("unexpected json payload: %#v", payload)
	}

	t.Setenv("DG_PR_CLI_MODE", "forge-infra-err")
	cli3, out3, _ := h.ctx()
	if rc := RunPRGateCLI(cli3, []string{"42"}); rc != 7 {
		t.Fatalf("infra err rc=%d want 7 (out=%q)", rc, out3.String())
	}
	if !strings.HasPrefix(out3.String(), "7|BLOCKED_INFRA|0|") {
		t.Fatalf("unexpected infra verdict: %q", out3.String())
	}
}

func TestRunPRGateCLI_MergeAndWatch(t *testing.T) {
	t.Setenv("DG_PR_CLI_MODE", "forge")
	apps := map[string]map[string]any{"forge": fakeForgeManifest("forge")}
	h, cleanup := setupPRCLITest(t, apps, map[string]any{"forge": map[string]any{"enabled": true}}, ".watch")
	defer cleanup()

	cli, out, _ := h.ctx()
	rc := RunPRGateCLI(cli, []string{"42", "--watch", "--format=ndjson"})
	if rc != 0 {
		t.Fatalf("watch rc=%d out=%q", rc, out.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected >= 2 ndjson lines, got %d: %q", len(lines), out.String())
	}

	cli2, out2, _ := h.ctx()
	rc = RunPRGateCLI(cli2, []string{"42", "--merge", "--confirm-owner", "--expected-head-sha", "abc123", "--session", "sess-1", "--json"})
	if rc != 0 {
		t.Fatalf("merge rc=%d out=%q", rc, out2.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(out2.Bytes(), &payload); err != nil {
		t.Fatalf("merge json: %v", err)
	}
	if payload["ok"] != true {
		t.Fatalf("merge not ok: %#v", payload)
	}

	// Reset counter for --watch --merge
	_ = os.Remove(h.stateFile)
	cli3, out3, _ := h.ctx()
	if rc := RunPRGateCLI(cli3, []string{"42", "--watch", "--merge", "--json"}); rc != 0 {
		t.Fatalf("watch+merge rc=%d out=%q", rc, out3.String())
	}
	var payload3 map[string]any
	if err := json.Unmarshal(out3.Bytes(), &payload3); err != nil || payload3["ok"] != true {
		t.Fatalf("watch+merge json invalid: %q err=%v", out3.String(), err)
	}
	cli4, out4, _ := h.ctx()
	if rc := RunPRGateCLI(cli4, []string{"42", "--merge", "--expected-head-sha", "wrongsha", "--json"}); rc == 0 {
		t.Fatalf("expected non-zero rc on head sha mismatch, got out=%q", out4.String())
	}
}

func TestRunOpenPRCLI(t *testing.T) {
	t.Setenv("DG_PR_CLI_MODE", "forge")
	apps := map[string]map[string]any{
		"forge":     fakeForgeManifest("forge"),
		"workspace": fakeWorkspaceManifest(),
	}
	cfgApps := map[string]any{
		"forge":     map[string]any{"enabled": true},
		"workspace": map[string]any{"enabled": true},
	}
	h, cleanup := setupPRCLITest(t, apps, cfgApps, "")
	defer cleanup()

	// Missing --title fails cleanly.
	cli0, out0, _ := h.ctx()
	if rc := RunOpenPRCLI(cli0, []string{"--head", "feat/a"}); rc != 1 {
		t.Fatalf("missing title rc=%d want 1 (%q)", rc, out0.String())
	}

	// Explicit --head succeeds.
	cli1, out1, _ := h.ctx()
	if rc := RunOpenPRCLI(cli1, []string{"--title", "Add X", "--head", "feat/x", "--body", "Fixes #1", "--json"}); rc != 0 {
		t.Fatalf("open-pr rc=%d out=%q", rc, out1.String())
	}
	var p1 map[string]any
	if err := json.Unmarshal(out1.Bytes(), &p1); err != nil || p1["ok"] != true {
		t.Fatalf("unexpected open-pr json: %q err=%v", out1.String(), err)
	}

	// Fallback to gitBranchFn when --head omitted and no workspace-id.
	gitBranchFn = func(string) (string, error) { return "feat/from-git", nil }
	cli2, out2, _ := h.ctx()
	if rc := RunOpenPRCLI(cli2, []string{"create", "--title", "From git", "--json"}); rc != 0 {
		t.Fatalf("open-pr git fallback rc=%d out=%q", rc, out2.String())
	}
	var p2 map[string]any
	if err := json.Unmarshal(out2.Bytes(), &p2); err != nil || p2["ok"] != true {
		t.Fatalf("open-pr git fallback json invalid: %q err=%v", out2.String(), err)
	}

	// Detached HEAD / error without --head fails with --head required.
	gitBranchFn = func(string) (string, error) { return "", errors.New("detached") }
	cli3, out3, _ := h.ctx()
	if rc := RunOpenPRCLI(cli3, []string{"--title", "No head"}); rc != 1 || !strings.Contains(out3.String(), "--head required") {
		t.Fatalf("expected --head required, got rc=%d out=%q", rc, out3.String())
	}
}

func TestRunWorkspaceCLI(t *testing.T) {
	// No workspace adapter configured.
	hEmpty, cleanEmpty := setupPRCLITest(t, map[string]map[string]any{"forge": fakeForgeManifest("forge")}, map[string]any{"forge": map[string]any{"enabled": true}}, "")
	defer cleanEmpty()
	cliE, outE, _ := hEmpty.ctx()
	if rc := RunWorkspaceCLI(cliE, []string{"status"}); rc != 1 || !strings.Contains(outE.String(), "no workspace adapter") {
		t.Fatalf("expected no workspace adapter, got rc=%d out=%q", rc, outE.String())
	}

	t.Setenv("DG_PR_CLI_MODE", "workspace")
	apps := map[string]map[string]any{"forge": fakeForgeManifest("forge"), "workspace": fakeWorkspaceManifest()}
	h, cleanup := setupPRCLITest(t, apps, map[string]any{"forge": map[string]any{"enabled": true}, "workspace": map[string]any{"enabled": true}}, "")
	defer cleanup()

	// acquire shorthand
	cli1, out1, _ := h.ctx()
	if rc := RunWorkspaceCLI(cli1, []string{"acquire", "--holder", "agent-1", "--session", "s1", "--ephemeral", "--wait", "--timeout", "30", "--json"}); rc != 0 {
		t.Fatalf("acquire rc=%d out=%q", rc, out1.String())
	}
	if !strings.Contains(out1.String(), `"workspace_id":"ws-1"`) {
		t.Fatalf("acquire missing workspace_id: %q", out1.String())
	}

	// status with "workspace" prefix
	cli2, out2, _ := h.ctx()
	if rc := RunWorkspaceCLI(cli2, []string{"workspace", "status"}); rc != 0 || !strings.Contains(out2.String(), "ws-1\tactive\tagent-1") {
		t.Fatalf("status rc=%d out=%q", rc, out2.String())
	}

	// resume
	cli3, out3, _ := h.ctx()
	if rc := RunWorkspaceCLI(cli3, []string{"resume", "--workspace-id", "ws-1", "--holder", "agent-1"}); rc != 0 || strings.TrimSpace(out3.String()) != "ws-1" {
		t.Fatalf("resume rc=%d out=%q", rc, out3.String())
	}

	// run text and json
	cli4, out4, err4 := h.ctx()
	if rc := RunWorkspaceCLI(cli4, []string{"run", "--workspace-id", "ws-1", "--", "echo", "hi"}); rc != 0 || out4.String() != "hi\n" || err4.String() != "warn\n" {
		t.Fatalf("run text rc=%d out=%q err=%q", rc, out4.String(), err4.String())
	}
	cli5, out5, _ := h.ctx()
	if rc := RunWorkspaceCLI(cli5, []string{"run", "--workspace-id", "ws-1", "--json", "--", "echo", "hi"}); rc != 0 || !strings.Contains(out5.String(), `"stdout":"hi\n"`) {
		t.Fatalf("run json rc=%d out=%q", rc, out5.String())
	}

	// park
	cli6, out6, _ := h.ctx()
	if rc := RunWorkspaceCLI(cli6, []string{"park", "--workspace-id", "ws-1", "--holder", "agent-1", "--reason", "pause"}); rc != 0 || strings.TrimSpace(out6.String()) != "parked ws-1" {
		t.Fatalf("park rc=%d out=%q", rc, out6.String())
	}

	// release shorthand with --discard
	cli7, out7, _ := h.ctx()
	if rc := RunWorkspaceCLI(cli7, []string{"release", "--workspace-id", "ws-1", "--holder", "agent-1", "--discard", "--json"}); rc != 0 || !strings.Contains(out7.String(), `"discard":true`) {
		t.Fatalf("release rc=%d out=%q", rc, out7.String())
	}

	// validation errors
	cli8, _, err8 := h.ctx()
	if rc := RunWorkspaceCLI(cli8, []string{"resume", "--holder", "agent-1"}); rc != 1 || !strings.Contains(err8.String(), "--workspace-id required") {
		t.Fatalf("missing wid rc=%d err=%q", rc, err8.String())
	}
	cli9, _, err9 := h.ctx()
	if rc := RunWorkspaceCLI(cli9, []string{"run", "--workspace-id", "ws-1", "--"}); rc != 1 || !strings.Contains(err9.String(), "command required after --") {
		t.Fatalf("missing cmd rc=%d err=%q", rc, err9.String())
	}
	cli10, _, err10 := h.ctx()
	if rc := RunWorkspaceCLI(cli10, []string{"acquire"}); rc != 1 || !strings.Contains(err10.String(), "--holder required") {
		t.Fatalf("missing holder rc=%d err=%q", rc, err10.String())
	}
	cli11, _, err11 := h.ctx()
	if rc := RunWorkspaceCLI(cli11, []string{"bogus"}); rc != 1 || !strings.Contains(err11.String(), "unknown workspace action") {
		t.Fatalf("unknown action rc=%d err=%q", rc, err11.String())
	}
	cli12, _, err12 := h.ctx()
	if rc := RunWorkspaceCLI(cli12, []string{"release", "--workspace-id", "ws-1"}); rc != 1 || !strings.Contains(err12.String(), "--holder required") {
		t.Fatalf("release missing holder rc=%d err=%q", rc, err12.String())
	}
}

func TestPRCLIHelperSatisfiesProtocolContract(t *testing.T) {
	contracttest.RunAppProtocolContract(t, func(t *testing.T) contracttest.ProtocolHarness {
		proc := NewAppProcess(AppProcessConfig{
			AppName: "pr-cli-contract",
			Command: []string{os.Args[0], "-test.run=^TestPRCLIHelperProcess$"},
			Env: map[string]string{
				"PATH":             os.Getenv("PATH"),
				"DG_PR_CLI_HELPER": "1",
				"DG_PR_CLI_MODE":   "contract",
			},
			Timeout: 5 * time.Second,
		})
		t.Cleanup(proc.Close)
		return newAppProcessProtocolHarness(proc)
	})
}
