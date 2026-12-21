package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func guardTestConfigLoader(root string, prGateRequired bool, overrides ...GateOverride) func(string) (*ProjectConfig, error) {
	return func(string) (*ProjectConfig, error) {
		return &ProjectConfig{
			Version:       ConfigVersion,
			Kind:          ProjectKindRepo,
			ProjectRoot:   root,
			Repo:          "acme/demo",
			DefaultBranch: "main",
			Gates:         GatePolicy{PRGateRequired: prGateRequired},
			Overrides:     overrides,
		}, nil
	}
}

func TestEvaluatePreToolHostBarrierAndMutatingInvariants(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	wt := filepath.Join(tmp, "worktree")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.MkdirAll(wt, 0o755); err != nil {
		t.Fatalf("mkdir wt: %v", err)
	}

	ctx := GuardContext{
		SessionID:         "sess-1",
		ProjectRoot:       repo,
		Cwd:               repo,
		MutatingTools:     []string{"write_file", "edit_file"},
		ExecTools:         []string{"run_command"},
		WritableRoots:     []string{wt},
		WorkspaceRuleHint: ".agents/rules/ws.md",
	}
	opts := PreToolOptions{ConfigLoader: guardTestConfigLoader(repo, true)}

	decFile := EvaluatePreTool("edit_file", map[string]any{"Path": filepath.Join(repo, "app.go")}, ctx, opts)
	if decFile.Action != GuardActionDeny || !strings.Contains(decFile.Reason, "host-checkout write blocked") {
		t.Errorf("host file edit = %#v, want host-checkout deny", decFile)
	}

	decWT := EvaluatePreTool("edit_file", map[string]any{"Path": filepath.Join(wt, "app.go")}, ctx, opts)
	if decWT.Action != GuardActionAllow {
		t.Errorf("writable root edit = %#v, want allow", decWT)
	}

	for _, cmd := range []string{
		`python3 -c "open('x','w').write('y')"`,
		`node -e "console.log(1)"`,
		`ruby -e "puts 1"`,
		`perl -e "print 1"`,
		`git commit -n -m "msg"`,
		`echo x > out.txt`,
	} {
		dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": cmd}, ctx, opts)
		if dec.Action != GuardActionDeny || !strings.Contains(dec.Reason, "host-checkout write blocked") {
			t.Errorf("host command %q = %#v, want host-checkout deny", cmd, dec)
		}
	}

	decRO := EvaluatePreTool("run_command", map[string]any{"CommandLine": "git status"}, ctx, opts)
	if decRO.Action != GuardActionAllow {
		t.Errorf("read-only git status = %#v, want allow", decRO)
	}

	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	disabled := false
	ovrOpts := PreToolOptions{
		ConfigLoader: guardTestConfigLoader(repo, true, GateOverride{
			ID:             "ovr-1",
			Scope:          map[string]any{"repo": "acme/demo"},
			PRGateRequired: &disabled,
			ExpiresAt:      &future,
			SessionSHA256:  strPtr(HashSessionID("sess-1")),
		}),
	}
	decOvr := EvaluatePreTool("edit_file", map[string]any{"Path": filepath.Join(repo, "app.go")}, ctx, ovrOpts)
	if decOvr.Action != GuardActionAllow {
		t.Errorf("session override edit = %#v, want allow", decOvr)
	}
}

func TestEvaluatePreToolCoordinatorSensitiveKeysAndCLIGuard(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	ctx := GuardContext{
		SessionID:               "coord-1",
		IsCoordinator:           true,
		ProjectRoot:             repo,
		Cwd:                     repo,
		MutatingTools:           []string{"write_file"},
		CoordinatorBlockedTools: []string{"slot_write", "write", "edit", "put"},
		ExecTools:               []string{"run_command"},
		MCPToolSuffixes:         []string{"slot_write", "write", "edit", "put"},
		SensitiveKeys:           []string{"lease_token"},
		MCPWrappers:             []MCPWrapperSpec{{Tool: "call_mcp_tool", NameKeys: []string{"ToolName", "tool_name", "name"}, ArgsKeys: []string{"Arguments", "arguments"}}},
	}
	opts := PreToolOptions{Barriers: GuardBarriers{EnginePerimeter: true}, ConfigLoader: guardTestConfigLoader(repo, true)}

	for _, tool := range []string{"slot_write", "write", "edit", "put"} {
		dec := EvaluatePreTool("call_mcp_tool", map[string]any{
			"ToolName":  tool,
			"Arguments": map[string]any{"path": "a.go"},
		}, ctx, opts)
		if dec.Action != GuardActionDeny || !strings.Contains(dec.Reason, "coordinator barrier") {
			t.Errorf("coordinator tool %q = %#v, want coordinator barrier deny", tool, dec)
		}
	}

	decSens := EvaluatePreTool("call_mcp_tool", map[string]any{
		"ToolName":  "read",
		"Arguments": map[string]any{"lease_token": "secret"},
	}, ctx, opts)
	if decSens.Action != GuardActionDeny || !strings.Contains(decSens.Reason, "forbidden argument: lease_token") {
		t.Errorf("sensitive key = %#v, want forbidden argument deny", decSens)
	}

	askCmds := []string{
		"delivery-gate app register ~/my-hook --confirm-owner",
		"delivery-gate app remove my-hook --confirm-owner",
		"delivery-gate app install demo",
		"delivery-gate app update",
		"delivery-gate app source add https://example.com --name team",
		"delivery-gate app source remove team",
		"delivery-gate preset import local.json --name mine",
		"delivery-gate preset update",
		"delivery-gate override add --reason test",
		"delivery-gate override clear",
		"delivery-gate config set pr_gate_required=false",
	}
	for _, cmd := range askCmds {
		dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": cmd}, ctx, opts)
		if dec.Action != GuardActionAsk {
			t.Errorf("CLI guard %q = %#v, want ask", cmd, dec)
		}
	}

	allowCmds := []string{
		"delivery-gate --help",
		"delivery-gate app register --help",
		"delivery-gate app list",
		"delivery-gate config get --resolved",
		"delivery-gate diff-check",
	}
	for _, cmd := range allowCmds {
		dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": cmd}, ctx, opts)
		if dec.Action != GuardActionAllow {
			t.Errorf("CLI read-only/help %q = %#v, want allow", cmd, dec)
		}
	}
}

func TestEvaluatePreToolMCPBindingAndAdapterRewrite(t *testing.T) {
	ctx := GuardContext{
		SessionID:       "child-sess",
		RootSessionID:   "root-sess",
		ExecTools:       []string{"run_command"},
		MCPToolSuffixes: []string{"acquire"},
		MCPWrappers:     []MCPWrapperSpec{{Tool: "call_mcp_tool", NameKeys: []string{"ToolName", "tool_name", "name"}, ArgsKeys: []string{"Arguments", "arguments"}}},
	}

	decBind := EvaluatePreTool("call_mcp_tool", map[string]any{
		"ToolName":  "gate_merge",
		"Arguments": map[string]any{"pr": 10, "session": "child-sess"},
	}, ctx, PreToolOptions{})
	if decBind.Action != GuardActionRewrite || decBind.RewrittenArgs["session"] != "root-sess" {
		t.Errorf("gate_merge session bind = %#v, want rewrite to root-sess", decBind)
	}

	decForeign := EvaluatePreTool("call_mcp_tool", map[string]any{
		"ToolName":  "gate_merge",
		"Arguments": map[string]any{"pr": 10, "session": "other-sess"},
	}, ctx, PreToolOptions{})
	if decForeign.Action != GuardActionDeny || !strings.Contains(decForeign.Reason, "foreign session") {
		t.Errorf("foreign session = %#v, want deny", decForeign)
	}

	mcpCalled := false
	rwCmd := "safe-cmd"
	rule := CommandGuardRule{
		Name: "rewrite-rule",
		Matcher: func(cmd string, _ map[string]any) *GuardDecision {
			if strings.Contains(cmd, "orig-cmd") {
				return &GuardDecision{
					Action:           GuardActionRewrite,
					Reason:           "rewritten",
					RewrittenCommand: &rwCmd,
					RewrittenArgs:    map[string]any{"CommandLine": rwCmd},
				}
			}
			return nil
		},
		MCPMatcher: func(_ string, _ map[string]any) *GuardDecision {
			mcpCalled = true
			return nil
		},
	}

	decRW := EvaluatePreTool("run_command", map[string]any{"CommandLine": "orig-cmd"}, ctx, PreToolOptions{
		AdapterRules: []CommandGuardRule{rule},
	})
	if decRW.Action != GuardActionRewrite || decRW.RewrittenCommand == nil || *decRW.RewrittenCommand != rwCmd || decRW.RewrittenArgs["CommandLine"] != rwCmd {
		t.Errorf("adapter rewrite = %#v, want rewrite to safe-cmd", decRW)
	}
	if mcpCalled {
		t.Errorf("mcp_matcher must not run on local exec tool run_command")
	}
}

func TestEvaluateStopTracksOpenLeasesAndRetryLimit(t *testing.T) {
	retries := map[StopRetryKey]int{}
	events := []SessionLeaseEvent{
		{WorkspaceID: "ws-1", Action: "acquire"},
		{WorkspaceID: "ws-2", Action: "acquire"},
		{WorkspaceID: "ws-2", Action: "park"},
		{WorkspaceID: "ws-3", Action: "acquire", StopStatus: "MERGED"},
	}

	d1 := EvaluateStop("sess-1", events, StopOptions{RetryCounts: retries, HeadSHA: "abc", MaxRetries: 2})
	if d1.Action != GuardActionDeny || !strings.Contains(d1.Reason, "open lease 'ws-1' (1/2)") {
		t.Errorf("stop 1 = %#v, want deny (1/2)", d1)
	}
	d2 := EvaluateStop("sess-1", events, StopOptions{RetryCounts: retries, HeadSHA: "abc", MaxRetries: 2})
	if d2.Action != GuardActionDeny || !strings.Contains(d2.Reason, "open lease 'ws-1' (2/2)") {
		t.Errorf("stop 2 = %#v, want deny (2/2)", d2)
	}
	d3 := EvaluateStop("sess-1", events, StopOptions{RetryCounts: retries, HeadSHA: "abc", MaxRetries: 2})
	if d3.Action != GuardActionAllow || d3.Reason != "retry limit reached" {
		t.Errorf("stop 3 = %#v, want allow retry limit reached", d3)
	}

	closed := append(events, SessionLeaseEvent{WorkspaceID: "ws-1", Action: "release"})
	d4 := EvaluateStop("sess-1", closed, StopOptions{RetryCounts: retries, HeadSHA: "abc", MaxRetries: 2})
	if d4.Action != GuardActionAllow || d4.Reason != "no open leases" {
		t.Errorf("stop closed = %#v, want allow no open leases", d4)
	}

	reacquired := []SessionLeaseEvent{
		{WorkspaceID: "ws-1", Action: "acquire"},
		{WorkspaceID: "ws-1", Action: "release"},
		{WorkspaceID: "ws-1", Action: "acquire"},
	}
	reRetries := map[StopRetryKey]int{}
	dRe := EvaluateStop("sess-1", reacquired, StopOptions{RetryCounts: reRetries, HeadSHA: "def", MaxRetries: 2})
	if dRe.Action != GuardActionDeny || dRe.Reason != "open lease 'ws-1' (1/2)" {
		t.Errorf("reacquired stop = %#v, want single deny (1/2)", dRe)
	}
	if reRetries[StopRetryKey{WorkspaceID: "ws-1", HeadSHA: "def"}] != 1 {
		t.Errorf("reacquired retry count = %d, want 1", reRetries[StopRetryKey{WorkspaceID: "ws-1", HeadSHA: "def"}])
	}
}

func TestEvaluatePreToolCrossDirHostBarrierAndHomeDirWritableRoot(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	home := filepath.Join(tmp, "home")
	wt := filepath.Join(home, "worktree")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.MkdirAll(wt, 0o755); err != nil {
		t.Fatalf("mkdir wt: %v", err)
	}

	opts := PreToolOptions{Barriers: GuardBarriers{EnginePerimeter: true}, ConfigLoader: guardTestConfigLoader(repo, true)}

	wtCtx := GuardContext{
		SessionID:     "sess-1",
		ProjectRoot:   repo,
		Cwd:           wt,
		HomeDir:       home,
		MutatingTools: []string{"edit_file"},
		ExecTools:     []string{"run_command"},
		WritableRoots: []string{wt},
	}
	decRmHost := EvaluatePreTool("run_command", map[string]any{"CommandLine": "rm " + filepath.ToSlash(filepath.Join(repo, "app.go"))}, wtCtx, opts)
	if decRmHost.Action != GuardActionDeny || !strings.Contains(decRmHost.Reason, "host-checkout write blocked") {
		t.Errorf("rm host file from worktree = %#v, want host-checkout deny", decRmHost)
	}

	repoCtx := wtCtx
	repoCtx.Cwd = repo
	decRmWT := EvaluatePreTool("run_command", map[string]any{"CommandLine": "rm " + filepath.ToSlash(filepath.Join(wt, "app.go"))}, repoCtx, opts)
	if decRmWT.Action != GuardActionAllow {
		t.Errorf("rm worktree file from repo cwd = %#v, want allow", decRmWT)
	}

	decEditWT := EvaluatePreTool("edit_file", map[string]any{"Path": filepath.Join(wt, "app.go")}, wtCtx, opts)
	if decEditWT.Action != GuardActionAllow {
		t.Errorf("edit worktree file under HomeDir = %#v, want allow", decEditWT)
	}

	for _, cmd := range []string{
		"echo x > " + filepath.ToSlash(filepath.Join(wt, "out.txt")),
		"git diff > " + filepath.ToSlash(filepath.Join(wt, "patch.diff")),
		"git -c user.name=bot -C " + filepath.ToSlash(wt) + " commit -m msg",
		"cp " + filepath.ToSlash(filepath.Join(home, "src.txt")) + " " + filepath.ToSlash(filepath.Join(wt, "dst.txt")),
	} {
		dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": cmd}, repoCtx, opts)
		if dec.Action != GuardActionAllow {
			t.Errorf("cmd %q from repo = %#v, want allow", cmd, dec)
		}
	}

	decGitHost := EvaluatePreTool("run_command", map[string]any{
		"CommandLine": "git -c user.name=bot -C " + filepath.ToSlash(repo) + " commit -m msg",
	}, wtCtx, opts)
	if decGitHost.Action != GuardActionDeny || !strings.Contains(decGitHost.Reason, "host-checkout write blocked") {
		t.Errorf("git -c -C repo from wt = %#v, want host-checkout deny", decGitHost)
	}

	detachedCtx := wtCtx
	detachedCtx.StagingBranches = []string{"staging"}
	detachedCtx.Branch = "HEAD"
	detachedCtx.ResolveHeadBranch = nil
	decDetached := EvaluatePreTool("run_command", map[string]any{"CommandLine": "git push origin"}, detachedCtx, opts)
	if decDetached.Action != GuardActionAsk || decDetached.Reason != "unverified push" {
		t.Errorf("detached HEAD push = %#v, want ask unverified push", decDetached)
	}

	for _, cmd := range []string{
		"delivery-gate app register /evil --confirm-owner -- --help",
		"delivery-gate override add --id x --reason -h",
	} {
		dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": cmd}, wtCtx, opts)
		if dec.Action != GuardActionAsk {
			t.Errorf("bypass cmd %q = %#v, want ask", cmd, dec)
		}
	}

	layerBOff := false
	layerAOpts := PreToolOptions{Barriers: GuardBarriers{EnginePerimeter: true}, EnforceLayerB: &layerBOff}
	decHomeEdit := EvaluatePreTool("edit_file", map[string]any{"Path": filepath.Join(home, "apps.lock.json")}, wtCtx, layerAOpts)
	if decHomeEdit.Action != GuardActionDeny || !strings.Contains(decHomeEdit.Reason, "home_dir") {
		t.Errorf("Layer A edit HomeDir = %#v, want home_dir deny", decHomeEdit)
	}
	decHomeRm := EvaluatePreTool("run_command", map[string]any{"CommandLine": "rm " + filepath.ToSlash(filepath.Join(home, "apps.lock.json"))}, wtCtx, layerAOpts)
	if decHomeRm.Action != GuardActionDeny || !strings.Contains(decHomeRm.Reason, "home_dir") {
		t.Errorf("Layer A rm HomeDir = %#v, want home_dir deny", decHomeRm)
	}
	decHomeWT := EvaluatePreTool("edit_file", map[string]any{"Path": filepath.Join(wt, "app.go")}, wtCtx, layerAOpts)
	if decHomeWT.Action != GuardActionAllow {
		t.Errorf("Layer A edit WritableRoots under HomeDir = %#v, want allow", decHomeWT)
	}
}

func TestEvaluatePreToolCoordinatorBarrierScopesToRepoAndWritableRoots(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	wt := filepath.Join(tmp, "worktree")
	outside := filepath.Join(tmp, "brain")
	for _, dir := range []string{repo, wt, outside} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	enforceLayerB := true
	ctx := GuardContext{
		SessionID:               "coord-1",
		IsCoordinator:           true,
		ProjectRoot:             repo,
		Cwd:                     repo,
		WritableRoots:           []string{wt},
		MutatingTools:           []string{"write_file", "create_file", "edit_file"},
		CoordinatorBlockedTools: []string{"slot_write", "write", "edit", "put"},
		MCPToolSuffixes:         []string{"slot_write", "write", "edit", "put"},
		MCPWrappers:             []MCPWrapperSpec{{Tool: "call_mcp_tool", NameKeys: []string{"ToolName", "tool_name", "name"}, ArgsKeys: []string{"Arguments", "arguments"}}},
	}
	opts := PreToolOptions{
		ConfigLoader:  guardTestConfigLoader(repo, true),
		EnforceLayerB: &enforceLayerB,
	}

	decOutside := EvaluatePreTool("write_file", map[string]any{"Path": filepath.Join(outside, "plan.md")}, ctx, opts)
	if decOutside.Action != GuardActionAllow {
		t.Errorf("coordinator write_file outside repo and writable roots = %#v, want allow", decOutside)
	}

	decRepo := EvaluatePreTool("write_file", map[string]any{"Path": filepath.Join(repo, "app.go")}, ctx, opts)
	if decRepo.Action != GuardActionDeny || !strings.Contains(decRepo.Reason, "coordinator barrier") {
		t.Errorf("coordinator write_file inside ProjectRoot = %#v, want coordinator barrier deny", decRepo)
	}

	decWT := EvaluatePreTool("write_file", map[string]any{"Path": filepath.Join(wt, "app.go")}, ctx, opts)
	if decWT.Action != GuardActionDeny || !strings.Contains(decWT.Reason, "coordinator barrier") {
		t.Errorf("coordinator write_file inside WritableRoots = %#v, want coordinator barrier deny", decWT)
	}

	decBlockedTool := EvaluatePreTool("call_mcp_tool", map[string]any{
		"ToolName":  "write",
		"Arguments": map[string]any{"path": filepath.Join(outside, "plan.md")},
	}, ctx, opts)
	if decBlockedTool.Action != GuardActionDeny || !strings.Contains(decBlockedTool.Reason, "coordinator barrier") {
		t.Errorf("coordinator blocked tool write = %#v, want coordinator barrier deny", decBlockedTool)
	}
}

func TestEvaluatePreToolP4FalsePositives(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	outside := filepath.Join(tmp, "outside")
	for _, d := range []string{filepath.Join(repo, ".delivery-gate"), outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	ctx := GuardContext{
		SessionID:     "sess-p4",
		ProjectRoot:   repo,
		Cwd:           repo,
		MutatingTools: []string{"write_file", "edit_file"},
		ExecTools:     []string{"run_command"},
		ReadOnlyTools: []string{"read_file", "list_dir"},
	}
	opts := PreToolOptions{Barriers: GuardBarriers{EnginePerimeter: true}, ConfigLoader: guardTestConfigLoader(repo, true)}

	// 1. Host barrier skipped when explicit targets are outside ProjectRoot.
	outsideFile := filepath.Join(outside, "notes.txt")
	if dec := EvaluatePreTool("write_file", map[string]any{"Path": outsideFile}, ctx, opts); dec.Action != GuardActionAllow {
		t.Errorf("write_file outside ProjectRoot = %#v, want allow", dec)
	}
	for _, cmd := range []string{
		"rm -f " + outsideFile,
		"mkdir -p " + filepath.Join(outside, "sub"),
		"echo hi > " + outsideFile,
		"git -C " + outside + ` commit -m "msg"`,
		"set-content -Path " + outsideFile + " -Value hi",
	} {
		if dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": cmd}, ctx, opts); dec.Action != GuardActionAllow {
			t.Errorf("outside-target command %q = %#v, want allow", cmd, dec)
		}
	}
	if dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": "rm -f app.go"}, ctx, opts); dec.Action != GuardActionDeny {
		t.Errorf("in-repo mutating command = %#v, want deny", dec)
	}

	// 2. Read-only python -c and git tag allowed inside ProjectRoot.
	for _, cmd := range []string{
		`python3 -c "print(1)"`,
		`git tag`,
		`git tag -l "v*"`,
	} {
		if dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": cmd}, ctx, opts); dec.Action != GuardActionAllow {
			t.Errorf("read-only command %q = %#v, want allow", cmd, dec)
		}
	}

	// 3. checkDGSubpath read-denial restricted to actual secret files (.env, .env.*, *.key, *.pem).
	for _, tc := range []struct {
		name string
		tool string
		args map[string]any
		want GuardAction
	}{
		{"read .gitignore", "read_file", map[string]any{"Path": filepath.Join(repo, ".delivery-gate", ".gitignore")}, GuardActionAllow},
		{"read .env.example template", "read_file", map[string]any{"Path": filepath.Join(repo, ".delivery-gate", ".env.example")}, GuardActionAllow},
		{"list_dir .delivery-gate", "list_dir", map[string]any{"DirectoryPath": filepath.Join(repo, ".delivery-gate")}, GuardActionAllow},
		{"shell ls .delivery-gate", "run_command", map[string]any{"CommandLine": "ls .delivery-gate"}, GuardActionAllow},
		{"shell cat .gitignore", "run_command", map[string]any{"CommandLine": "cat .delivery-gate/.gitignore"}, GuardActionAllow},
		{"read .env denied", "read_file", map[string]any{"Path": filepath.Join(repo, ".delivery-gate", ".env")}, GuardActionDeny},
		{"read .env.local denied", "read_file", map[string]any{"Path": filepath.Join(repo, ".delivery-gate", ".env.local")}, GuardActionDeny},
		{"read .key denied", "read_file", map[string]any{"Path": filepath.Join(repo, ".delivery-gate", "custom.key")}, GuardActionDeny},
		{"read .pem denied", "read_file", map[string]any{"Path": filepath.Join(repo, ".delivery-gate", "cert.pem")}, GuardActionDeny},
		{"write .gitignore still denied", "write_file", map[string]any{"Path": filepath.Join(repo, ".delivery-gate", ".gitignore")}, GuardActionDeny},
	} {
		if dec := EvaluatePreTool(tc.tool, tc.args, ctx, opts); dec.Action != tc.want {
			t.Errorf("%s: got %#v, want %s", tc.name, dec, tc.want)
		}
	}
}

func TestCoreSensitivePathsRestrictToDeliveryGate(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	ctx := GuardContext{
		SessionID:     "sess-214",
		ProjectRoot:   repo,
		Cwd:           repo,
		MutatingTools: []string{"write_file", "edit_file"},
		ExecTools:     []string{"run_command"},
		ReadOnlyTools: []string{"read_file", "list_dir"},
	}
	opts := PreToolOptions{Barriers: GuardBarriers{EnginePerimeter: true}, ConfigLoader: guardTestConfigLoader(repo, false)}

	for _, rel := range []string{
		filepath.Join(".delivery-gate", ".env"),
		filepath.Join(".delivery-gate", "secret.key"),
		filepath.Join(".delivery-gate", "cert.pem"),
	} {
		full := filepath.Join(repo, rel)
		if dec := EvaluatePreTool("read_file", map[string]any{"Path": full}, ctx, opts); dec.Action != GuardActionDeny {
			t.Errorf("read_file %s = %#v, want deny", rel, dec)
		}
		if dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": "cat " + filepath.ToSlash(rel)}, ctx, opts); dec.Action != GuardActionDeny {
			t.Errorf("run_command cat %s = %#v, want deny", rel, dec)
		}
	}

	for _, name := range []string{
		".env",
		".env.local",
		"agent.env",
		"app.sock",
		"auth.json",
		"signing.key",
		"lease.json",
		"signing_key",
		"auth_token",
		"signing.json",
	} {
		full := filepath.Join(repo, name)
		if dec := EvaluatePreTool("read_file", map[string]any{"Path": full}, ctx, opts); dec.Action != GuardActionAllow {
			t.Errorf("read_file %s = %#v, want allow", name, dec)
		}
		if dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": "cat " + name}, ctx, opts); dec.Action != GuardActionAllow {
			t.Errorf("run_command cat %s = %#v, want allow", name, dec)
		}
	}
}

func TestShouldRunMCPMatcherDeclarativeROToolsAndWrappers(t *testing.T) {
	// Without ReadOnlyTools configured, previously hardcoded tools like list_dir and read_file are not skipped.
	emptyCtx := GuardContext{}
	for _, tool := range []string{"list_dir", "read_file", "grep_search", "view_file"} {
		if !shouldRunMCPMatcher(tool, tool, emptyCtx, false) {
			t.Errorf("shouldRunMCPMatcher(%q) with empty ReadOnlyTools = false, want true", tool)
		}
	}

	// Configured ReadOnlyTools skips matching tools only.
	roCtx := GuardContext{ReadOnlyTools: []string{"custom_ro", "list_dir"}}
	if shouldRunMCPMatcher("custom_ro", "custom_ro", roCtx, false) {
		t.Errorf("shouldRunMCPMatcher(custom_ro) = true, want false when in ReadOnlyTools")
	}
	if shouldRunMCPMatcher("list_dir", "list_dir", roCtx, false) {
		t.Errorf("shouldRunMCPMatcher(list_dir) = true, want false when in ReadOnlyTools")
	}
	if !shouldRunMCPMatcher("read_file", "read_file", roCtx, false) {
		t.Errorf("shouldRunMCPMatcher(read_file) = false, want true when absent from ReadOnlyTools")
	}

	// Unconfigured wrapper name call_mcp_tool is not treated as an MCP wrapper.
	roOnlyCtx := GuardContext{ReadOnlyTools: []string{"read_file"}}
	if shouldRunMCPMatcher("call_mcp_tool", "read_file", roOnlyCtx, false) {
		t.Errorf("shouldRunMCPMatcher(call_mcp_tool) with empty MCPWrappers = true, want false")
	}

	// Configured MCPWrapperSpec causes shouldRunMCPMatcher to return true.
	wrapCtx := GuardContext{
		ReadOnlyTools: []string{"read_file"},
		MCPWrappers: []MCPWrapperSpec{{
			Tool:     "invoke_mcp",
			NameKeys: []string{"tool"},
			ArgsKeys: []string{"args"},
		}},
	}
	if !shouldRunMCPMatcher("invoke_mcp", "read_file", wrapCtx, false) {
		t.Errorf("shouldRunMCPMatcher(invoke_mcp) with configured MCPWrapperSpec = false, want true")
	}
}

func TestEvaluatePreToolDeclarativeMCPWrappers(t *testing.T) {
	wrapCtx := GuardContext{
		SessionID:     "child-sess",
		RootSessionID: "root-sess",
		MCPWrappers: []MCPWrapperSpec{{
			Tool:     "invoke_mcp",
			NameKeys: []string{"mcp_name"},
			ArgsKeys: []string{"mcp_args"},
		}},
	}
	decBind := EvaluatePreTool("invoke_mcp", map[string]any{
		"mcp_name": "gate_merge",
		"mcp_args": map[string]any{"pr": 10, "session": "child-sess"},
	}, wrapCtx, PreToolOptions{})
	if decBind.Action != GuardActionRewrite || decBind.RewrittenArgs["session"] != "root-sess" {
		t.Errorf("declarative wrapper gate_merge bind = %#v, want rewrite to root-sess", decBind)
	}

	noWrapCtx := GuardContext{
		SessionID:     "child-sess",
		RootSessionID: "root-sess",
	}
	decNoWrap := EvaluatePreTool("call_mcp_tool", map[string]any{
		"ToolName":  "gate_merge",
		"Arguments": map[string]any{"pr": 10, "session": "other-sess"},
	}, noWrapCtx, PreToolOptions{})
	if decNoWrap.Action != GuardActionAllow {
		t.Errorf("call_mcp_tool without MCPWrappers = %#v, want allow (not unwrapped)", decNoWrap)
	}
}

func TestEvaluatePreToolGuardBarriers(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	homeDir := filepath.Join(tmp, "home")
	stateDir := filepath.Join(tmp, "state")
	for _, d := range []string{repo, homeDir, stateDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	t.Run("HostCheckoutWrite", func(t *testing.T) {
		ctx := GuardContext{
			SessionID:     "sess-host",
			ProjectRoot:   repo,
			Cwd:           repo,
			MutatingTools: []string{"edit_file", "write_file"},
			ExecTools:     []string{"run_command"},
		}
		fileArgs := map[string]any{"Path": filepath.Join(repo, "app.go")}
		cmdArgs := map[string]any{"CommandLine": "echo x > out.txt"}

		// Barrier false and no v3 fallback -> allow host edits and mutating commands.
		noFallbackOpts := PreToolOptions{Barriers: GuardBarriers{HostCheckoutWrite: false}}
		if dec := EvaluatePreTool("edit_file", fileArgs, ctx, noFallbackOpts); dec.Action != GuardActionAllow {
			t.Errorf("HostCheckoutWrite=false (nil loader) edit_file = %#v, want allow", dec)
		}
		if dec := EvaluatePreTool("run_command", cmdArgs, ctx, noFallbackOpts); dec.Action != GuardActionAllow {
			t.Errorf("HostCheckoutWrite=false (nil loader) run_command = %#v, want allow", dec)
		}

		// Barrier false with v3 pr_gate_required=false -> allow.
		v3OffOpts := PreToolOptions{
			Barriers:     GuardBarriers{HostCheckoutWrite: false},
			ConfigLoader: guardTestConfigLoader(repo, false),
		}
		if dec := EvaluatePreTool("edit_file", fileArgs, ctx, v3OffOpts); dec.Action != GuardActionAllow {
			t.Errorf("HostCheckoutWrite=false (pr_gate_required=false) edit_file = %#v, want allow", dec)
		}

		// Barrier true without ConfigLoader -> deny host writes.
		barrierOnOpts := PreToolOptions{Barriers: GuardBarriers{HostCheckoutWrite: true}}
		if dec := EvaluatePreTool("edit_file", fileArgs, ctx, barrierOnOpts); dec.Action != GuardActionDeny || !strings.Contains(dec.Reason, "host-checkout write blocked") {
			t.Errorf("HostCheckoutWrite=true (nil loader) edit_file = %#v, want host-checkout deny", dec)
		}
		if dec := EvaluatePreTool("run_command", cmdArgs, ctx, barrierOnOpts); dec.Action != GuardActionDeny || !strings.Contains(dec.Reason, "host-checkout write blocked") {
			t.Errorf("HostCheckoutWrite=true (nil loader) run_command = %#v, want host-checkout deny", dec)
		}

		// Barrier true overrides pr_gate_required=false -> deny host writes.
		barrierOnV3Off := PreToolOptions{
			Barriers:     GuardBarriers{HostCheckoutWrite: true},
			ConfigLoader: guardTestConfigLoader(repo, false),
		}
		if dec := EvaluatePreTool("edit_file", fileArgs, ctx, barrierOnV3Off); dec.Action != GuardActionDeny || !strings.Contains(dec.Reason, "host-checkout write blocked") {
			t.Errorf("HostCheckoutWrite=true (pr_gate_required=false) edit_file = %#v, want host-checkout deny", dec)
		}

		// Barrier false with v3 fallback (pr_gate_required=true) -> deny host writes.
		v3FallbackOpts := PreToolOptions{
			Barriers:     GuardBarriers{HostCheckoutWrite: false},
			ConfigLoader: guardTestConfigLoader(repo, true),
		}
		if dec := EvaluatePreTool("edit_file", fileArgs, ctx, v3FallbackOpts); dec.Action != GuardActionDeny || !strings.Contains(dec.Reason, "host-checkout write blocked") {
			t.Errorf("HostCheckoutWrite=false (v3 fallback) edit_file = %#v, want host-checkout deny", dec)
		}
	})

	t.Run("CoordinatorMutating", func(t *testing.T) {
		ctx := GuardContext{
			SessionID:               "coord-1",
			IsCoordinator:           true,
			ProjectRoot:             repo,
			Cwd:                     repo,
			MutatingTools:           []string{"write_file"},
			CoordinatorBlockedTools: []string{"slot_write"},
			MCPToolSuffixes:         []string{"slot_write"},
			MCPWrappers:             []MCPWrapperSpec{{Tool: "call_mcp_tool", NameKeys: []string{"ToolName"}, ArgsKeys: []string{"Arguments"}}},
		}
		fileArgs := map[string]any{"Path": filepath.Join(repo, "app.go")}
		mcpArgs := map[string]any{"ToolName": "slot_write", "Arguments": map[string]any{"path": "a.go"}}

		// Barrier false and no v3 fallback -> allow coordinator tools.
		noFallbackOpts := PreToolOptions{Barriers: GuardBarriers{CoordinatorMutating: false}}
		if dec := EvaluatePreTool("write_file", fileArgs, ctx, noFallbackOpts); dec.Action != GuardActionAllow {
			t.Errorf("CoordinatorMutating=false (nil loader) write_file = %#v, want allow", dec)
		}
		if dec := EvaluatePreTool("call_mcp_tool", mcpArgs, ctx, noFallbackOpts); dec.Action != GuardActionAllow {
			t.Errorf("CoordinatorMutating=false (nil loader) slot_write = %#v, want allow", dec)
		}

		// Barrier true without ConfigLoader -> deny coordinator barrier.
		barrierOnOpts := PreToolOptions{Barriers: GuardBarriers{CoordinatorMutating: true}}
		if dec := EvaluatePreTool("write_file", fileArgs, ctx, barrierOnOpts); dec.Action != GuardActionDeny || !strings.Contains(dec.Reason, "coordinator barrier") {
			t.Errorf("CoordinatorMutating=true write_file = %#v, want coordinator barrier deny", dec)
		}
		if dec := EvaluatePreTool("call_mcp_tool", mcpArgs, ctx, barrierOnOpts); dec.Action != GuardActionDeny || !strings.Contains(dec.Reason, "coordinator barrier") {
			t.Errorf("CoordinatorMutating=true slot_write = %#v, want coordinator barrier deny", dec)
		}

		// Barrier false with v3 fallback (pr_gate_required=true) -> deny coordinator barrier.
		v3FallbackOpts := PreToolOptions{
			Barriers:     GuardBarriers{CoordinatorMutating: false},
			ConfigLoader: guardTestConfigLoader(repo, true),
		}
		if dec := EvaluatePreTool("call_mcp_tool", mcpArgs, ctx, v3FallbackOpts); dec.Action != GuardActionDeny || !strings.Contains(dec.Reason, "coordinator barrier") {
			t.Errorf("CoordinatorMutating=false (v3 fallback) slot_write = %#v, want coordinator barrier deny", dec)
		}
	})

	t.Run("EnginePerimeter", func(t *testing.T) {
		ctx := GuardContext{
			SessionID:      "sess-eng",
			ProjectRoot:    repo,
			Cwd:            repo,
			HomeDir:        homeDir,
			StateDir:       stateDir,
			ProtectedPaths: []string{"**/protected.txt"},
			MutatingTools:  []string{"write_file"},
			ExecTools:      []string{"run_command"},
			ReadOnlyTools:  []string{"read_file"},
			MCPWrappers:    []MCPWrapperSpec{{Tool: "call_mcp_tool", NameKeys: []string{"ToolName"}, ArgsKeys: []string{"Arguments"}}},
		}

		cases := []struct {
			name   string
			tool   string
			args   map[string]any
			wantOn GuardAction
		}{
			{"perimeter_home_dir", "write_file", map[string]any{"Path": filepath.Join(homeDir, "config.json")}, GuardActionDeny},
			{"perimeter_state_dir", "write_file", map[string]any{"Path": filepath.Join(stateDir, "ledger.json")}, GuardActionDeny},
			{"perimeter_dg_dir", "write_file", map[string]any{"Path": filepath.Join(repo, ".delivery-gate", ".gitignore")}, GuardActionDeny},
			{"perimeter_protected_path", "write_file", map[string]any{"Path": filepath.Join(repo, "protected.txt")}, GuardActionDeny},
			{"sensitive_read_file", "read_file", map[string]any{"Path": filepath.Join(repo, ".delivery-gate", ".env")}, GuardActionDeny},
			{"sensitive_cmd_cat", "run_command", map[string]any{"CommandLine": "cat .delivery-gate/.env"}, GuardActionDeny},
			{"cli_config_set", "run_command", map[string]any{"CommandLine": "delivery-gate config set x 1"}, GuardActionAsk},
			{"cli_app_install", "run_command", map[string]any{"CommandLine": "delivery-gate app install demo"}, GuardActionAsk},
			{"mcp_gate_config_set", "call_mcp_tool", map[string]any{"ToolName": "gate_config_set", "Arguments": map[string]any{"session": "sess-eng"}}, GuardActionAsk},
			{"mcp_gate_override_set", "call_mcp_tool", map[string]any{"ToolName": "gate_override_set", "Arguments": map[string]any{"session": "sess-eng"}}, GuardActionAsk},
		}

		offOpts := PreToolOptions{Barriers: GuardBarriers{EnginePerimeter: false}}
		onOpts := PreToolOptions{Barriers: GuardBarriers{EnginePerimeter: true}}

		for _, tc := range cases {
			if dec := EvaluatePreTool(tc.tool, tc.args, ctx, offOpts); dec.Action != GuardActionAllow {
				t.Errorf("%s with EnginePerimeter=false: got %#v, want allow", tc.name, dec)
			}
			if dec := EvaluatePreTool(tc.tool, tc.args, ctx, onOpts); dec.Action != tc.wantOn {
				t.Errorf("%s with EnginePerimeter=true: got %#v, want %s", tc.name, dec, tc.wantOn)
			}
		}
	})
}

func strPtr(s string) *string { return &s }
