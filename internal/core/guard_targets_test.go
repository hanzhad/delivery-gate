package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeGatedRepoFixture(t *testing.T, root string) {
	t.Helper()
	dg := filepath.Join(root, ".delivery-gate")
	if err := os.MkdirAll(dg, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dg, err)
	}
	if err := os.WriteFile(filepath.Join(dg, "config.json"), []byte(`{"version":4,"kind":"repo","repo":"acme/demo"}`), 0o644); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
}

func TestFindTargetRootWalksUpAndSupportsWritableRootsFallback(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	makeGatedRepoFixture(t, repo)

	nested := filepath.Join(repo, "a", "b", "nonexistent.go")
	if got := FindTargetRoot(nested, "", nil, ""); filepath.Clean(got) != filepath.Clean(repo) {
		t.Errorf("FindTargetRoot(nested) = %q, want %q", got, repo)
	}

	scratch := filepath.Join(tmp, "scratch")
	if err := os.MkdirAll(scratch, 0o755); err != nil {
		t.Fatalf("mkdir scratch: %v", err)
	}
	scratchFile := filepath.Join(scratch, "out.txt")
	if got := FindTargetRoot(scratchFile, "", nil, ""); got != "" {
		t.Errorf("FindTargetRoot(ungated) = %q, want empty", got)
	}
	if got := FindTargetRoot(scratchFile, "", []string{scratch}, repo); filepath.Clean(got) != filepath.Clean(repo) {
		t.Errorf("FindTargetRoot(writable root) = %q, want %q", got, repo)
	}
}

func TestExtractGuardTargetsFileArgsAndProjectSlugFiltering(t *testing.T) {
	tmp := t.TempDir()
	repoA := filepath.Join(tmp, "repoA")
	repoB := filepath.Join(tmp, "repoB")
	makeGatedRepoFixture(t, repoA)
	makeGatedRepoFixture(t, repoB)

	targetB := filepath.Join(repoB, "src", "app.go")
	plan := ExtractGuardTargets("edit_file", map[string]any{"Path": targetB}, GuardTargetOptions{
		Cwd: repoA,
	})
	if !plan.HasExplicitPaths || !plan.EnforceLayerB || plan.HasUngatedPaths {
		t.Fatalf("plan flags = (explicit=%v, layerB=%v, ungated=%v), want (true, true, false)", plan.HasExplicitPaths, plan.EnforceLayerB, plan.HasUngatedPaths)
	}
	if len(plan.TargetRoots) != 1 || filepath.Clean(plan.TargetRoots[0]) != filepath.Clean(repoB) {
		t.Errorf("TargetRoots = %v, want [%s]", plan.TargetRoots, repoB)
	}
	if filepath.Clean(plan.CwdRoot) != filepath.Clean(repoA) {
		t.Errorf("CwdRoot = %q, want %q", plan.CwdRoot, repoA)
	}

	slugPlan := ExtractGuardTargets("call_mcp_tool", map[string]any{
		"ToolName":  "mcp_ws_acquire",
		"Arguments": map[string]any{"project": "acme/remote-repo"},
	}, GuardTargetOptions{
		Cwd:         repoA,
		MCPWrappers: []MCPWrapperSpec{{Tool: "call_mcp_tool", NameKeys: []string{"ToolName", "tool_name", "name"}, ArgsKeys: []string{"Arguments", "arguments"}}},
	})
	if slugPlan.HasExplicitPaths {
		t.Errorf("owner/repo slug should not be treated as local path: resolved=%v", slugPlan.ResolvedPaths)
	}
}

func TestExtractGuardTargetsTracksCdPushdPopdAndPipelineIsolation(t *testing.T) {
	tmp := t.TempDir()
	repoA := filepath.Join(tmp, "repoA")
	repoB := filepath.Join(tmp, "repoB")
	makeGatedRepoFixture(t, repoA)
	makeGatedRepoFixture(t, repoB)

	cmd := "pushd " + filepath.ToSlash(repoB) + " && touch a.txt && popd && touch b.txt"
	plan := ExtractGuardTargets("run_command", map[string]any{"CommandLine": cmd}, GuardTargetOptions{
		Cwd: repoA,
	})
	if len(plan.Segments) != 4 {
		t.Fatalf("len(Segments) = %d, want 4", len(plan.Segments))
	}
	if filepath.Clean(plan.Segments[1].SegDir) != filepath.Clean(repoB) {
		t.Errorf("seg[1].SegDir = %q, want %q", plan.Segments[1].SegDir, repoB)
	}
	if filepath.Clean(plan.Segments[3].SegDir) != filepath.Clean(repoA) {
		t.Errorf("seg[3].SegDir = %q, want %q", plan.Segments[3].SegDir, repoA)
	}
	if len(plan.TargetRoots) != 2 {
		t.Errorf("TargetRoots = %v, want 2 roots (repoA and repoB)", plan.TargetRoots)
	}

	pipeCmd := "cd " + filepath.ToSlash(repoB) + " | echo hi; touch c.txt"
	pipePlan := ExtractGuardTargets("run_command", map[string]any{"CommandLine": pipeCmd}, GuardTargetOptions{
		Cwd: repoA,
	})
	if len(pipePlan.Segments) != 3 {
		t.Fatalf("len(pipePlan.Segments) = %d, want 3", len(pipePlan.Segments))
	}
	if filepath.Clean(pipePlan.Segments[2].SegDir) != filepath.Clean(repoA) {
		t.Errorf("pipeline cd leaked into next segment: got %q, want %q", pipePlan.Segments[2].SegDir, repoA)
	}

	gitCmd := "git -C " + filepath.ToSlash(repoB) + " add file.go"
	gitPlan := ExtractGuardTargets("run_command", map[string]any{"CommandLine": gitCmd}, GuardTargetOptions{
		Cwd: repoA,
	})
	if len(gitPlan.TargetRoots) != 1 || filepath.Clean(gitPlan.TargetRoots[0]) != filepath.Clean(repoB) {
		t.Errorf("git -C TargetRoots = %v, want [%s]", gitPlan.TargetRoots, repoB)
	}
}

func TestFormatExternalTargetReason(t *testing.T) {
	tmp := t.TempDir()
	repoA := filepath.Join(tmp, "repoA")
	repoB := filepath.Join(tmp, "repoB")

	same := FormatExternalTargetReason("blocked", GuardActionDeny, repoA, repoA, repoA)
	if same != "blocked" {
		t.Errorf("same-repo reason = %q, want %q", same, "blocked")
	}

	allow := FormatExternalTargetReason("ok", GuardActionAllow, repoB, repoA, repoA)
	if allow != "ok" {
		t.Errorf("allow action reason = %q, want %q", allow, "ok")
	}

	ext := FormatExternalTargetReason("host-checkout write blocked", GuardActionDeny, repoB, repoA, repoA)
	if !strings.Contains(ext, "Target repository 'repoB'") || !strings.Contains(ext, "gate_config_get") || !strings.Contains(ext, "gate_merge") {
		t.Errorf("external target reason missing guidance: %q", ext)
	}

	hex64 := strings.Repeat("a", 64)
	redacted := FormatExternalTargetReason("leak "+hex64, GuardActionDeny, repoB, repoA, repoA)
	if strings.Contains(redacted, hex64) {
		t.Errorf("64-hex token was not redacted: %q", redacted)
	}
}

func TestFindTargetRootAndExtractGuardTargetsIgnoreDeliveryGateHome(t *testing.T) {
	fakeHome := t.TempDir()
	dgHome := filepath.Join(fakeHome, ".delivery-gate")
	if err := os.MkdirAll(dgHome, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dgHome, err)
	}
	if err := os.WriteFile(filepath.Join(dgHome, "config.json"), []byte(`{"version":4,"apps":{}}`), 0o600); err != nil {
		t.Fatalf("write global config.json: %v", err)
	}
	t.Setenv("DELIVERY_GATE_HOME", dgHome)
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)

	brainDir := filepath.Join(fakeHome, ".state", "brain", "conv")
	if err := os.MkdirAll(brainDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", brainDir, err)
	}
	brainPlan := filepath.Join(brainDir, "plan.json")

	proj := filepath.Join(fakeHome, "projects", "my-repo")
	makeGatedRepoFixture(t, proj)

	if got := FindTargetRoot(brainPlan, proj, nil, ""); got != "" {
		t.Errorf("FindTargetRoot(home-child) = %q, want empty (must ignore parent of DELIVERY_GATE_HOME)", got)
	}

	homePlan := ExtractGuardTargets("write_file", map[string]any{"Path": brainPlan}, GuardTargetOptions{
		Cwd: proj,
	})
	if len(homePlan.TargetRoots) != 0 || homePlan.EnforceLayerB || !homePlan.HasUngatedPaths {
		t.Errorf("ExtractGuardTargets(home-child) = (roots=%v, layerB=%v, ungated=%v), want ([], false, true)",
			homePlan.TargetRoots, homePlan.EnforceLayerB, homePlan.HasUngatedPaths)
	}
	if filepath.Clean(homePlan.CwdRoot) != filepath.Clean(proj) {
		t.Errorf("CwdRoot = %q, want %q", homePlan.CwdRoot, proj)
	}

	homeCwdPlan := ExtractGuardTargets("write_file", map[string]any{"Path": brainPlan}, GuardTargetOptions{
		Cwd: fakeHome,
	})
	if homeCwdPlan.CwdRoot != "" || len(homeCwdPlan.TargetRoots) != 0 || homeCwdPlan.EnforceLayerB {
		t.Errorf("ExtractGuardTargets(cwd=home) = (cwdRoot=%q, roots=%v, layerB=%v), want (\"\", [], false)",
			homeCwdPlan.CwdRoot, homeCwdPlan.TargetRoots, homeCwdPlan.EnforceLayerB)
	}

	projFile := filepath.Join(proj, "src", "main.go")
	if got := FindTargetRoot(projFile, proj, nil, ""); filepath.Clean(got) != filepath.Clean(proj) {
		t.Errorf("FindTargetRoot(subproject) = %q, want %q", got, proj)
	}
	projPlan := ExtractGuardTargets("write_file", map[string]any{"Path": projFile}, GuardTargetOptions{
		Cwd: proj,
	})
	if len(projPlan.TargetRoots) != 1 || filepath.Clean(projPlan.TargetRoots[0]) != filepath.Clean(proj) || !projPlan.EnforceLayerB {
		t.Errorf("ExtractGuardTargets(subproject) = (roots=%v, layerB=%v), want ([%s], true)",
			projPlan.TargetRoots, projPlan.EnforceLayerB, proj)
	}
}
