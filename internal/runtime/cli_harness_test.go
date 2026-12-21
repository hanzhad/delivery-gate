package runtime

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestHarnessCLIRouterStatusTranscriptSpawnAndChaining(t *testing.T) {
	t.Setenv("DG_CAP_HELPER", "1")
	homeDir := t.TempDir()
	projDir := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "", "")
	installArtifactCapApp(t, homeDir, "harness-full", []string{"harness"}, []string{"global_rules_sync", "session_transcript", "session_spawn"}, "artifact")
	installArtifactCapApp(t, homeDir, "harness-basic", []string{"harness"}, []string{"global_rules_sync"}, "artifact")

	t.Setenv("DG_CAP_INIT_CAPS_MAP", `{"harness-full":["global_rules_sync","session_transcript","session_spawn"],"harness-basic":["global_rules_sync"]}`)
	writeTestProjectConfig(t, projDir, "acme/harness-cli", map[string]any{
		"fg": map[string]any{"app": "fg-app", "enabled": true},
	})

	// 1. delivery-gate harness status routes to harness.status (not harness.check).
	cli, out, errBuf := newTestCLI(t, homeDir, projDir, "")
	if rc := RunCLI(cli, []string{"harness", "status", "--harness", "harness-full", "--json"}); rc != 0 {
		t.Fatalf("harness status rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if res := decodeCLIJSON(t, out); res["ok"] != true {
		t.Errorf("harness status = %v, want ok=true", res)
	}

	// 2. delivery-gate harness transcript forwards canonical input/output params.
	outFile := filepath.Join(t.TempDir(), "out.md")
	cli, out, errBuf = newTestCLI(t, homeDir, projDir, "")
	if rc := RunCLI(cli, []string{"harness", "transcript", "--harness", "harness-full", "--session-id", "sess-1", "--out", outFile, "--json"}); rc != 0 {
		t.Fatalf("harness transcript rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "sess-1") || !strings.Contains(out.String(), filepath.Base(outFile)) {
		t.Errorf("harness transcript output unexpected: %s", out.String())
	}

	// 3. delivery-gate harness spawn-session auto-selects unambiguous harness-full and returns url.
	cli, out, errBuf = newTestCLI(t, homeDir, projDir, "")
	if rc := RunCLI(cli, []string{"harness", "spawn-session", "--title", "Arch", "--model-tier", "strong", "--prompt", "design", "--parent-session-id", "parent-9", "--json"}); rc != 0 {
		t.Fatalf("harness spawn-session auto-select rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "http://127.0.0.1/session/spawned-42") || !strings.Contains(out.String(), "parent-9") {
		t.Errorf("harness spawn-session output unexpected: %s", out.String())
	}

	// 4. --from-transcript chains session_transcript -> session_spawn, forwarding output_path in attachments.
	cli, out, errBuf = newTestCLI(t, homeDir, projDir, "")
	if rc := RunCLI(cli, []string{"harness", "spawn-session", "--harness", "harness-full", "--from-transcript", "--session-id", "sess-2", "--out-name", "brief.md", "--title", "Chain", "--prompt", "review", "--json"}); rc != 0 {
		t.Fatalf("harness spawn-session --from-transcript rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "brief.md") || !strings.Contains(out.String(), "http://127.0.0.1/session/spawned-42") {
		t.Errorf("harness spawn-session --from-transcript missing chained attachment or url: %s", out.String())
	}

	// 5. Layer 3 fails closed with UNSUPPORTED_CAPABILITY on harness lacking session_spawn.
	cli, out, errBuf = newTestCLI(t, homeDir, projDir, "")
	if rc := RunCLI(cli, []string{"harness", "spawn-session", "--harness", "harness-basic", "--title", "Fail", "--prompt", "go", "--json"}); rc == 0 {
		t.Fatalf("harness spawn-session on unsupported harness unexpectedly succeeded: %s", out.String())
	}
	combined := out.String() + " " + errBuf.String()
	if !strings.Contains(combined, "UNSUPPORTED_CAPABILITY") {
		t.Errorf("unsupported harness output = %q, want UNSUPPORTED_CAPABILITY", combined)
	}
}
func TestFilterRulesForHarnessDeduplicatesWarningsPerApp(t *testing.T) {
	homeDir := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })
	installSkillWithRequiresCaps(t, homeDir, "skill-sess", []string{"session_transcript", "session_spawn"})
	lockData, err := ReadAppsLock(homeDir)
	if err != nil {
		t.Fatalf("ReadAppsLock: %v", err)
	}
	docs := []RuleDoc{
		{App: "skill-sess", AgentsMD: "# a"},
		{App: "skill-sess", SkillMD: "# b"},
	}
	filtered, active, warnings := filterRulesForHarness(homeDir, lockData, "harness-basic", []string{"global_rules_sync"}, docs, []string{"skill-sess"})
	if len(filtered) != 0 || len(active) != 0 {
		t.Errorf("filtered=%v active=%v, want both empty", filtered, active)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "skipped skill-sess for harness-basic: missing capability") {
		t.Errorf("warnings = %v, want exactly 1 deduplicated skip warning", warnings)
	}
}

func TestHarnessCLIAutoSelectSurfacesProbeError(t *testing.T) {
	t.Setenv("DG_CAP_HELPER", "1")
	homeDir := t.TempDir()
	projDir := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	installArtifactCapApp(t, homeDir, "harness-overclaim", []string{"harness"}, []string{"session_spawn"}, "artifact")
	t.Setenv("DG_CAP_INIT_CAPS_MAP", `{"harness-overclaim":[]}`)

	cli, out, errBuf := newTestCLI(t, homeDir, projDir, "")
	if rc := RunCLI(cli, []string{"harness", "spawn-session", "--title", "Fail", "--prompt", "go", "--json"}); rc == 0 {
		t.Fatalf("harness spawn-session auto-select unexpectedly succeeded: %s", out.String())
	}
	combined := out.String() + " " + errBuf.String()
	if !strings.Contains(combined, "CAPABILITY_MISMATCH") {
		t.Errorf("auto-select probe error output = %q, want CAPABILITY_MISMATCH", combined)
	}
}
