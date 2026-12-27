package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestCLI(t *testing.T, homeDir, cwd, stdinText string) (*CLIContext, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	var out, errBuf bytes.Buffer
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	cli := &CLIContext{
		Stdin:  strings.NewReader(stdinText),
		Stdout: &out,
		Stderr: &errBuf,
		Cwd:    cwd,
		Env: RuntimeEnv{
			HomeDir:    homeDir,
			StateDir:   filepath.Join(homeDir, "state"),
			AppsDir:    filepath.Join(homeDir, "apps"),
			PresetsDir: filepath.Join(homeDir, "presets"),
		},
		Now: &now,
	}
	return cli, &out, &errBuf
}

func decodeCLIJSON(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("invalid JSON output %q: %v", buf.String(), err)
	}
	return m
}

func TestCLIConfigAndOverrideSubcommands(t *testing.T) {
	homeDir := t.TempDir()
	projRoot := t.TempDir()
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "# Forge", "")

	// config set --project-root <dir> --stdin-json --json
	cfgJSON := `{"version":4,"repo":"owner/repo","default_branch":"main","apps":{"fg":{"app":"fg-app","enabled":true}}}`
	cli, out, _ := newTestCLI(t, homeDir, projRoot, cfgJSON)
	rc := RunAdminSubcommand(context.Background(), cli, "config", []string{"set", "--project-root", projRoot, "--stdin-json", "--json"}, "")
	if rc != 0 {
		t.Fatalf("config set rc=%d out=%s", rc, out.String())
	}
	resSet := decodeCLIJSON(t, out)
	if resSet["ok"] != true {
		t.Fatalf("config set = %v", resSet)
	}

	// config get --resolved --json
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "config", []string{"get", "--project-root", projRoot, "--resolved", "--json"}, "")
	if rc != 0 {
		t.Fatalf("config get rc=%d out=%s", rc, out.String())
	}
	resGet := decodeCLIJSON(t, out)
	if resGet["ok"] != true || resGet["resolved"] != true {
		t.Fatalf("config get = %v", resGet)
	}
	if active, exists := resGet["local_overlay_active"]; !exists || active != false {
		t.Errorf("local_overlay_active without config.local.json = %#v (exists=%v), want false", active, exists)
	}

	// config get --resolved --json reports local_overlay_active=true when config.local.json exists.
	localCfgPath := filepath.Join(projRoot, ".delivery-gate", "config.local.json")
	if err := os.WriteFile(localCfgPath, []byte(`{"version":4,"apps":{"fg":{"options":{"note":"local"}}}}`), 0o600); err != nil {
		t.Fatalf("write config.local.json: %v", err)
	}
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "config", []string{"get", "--project-root", projRoot, "--resolved", "--json"}, "")
	if rc != 0 {
		t.Fatalf("config get with local overlay rc=%d out=%s", rc, out.String())
	}
	resGetLocal := decodeCLIJSON(t, out)
	if resGetLocal["ok"] != true || resGetLocal["resolved"] != true {
		t.Fatalf("config get with local overlay = %v", resGetLocal)
	}
	if active, exists := resGetLocal["local_overlay_active"]; !exists || active != true {
		t.Errorf("local_overlay_active with config.local.json = %#v (exists=%v), want true", active, exists)
	}
	if err := os.Remove(localCfgPath); err != nil {
		t.Fatalf("remove config.local.json: %v", err)
	}

	// Conflicting --json and --format text returns exit code 1.
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "config", []string{"get", "--json", "--format", "text"}, "")
	if rc != 1 {
		t.Errorf("expected rc=1 on --json/--format conflict, got %d (%s)", rc, out.String())
	}

	// override add + list + clear
	ovrJSON := `{"id":"ovr-cli","scope":{"pr":7},"reason":"testing","expires_at":"2026-12-16T14:00:00Z","apps":{"fg":{"enabled":false}}}`
	cli, out, _ = newTestCLI(t, homeDir, projRoot, ovrJSON)
	rc = RunAdminSubcommand(context.Background(), cli, "override", []string{"add", "--project-root", projRoot, "--stdin-json", "--json"}, "")
	if rc != 0 {
		t.Fatalf("override add rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["ok"] != true {
		t.Fatalf("override add = %v", m)
	}

	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "override", []string{"list", "--project-root", projRoot, "--json"}, "")
	if rc != 0 {
		t.Fatalf("override list rc=%d out=%s", rc, out.String())
	}
	resList := decodeCLIJSON(t, out)
	ovrs, _ := resList["overrides"].([]any)
	if len(ovrs) != 1 {
		t.Fatalf("override list expected 1 entry, got %v", resList)
	}

	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "override", []string{"clear", "--project-root", projRoot, "--id", "ovr-cli", "--json"}, "")
	if rc != 0 {
		t.Fatalf("override clear rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["cleared_id"] != "ovr-cli" {
		t.Errorf("override clear = %v", m)
	}
}

func TestCLIAppPresetAndRulesSubcommands(t *testing.T) {
	homeDir := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })
	projRoot := t.TempDir()

	// Create local app folder to register.
	localAppDir := filepath.Join(t.TempDir(), "my-local-app")
	if err := os.MkdirAll(localAppDir, 0o755); err != nil {
		t.Fatalf("mkdir local app: %v", err)
	}
	if err := os.WriteFile(filepath.Join(localAppDir, "run.sh"), []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatalf("write run.sh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(localAppDir, "app.json"), []byte(`{"schema":1,"name":"my-local-app","api_version":1,"version":"0.1.0","provides":["forge"],"entrypoint":"run.sh"}`), 0o600); err != nil {
		t.Fatalf("write app.json: %v", err)
	}

	// app register <path> --confirm-owner --json
	cli, out, _ := newTestCLI(t, homeDir, projRoot, "")
	rc := RunAdminSubcommand(context.Background(), cli, "app", []string{"register", localAppDir, "--confirm-owner", "--json"}, "")
	if rc != 0 {
		t.Fatalf("app register rc=%d out=%s", rc, out.String())
	}

	// app list --json
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "app", []string{"list", "--json"}, "")
	if rc != 0 {
		t.Fatalf("app list rc=%d out=%s", rc, out.String())
	}
	listRes := decodeCLIJSON(t, out)
	apps, _ := listRes["apps"].([]any)
	if len(apps) != 1 {
		t.Fatalf("app list expected 1 app, got %v", listRes)
	}

	// app update skips local app cleanly.
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "app", []string{"update", "--json"}, "")
	if rc != 0 {
		t.Fatalf("app update rc=%d out=%s", rc, out.String())
	}
	updRes := decodeCLIJSON(t, out)
	if skipped, _ := updRes["skipped_local"].([]any); len(skipped) != 1 {
		t.Errorf("expected skipped_local=[my-local-app], got %v", updRes)
	}

	// app source add / list / remove
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "app", []string{"source", "add", "https://example.com/index.json", "--name", "team", "--json"}, "")
	if rc != 0 {
		t.Fatalf("app source add rc=%d out=%s", rc, out.String())
	}
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "app", []string{"source", "list", "--json"}, "")
	if rc != 0 {
		t.Fatalf("app source list rc=%d out=%s", rc, out.String())
	}
	if srcs, _ := decodeCLIJSON(t, out)["sources"].([]any); len(srcs) != 1 {
		t.Fatalf("expected 1 source, got %v", srcs)
	}
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "app", []string{"source", "remove", "team", "--json"}, "")
	if rc != 0 {
		t.Fatalf("app source remove rc=%d out=%s", rc, out.String())
	}

	// preset import / list / export / remove
	presetFile := filepath.Join(t.TempDir(), "base.json")
	if err := os.WriteFile(presetFile, []byte(`{"version":4,"roles":{}}`), 0o600); err != nil {
		t.Fatalf("write preset file: %v", err)
	}
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "preset", []string{"import", presetFile, "--name", "base", "--json"}, "")
	if rc != 0 {
		t.Fatalf("preset import rc=%d out=%s", rc, out.String())
	}
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "preset", []string{"list", "--json"}, "")
	if rc != 0 {
		t.Fatalf("preset list rc=%d out=%s", rc, out.String())
	}
	if ps, _ := decodeCLIJSON(t, out)["presets"].([]any); len(ps) != 1 {
		t.Fatalf("expected 1 preset, got %v", ps)
	}
	expOut := filepath.Join(t.TempDir(), "exported.json")
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "preset", []string{"export", "local/base", "-o", expOut, "--json"}, "")
	if rc != 0 || !pathExists(expOut) {
		t.Fatalf("preset export rc=%d out=%s", rc, out.String())
	}
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "preset", []string{"remove", "local/base", "--json"}, "")
	if rc != 0 {
		t.Fatalf("preset remove rc=%d out=%s", rc, out.String())
	}

	// rules sync on unconfigured project returns ok + skipped.
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "rules", []string{"sync", "--project-root", projRoot, "--json"}, "")
	if rc != 0 {
		t.Fatalf("rules sync rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["ok"] != true || m["skipped"] != true {
		t.Errorf("rules sync = %v", m)
	}

	// app remove <name> --confirm-owner
	cli, out, _ = newTestCLI(t, homeDir, projRoot, "")
	rc = RunAdminSubcommand(context.Background(), cli, "app", []string{"remove", "my-local-app", "--confirm-owner", "--json"}, "")
	if rc != 0 {
		t.Fatalf("app remove rc=%d out=%s", rc, out.String())
	}
}

func TestCLIAppRunReadOnlyMetaAndCallbackWiring(t *testing.T) {
	homeDir := t.TempDir()
	projRoot := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	installSlice6bHelperApp(t, homeDir, "fg-slice6b", []string{"forge"}, nil)
	installSlice6bHelperApp(t, homeDir, "staging-slice6b", []string{"hooks"}, nil)
	writeTestProjectConfig(t, projRoot, "acme/demo", map[string]any{
		"fg":      map[string]any{"app": "fg-slice6b", "enabled": true},
		"staging": map[string]any{"app": "staging-slice6b", "enabled": true},
	})

	t.Run("rw_action_meta_false_allows_mutating_callback", func(t *testing.T) {
		cli, out, errBuf := newTestCLI(t, homeDir, projRoot, "")
		rc := RunAdminSubcommand(context.Background(), cli, "app", []string{"run", "staging-slice6b", "staging_start", "--project-root", projRoot, "--json"}, "")
		if rc != 0 {
			t.Fatalf("app run staging_start rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
		}
		top := decodeCLIJSON(t, out)
		res, _ := top["result"].(map[string]any)
		ev, _ := res["event"].(map[string]any)
		if ro, hasRO := ev["read_only"].(bool); !hasRO || ro {
			t.Errorf("event.read_only = %#v (has=%v), want false", ev["read_only"], hasRO)
		}
		cb, _ := res["callback"].(map[string]any)
		if cb["ok"] != true {
			t.Fatalf("mutating callback = %#v, want ok=true", cb)
		}
		cbRes, _ := cb["result"].(map[string]any)
		if cbRes["created"] != true {
			t.Errorf("callback result = %#v, want created=true", cbRes)
		}
	})

	t.Run("ro_action_meta_true_allows_compare_refs", func(t *testing.T) {
		cli, out, errBuf := newTestCLI(t, homeDir, projRoot, "")
		rc := RunAdminSubcommand(context.Background(), cli, "app", []string{"run", "staging-slice6b", "staging_status", "--project-root", projRoot, "--json"}, "")
		if rc != 0 {
			t.Fatalf("app run staging_status rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
		}
		top := decodeCLIJSON(t, out)
		res, _ := top["result"].(map[string]any)
		ev, _ := res["event"].(map[string]any)
		if ro, hasRO := ev["read_only"].(bool); !hasRO || !ro {
			t.Errorf("event.read_only = %#v (has=%v), want true", ev["read_only"], hasRO)
		}
		cb, _ := res["callback"].(map[string]any)
		if cb["ok"] != true {
			t.Fatalf("compare_refs callback = %#v, want ok=true", cb)
		}
		cbRes, _ := cb["result"].(map[string]any)
		if strVal(cbRes["status"]) != "ahead" {
			t.Errorf("callback result = %#v, want status=ahead", cbRes)
		}
	})

	t.Run("default_read_only_true_blocks_mutating_callback", func(t *testing.T) {
		cli, out, errBuf := newTestCLI(t, homeDir, projRoot, "")
		rc := RunAdminSubcommand(context.Background(), cli, "app", []string{"run", "staging-slice6b", "default_ro", "--project-root", projRoot, "--json"}, "")
		if rc != 0 {
			t.Fatalf("app run default_ro rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
		}
		top := decodeCLIJSON(t, out)
		res, _ := top["result"].(map[string]any)
		ev, _ := res["event"].(map[string]any)
		if ro, hasRO := ev["read_only"].(bool); !hasRO || !ro {
			t.Errorf("event.read_only = %#v (has=%v), want true (default)", ev["read_only"], hasRO)
		}
		cb, _ := res["callback"].(map[string]any)
		if cb["ok"] != false {
			t.Fatalf("mutating callback on default_ro = %#v, want ok=false", cb)
		}
		errObj, _ := cb["error"].(map[string]any)
		if strVal(errObj["code"]) != "FORBIDDEN_CALLBACK" {
			t.Errorf("callback error.code = %q, want FORBIDDEN_CALLBACK (cb=%#v)", strVal(errObj["code"]), cb)
		}
	})
}
