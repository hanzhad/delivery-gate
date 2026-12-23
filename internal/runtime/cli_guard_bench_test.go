package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupGuardBenchFixture(b *testing.B) (string, string, RuntimeEnv) {
	b.Helper()
	tmp := b.TempDir()
	homeDir := filepath.Join(tmp, "dg-home")
	repoDir := filepath.Join(tmp, "repo")
	stateDir := filepath.Join(tmp, "state")
	b.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	appDir := filepath.Join(homeDir, "apps", "bench-harness")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		b.Fatalf("mkdir harness app: %v", err)
	}
	files := map[string]any{}
	writeHash := func(rel, content string) {
		fp := filepath.Join(appDir, rel)
		if err := os.WriteFile(fp, []byte(content), 0o600); err != nil {
			b.Fatalf("write %s: %v", fp, err)
		}
		h, err := SHA256File(fp)
		if err != nil {
			b.Fatalf("hash %s: %v", fp, err)
		}
		files[rel] = h
	}
	writeHash("run.sh", "#!/bin/sh\necho ok\n")
	mf := map[string]any{
		"schema":      1,
		"name":        "bench-harness",
		"api_version": 1,
		"version":     "1.0.0",
		"provides":    []string{"harness"},
		"entrypoint":  "run.sh",
		"guard": map[string]any{
			"read_only_tools": []string{"read_file", "grep_search"},
			"mutating_tools":  []string{"edit_file", "write_file"},
			"exec_tools":      []string{"run_command"},
		},
	}
	rawMF, err := json.Marshal(mf)
	if err != nil {
		b.Fatalf("marshal manifest: %v", err)
	}
	writeHash("app.json", string(rawMF))
	if _, err := UpdateAppsLock(homeDir, func(lock map[string]any) error {
		apps, _ := lock["apps"].(map[string]any)
		if apps == nil {
			apps = map[string]any{}
			lock["apps"] = apps
		}
		apps["bench-harness"] = map[string]any{
			"version":      "1.0.0",
			"source":       "official",
			"source_url":   "",
			"platform":     "any",
			"installed_at": "2026-12-19T00:00:00Z",
			"api_version":  1,
			"kind":         "script",
			"entrypoint":   "run.sh",
			"files":        files,
		}
		return nil
	}); err != nil {
		b.Fatalf("UpdateAppsLock: %v", err)
	}

	cfgDir := filepath.Join(repoDir, "."+"delivery-gate")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		b.Fatalf("mkdir repo config dir: %v", err)
	}
	cfg := `{"version":4,"kind":"repo","repo":"acme/bench","default_branch":"main","apps":{}}`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), []byte(cfg), 0o600); err != nil {
		b.Fatalf("write config.json: %v", err)
	}

	env := ResolveRuntimeEnv(map[string]string{
		"DELIVERY_GATE_HOME": homeDir,
		"PR_GATE_STATE_DIR":  stateDir,
	})
	return homeDir, repoDir, env
}

func BenchmarkGuardCheck(b *testing.B) {
	_, repoDir, env := setupGuardBenchFixture(b)
	slashRepo := filepath.ToSlash(repoDir)

	cases := []struct {
		name    string
		payload string
	}{
		{
			name:    "read_only_fast_path",
			payload: `{"cwd":"` + slashRepo + `","session_id":"bench-s1","tool_name":"read_file","args":{"Path":"` + slashRepo + `/README.md"}}`,
		},
		{
			name:    "run_command_allow",
			payload: `{"cwd":"` + slashRepo + `","session_id":"bench-s1","tool_name":"run_command","args":{"CommandLine":"echo ok"}}`,
		},
	}

	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			var out, errBuf bytes.Buffer
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				out.Reset()
				errBuf.Reset()
				cliCtx := &CLIContext{
					Stdin:  strings.NewReader(tc.payload),
					Stdout: &out,
					Stderr: &errBuf,
					Cwd:    repoDir,
					Env:    env,
				}
				if rc := RunGuardCLI(context.Background(), cliCtx, []string{"check", "--stdin-json"}); rc != 0 {
					b.Fatalf("guard check failed: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
				}
			}
		})
	}
}

func BenchmarkGuardCheckConcurrentExecGuards(b *testing.B) {
	homeDir, repoDir, env := setupGuardBenchFixture(b)
	bin := buildSlice2EchoGuardBinary(b, b.TempDir(), "bench-exec-guard")
	installSlice2ExecGuardApp(b, homeDir, "exec-guard-a", bin, map[string]any{"trigger_on_exec": true})
	installSlice2ExecGuardApp(b, homeDir, "exec-guard-b", bin, map[string]any{"trigger_on_exec": true})

	cfg := `{"version":4,"kind":"repo","repo":"acme/bench","default_branch":"main","apps":{"exec-guard-a":{"app":"exec-guard-a","enabled":true,"provides":["guard"],"options":{"action":"allow"}},"exec-guard-b":{"app":"exec-guard-b","enabled":true,"provides":["guard"],"options":{"action":"allow"}}}}`
	if err := os.WriteFile(filepath.Join(repoDir, ".delivery-gate", "config.json"), []byte(cfg), 0o600); err != nil {
		b.Fatalf("write config.json: %v", err)
	}

	slashRepo := filepath.ToSlash(repoDir)
	payload := `{"cwd":"` + slashRepo + `","session_id":"bench-s2","tool_name":"run_command","args":{"CommandLine":"echo ok"}}`
	var out, errBuf bytes.Buffer
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out.Reset()
		errBuf.Reset()
		cliCtx := &CLIContext{
			Stdin:  strings.NewReader(payload),
			Stdout: &out,
			Stderr: &errBuf,
			Cwd:    repoDir,
			Env:    env,
		}
		if rc := RunGuardCLI(context.Background(), cliCtx, []string{"check", "--stdin-json"}); rc != 0 {
			b.Fatalf("guard check failed: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
		}
	}
}