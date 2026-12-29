package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPresetListTextMode(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	proj := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatalf("mkdir proj: %v", err)
	}

	// Empty home prints a descriptive message rather than "ok".
	cli, out, errBuf := newTestCLI(t, home, proj, "")
	rc := RunAdminSubcommand(context.Background(), cli, "preset", []string{"list"}, "")
	if rc != 0 {
		t.Fatalf("preset list empty rc=%d stderr=%q", rc, errBuf.String())
	}
	gotEmpty := strings.TrimSpace(out.String())
	if gotEmpty == "ok" || !strings.Contains(gotEmpty, "no presets") {
		t.Fatalf("preset list empty stdout=%q, want 'no presets installed'", gotEmpty)
	}

	// Import two local presets and verify text mode prints refs one per line.
	p1 := filepath.Join(t.TempDir(), "alpha.json")
	p2 := filepath.Join(t.TempDir(), "beta.json")
	if err := os.WriteFile(p1, []byte(`{"version":4,"apps":{}}`), 0o600); err != nil {
		t.Fatalf("write alpha preset: %v", err)
	}
	if err := os.WriteFile(p2, []byte(`{"version":4,"apps":{}}`), 0o600); err != nil {
		t.Fatalf("write beta preset: %v", err)
	}
	if _, err := ImportLocalPreset(home, p1, "alpha"); err != nil {
		t.Fatalf("ImportLocalPreset alpha: %v", err)
	}
	if _, err := ImportLocalPreset(home, p2, "beta"); err != nil {
		t.Fatalf("ImportLocalPreset beta: %v", err)
	}

	cli, out, errBuf = newTestCLI(t, home, proj, "")
	rc = RunAdminSubcommand(context.Background(), cli, "preset", []string{"list"}, "")
	if rc != 0 {
		t.Fatalf("preset list rc=%d stderr=%q", rc, errBuf.String())
	}
	got := strings.TrimSpace(out.String())
	if got == "ok" || got != "local/alpha\nlocal/beta" {
		t.Fatalf("preset list text stdout=%q, want %q", got, "local/alpha\nlocal/beta")
	}
}

func TestSubcommandHelpFlags(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	proj := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatalf("mkdir proj: %v", err)
	}

	for _, args := range [][]string{
		{"preset", "--help"},
		{"preset", "-h"},
		{"app", "--help"},
		{"app", "-h"},
		{"guard", "--help"},
		{"guard", "-h"},
	} {
		// Provide invalid JSON on stdin to verify guard --help does not decode stdin.
		cli, out, errBuf := newTestCLI(t, home, proj, "{not-json")
		rc := RunCLI(cli, args)
		if rc != 0 {
			t.Fatalf("RunCLI(%v) rc=%d stdout=%q stderr=%q, want 0", args, rc, out.String(), errBuf.String())
		}
		if !strings.Contains(strings.ToLower(out.String()), "usage:") {
			t.Fatalf("RunCLI(%v) stdout=%q, want usage text", args, out.String())
		}
	}
}

func TestAppRunHelpFlags(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	proj := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatalf("mkdir proj: %v", err)
	}

	for _, args := range [][]string{
		{"app", "run", "--help"},
		{"app", "run", "-h"},
	} {
		cli, out, errBuf := newTestCLI(t, home, proj, "")
		rc := RunCLI(cli, args)
		if rc != 0 {
			t.Fatalf("RunCLI(%v) rc=%d stdout=%q stderr=%q, want 0", args, rc, out.String(), errBuf.String())
		}
		stdout := out.String()
		stderr := errBuf.String()
		if strings.Contains(stdout+stderr, "flag: help requested") {
			t.Fatalf("RunCLI(%v) returned flag help error: stdout=%q stderr=%q", args, stdout, stderr)
		}
		for _, want := range []string{"--project-root", "--timeout", "--stdin-json", "--global"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("RunCLI(%v) stdout=%q missing %q", args, stdout, want)
			}
		}
	}
}

func TestDoctorTextLabelsMatchSeverity(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	env := map[string]string{"DELIVERY_GATE_HOME": home}

	// Missing binary is a warning: text mode must label it [WARN] and exit 0.
	var out, errBuf bytes.Buffer
	rc := RunDoctorCLI(nil, &out, &errBuf, SysCLIOptions{Env: env})
	if rc != 0 {
		t.Fatalf("RunDoctorCLI warn-only rc=%d out=%q err=%q, want 0", rc, out.String(), errBuf.String())
	}
	if strings.Contains(out.String(), "[FAIL]") {
		t.Fatalf("RunDoctorCLI exited 0 but printed [FAIL]: %q", out.String())
	}
	if !strings.Contains(out.String(), "[WARN] binary:") {
		t.Fatalf("RunDoctorCLI missing [WARN] binary line: %q", out.String())
	}

	// Error-severity check (directory .env) must label [FAIL] and exit 1.
	if err := os.Mkdir(filepath.Join(home, ".env"), 0o700); err != nil {
		t.Fatalf("mkdir .env: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	rc = RunDoctorCLI(nil, &out, &errBuf, SysCLIOptions{Env: env})
	if rc != 1 {
		t.Fatalf("RunDoctorCLI error rc=%d out=%q, want 1", rc, out.String())
	}
	if !strings.Contains(out.String(), "[FAIL] home_env:") {
		t.Fatalf("RunDoctorCLI missing [FAIL] home_env line: %q", out.String())
	}
}

func TestConfigSetGlobalInvalidPresetRefReadableError(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	proj := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatalf("mkdir proj: %v", err)
	}

	cases := []struct {
		name  string
		input string
		want  string
	}{
		{name: "string entry", input: `{"version":4,"presets":["official/strict"]}`, want: "presets[0]"},
		{name: "unknown key", input: `{"version":4,"presets":[{"app":"official","name":"strict","extra":true}]}`, want: "unexpected key"},
		{name: "missing name", input: `{"version":4,"presets":[{"app":"official"}]}`, want: "name"},
		{name: "bad app ident", input: `{"version":4,"presets":[{"app":"bad app!","name":"strict"}]}`, want: "presets[0]"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli, out, errBuf := newTestCLI(t, home, proj, tc.input)
			rc := RunCLI(cli, []string{"config", "set", "--global", "--stdin-json"})
			if rc == 0 {
				t.Fatalf("expected non-zero exit for %s, got 0 (stdout=%q)", tc.name, out.String())
			}
			combined := out.String() + errBuf.String()
			if strings.Contains(combined, "|bad p") || strings.TrimSpace(combined) == "bad p" {
				t.Fatalf("got truncated 'bad p' error for %s: %q", tc.name, combined)
			}
			if !strings.Contains(combined, tc.want) {
				t.Fatalf("error %q missing expected substring %q", combined, tc.want)
			}
		})
	}
}

func TestValidateHomePresetRefEnabled(t *testing.T) {
	if err := validateHomePresetRef(map[string]any{"app": "org", "name": "a", "enabled": false}, 0); err != nil {
		t.Fatalf("expected enabled=false to be valid, got %v", err)
	}
	if err := validateHomePresetRef(map[string]any{"app": "org", "name": "a", "enabled": true}, 0); err != nil {
		t.Fatalf("expected enabled=true to be valid, got %v", err)
	}
	err := validateHomePresetRef(map[string]any{"app": "org", "name": "a", "enabled": "no"}, 0)
	if err == nil {
		t.Fatalf("expected non-boolean enabled to fail, got nil")
	}
	var te *TrustError
	if !errors.As(err, &te) || te.Code != "CONFIG_ERROR" {
		t.Fatalf("expected CONFIG_ERROR TrustError, got %T (%v)", err, err)
	}
}

func TestConfigGlobalPresetDependentsAndWarnings(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	proj := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		t.Fatalf("mkdir proj: %v", err)
	}

	pA := filepath.Join(t.TempDir(), "a.json")
	pB := filepath.Join(t.TempDir(), "b.json")
	if err := os.WriteFile(pA, []byte(`{"version":4,"apps":{}}`), 0o600); err != nil {
		t.Fatalf("write preset a: %v", err)
	}
	if err := os.WriteFile(pB, []byte(`{"version":4,"presets":[{"app":"local","name":"a"}],"apps":{}}`), 0o600); err != nil {
		t.Fatalf("write preset b: %v", err)
	}
	if _, err := ImportLocalPreset(home, pA, "a"); err != nil {
		t.Fatalf("ImportLocalPreset a: %v", err)
	}
	if _, err := ImportLocalPreset(home, pB, "b"); err != nil {
		t.Fatalf("ImportLocalPreset b: %v", err)
	}

	wantWarn := "preset local/b disabled because dependency local/a is disabled"
	checkResp := func(label string, stdout string) {
		t.Helper()
		var pay struct {
			PresetDependents map[string][]string `json:"preset_dependents"`
			Warnings         []string            `json:"warnings"`
		}
		if err := json.Unmarshal([]byte(stdout), &pay); err != nil {
			t.Fatalf("%s decode json failed: %v (stdout=%q)", label, err, stdout)
		}
		if !slices.Contains(pay.PresetDependents["local/a"], "local/b") {
			t.Errorf("%s preset_dependents[local/a] = %v, want to contain local/b", label, pay.PresetDependents["local/a"])
		}
		if !slices.Contains(pay.Warnings, wantWarn) {
			t.Errorf("%s warnings = %v, want %q", label, pay.Warnings, wantWarn)
		}
	}

	stdin := `{"version":4,"presets":[{"app":"local","name":"a","enabled":false},{"app":"local","name":"b"}]}`
	cli, out, errBuf := newTestCLI(t, home, proj, stdin)
	if rc := RunCLI(cli, []string{"config", "set", "--global", "--stdin-json", "--json"}); rc != 0 {
		t.Fatalf("config set --global rc=%d stdout=%q stderr=%q", rc, out.String(), errBuf.String())
	}
	checkResp("config set --global", out.String())

	cli, out, errBuf = newTestCLI(t, home, proj, "")
	if rc := RunCLI(cli, []string{"config", "get", "--global", "--json"}); rc != 0 {
		t.Fatalf("config get --global rc=%d stdout=%q stderr=%q", rc, out.String(), errBuf.String())
	}
	checkResp("config get --global", out.String())
}