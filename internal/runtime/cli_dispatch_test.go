package runtime

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
)

func TestRunCLIVersionHelpUnknownAndSubcommandDispatch(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	origVer := Version
	Version = "3.0.0-unit"
	t.Cleanup(func() { Version = origVer })

	newCtx := func(stdin string) (*CLIContext, *bytes.Buffer, *bytes.Buffer) {
		var out, errBuf bytes.Buffer
		return &CLIContext{
			Stdin:  strings.NewReader(stdin),
			Stdout: &out,
			Stderr: &errBuf,
			Cwd:    tmp,
			Env:    ResolveRuntimeEnv(map[string]string{"DELIVERY_GATE_HOME": home}),
		}, &out, &errBuf
	}

	// --version text and JSON.
	c, out, _ := newCtx("")
	if code := RunCLI(c, []string{"--version"}); code != 0 || !strings.Contains(out.String(), "3.0.0-unit") {
		t.Fatalf("--version = (code=%d, out=%q)", code, out.String())
	}
	c, out, _ = newCtx("")
	if code := RunCLI(c, []string{"--version", "--json"}); code != 0 || !strings.Contains(out.String(), `"3.0.0-unit"`) {
		t.Fatalf("--version --json = (code=%d, out=%q)", code, out.String())
	}

	// --help and empty args.
	for _, argv := range [][]string{{}, {"--help"}, {"-h"}} {
		c, out, _ = newCtx("")
		if code := RunCLI(c, argv); code != 0 || !strings.Contains(out.String(), "diff-check") || !strings.Contains(out.String(), "guard") {
			t.Fatalf("help %v = (code=%d, out=%q)", argv, code, out.String())
		}
	}

	// Unknown subcommand -> exit 2.
	c, out, _ = newCtx("")
	if code := RunCLI(c, []string{"no-such-cmd", "--json"}); code != 2 || !strings.Contains(out.String(), "INVALID_ARGS") {
		t.Fatalf("unknown cmd = (code=%d, out=%q)", code, out.String())
	}

	// Doctor dispatch.
	c, out, _ = newCtx("")
	if code := RunCLI(c, []string{"doctor", "--json"}); code != 0 || !strings.Contains(out.String(), `"ok": true`) {
		t.Fatalf("doctor --json = (code=%d, out=%q)", code, out.String())
	}

	// Upgrade --help dispatch.
	c, _, errBuf := newCtx("")
	if code := RunCLI(c, []string{"upgrade", "--help"}); code != 0 || !strings.Contains(errBuf.String(), "check") {
		t.Fatalf("upgrade --help = (code=%d, err=%q)", code, errBuf.String())
	}

	// Guard check dispatch (text and leading --json forwarding).
	c, out, errBuf = newCtx(`{"tool_name":"read_file","args":{"Path":"README.md"}}`)
	if code := RunCLI(c, []string{"guard", "check"}); code != 0 || !strings.Contains(out.String(), "allow") {
		t.Fatalf("guard check = (code=%d, out=%q, err=%q)", code, out.String(), errBuf.String())
	}
	c, out, errBuf = newCtx(`{"tool_name":"read_file","args":{"Path":"README.md"}}`)
	var gPay map[string]any
	if code := RunCLI(c, []string{"--json", "guard", "check"}); code != 0 || json.Unmarshal(out.Bytes(), &gPay) != nil || gPay["action"] != "allow" {
		t.Fatalf("--json guard check = (code=%d, out=%q, err=%q)", code, out.String(), errBuf.String())
	}

	// Staging --help and Receipt --help.
	c, _, _ = newCtx("")
	if code := RunCLI(c, []string{"staging", "init", "--help"}); code != 0 {
		t.Errorf("staging init --help = %d, want 0", code)
	}
	c, _, _ = newCtx("")
	if code := RunCLI(c, []string{"receipt", "verify", "--help"}); code != 0 {
		t.Errorf("receipt verify --help = %d, want 0", code)
	}

	// pr create routes to RunOpenPRCLI (not RunPRGateCLI's "PR required").
	c, out, errBuf = newCtx("")
	if code := RunCLI(c, []string{"pr", "create", "--json"}); code == 0 || strings.Contains(out.String()+errBuf.String(), "PR required") {
		t.Fatalf("pr create routed to wrong handler: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Global format flags are inserted before "--" terminator.
	gotFmtArgs := appendFormatBeforeDoubleDash([]string{"run", "--workspace-id", "ws1", "--", "echo", "hi"}, true, "json")
	wantFmtArgs := []string{"run", "--workspace-id", "ws1", "--json", "--", "echo", "hi"}
	if strings.Join(gotFmtArgs, "|") != strings.Join(wantFmtArgs, "|") {
		t.Errorf("appendFormatBeforeDoubleDash = %v, want %v", gotFmtArgs, wantFmtArgs)
	}
}

func TestCompiledBinaryEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	repo := filepath.Join(tmp, "repo")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	installTestApp(t, home, "fg-app", []string{"forge"}, "# Forge", "")
	if err := os.MkdirAll(filepath.Join(repo, "."+"delivery-gate"), 0o700); err != nil {
		t.Fatalf("mkdir repo config dir: %v", err)
	}
	cfgJSON := `{"version":3,"repo":"acme/demo","default_branch":"main","apps":{"fg":{"app":"fg-app","enabled":true}}}`
	if err := os.WriteFile(filepath.Join(repo, "."+"delivery-gate", "config.json"), []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	binName := "delivery-gate"
	if goruntime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(tmp, binName)
	buildCmd := exec.Command("go", "build",
		"-ldflags", "-X github.com/hanzhad/delivery-gate/internal/runtime.Version=9.9.9-test",
		"-o", binPath,
		"../../cmd/delivery-gate",
	)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/delivery-gate failed: %v\n%s", err, string(out))
	}

	runBin := func(stdin string, args ...string) (int, string, string) {
		cmd := exec.Command(binPath, args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "DELIVERY_GATE_HOME="+home, "PR_GATE_STATE_DIR="+filepath.Join(tmp, "state"))
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if ok := strings.Contains(err.Error(), "exit status"); ok {
				if exitErr, ok2 := err.(*exec.ExitError); ok2 {
					ee = exitErr
					code = ee.ExitCode()
				}
			} else {
				t.Fatalf("exec %v failed: %v", args, err)
			}
		}
		return code, stdout.String(), stderr.String()
	}

	// 1. --version with ldflags stamp.
	code, stdout, stderr := runBin("", "--version")
	if code != 0 || !strings.Contains(stdout, "9.9.9-test") {
		t.Fatalf("binary --version = (code=%d, out=%q, err=%q)", code, stdout, stderr)
	}

	// 2. --version --json.
	code, stdout, _ = runBin("", "--version", "--json")
	var verPayload map[string]any
	if code != 0 || json.Unmarshal([]byte(stdout), &verPayload) != nil || verPayload["version"] != "9.9.9-test" {
		t.Fatalf("binary --version --json = (code=%d, out=%q)", code, stdout)
	}

	// 3. --help.
	code, stdout, _ = runBin("", "--help")
	if code != 0 || !strings.Contains(stdout, "delivery-gate") || !strings.Contains(stdout, "upgrade") {
		t.Fatalf("binary --help = (code=%d, out=%q)", code, stdout)
	}

	// 4. guard check.
	code, stdout, stderr = runBin(`{"tool_name":"read_file","args":{"Path":"README.md"}}`, "guard", "check")
	if code != 0 || !strings.Contains(stdout, "allow") {
		t.Fatalf("binary guard check = (code=%d, out=%q, err=%q)", code, stdout, stderr)
	}

	// 5. config get.
	code, stdout, stderr = runBin("", "config", "get", "--project-root", repo, "--json")
	if code != 0 || !strings.Contains(stdout, `"acme/demo"`) {
		t.Fatalf("binary config get = (code=%d, out=%q, err=%q)", code, stdout, stderr)
	}

	// 6. diff-check --help and upgrade --help.
	code, _, stderr = runBin("", "diff-check", "--help")
	if code != 0 || !strings.Contains(stderr, "max-prod-lines") {
		t.Fatalf("binary diff-check --help = (code=%d, err=%q)", code, stderr)
	}
	code, _, stderr = runBin("", "upgrade", "--help")
	if code != 0 || !strings.Contains(stderr, "check") {
		t.Fatalf("binary upgrade --help = (code=%d, err=%q)", code, stderr)
	}
}
