package runtime

import (
	"bytes"
	"encoding/json"
	"path/filepath"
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
