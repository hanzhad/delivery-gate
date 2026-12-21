package runtime

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunCLIRejectsRemovedReceiptSubcommand(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	newCtx := func() (*CLIContext, *bytes.Buffer, *bytes.Buffer) {
		var out, errBuf bytes.Buffer
		return &CLIContext{
			Stdin:  strings.NewReader(""),
			Stdout: &out,
			Stderr: &errBuf,
			Cwd:    tmp,
			Env:    ResolveRuntimeEnv(map[string]string{"DELIVERY_GATE_HOME": home}),
		}, &out, &errBuf
	}

	// JSON mode rejects "receipt" as an unknown command with exit code 2.
	c, out, _ := newCtx()
	if code := RunCLI(c, []string{"receipt", "verify", "--json"}); code != 2 || !strings.Contains(out.String(), "INVALID_ARGS") || !strings.Contains(out.String(), "unknown command") {
		t.Fatalf("receipt verify --json = (code=%d, out=%q), want exit 2 with INVALID_ARGS/unknown command", code, out.String())
	}

	// Text mode rejects "receipt" as an unknown command with exit code 2.
	c, _, errBuf := newCtx()
	if code := RunCLI(c, []string{"receipt"}); code != 2 || !strings.Contains(errBuf.String(), "unknown command") {
		t.Fatalf("receipt = (code=%d, err=%q), want exit 2 with unknown command", code, errBuf.String())
	}
}
