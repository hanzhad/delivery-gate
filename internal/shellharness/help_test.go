package shellharness

import (
	"bytes"
	"context"
	"strings"
	"testing"

	rt "github.com/hanzhad/delivery-gate/internal/runtime"
)

func TestShellHarnessHelpFlag(t *testing.T) {
	for _, flag := range []string{"--help", "-h"} {
		var stdout, stderr bytes.Buffer
		rc := RunShellHarnessCLI(context.Background(), &rt.CLIContext{
			Stdout: &stdout,
			Stderr: &stderr,
			Env:    rt.RuntimeEnv{HomeDir: t.TempDir()},
		}, []string{flag})
		if rc != 0 {
			t.Fatalf("RunShellHarnessCLI(%s) rc=%d stdout=%q stderr=%q, want 0", flag, rc, stdout.String(), stderr.String())
		}
		if !strings.Contains(strings.ToLower(stdout.String()), "usage:") {
			t.Fatalf("RunShellHarnessCLI(%s) stdout=%q, want usage text", flag, stdout.String())
		}
	}
}