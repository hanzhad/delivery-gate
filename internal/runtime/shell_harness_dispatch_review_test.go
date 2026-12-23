package runtime

import (
	"bytes"
	"context"
	"reflect"
	"testing"
)

func TestRunCLIShellHarnessExecWithGlobalJSON(t *testing.T) {
	var got []string
	var stdout, stderr bytes.Buffer
	rc := RunCLI(&CLIContext{
		Stdout: &stdout,
		Stderr: &stderr,
		ShellHarness: func(_ context.Context, _ *CLIContext, args []string) int {
			got = append([]string(nil), args...)
			return 0
		},
	}, []string{"--json", "shell-harness", "exec", "git", "--", "status"})
	if rc != 0 {
		t.Fatalf("RunCLI rc = %d, want 0 (stderr=%q)", rc, stderr.String())
	}
	want := []string{"exec", "git", "--", "status"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ShellHarness args = %v, want %v", got, want)
	}
}