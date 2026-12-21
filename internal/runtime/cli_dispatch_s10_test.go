package runtime

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunCLIRejectsRemovedStagingAndDiffCheck(t *testing.T) {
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

	for _, argv := range [][]string{
		{"staging", "--json"},
		{"staging", "init", "--json"},
		{"diff-check", "--json"},
	} {
		c, out, _ := newCtx()
		code := RunCLI(c, argv)
		if code != 2 {
			t.Errorf("RunCLI(%v) = %d, want 2 (out=%s)", argv, code, out.String())
			continue
		}
		var pay map[string]any
		if err := json.Unmarshal(out.Bytes(), &pay); err != nil {
			t.Errorf("RunCLI(%v) invalid JSON %q: %v", argv, out.String(), err)
			continue
		}
		if pay["ok"] != false || pay["code"] != "INVALID_ARGS" {
			t.Errorf("RunCLI(%v) = %v, want ok=false code=INVALID_ARGS", argv, pay)
		}
	}

	c, out, _ := newCtx()
	if code := RunCLI(c, []string{"--help"}); code != 0 {
		t.Fatalf("--help rc=%d", code)
	}
	help := out.String()
	if strings.Contains(help, "diff-check") {
		t.Errorf("--help still lists removed diff-check command")
	}
	if strings.Contains(help, "staging") {
		t.Errorf("--help still lists removed staging command")
	}
}

func TestBinPRGateWrapperRemoved(t *testing.T) {
	legacyWrapper := filepath.Join("..", "..", "bin", "pr-gate")
	_, err := os.Stat(legacyWrapper)
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected legacy %s to be removed, stat err=%v", legacyWrapper, err)
	}
}