package shellharness

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"

	rt "github.com/hanzhad/delivery-gate/internal/runtime"
)

func TestRunShellHarnessCLIElevatedPathFlags(t *testing.T) {
	if os.Geteuid() == 0 {
		return
	}
	for _, sub := range []string{"install", "uninstall"} {
		t.Run(sub, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			args := []string{sub, "--elevated-path", "--json"}
			if sub == "install" {
				args = []string{sub, "--confirm-owner", "--no-profile", "--elevated-path", "--json"}
			}
			code := RunShellHarnessCLI(context.Background(), &rt.CLIContext{
				Env:    rt.RuntimeEnv{HomeDir: t.TempDir(), StateDir: t.TempDir()},
				Cwd:    t.TempDir(),
				Stdout: &out,
				Stderr: &errBuf,
			}, args)
			if code == 0 {
				t.Fatalf("%s --elevated-path unexpectedly succeeded without elevation", sub)
			}
			var resp map[string]any
			if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
				t.Fatalf("invalid JSON response %q (stderr=%q): %v", out.String(), errBuf.String(), err)
			}
			if resp["code"] != "ELEVATION_REQUIRED" {
				t.Fatalf("expected ELEVATION_REQUIRED, got %v", resp)
			}
		})
	}
}
