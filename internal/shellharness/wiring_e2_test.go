package shellharness

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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

func TestRunShellHarnessCLIPropagatesInterceptDiscoveryError(t *testing.T) {
	homeDir := t.TempDir()
	lockPath := filepath.Join(homeDir, "apps.lock.json")
	if err := os.WriteFile(lockPath, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatalf("write corrupt lockfile: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := RunShellHarnessCLI(context.Background(), &rt.CLIContext{
		Env:    rt.RuntimeEnv{HomeDir: homeDir, StateDir: t.TempDir()},
		Cwd:    t.TempDir(),
		Stdout: &out,
		Stderr: &errBuf,
	}, []string{"install", "--confirm-owner", "--no-profile", "--json"})
	if code == 0 {
		t.Fatalf("expected install to fail closed on corrupt lockfile")
	}
	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON response %q (stderr=%q): %v", out.String(), errBuf.String(), err)
	}
	if resp["ok"] != false || resp["code"] != "INSTALL_FAILED" {
		t.Fatalf("expected ok=false code=INSTALL_FAILED, got %v", resp)
	}
	if err := RefreshShims(homeDir); err == nil {
		t.Fatalf("expected RefreshShims to fail closed on corrupt lockfile")
	}
}
